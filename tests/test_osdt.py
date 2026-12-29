"""Comprehensive unit & integration tests for OSDT (stdlib unittest, zero external deps)."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from osdt.collectors.macos import parse_ips_report_text
from osdt.collectors.synthetic import build_synthetic_collection
from osdt.collectors.windows import parse_wer_report_text, slice_cbs_log_lines
from osdt.config import OSDTConfig, load_config
from osdt.models import TriageResult
from osdt.preprocess.error_codes import lookup_error_meaning
from osdt.preprocess.redact import Redactor
from osdt.preprocess.reducer import reduce_and_gate
from osdt.preprocess.templates import DrainTemplateMiner
from osdt.report.html_builder import build_escalation_markdown, build_html_report
from osdt.storage import StateStore


class TestRedactionAndErrorCodes(unittest.TestCase):
    def test_redactor_scrubs_pii_and_keeps_forensic_anchors(self) -> None:
        r = Redactor(extra_literals=["WORKSTATION-99"], enabled=True)
        raw = (
            r"Path=C:\Users\alice\AppData\app.exe /Users/bob/app "
            r"SID=S-1-5-21-100-200-300-1001 IP=192.168.1.42 Loop=127.0.0.1 "
            r"Mail=alice@example.com Host=WORKSTATION-99 Token=Bearer abcdef123456 "
            r"Code=0x800f0922 KB5046633 PID=4812"
        )
        clean = r.scrub(raw)
        self.assertNotIn("alice", clean)
        self.assertNotIn("bob", clean)
        self.assertNotIn("S-1-5-21-100", clean)
        self.assertNotIn("192.168.1.42", clean)
        self.assertNotIn("WORKSTATION-99", clean)
        self.assertNotIn("abcdef123456", clean)
        # Forensic anchors preserved
        self.assertIn("127.0.0.1", clean)
        self.assertIn("0x800f0922", clean)
        self.assertIn("KB5046633", clean)
        self.assertIn("PID=4812", clean)
        # DLL version strings must NOT be falsely redacted as <IP>
        dll_ver = r.scrub("FaultModule=HttpUtilityV2.dll_unloaded 1.2.3.4")
        self.assertIn("1.2.3.4", dll_ver)

    def test_error_code_lookup(self) -> None:
        self.assertIn("CBS_E_INSTALLERS_FAILED", lookup_error_meaning("0x800f0922"))
        self.assertIn("VIDEO_ENGINE_TIMEOUT", lookup_error_meaning("141"))
        self.assertIn("VIDEO_DXGKRNL_BLACK_SCREEN", lookup_error_meaning("1a8"))
        self.assertIn("VIDEO_DXGKRNL_LIVEDUMP", lookup_error_meaning("193"))
        self.assertIn("WU_E_PT_SOAPCLIENT_CONNECT", lookup_error_meaning("0x80240438"))
        self.assertIn("CBS_E_INVALID_PACKAGE", lookup_error_meaning("0x800f0805"))
        self.assertIn("ACCESS_VIOLATION", lookup_error_meaning("c0000005"))
        self.assertIn("Watchdog", lookup_error_meaning("0x8badf00d"))
        self.assertIn("Invalid memory", lookup_error_meaning("EXC_BAD_ACCESS"))


class TestParsersAndTemplates(unittest.TestCase):
    def test_parse_wer_report(self) -> None:
        wer_text = "\n".join(
            [
                "EventType=APPCRASH",
                "FriendlyEventName=Stopped working",
                "AppName=MyApp.exe",
                r"AppPath=C:\Users\alice\MyApp.exe",
                "Sig[0].Name=Application Name",
                "Sig[0].Value=MyApp.exe",
                "Sig[3].Name=Fault Module Name",
                "Sig[3].Value=ntdll.dll",
                "Sig[6].Name=Exception Code",
                "Sig[6].Value=c0000005",
                "ReportIdentifier=abc-123",
            ]
        )
        ev = parse_wer_report_text(wer_text, datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.component, "MyApp.exe")
        self.assertEqual(ev.fault_module, "ntdll.dll")
        self.assertEqual(ev.error_code, "c0000005")
        self.assertEqual(ev.category, "crash")

    def test_slice_cbs_log_lines(self) -> None:
        lines = [
            "2026-12-28 10:00:00, Info CBS Starting session",
            "2026-12-28 10:00:01, Info CBS Unrelated package KB1111111",
            "2026-12-28 10:00:02, Info CBS Staging KB5046633",
            "2026-12-28 10:00:03, Error CBS Failed to execute KB5046633 [HRESULT = 0x800f0922]",
            "2026-12-28 10:00:04, Info CBS Ending session",
        ]
        sliced = slice_cbs_log_lines(lines, ["KB5046633"], context_lines=1)
        self.assertEqual(len(sliced), 3)
        self.assertIn("0x800f0922", "\n".join(sliced))

    def test_parse_macos_ips(self) -> None:
        header = json.dumps({"app_name": "WindowServer", "bug_type": "309", "timestamp": "2026-12-28T12:00:00Z"})
        body = json.dumps(
            {
                "procName": "WindowServer",
                "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
                "faultingThread": 0,
                "threads": [{"frames": [{"imageIndex": 0}]}],
                "usedImages": [{"name": "SkyLight"}],
            }
        )
        ev = parse_ips_report_text(f"{header}\n{body}", "WindowServer.ips", datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.component, "WindowServer")
        self.assertEqual(ev.fault_module, "SkyLight")
        self.assertEqual(ev.error_code, "EXC_CRASH")

    def test_drain_template_miner_slot_stats(self) -> None:
        miner = DrainTemplateMiner()
        c1 = miner.add_message("Boot driver nvlddmkm.sys delayed startup by 11200ms PID 4120")
        c2 = miner.add_message("Boot driver nvlddmkm.sys delayed startup by 14800ms PID 5290")
        self.assertEqual(c1.cluster_id, c2.cluster_id)
        self.assertEqual(c2.count, 2)
        stats = c2.summarize_slots()
        self.assertTrue(any(v.get("unit") == "ms" and v.get("max") == 14800.0 for v in stats.values()))


class TestReducerGatekeeperAndSecurity(unittest.TestCase):
    def test_windows_incident_pipeline_and_html_xss_escape(self) -> None:
        cfg = OSDTConfig()
        col = build_synthetic_collection(os_family="windows", scenario="incident")
        # Inject an XSS attempt into an event message to confirm strict escaping
        col.events[0].message += ' <script>alert("xss")</script>'

        brief = reduce_and_gate("test_win_inc", col, cfg, enable_mcp=False)
        self.assertTrue(brief.gatekeeper.should_invoke_llm)
        self.assertEqual(brief.gatekeeper.overall_status, "action_required")
        # 4 nvlddmkm events should collapse into 1 signature!
        self.assertLess(brief.verified_stats["deduplicated_signatures"], brief.verified_stats["raw_events_collected"])
        self.assertGreaterEqual(brief.verified_stats["perf_outliers_detected"], 1)

        triage = TriageResult(
            invoked=False,
            provider="test",
            model="none",
            status=brief.gatekeeper.overall_status,
            executive_summary="Synthetic test summary",
        )
        esc_md = build_escalation_markdown(brief, triage)
        html_doc = build_html_report(brief, col, triage, esc_md)
        self.assertNotIn('<script>alert("xss")</script>', html_doc)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_doc)
        # PII from synthetic fixture should be scrubbed
        self.assertNotIn("alice@example.com", html_doc)
        self.assertNotIn("192.168.1.44", html_doc)
        self.assertNotIn("S-1-5-21-111", html_doc)
        # Verify tabbed UI and header contrast CSS are present
        self.assertIn('data-tab="overview"', html_doc)
        self.assertIn('data-tab="bundles"', html_doc)
        self.assertIn("header code {", html_doc)

    def test_stale_events_defender_noise_and_recovery_calibration(self) -> None:
        from osdt.models import ChangeEvent, CollectionResult, IncidentEvent

        cfg = OSDTConfig()
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            events=[
                # 5-month-old stale LiveKernelEvent -> must be excluded from 14-day window
                IncidentEvent(
                    timestamp="2026-07-11T10:00:00Z",
                    source="wer_archive",
                    category="kernel",
                    severity="error",
                    component="Windows",
                    message="LiveKernelEvent 1a8",
                    event_id="LiveKernelEvent",
                    error_code="1a8",
                ),
                # 150 routine Defender WdConfigHash 5007 events -> must be info / ignore_normal, NOT critical!
                *[
                    IncidentEvent(
                        timestamp="2026-12-28T12:00:00Z",
                        source="defender",
                        category="security",
                        severity="warning",
                        component="Microsoft Defender",
                        message="Microsoft Defender Antivirus Configuration has changed: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\CoreService\\WdConfigHash",
                        event_id="5007",
                    )
                    for _ in range(50)
                ],
            ],
            changes=[
                ChangeEvent("2026-12-27T10:00:00Z", "os_update", "Microsoft.WindowsNotepad", outcome="failed"),
                ChangeEvent("2026-12-27T11:00:00Z", "os_update", "Microsoft.WindowsNotepad", outcome="failed"),
                ChangeEvent("2026-12-28T09:00:00Z", "os_update", "Microsoft.WindowsNotepad", outcome="succeeded"),
            ],
        )
        brief = reduce_and_gate("test_cal", col, cfg, enable_mcp=False)
        self.assertEqual(brief.verified_stats["stale_events_excluded"], 1)
        self.assertEqual(brief.verified_stats["packages_active_failure"], 0)
        self.assertEqual(brief.verified_stats["packages_unresolved"], 0)
        self.assertEqual(brief.verified_stats["packages_recovered"], 1)
        # Routine Defender WdConfigHash alone must NOT trigger LLM or critical severity
        self.assertFalse(brief.gatekeeper.should_invoke_llm)
        self.assertEqual(brief.bundles[0].severity_label, "low")
        self.assertEqual(brief.bundles[0].urgency, "ignore_normal")

    def test_windows_healthy_zero_token_gatekeeper(self) -> None:
        cfg = OSDTConfig()
        col = build_synthetic_collection(os_family="windows", scenario="healthy")
        brief = reduce_and_gate("test_win_ok", col, cfg, enable_mcp=False)
        self.assertFalse(brief.gatekeeper.should_invoke_llm)
        self.assertEqual(brief.gatekeeper.overall_status, "healthy")

    def test_macos_incident_pipeline(self) -> None:
        cfg = OSDTConfig()
        col = build_synthetic_collection(os_family="macos", scenario="incident")
        brief = reduce_and_gate("test_mac_inc", col, cfg, enable_mcp=False)
        self.assertTrue(brief.gatekeeper.should_invoke_llm)
        self.assertEqual(brief.os_family, "macos")
        self.assertGreaterEqual(len(brief.bundles), 1)
        self.assertNotIn("/Users/bob/", json.dumps(brief.to_dict()))

    def test_config_rejects_non_loopback_and_plaintext_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_host = Path(td) / "bad_host.toml"
            bad_host.write_text('[edge_llm]\nhost = "0.0.0.0"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(bad_host)

            bad_key = Path(td) / "bad_key.toml"
            bad_key.write_text('[escalation_llm]\napi_key = "' + 'sk-' + '123456789012345"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(bad_key)

    def test_sqlite_state_store_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td) / "state.db")
            self.assertEqual(store.get_seen_signatures(), {})
            store.record_run(
                run_id="r1",
                collected_at="2026-12-28T15:00:00Z",
                os_family="windows",
                lookback_days=14,
                status="watch",
                llm_invoked=False,
                bundle_count=1,
                report_path="runs/r1/report.html",
                signatures=[{"signature_id": "sig1", "component": "foo.sys", "count": 3, "first_seen": "2026-12-28T14:00:00Z", "last_seen": "2026-12-28T15:00:00Z"}],
            )
            seen = store.get_seen_signatures()
            self.assertIn("sig1", seen)
            self.assertEqual(seen["sig1"]["last_count"], 3)

    def test_command_safety_guard_blocks_mutating_llm_commands(self) -> None:
        from osdt.preprocess.command_guard import classify_command, enforce_read_only_triage

        self.assertEqual(classify_command("Get-Service wuauserv | Select-Object Status").classification, "READ_ONLY")
        self.assertEqual(classify_command("DISM /Online /Cleanup-Image /CheckHealth").classification, "READ_ONLY")
        self.assertEqual(classify_command("wsreset.exe").classification, "LOW_IMPACT")
        self.assertEqual(
            classify_command("Get-AppxPackage *Store* | Foreach {Add-AppxPackage -DisableDevelopmentMode -Register $_.InstallLocation}").classification,
            "MODIFIES_SYSTEM",
        )
        self.assertEqual(classify_command("Disable-MpPreference -DisableRealtimeMonitoring $true").classification, "HIGH_IMPACT")

        sanitized = enforce_read_only_triage(
            [
                {
                    "bundle_id": "B01",
                    "read_only_checks": [
                        "Get-Service wuauserv | Select-Object Name, Status",
                        "Get-AppxPackage *WindowsStore* | Foreach {Add-AppxPackage -DisableDevelopmentMode -Register $_.InstallLocation}",
                        "wsreset.exe",
                    ],
                    "safe_next_steps": [
                        "Run wsreset.exe to clear Store cache",
                        "Inspect Event Viewer manually",
                    ],
                }
            ]
        )
        self.assertEqual(len(sanitized[0]["read_only_checks"]), 1)
        self.assertEqual(len(sanitized[0]["flagged_modifying_commands"]), 2)
        self.assertEqual(sanitized[0]["classified_next_steps"][0]["classification"], "LOW_IMPACT")
        self.assertEqual(sanitized[0]["classified_next_steps"][1]["classification"], "ADVISORY")

    def test_typed_code_validation_cbs_unverified_and_event_types(self) -> None:
        from osdt.models import CollectionResult, IncidentEvent
        from osdt.preprocess.code_lookup import classify_error_code_type, resolve_error_code

        self.assertEqual(classify_error_code_type("0x3f", "wer_archive", "crashpad_log"), "app_specific")
        self.assertIsNone(resolve_error_code("0x3f", "windows", "wer_archive", "crashpad_log", allow_online_lookup=False))
        self.assertEqual(classify_error_code_type("0x80240438", "windows_update", "25"), "hresult")

        cfg = OSDTConfig()
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            events=[
                IncidentEvent(
                    timestamp="2026-12-28T10:00:00Z",
                    source="wer_archive",
                    category="crash",
                    severity="error",
                    component="Host Process for Windows Services",
                    message="CameraStartupFailureEvent timeout 0x800705b4",
                    event_id="CameraStartupFailureEvent",
                    error_code="0x800705b4",
                ),
                IncidentEvent(
                    timestamp="2026-12-28T11:00:00Z",
                    source="wer_archive",
                    category="crash",
                    severity="error",
                    component="WindowsExplorer",
                    message="ShellViewReentered",
                    event_id="ShellViewReentered",
                ),
                IncidentEvent(
                    timestamp="2026-12-28T12:00:00Z",
                    source="wer_archive",
                    category="crash",
                    severity="error",
                    component="Microsoft Edge Installer",
                    message="crashpad_log in module 0x3f",
                    event_id="crashpad_log",
                    fault_module="0x3f",
                ),
                IncidentEvent(
                    timestamp="2026-12-28T13:00:00Z",
                    source="cbs",
                    category="update_failure",
                    severity="error",
                    component="CBS",
                    message="CBS servicing reference 0x800f0805",
                    error_code="0x800f0805",
                    raw_excerpt="2026-12-28 13:00:00, Info CBS Appl: Package applicability check only",
                ),
            ],
        )
        brief = reduce_and_gate("test_types", col, cfg, enable_mcp=False)
        by_cat = {s.category: s for b in brief.bundles for s in b.signatures}
        self.assertIn("timeout", by_cat)
        self.assertIn("shell_warning", by_cat)
        self.assertIn("installer_diagnostic", by_cat)
        self.assertEqual(by_cat["installer_diagnostic"].error_code, "")
        cbs_bundle = next(b for b in brief.bundles if "CBS" in b.title)
        self.assertEqual(cbs_bundle.verification_status, "unverified")
        self.assertEqual(cbs_bundle.severity_label, "medium")


if __name__ == "__main__":
    unittest.main()
