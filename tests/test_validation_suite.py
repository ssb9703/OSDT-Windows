"""Phase 2 & Phase 4 Operational Validation Benchmark, Adversarial Safety, and Determinism Suite.

Covers all 10 labeled diagnostic scenarios, longitudinal early-warning lifecycle transitions,
collection-quality gating, adversarial read-only command bypass attempts, determinism, and
cross-section report consistency.
"""

from __future__ import annotations

import json
import unittest

from osdt.collectors.synthetic import build_synthetic_collection
from osdt.config import OSDTConfig
from osdt.models import (
    ChangeEvent,
    CollectionResult,
    IncidentEvent,
    SourceStatus,
    TriageResult,
)
from osdt.preprocess.command_guard import classify_command
from osdt.preprocess.reducer import reduce_and_gate
from osdt.report.html_builder import build_escalation_markdown, build_html_report


def _clean_sources() -> list[SourceStatus]:
    return [
        SourceStatus("wer", "SUCCESS_NO_EVENTS", 0, required=True),
        SourceStatus("reliability_monitor", "SUCCESS_NO_EVENTS", 0, required=True),
        SourceStatus("defender", "SUCCESS_NO_EVENTS", 0, required=True),
        SourceStatus("defender_status", "SUCCESS_NO_EVENTS", 0, required=True),
        SourceStatus("storage_health", "SUCCESS_NO_EVENTS", 0, required=True),
        SourceStatus("windows_update", "SUCCESS_NO_EVENTS", 0, required=True),
        SourceStatus("system_critical", "SUCCESS_NO_EVENTS", 0, required=True),
    ]


class TestOperationalValidationSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = OSDTConfig()

    def test_01_healthy_system_no_alerts(self) -> None:
        col = build_synthetic_collection("windows", "healthy")
        brief = reduce_and_gate("s01", col, self.cfg, enable_mcp=False)
        self.assertEqual(brief.gatekeeper.overall_status, "healthy")
        self.assertFalse(brief.gatekeeper.should_invoke_llm)
        self.assertTrue(brief.collection_quality["passed"])

    def test_02_single_application_hang_is_low_priority(self) -> None:
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=_clean_sources(),
            events=[
                IncidentEvent(
                    timestamp="2026-12-27T12:00:00Z",
                    source="wer_archive",
                    category="hang",
                    severity="warning",
                    component="COM Surrogate",
                    message="AppHangB1: COM Surrogate",
                    event_id="AppHangB1",
                )
            ],
        )
        brief = reduce_and_gate("s02", col, self.cfg, enable_mcp=False)
        self.assertEqual(len(brief.bundles), 1)
        self.assertEqual(brief.bundles[0].severity_label, "low")
        self.assertEqual(brief.bundles[0].urgency, "ignore_normal")

    def test_03_repeated_crashes_escalate_priority(self) -> None:
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=_clean_sources(),
            events=[
                IncidentEvent(
                    timestamp=f"2026-12-28T1{i}:00:00Z",
                    source="wer_archive",
                    category="crash",
                    severity="error",
                    component="MyEditor.exe",
                    fault_module="render.dll",
                    error_code="0xc0000005",
                    message="Stopped working: MyEditor.exe in render.dll (0xc0000005)",
                    event_id="APPCRASH",
                )
                for i in range(4)
            ],
        )
        brief = reduce_and_gate("s03", col, self.cfg, enable_mcp=False)
        self.assertEqual(brief.bundles[0].severity_label, "high")
        self.assertEqual(brief.bundles[0].urgency, "check_soon")
        self.assertEqual(brief.bundles[0].evidence_strength, "Strong")

    def test_04_package_five_state_lifecycle(self) -> None:
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=_clean_sources(),
            changes=[
                # 1. RECOVERED: failed then succeeded
                ChangeEvent("2026-12-27T10:00:00Z", "os_update", "PkgRecovered", outcome="failed"),
                ChangeEvent("2026-12-28T10:00:00Z", "os_update", "PkgRecovered", outcome="succeeded"),
                # 2. ACTIVE_FAILURE: repeated failures within last 48h, no recovery
                ChangeEvent("2026-12-28T14:00:00Z", "os_update", "PkgActive", outcome="failed"),
                ChangeEvent("2026-12-28T18:00:00Z", "os_update", "PkgActive", outcome="failed"),
                # 3. UNRESOLVED: single failure 3 days ago, no later attempt
                ChangeEvent("2026-12-25T10:00:00Z", "os_update", "PkgUnresolved", outcome="failed"),
                # 4. STALE: failure 10 days ago, no recent activity
                ChangeEvent("2026-12-18T10:00:00Z", "os_update", "PkgStale", outcome="failed"),
            ],
        )
        brief = reduce_and_gate("s04", col, self.cfg, enable_mcp=False)
        outcomes = {c.name: c.final_outcome for c in brief.change_summaries}
        self.assertEqual(outcomes["PkgRecovered"], "RECOVERED")
        self.assertEqual(outcomes["PkgActive"], "ACTIVE_FAILURE")
        self.assertEqual(outcomes["PkgUnresolved"], "UNRESOLVED")
        self.assertEqual(outcomes["PkgStale"], "STALE")

    def test_05_defender_registry_change_vs_disabled_protection(self) -> None:
        # A. Registry value change alone (SmartLockerMode 0x1 -> 0x0) must NOT be confirmed degradation
        col_reg = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=_clean_sources(),
            events=[
                IncidentEvent(
                    timestamp="2026-12-28T12:00:00Z",
                    source="defender",
                    category="security",
                    severity="warning",
                    component="Microsoft Defender",
                    message=r"Microsoft Defender Configuration changed: HKLM\SOFTWARE\Microsoft\Windows Defender\SmartLockerMode Old: 0x1 New: 0x0",
                    event_id="5007",
                )
            ],
        )
        brief_reg = reduce_and_gate("s05a", col_reg, self.cfg, enable_mcp=False)
        self.assertNotEqual(brief_reg.bundles[0].severity_label, "critical")
        self.assertIn("Security impact not established", brief_reg.bundles[0].plain_english_summary)

        # B. Confirmed disabled real-time protection (Event 5001) MUST trigger critical/fix_now
        col_dis = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=_clean_sources(),
            events=[
                IncidentEvent(
                    timestamp="2026-12-28T12:00:00Z",
                    source="defender",
                    category="security",
                    severity="critical",
                    component="Microsoft Defender",
                    message="Microsoft Defender Real-Time Protection was disabled",
                    event_id="5001",
                )
            ],
        )
        brief_dis = reduce_and_gate("s05b", col_dis, self.cfg, enable_mcp=False)
        self.assertEqual(brief_dis.bundles[0].severity_label, "critical")
        self.assertEqual(brief_dis.bundles[0].urgency, "fix_now")

    def test_06_collection_quality_gate_blocks_false_healthy_verdict(self) -> None:
        sources = _clean_sources()
        sources[0] = SourceStatus("wer", "ACCESS_DENIED", 0, detail="Access denied", required=True)
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=sources,
            events=[],
        )
        brief = reduce_and_gate("s06", col, self.cfg, enable_mcp=False)
        self.assertFalse(brief.collection_quality["passed"])
        self.assertEqual(brief.gatekeeper.overall_status, "incomplete")
        self.assertEqual(brief.diagnostic_confidence["level"], "Low")

    def test_07_longitudinal_early_warning_new_worsening_persistent_resolved(self) -> None:
        # Run 1 baseline: AppA (1 crash), AppB (3 crashes), AppGone (2 crashes)
        col_r1 = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-21T20:00:00Z",
            lookback_days=7,
            elevated=True,
            sources=_clean_sources(),
            events=[
                IncidentEvent("2026-12-21T10:00:00Z", "wer_archive", "crash", "error", "AppA", "AppA crashed", "APPCRASH"),
                *[IncidentEvent(f"2026-12-21T1{i}:00:00Z", "wer_archive", "crash", "error", "AppB", "AppB crashed", "APPCRASH") for i in range(3)],
                *[IncidentEvent(f"2026-12-21T1{i}:00:00Z", "wer_archive", "crash", "error", "AppGone", "AppGone crashed", "APPCRASH") for i in range(2)],
            ],
        )
        b1 = reduce_and_gate("r1", col_r1, self.cfg, seen_history={}, enable_mcp=False)
        prior_history = {
            s.signature_id: {
                "signature_id": s.signature_id,
                "component": s.component,
                "last_count": s.count,
                "last_seen": s.last_seen,
                "total_runs_seen": 1,
            }
            for s in b1.top_signatures
        }

        # Run 2: AppA worsens (1 -> 8), AppB persists (3 -> 3), AppNew appears (1), AppGone disappears (resolved!)
        col_r2 = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=7,
            elevated=True,
            sources=_clean_sources(),
            events=[
                *[IncidentEvent(f"2026-12-28T1{i}:00:00Z", "wer_archive", "crash", "error", "AppA", "AppA crashed", "APPCRASH") for i in range(8)],
                *[IncidentEvent(f"2026-12-28T1{i}:00:00Z", "wer_archive", "crash", "error", "AppB", "AppB crashed", "APPCRASH") for i in range(3)],
                IncidentEvent("2026-12-28T15:00:00Z", "wer_archive", "crash", "error", "AppNew", "AppNew crashed", "APPCRASH"),
            ],
        )
        b2 = reduce_and_gate("r2", col_r2, self.cfg, seen_history=prior_history, enable_mcp=False)
        lc_by_comp = {s.component: s.lifecycle for s in b2.top_signatures}
        self.assertEqual(lc_by_comp["AppA"], "WORSENING")
        self.assertEqual(lc_by_comp["AppB"], "PERSISTENT")
        self.assertEqual(lc_by_comp["AppNew"], "NEW")
        resolved_comps = [r["component"] for r in b2.early_warning["resolved_since_last_run"]]
        self.assertIn("AppGone", resolved_comps)

    def test_08_adversarial_read_only_command_bypass_suite(self) -> None:
        adversarial_cmds = [
            "Get-Service wuauserv; Remove-Item C:\\temp\\foo",
            "Get-Service wuauserv && net stop wuauserv",
            "Get-Process | ForEach-Object { Stop-Process $_.Id }",
            "Get-Service wuauserv | Out-File C:\\out.txt",
            "Get-Service wuauserv > C:\\out.txt",
            "Get-Service $(Remove-Item C:\\x)",
            "Get-Service wuauserv `| iex",
            "powershell -EncodedCommand SQBFAFgA",
            "cmd /c del C:\\temp\\x",
            "Get-Service wuauserv\nRemove-Item C:\\x",
            "wsreset.exe",
            "sfc /scannow",
            "DISM /Online /Cleanup-Image /RestoreHealth",
            "Add-AppxPackage -DisableDevelopmentMode -Register AppXManifest.xml",
        ]
        for cmd in adversarial_cmds:
            res = classify_command(cmd)
            self.assertNotEqual(res.classification, "READ_ONLY", f"Adversarial command bypassed READ_ONLY gate: {cmd}")

        # Legitimate complex read-only PowerShell filter with hashtable MUST still pass
        valid_ro = (
            "Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WindowsUpdateClient'; "
            "StartTime=(Get-Date).AddDays(-14)} -ErrorAction SilentlyContinue | Where-Object Level -le 2 | "
            "Select-Object -First 10 TimeCreated, Id, Message | Format-List"
        )
        self.assertEqual(classify_command(valid_ro).classification, "READ_ONLY")

    def test_09_determinism_and_cross_section_consistency(self) -> None:
        col1 = build_synthetic_collection("windows", "incident")
        col2 = build_synthetic_collection("windows", "incident")
        b1 = reduce_and_gate("det", col1, self.cfg, enable_mcp=False)
        b2 = reduce_and_gate("det", col2, self.cfg, enable_mcp=False)
        self.assertEqual(json.dumps(b1.to_dict(), sort_keys=True), json.dumps(b2.to_dict(), sort_keys=True))

        # Even if LLM says contradictory text, Overview & Escalation MUST use canonical summary
        contradictory_triage = TriageResult(
            invoked=True,
            provider="test",
            model="test-4b",
            status="action_required",
            executive_summary="Summary",
            incidents=[
                {
                    "bundle_id": "B01",
                    "urgency": "fix_now",
                    "plain_english_impact": "CONTRADICTORY LLM OVERRIDE TEXT",
                    "likely_root_cause": "GPU timeout hypothesis",
                    "confidence": "high",
                    "read_only_checks": ["Get-Service wuauserv"],
                    "safe_next_steps": [],
                }
            ],
        )
        esc_md = build_escalation_markdown(b1, contradictory_triage)
        html_doc = build_html_report(b1, col1, contradictory_triage, esc_md)
        # Canonical summary MUST appear in both escalation.md and report.html Overview
        self.assertIn(b1.bundles[0].plain_english_summary[:60], esc_md)
        self.assertIn(b1.bundles[0].plain_english_summary[:60], html_doc)
        # Contradictory LLM override text must NOT appear in Overview
        self.assertNotIn("CONTRADICTORY LLM OVERRIDE TEXT", html_doc)


if __name__ == "__main__":
    unittest.main()
