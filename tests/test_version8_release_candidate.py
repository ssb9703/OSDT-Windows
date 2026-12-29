"""OSDT Version 8 Release-Candidate Regression Tests (WU excerpt gate, CBS template, status wording, ZIP verifier)."""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from osdt.config import OSDTConfig
from osdt.models import CollectionResult, IncidentEvent, SourceStatus, TriageResult
from osdt.preprocess.reducer import reduce_and_gate
from osdt.report.escalation_pack import export_escalation_dossier
from osdt.report.html_builder import build_html_report
from osdt.report.zip_verifier import verify_escalation_zip


class Version8ReleaseCandidateTests(unittest.TestCase):
    def test_01_wu_log_benign_error_zero_downgraded_to_supporting_reference(self) -> None:
        """Windows Update aggregated excerpt containing only benign 'error 0' / 'Call progress' is downgraded to supporting reference."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:49:43Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 2, required=True)],
            events=[
                IncidentEvent(
                    timestamp="2026-12-24T16:40:00Z",
                    source="windows_update",
                    category="update_failure",
                    severity="error",
                    component="WindowsUpdateClient",
                    event_id="25",
                    error_code="0x80240438",
                    record_id=10,
                    message="Windows Update failed to check for updates with error 0x80240438.",
                ),
                IncidentEvent(
                    timestamp="2026-12-28T20:50:00Z",
                    source="windows_update_log",
                    category="update_failure",
                    severity="error",
                    component="WindowsUpdateLog",
                    message="Get-WindowsUpdateLog extracted 12 error lines",
                    raw_excerpt="2026/12/28 10:42:56 Callback to client with code Call progress and error 0",
                    is_aggregated_finding=True,
                ),
            ],
        )
        brief = reduce_and_gate("v8_wulog", col, OSDTConfig(), enable_mcp=False)
        wul_ev = next(e for e in brief.canonical_events if e.source == "windows_update_log")
        self.assertEqual(wul_ev.severity, "info")
        self.assertIn("supporting log reference", wul_ev.message.lower())
        self.assertTrue(any(t["rule"] == "wu_log_supporting_reference_gate" for t in wul_ev.transformations))

    def test_02_unverified_cbs_template_never_claims_servicing_errors(self) -> None:
        """Unverified CBS signature template & message never read 'CBS servicing errors matching'."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:49:43Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("cbs_log", "SUCCESS_WITH_EVENTS", 62, required=False)],
            events=[
                IncidentEvent(
                    timestamp="2026-12-28T20:49:51Z",
                    source="cbs",
                    category="update_failure",
                    severity="error",
                    component="CBS",
                    error_code="0x800f0805",
                    message="CBS servicing errors matching recent update failure (62 lines)",
                    raw_excerpt="2026-12-26 19:56:22, Info CBS Failed to get next element [HRESULT = 0x800f0805]",
                    is_aggregated_finding=True,
                )
            ],
        )
        brief = reduce_and_gate("v8_cbs", col, OSDTConfig(), enable_mcp=False)
        cbs_bundle = brief.bundles[0]
        cbs_sig = cbs_bundle.signatures[0]
        self.assertNotIn("CBS servicing errors matching", cbs_sig.template)
        self.assertIn("servicing failure unverified", cbs_sig.template)
        self.assertEqual(cbs_bundle.verification_status, "unverified")

    def test_03_overall_display_status_derives_from_priority_not_severity_alone(self) -> None:
        """Check-soon incidents produce INVESTIGATION_RECOMMENDED; healthy clean run produces NO_SIGNIFICANT_FINDINGS;
        verified fix_now critical security/hardware produces IMMEDIATE_ACTION_REQUIRED."""
        # Case A: check_soon Windows Update failures -> INVESTIGATION_RECOMMENDED
        col_inv = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 2, required=True)],
            events=[
                IncidentEvent("2026-12-24T16:40:00Z", "windows_update", "update_failure", "error", "WindowsUpdateClient", "WU error 0x80240438", event_id="25", error_code="0x80240438", record_id=1),
                IncidentEvent("2026-12-24T16:41:00Z", "windows_update", "update_failure", "error", "WindowsUpdateClient", "WU error 0x80240438", event_id="25", error_code="0x80240438", record_id=2),
            ],
        )
        b_inv = reduce_and_gate("v8_inv", col_inv, OSDTConfig(), enable_mcp=False)
        self.assertEqual(b_inv.gatekeeper.display_status, "INVESTIGATION_RECOMMENDED")

        # Case B: healthy clean system -> NO_SIGNIFICANT_FINDINGS
        col_ok = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("wer", "SUCCESS_NO_EVENTS", 0, required=True)],
            events=[],
        )
        b_ok = reduce_and_gate("v8_ok", col_ok, OSDTConfig(), enable_mcp=False)
        self.assertEqual(b_ok.gatekeeper.display_status, "NO_SIGNIFICANT_FINDINGS")

        # Case C: confirmed critical Defender disabled -> IMMEDIATE_ACTION_REQUIRED
        col_crit = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("defender_status", "SUCCESS_WITH_EVENTS", 1, required=True)],
            events=[
                IncidentEvent("2026-12-28T20:00:00Z", "defender_status", "security", "critical", "Microsoft Defender", "Confirmed Defender protection disabled: RealTimeProtectionEnabled", event_id="MpComputerStatus", record_id=1),
            ],
        )
        b_crit = reduce_and_gate("v8_crit", col_crit, OSDTConfig(), enable_mcp=False)
        self.assertEqual(b_crit.gatekeeper.display_status, "IMMEDIATE_ACTION_REQUIRED")

    def test_04_independent_zip_verifier_passes_clean_zip_and_catches_tampering(self) -> None:
        """Independent 12-check ZIP verifier passes on a valid export and catches hash tampering."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:49:43Z",
            lookback_days=14,
            elevated=True,
            sources=[
                SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 1, required=True),
                SourceStatus("cbs_log", "SUCCESS_WITH_EVENTS", 62, required=False),
            ],
            events=[
                IncidentEvent("2026-12-24T16:40:00Z", "windows_update", "update_failure", "error", "WindowsUpdateClient", "WU error 0x80240438", event_id="25", error_code="0x80240438", record_id=10),
                IncidentEvent("2026-12-24T16:41:00Z", "windows_update", "update_failure", "error", "WindowsUpdateClient", "WU error 0x80240438", event_id="25", error_code="0x80240438", record_id=11),
                IncidentEvent(
                    timestamp="2026-12-28T20:49:51Z",
                    source="cbs",
                    category="update_failure",
                    severity="error",
                    component="CBS",
                    error_code="0x800f0805",
                    message="CBS servicing errors matching recent update failure (62 lines)",
                    raw_excerpt="2026-12-26 19:56:22, Info CBS Failed to get next element [HRESULT = 0x800f0805]",
                    is_aggregated_finding=True,
                ),
            ],
        )
        brief = reduce_and_gate("v8_zip", col, OSDTConfig(), enable_mcp=False)
        triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
        with tempfile.TemporaryDirectory() as tmp:
            exp = export_escalation_dossier(Path(tmp), brief, triage, create_zip=True, verify_privacy_fixtures=True)
            html_doc = build_html_report(brief, col, triage, exp["escalation_md"], escalation_export=exp)
            self.assertIn("INVESTIGATION RECOMMENDED", html_doc)

            # 12/12 checks pass on clean ZIP
            zpath = Path(exp["zip_path"])
            rep = verify_escalation_zip(zpath)
            self.assertTrue(rep["all_passed"], f"Expected 12/12 PASS, got: {rep['checks']}")
            self.assertEqual(rep["passed_count"], 12)

            # Tamper with escalation/escalation.md inside a copy -> verifier MUST catch SHA-256 mismatch!
            tampered = Path(tmp) / "tampered.zip"
            with zipfile.ZipFile(zpath, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
                for item in zin.infolist():
                    data = zin.read(item.filename)
                    if item.filename == "escalation/escalation.md":
                        data = data + b"\nTAMPERED\n"
                    zout.writestr(item, data)
            rep_bad = verify_escalation_zip(tampered)
            self.assertFalse(rep_bad["all_passed"])
            hash_chk = next(c for c in rep_bad["checks"] if c["check"] == "06_sha256_hashes_match")
            self.assertEqual(hash_chk["status"], "FAIL")

    def test_05_every_suggested_command_has_four_part_explanation_and_is_read_only(self) -> None:
        """Every suggested diagnostic command includes all 4 explanation fields and passes strict READ_ONLY guard."""
        from osdt.preprocess.command_guard import classify_command
        from osdt.preprocess import playbooks

        all_guides = [
            v for v in vars(playbooks).values() if isinstance(v, playbooks.DiagnosticCheck)
        ]
        self.assertGreaterEqual(len(all_guides), 15)
        for guide in all_guides:
            self.assertEqual(
                classify_command(guide.command).classification,
                "READ_ONLY",
                f"Command failed READ_ONLY guard: {guide.command}",
            )
            self.assertTrue(guide.what_it_checks.strip())
            self.assertTrue(guide.why_relevant.strip())
            self.assertTrue(guide.abnormal_result.strip())
            self.assertTrue(guide.cannot_establish.strip())

        # Also confirm rendered HTML includes all 4 headings for a live Store + WU collection
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:49:43Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("wer", "SUCCESS_WITH_EVENTS", 5, required=True)],
            events=[
                IncidentEvent(
                    f"2026-12-24T16:40:0{i}Z",
                    "wer_archive",
                    "store_update",
                    "error",
                    "Microsoft Store Agent",
                    "StoreAgentInstallFailure1: Host Process for Windows Services",
                    event_id="StoreAgentInstallFailure1",
                    record_id=100 + i,
                )
                for i in range(5)
            ],
        )
        brief = reduce_and_gate("v8_cmd_guide", col, OSDTConfig(), enable_mcp=False)
        triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
        with tempfile.TemporaryDirectory() as tmp:
            exp = export_escalation_dossier(Path(tmp), brief, triage, create_zip=True, verify_privacy_fixtures=True)
            html_doc = build_html_report(brief, col, triage, exp["escalation_md"], escalation_export=exp)
            for heading in (
                "Evidence gap:",
                "Diagnostic objective:",
                "What it checks:",
                "Why the check is relevant:",
                "What an abnormal result means:",
                "What the command cannot establish:",
            ):
                self.assertIn(heading, html_doc)

    def test_06_commands_selected_from_actual_evidence_gaps_not_generic_categories(self) -> None:
        """Command selection adapts to actual missing evidence (error codes, snapshots, and collector coverage)."""
        # 1. Store failures with missing error codes + scan failure -> AppXDeploymentServer first + Store package status
        col_store = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:49:43Z",
            lookback_days=14,
            elevated=True,
            sources=[
                SourceStatus("wer", "SUCCESS_WITH_EVENTS", 2, required=True),
                SourceStatus("system_critical", "SUCCESS_NO_EVENTS", 0, required=True),
            ],
            events=[
                IncidentEvent("2026-12-24T16:40:00Z", "wer_archive", "store_update", "error", "Microsoft Store Agent", "StoreAgentInstallFailure1: Host Process", event_id="StoreAgentInstallFailure1", record_id=1),
                IncidentEvent("2026-12-24T16:41:00Z", "wer_archive", "store_update", "warning", "Microsoft Store Agent", "StoreAgentScanForUpdatesFailure0: Host Process", event_id="StoreAgentScanForUpdatesFailure0", record_id=2),
            ],
        )
        b_store = reduce_and_gate("v8_gap_store", col_store, OSDTConfig(), enable_mcp=False).bundles[0]
        self.assertIn("AppXDeploymentServer", b_store.recommended_checks[0])
        self.assertTrue(any("Get-AppXPackage Microsoft.WindowsStore" in c for c in b_store.recommended_checks))
        # Because system_critical already succeeded, SCM check is NOT redundantly suggested!
        self.assertFalse(any("Service Control Manager" in c for c in b_store.recommended_checks))

        # 2. Windows Update WITHOUT 0x8024402c (DNS code) skips DNS check; WITH 0x8024402c includes DNS check!
        col_wu_nodns = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:49:43Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 1, required=True)],
            events=[
                IncidentEvent("2026-12-24T16:40:00Z", "windows_update", "update_failure", "error", "WindowsUpdateClient", "WU error 0x80240438", event_id="25", error_code="0x80240438", record_id=1),
            ],
        )
        b_nodns = reduce_and_gate("v8_gap_nodns", col_wu_nodns, OSDTConfig(), enable_mcp=False).bundles[0]
        self.assertFalse(any("Get-DnsClientServerAddress" in c for c in b_nodns.recommended_checks))
        self.assertTrue(any("netsh winhttp show proxy" in c for c in b_nodns.recommended_checks))

        # 3. Defender Event 5007 when live defender_status snapshot WAS already captured skips redundant Get-MpComputerStatus!
        col_def_snap = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:49:43Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("defender", "SUCCESS_WITH_EVENTS", 1, required=True)],
            events=[
                IncidentEvent("2026-12-24T16:40:00Z", "defender", "defender_config_change", "warning", "Microsoft Defender", "Config changed", event_id="5007", record_id=1),
            ],
            system_snapshot={"defender_status": {"RealTimeProtectionEnabled": True, "IsTamperProtected": True}},
        )
        b_def = reduce_and_gate("v8_gap_def", col_def_snap, OSDTConfig(), enable_mcp=False).bundles[0]
        self.assertFalse(any("Get-MpComputerStatus" in c for c in b_def.recommended_checks))
        self.assertTrue(any("Get-MpPreference" in c for c in b_def.recommended_checks))


if __name__ == "__main__":
    unittest.main()
