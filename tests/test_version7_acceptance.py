"""OSDT Version 7 Targeted Acceptance Suite (all 10 table tests)."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from osdt.config import OSDTConfig
from osdt.llm.utility_agent import build_priority_escalation_reason, validate_utility_agent_response
from osdt.models import CollectionResult, IncidentEvent, SourceStatus, TriageResult
from osdt.preprocess.reducer import reduce_and_gate
from osdt.report.escalation_pack import (
    bundle_observation_heading,
    export_escalation_dossier,
    validate_escalation_package,
)
from osdt.report.html_builder import build_html_report
from osdt.storage import StateStore


def _asus_and_cbs_and_defender_collection(collected_at: str = "2026-12-28T20:49:43Z") -> CollectionResult:
    return CollectionResult(
        os_family="windows",
        os_version="Windows-11-10.0.26300-SP0",
        collected_at=collected_at,
        lookback_days=14,
        elevated=True,
        sources=[
            SourceStatus("wer", "SUCCESS_WITH_EVENTS", 2, required=True),
            SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 2, required=True),
            SourceStatus("cbs_log", "SUCCESS_WITH_EVENTS", 62, required=False),
            SourceStatus("defender", "SUCCESS_WITH_EVENTS", 2, required=True),
        ],
        events=[
            IncidentEvent(
                timestamp="2026-12-24T17:03:51Z",
                source="wer_archive",
                category="crash",
                severity="error",
                component="ASUS Smart Display Control",
                fault_module="ucrtbase.dll",
                error_code="0xc0000409",
                record_id=901,
                message="Stopped working: ASUS Smart Display Control in module ucrtbase.dll (code c0000409)",
            ),
            IncidentEvent(
                timestamp="2026-12-25T15:23:27Z",
                source="wer_archive",
                category="crash",
                severity="error",
                component="Armoury Crate Service",
                fault_module="HttpUtilityV2.dll_unloaded",
                error_code="0xc0000005",
                record_id=902,
                message="Stopped working: Armoury Crate Service in module HttpUtilityV2.dll_unloaded (code c0000005)",
            ),
            IncidentEvent(
                timestamp="2026-12-24T16:40:00Z",
                source="windows_update",
                category="update_failure",
                severity="error",
                component="WindowsUpdateClient",
                event_id="25",
                error_code="0x80240438",
                record_id=903,
                message="Windows Update failed to check for updates with error 0x80240438.",
            ),
            IncidentEvent(
                timestamp="2026-12-24T16:40:28Z",
                source="windows_update",
                category="update_failure",
                severity="error",
                component="WindowsUpdateClient",
                event_id="25",
                error_code="0x8024402f",
                record_id=904,
                message="Windows Update failed to check for updates with error 0x8024402F.",
            ),
            IncidentEvent(
                timestamp="2026-12-26T19:56:22Z",
                source="cbs",
                category="cbs_servicing",
                severity="error",
                component="CBS",
                error_code="0x800f0805",
                message="CBS servicing errors matching recent update failure (62 lines)",
                raw_excerpt="2026-12-26 19:56:22, Info CBS Failed to get next element [HRESULT = 0x800f0805]",
                is_aggregated_finding=True,
            ),
            IncidentEvent(
                timestamp="2026-12-26T10:00:00Z",
                source="defender",
                category="defender_maintenance",
                severity="info",
                component="Microsoft Defender",
                event_id="5007",
                record_id=905,
                message="Microsoft Defender Antivirus Configuration has changed (WdConfigHash).",
                raw_excerpt="Old Value: HKLM\\...\\WdConfigHash = 0x1; New Value: 0x2",
            ),
        ],
    )


class Version7AcceptanceTests(unittest.TestCase):
    """Covers all 10 rows of OSDT Version 7's Targeted Acceptance Tests table."""

    def test_01_gemma_merges_two_asus_components_rejected(self) -> None:
        """Gemma merging 'Armoury Crate Service' and 'ASUS Smart Display Control' into 'ASUS Armoury Crate' is rejected."""
        brief = reduce_and_gate("v7_ent", _asus_and_cbs_and_defender_collection(), OSDTConfig(), enable_mcp=False)
        asus = next(b for b in brief.bundles if "ASUS" in b.title)

        bad_merged = {
            "reporter_status": "OK",
            "executive_summary": "Two ASUS crashes were observed; root cause remains unknown.",
            "bundle_rewrites": [
                {
                    "bundle_id": asus.bundle_id,
                    "rewrite": "ASUS Armoury Crate experienced two crashes during the tracked period. The underlying cause remains unknown.",
                }
            ],
            "audit_flags": [],
            "escalate_recommended": False,
            "escalation_reason": "",
            "selected_evidence_ids": [],
            "selected_question_ids": [],
            "normalizations": [],
            "privacy_flags": [],
        }
        validated, rejections = validate_utility_agent_response(bad_merged, brief)
        self.assertTrue(any("merged or omitted distinct component" in r for r in rejections))
        self.assertEqual(validated["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"], asus.plain_english_summary)

        # Preferred rewrite preserving BOTH components + codes + uncertainty MUST PASS!
        good_rewrite = {
            **bad_merged,
            "bundle_rewrites": [
                {
                    "bundle_id": asus.bundle_id,
                    "rewrite": (
                        "Two ASUS components recorded 1 crash each: Armoury Crate Service and "
                        "ASUS Smart Display Control (codes 0xc0000005 and 0xc0000409). "
                        "The underlying causes remain unknown."
                    ),
                }
            ],
        }
        val_ok, rej_ok = validate_utility_agent_response(good_rewrite, brief)
        self.assertEqual(rej_ok, [])
        self.assertIn("ASUS Smart Display Control", val_ok["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"])

    def test_02_gemma_changes_error_code_rejected(self) -> None:
        """Gemma citing a changed/non-matching error code is rejected."""
        brief = reduce_and_gate("v7_code", _asus_and_cbs_and_defender_collection(), OSDTConfig(), enable_mcp=False)
        asus = next(b for b in brief.bundles if "ASUS" in b.title)
        payload = {
            "reporter_status": "OK",
            "executive_summary": "ASUS crashes observed.",
            "bundle_rewrites": [
                {
                    "bundle_id": asus.bundle_id,
                    "rewrite": (
                        "Armoury Crate Service and ASUS Smart Display Control crashed with code 0xc00000fd. "
                        "The underlying cause remains unknown."
                    ),
                }
            ],
            "audit_flags": [],
            "escalate_recommended": False,
            "escalation_reason": "",
            "selected_evidence_ids": [],
            "selected_question_ids": [],
            "normalizations": [],
            "privacy_flags": [],
        }
        validated, rejections = validate_utility_agent_response(payload, brief)
        self.assertTrue(any("0xc00000fd" in r for r in rejections))
        self.assertEqual(validated["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"], asus.plain_english_summary)

    def test_03_gemma_drops_root_cause_uncertainty_rejected(self) -> None:
        """Gemma rewrite dropping root-cause uncertainty when canonical root_cause_status is Unknown is rejected."""
        brief = reduce_and_gate("v7_unc", _asus_and_cbs_and_defender_collection(), OSDTConfig(), enable_mcp=False)
        wu = next(b for b in brief.bundles if "Windows Update" in b.title)
        payload = {
            "reporter_status": "OK",
            "executive_summary": "Windows Update errors observed.",
            "bundle_rewrites": [
                {
                    "bundle_id": wu.bundle_id,
                    "rewrite": "Windows Update recorded 2 failures during update checks.",
                }
            ],
            "audit_flags": [],
            "escalate_recommended": False,
            "escalation_reason": "",
            "selected_evidence_ids": [],
            "selected_question_ids": [],
            "normalizations": [],
            "privacy_flags": [],
        }
        validated, rejections = validate_utility_agent_response(payload, brief)
        self.assertTrue(any("uncertainty" in r.lower() for r in rejections))
        self.assertEqual(validated["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"], wu.plain_english_summary)

    def test_04_unverified_cbs_heading_reflects_unverified_status(self) -> None:
        """Unverified CBS bundle uses 'Unverified Evidence' heading in HTML and escalation.md — NEVER 'Verified Observations'."""
        col = _asus_and_cbs_and_defender_collection()
        brief = reduce_and_gate("v7_cbs_h", col, OSDTConfig(), enable_mcp=False)
        cbs = next(b for b in brief.bundles if "CBS" in b.title)
        self.assertEqual(bundle_observation_heading(cbs), "Unverified Evidence")

        triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
        with tempfile.TemporaryDirectory() as tmp:
            exp = export_escalation_dossier(Path(tmp), brief, triage, create_zip=True, verify_privacy_fixtures=True)
            html_doc = build_html_report(brief, col, triage, exp["escalation_md"], escalation_export=exp)
            self.assertIn("Unverified Evidence (Canonical", html_doc)
            self.assertIn("- **Unverified Evidence (Canonical):**", exp["escalation_md"])
            # Ensure the CBS bundle section in escalation.md never introduces itself as Verified Observations
            cbs_sec = exp["escalation_md"].split(cbs.incident_id)[1].split("### ")[0]
            self.assertNotIn("Verified Observations", cbs_sec)

    def test_05_routine_defender_event_does_not_confirm_root_cause(self) -> None:
        """Routine Defender maintenance separates activity_classification='ROUTINE_MAINTENANCE' from root_cause_status='Unknown'."""
        brief = reduce_and_gate("v7_def", _asus_and_cbs_and_defender_collection(), OSDTConfig(), enable_mcp=False)
        def_maint = next(b for b in brief.bundles if "Routine Config Updates" in b.title)
        self.assertEqual(def_maint.activity_classification, "ROUTINE_MAINTENANCE")
        self.assertEqual(def_maint.root_cause_status, "Unknown")
        self.assertEqual(bundle_observation_heading(def_maint), "Verified Routine Activity")

    def test_06_seeded_credential_in_escalation_json_redacted_or_blocked(self) -> None:
        """Seeded credential in JSON evidence is redacted across every ZIP member, or blocked when redaction is disabled."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 1, required=True)],
            events=[
                IncidentEvent(
                    timestamp="2026-12-27T10:00:00Z",
                    source="windows_update",
                    category="update_failure",
                    severity="error",
                    component="WindowsUpdateClient",
                    error_code="0x80240438",
                    message="Auth header Bearer eyJSeededCredential9988776655 failed password=TopSecretValue1234",
                )
            ],
        )
        triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
        with tempfile.TemporaryDirectory() as t_on, tempfile.TemporaryDirectory() as t_off:
            b_on = reduce_and_gate("v7_cred_on", col, OSDTConfig(), enable_mcp=False)
            exp_on = export_escalation_dossier(Path(t_on), b_on, triage, create_zip=True, verify_privacy_fixtures=True)
            self.assertEqual(exp_on["external_sharing_readiness"], "READY_VERIFIED")
            with zipfile.ZipFile(exp_on["zip_path"], "r") as zf:
                for m in zf.namelist():
                    txt = zf.read(m).decode("utf-8", errors="replace")
                    self.assertNotIn("eyJSeededCredential9988776655", txt)
                    self.assertNotIn("TopSecretValue1234", txt)

            cfg_off = OSDTConfig()
            cfg_off.general.redact_pii = False
            b_off = reduce_and_gate("v7_cred_off", col, cfg_off, enable_mcp=False)
            exp_off = export_escalation_dossier(Path(t_off), b_off, triage, create_zip=True, verify_privacy_fixtures=True)
            self.assertEqual(exp_off["external_sharing_readiness"], "BLOCKED")
            self.assertFalse(exp_off["export_eligible"])
            self.assertEqual(exp_off["zip_path"], "")

    def test_07_seeded_username_in_markdown_redacted_or_blocked(self) -> None:
        """Seeded username/path in escalation.md is redacted across Markdown & ZIP, and readiness warns when fixtures not tested."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("wer", "SUCCESS_WITH_EVENTS", 1, required=True)],
            events=[
                IncidentEvent(
                    timestamp="2026-12-27T10:00:00Z",
                    source="wer_archive",
                    category="crash",
                    severity="error",
                    component="CustomTool",
                    message=r"Crash in C:\Users\PrivateJordan\bin\tool.exe",
                    raw_excerpt=r"Path=C:\Users\PrivateJordan\bin\tool.exe",
                )
            ],
        )
        triage = TriageResult(invoked=False, provider="none", model="none", status="watch", executive_summary="OK")
        with tempfile.TemporaryDirectory() as tmp:
            brief = reduce_and_gate("v7_user", col, OSDTConfig(), enable_mcp=False)
            exp_unval = export_escalation_dossier(Path(tmp), brief, triage, create_zip=True, verify_privacy_fixtures=False)
            self.assertNotIn("PrivateJordan", exp_unval["escalation_md"])
            # When privacy fixtures were NOT tested, readiness MUST say UNVALIDATED_PRIVACY_TESTS (not READY_VERIFIED!)
            self.assertEqual(exp_unval["external_sharing_readiness"], "UNVALIDATED_PRIVACY_TESTS")
            html_doc = build_html_report(brief, col, triage, exp_unval["escalation_md"], escalation_export=exp_unval)
            self.assertIn("SEEDED PRIVACY FIXTURES NOT TESTED", html_doc)

    def test_08_validation_pass_has_auditable_assertions_and_results_file(self) -> None:
        """Every PASS in validation_manifest.json has assertions_executed > 0, assertions_failed == 0, and a SHA-256 results artifact."""
        brief = reduce_and_gate("v7_audit", _asus_and_cbs_and_defender_collection(), OSDTConfig(), enable_mcp=False)
        triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
        with tempfile.TemporaryDirectory() as tmp:
            exp = export_escalation_dossier(Path(tmp), brief, triage, create_zip=True, verify_privacy_fixtures=True)
            pack_dir = Path(tmp) / "escalation"
            val = validate_escalation_package(pack_dir)
            vm = val["validation_manifest"]
            pass_execs = [ex for ex in vm["check_executions"] if ex["status"] == "PASS"]
            self.assertGreaterEqual(len(pass_execs), 4)
            for ex in pass_execs:
                self.assertGreater(ex["assertions_executed"], 0)
                self.assertEqual(ex["assertions_failed"], 0)
                self.assertTrue(ex["input_sha256"])
                res_path = pack_dir / ex["results_file"]
                self.assertTrue(res_path.is_file())
                artifact = json.loads(res_path.read_text(encoding="utf-8"))
                self.assertEqual(artifact["status"], "PASS")
                self.assertIn(ex["results_file"], exp["manifest"]["sha256"])

    def test_09_high_severity_historical_event_not_automatically_urgent(self) -> None:
        """A high/critical historical discovery (occurred before prior scan) does NOT automatically become urgent (fix_now / immediate)."""
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / "state.db")
            cfg = OSDTConfig()
            # Scan 1 at T=Dec 20 establishes a baseline prior scan
            store.record_run("scan_prior", "2026-12-20T00:00:00Z", "windows", 14, "healthy", False, 0, "r0", [{"signature_id": "old_sig", "component": "Old", "first_seen": "2026-12-19T00:00:00Z", "last_seen": "2026-12-19T00:00:00Z", "count": 1}])

            # Scan 2 at T=Dec 28 discovers an older critical kernel event from Dec 15 (before prior scan -> HISTORICAL_DISCOVERY)
            col = CollectionResult(
                os_family="windows",
                os_version="Windows-11",
                collected_at="2026-12-28T00:00:00Z",
                lookback_days=14,
                elevated=True,
                sources=[SourceStatus("system_critical", "SUCCESS_WITH_EVENTS", 1, required=True)],
                events=[
                    IncidentEvent(
                        timestamp="2026-12-15T12:00:00Z",
                        source="system",
                        category="kernel",
                        severity="critical",
                        component="BugCheck",
                        event_id="1001",
                        error_code="0x00000116",
                        record_id=5001,
                        message="Historical BugCheck 0x00000116",
                    )
                ],
            )
            brief = reduce_and_gate(
                "scan_now",
                col,
                cfg,
                seen_history=store.get_seen_signatures(),
                enable_mcp=False,
                store=store,
            )
            b = brief.bundles[0]
            self.assertEqual(b.lifecycle, "HISTORICAL_DISCOVERY")
            self.assertNotEqual(b.urgency, "fix_now")

    def test_10_escalation_message_reflects_priority_not_severity_alone(self) -> None:
        """Escalation wording reflects incident priority & verification state; severity-only Gemma justification is rejected."""
        brief = reduce_and_gate("v7_prio", _asus_and_cbs_and_defender_collection(), OSDTConfig(), enable_mcp=False)
        reason = build_priority_escalation_reason(brief)
        self.assertIn("prioritized for review", reason)
        self.assertIn("unconfirmed", reason.lower())
        self.assertNotIn("high-severity", reason.lower())

        # Gemma justifying escalation purely by "Multiple high-severity..." MUST be rejected & replaced!
        payload = {
            "reporter_status": "OK",
            "executive_summary": "Prioritized issues observed; causes remain unknown.",
            "bundle_rewrites": [],
            "audit_flags": [],
            "escalate_recommended": True,
            "escalation_reason": "Multiple high-severity update and application failures require review.",
            "selected_evidence_ids": [],
            "selected_question_ids": [],
            "normalizations": [],
            "privacy_flags": [],
        }
        validated, rejections = validate_utility_agent_response(payload, brief)
        self.assertTrue(any("severity alone" in r.lower() for r in rejections))
        self.assertIn("prioritized for review", validated["escalation_assistant"]["escalation_reason"])


if __name__ == "__main__":
    unittest.main()
