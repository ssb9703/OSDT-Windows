"""OSDT Version 6 Targeted Regression Suite (all 10 evidence-fidelity, canonical-grounding, and export tests)."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from osdt.config import OSDTConfig
from osdt.llm.utility_agent import validate_utility_agent_response
from osdt.models import ChangeEvent, CollectionResult, IncidentEvent, SourceStatus, TriageResult
from osdt.preprocess.playbooks import validate_canonical_summary
from osdt.preprocess.reducer import RULESET_VERSION, reduce_and_gate
from osdt.report.escalation_pack import (
    VALIDATION_SCHEMA_VERSION,
    export_escalation_dossier,
    validate_escalation_package,
)
from osdt.report.html_builder import build_html_report


def _exact_seven_wu_collection() -> CollectionResult:
    """Exact 7 Windows Update Event ID 25 source records (RecordIds 3124..3246) plus unverified CBS & ASUS crash."""
    events = [
        IncidentEvent(
            timestamp="2026-12-18T22:58:04.4633817Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=3124,
            message="Windows Update failed to check for updates with error 0x80240438.",
            raw_excerpt="Windows Update failed to check for updates with error 0x80240438.",
        ),
        IncidentEvent(
            timestamp="2026-12-20T01:24:09.9404942Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x8024402C",  # Uppercase raw hex to test transformation trail!
            record_id=3141,
            message="Windows Update failed to check for updates with error 0x8024402C.",
            raw_excerpt="Windows Update failed to check for updates with error 0x8024402C.",
        ),
        IncidentEvent(
            timestamp="2026-12-23T03:07:15.9891904Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=3235,
            message="Windows Update failed to check for updates with error 0x80240438.",
            raw_excerpt="Windows Update failed to check for updates with error 0x80240438.",
        ),
        IncidentEvent(
            timestamp="2026-12-24T16:40:00.7235785Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=3243,
            message="Windows Update failed to check for updates with error 0x80240438.",
            raw_excerpt="Windows Update failed to check for updates with error 0x80240438.",
        ),
        IncidentEvent(
            timestamp="2026-12-24T16:40:28.3306692Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x8024402F",  # Uppercase raw hex to test transformation trail!
            record_id=3244,
            message="Windows Update failed to check for updates with error 0x8024402F.",
            raw_excerpt="Windows Update failed to check for updates with error 0x8024402F.",
        ),
        IncidentEvent(
            timestamp="2026-12-24T16:40:46.7583594Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=3245,
            message="Windows Update failed to check for updates with error 0x80240438.",
            raw_excerpt="Windows Update failed to check for updates with error 0x80240438.",
        ),
        IncidentEvent(
            timestamp="2026-12-24T16:40:52.0384293Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=3246,
            message="Windows Update failed to check for updates with error 0x80240438.",
            raw_excerpt="Windows Update failed to check for updates with error 0x80240438.",
        ),
        # Informational-only CBS excerpt (no confirmed `, Error` line)
        IncidentEvent(
            timestamp="2026-12-28T20:49:51Z",
            source="cbs",
            category="cbs_servicing",
            severity="error",
            component="CBS",
            error_code="0x800f0805",
            message="CBS servicing errors matching recent update failure (62 lines)",
            raw_excerpt="2026-12-26 19:56:22, Info CBS Failed to get next element [HRESULT = 0x800f0805]",
            is_aggregated_finding=True,
        ),
        # ASUS utility crashes
        IncidentEvent(
            timestamp="2026-12-24T17:03:51Z",
            source="wer_archive",
            category="crash",
            severity="error",
            component="ASUS Smart Display Control",
            fault_module="ucrtbase.dll",
            error_code="0xc0000409",
            record_id=9001,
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
            record_id=9002,
            message="Stopped working: Armoury Crate Service in module HttpUtilityV2.dll_unloaded (code c0000005)",
        ),
    ]
    return CollectionResult(
        os_family="windows",
        os_version="Windows-11-10.0.26300-SP0",
        collected_at="2026-12-28T20:49:43Z",
        lookback_days=14,
        elevated=True,
        sources=[
            SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 7, required=True),
            SourceStatus("cbs_log", "SUCCESS_WITH_EVENTS", 62, required=False),
            SourceStatus("wer", "SUCCESS_WITH_EVENTS", 2, required=True),
        ],
        events=events,
        changes=[
            ChangeEvent("2026-12-24T10:00:00Z", "os_update", "9PM9DFQRDH3F-B9ECED6F.ArmouryCrate", outcome="failed"),
            ChangeEvent("2026-12-25T02:17:14Z", "os_update", "9PM9DFQRDH3F-B9ECED6F.ArmouryCrate", outcome="succeeded"),
            ChangeEvent("2026-12-24T10:00:00Z", "os_update", "ASUS Framework Service", outcome="failed"),
        ],
    )


class Version6FidelityTests(unittest.TestCase):
    """Covers all 10 targeted regression tests from OSDT Version 6."""

    def test_01_replay_seven_windows_update_source_records(self) -> None:
        """Exact 7 Windows Update records retain raw codes, normalized codes, and transformation trails."""
        col = _exact_seven_wu_collection()
        brief = reduce_and_gate("v6_wu", col, OSDTConfig(), enable_mcp=False)
        wu_events = [e for e in brief.canonical_events if e.source == "windows_update"]
        self.assertEqual(len(wu_events), 7)

        # Verify exact RecordId -> raw_code -> normalized_code mapping
        by_rec = {e.record_id: (e.raw_snapshot["error_code"], e.error_code, e.transformations) for e in wu_events}
        self.assertEqual(by_rec[3124][0], "0x80240438")
        self.assertEqual(by_rec[3124][1], "0x80240438")
        self.assertEqual(by_rec[3141][0], "0x8024402C")
        self.assertEqual(by_rec[3141][1], "0x8024402c")
        self.assertTrue(
            any(t["rule"] == "hex_code_normalization" and t["ruleset_version"] == RULESET_VERSION for t in by_rec[3141][2])
        )
        self.assertEqual(by_rec[3244][0], "0x8024402F")
        self.assertEqual(by_rec[3244][1], "0x8024402f")
        self.assertTrue(
            any(t["rule"] == "hex_code_normalization" and t["ruleset_version"] == RULESET_VERSION for t in by_rec[3244][2])
        )
        counts = {s.error_code: s.count for s in brief.top_signatures if s.error_code.startswith("0x8024")}
        self.assertEqual(counts, {"0x80240438": 5, "0x8024402c": 1, "0x8024402f": 1})

    def test_02_unsupported_network_explanation_rejected_and_b01_canonical_clean(self) -> None:
        """Feeding unsupported network explanation into canonical guard fails; actual B01 summary is purely factual."""
        bad = "Windows Update failed reaching Microsoft's update servers. This commonly reflects network drops or DNS filtering."
        self.assertTrue(len(validate_canonical_summary(bad)) >= 2)

        brief = reduce_and_gate("v6_b01", _exact_seven_wu_collection(), OSDTConfig(), enable_mcp=False)
        wu_bundle = next(b for b in brief.bundles if "Windows Update" in b.title)
        self.assertEqual(validate_canonical_summary(wu_bundle.plain_english_summary), [])
        self.assertEqual(wu_bundle.root_cause_status, "Unknown")
        self.assertIn("5 with 0x80240438", wu_bundle.plain_english_summary)
        self.assertIn("1 with 0x8024402c", wu_bundle.plain_english_summary)
        self.assertIn("1 with 0x8024402f", wu_bundle.plain_english_summary)
        self.assertTrue(any("Unconfirmed:" in x for x in wu_bundle.unconfirmed_interpretations))

    def test_03_unsupported_asus_conflict_rejected_and_b03_canonical_clean(self) -> None:
        """Feeding unsupported ASUS conflict explanation into canonical guard fails; actual ASUS summary separates it."""
        bad = "ASUS crashed; an application or installer conflict is one possibility."
        self.assertTrue(len(validate_canonical_summary(bad)) >= 1)

        brief = reduce_and_gate("v6_asus", _exact_seven_wu_collection(), OSDTConfig(), enable_mcp=False)
        asus_bundle = next(b for b in brief.bundles if "ASUS" in b.title)
        self.assertEqual(validate_canonical_summary(asus_bundle.plain_english_summary), [])
        self.assertEqual(asus_bundle.root_cause_status, "Unknown")
        self.assertNotIn("conflict", asus_bundle.plain_english_summary.lower())
        self.assertTrue(any("Unconfirmed:" in x for x in asus_bundle.unconfirmed_interpretations))

    def test_04_cbs_informational_lines_remain_unverified_and_separate_from_source_level(self) -> None:
        """CBS informational lines remain unverified, keeping source_level='error' distinct from finding_verification='unverified'."""
        brief = reduce_and_gate("v6_cbs", _exact_seven_wu_collection(), OSDTConfig(), enable_mcp=False)
        cbs_bundle = next(b for b in brief.bundles if "CBS" in b.title)
        self.assertEqual(cbs_bundle.source_level, "error")
        self.assertEqual(cbs_bundle.verification_status, "unverified")
        self.assertEqual(cbs_bundle.canonical_facts["finding_verification"], "unverified")
        self.assertEqual(cbs_bundle.canonical_facts["source_level"], "error")
        self.assertIn("Unverified", cbs_bundle.title)
        # Excluded from verified_error_signatures while total source_error_signatures_total preserves raw count
        self.assertEqual(brief.verified_stats["unverified_findings_count"], 1)
        self.assertEqual(
            brief.verified_stats["source_error_signatures_total"],
            brief.verified_stats["verified_error_signatures"] + 1,
        )

    def test_05_overview_bundle_and_escalation_metrics_agree_without_awkward_pluralization(self) -> None:
        """Overview HTML, bundle details, findings.json, and escalation.md agree with zero `(s)` in canonical summaries."""
        col = _exact_seven_wu_collection()
        brief = reduce_and_gate("v6_agree", col, OSDTConfig(), enable_mcp=False)
        triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
        with tempfile.TemporaryDirectory() as tmp:
            exp = export_escalation_dossier(Path(tmp), brief, triage, create_zip=True)
            html_doc = build_html_report(brief, col, triage, exp["escalation_md"], escalation_export=exp)
            findings = json.loads((Path(tmp) / "escalation" / "findings.json").read_text(encoding="utf-8"))

            for b in brief.bundles:
                self.assertEqual(validate_canonical_summary(b.plain_english_summary), [])
                self.assertIn(b.plain_english_summary, exp["escalation_md"])
                f_inc = next(i for i in findings["incidents"] if i["incident_id"] == b.incident_id)
                self.assertEqual(f_inc["event_count"], b.event_count)
                self.assertEqual(f_inc["source_level"], b.source_level)
                self.assertEqual(f_inc["finding_verification"], b.verification_status)
                self.assertEqual(f_inc["incident_priority"], b.urgency)
                self.assertEqual(f_inc["root_cause_status"], b.root_cause_status)

            self.assertIn("Unconfirmed Diagnostic Possibilities", html_doc)
            self.assertIn("Export Validation Manifest", html_doc)

    def test_06_gemma_rewrite_altering_count_rejected(self) -> None:
        """Gemma rewrite altering event count is rejected and replaced with canonical text."""
        brief = reduce_and_gate("v6_g1", _exact_seven_wu_collection(), OSDTConfig(), enable_mcp=False)
        wu_bundle = next(b for b in brief.bundles if "Windows Update" in b.title)
        payload = {
            "reporter_status": "OK",
            "executive_summary": "Seven Windows Update failures observed.",
            "bundle_rewrites": [{"bundle_id": wu_bundle.bundle_id, "rewrite": "Windows Update logged 14 failures."}],
            "audit_flags": [],
            "escalate_recommended": False,
            "escalation_reason": "",
            "selected_evidence_ids": [],
            "selected_question_ids": [],
            "normalizations": [],
            "privacy_flags": [],
        }
        validated, rejections = validate_utility_agent_response(payload, brief)
        self.assertTrue(rejections)
        self.assertEqual(validated["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"], wu_bundle.plain_english_summary)

    def test_07_gemma_rewrite_adding_causal_explanation_rejected(self) -> None:
        """Gemma rewrite introducing a causal explanation is rejected and replaced with canonical text."""
        brief = reduce_and_gate("v6_g2", _exact_seven_wu_collection(), OSDTConfig(), enable_mcp=False)
        asus_bundle = next(b for b in brief.bundles if "ASUS" in b.title)
        payload = {
            "reporter_status": "OK",
            "executive_summary": "ASUS crashes observed.",
            "bundle_rewrites": [
                {
                    "bundle_id": asus_bundle.bundle_id,
                    "rewrite": "ASUS services crashed. These errors suggest a potential conflict with installed drivers.",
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
        self.assertTrue(rejections)
        self.assertEqual(validated["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"], asus_bundle.plain_english_summary)

    def test_08_seeded_sensitive_fixtures_redacted_while_preserving_diagnostic_meaning(self) -> None:
        """Seeded sensitive values never survive in any ZIP member, while error codes and component names are preserved."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 1, required=True)],
            events=[
                IncidentEvent(
                    timestamp="2026-12-24T16:40:00Z",
                    source="windows_update",
                    category="update_failure",
                    severity="error",
                    component="WindowsUpdateClient",
                    event_id="25",
                    error_code="0x80240438",
                    record_id=777,
                    message=r"Error 0x80240438 for C:\Users\TestUser99\work user99@corp.test 10.20.30.40 " + "sk-" + "TestSecretKey1234567890",
                    raw_excerpt="SID S-1-5-21-555555555-666666666-777777777-1005 /Users/MacUser99/log.txt",
                )
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            brief = reduce_and_gate("v6_priv", col, OSDTConfig(), enable_mcp=False)
            triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
            exp = export_escalation_dossier(Path(tmp), brief, triage, create_zip=True, verify_privacy_fixtures=True)
            self.assertTrue(exp["export_eligible"])
            self.assertEqual(exp["validation_manifest"]["checks"]["privacy_redaction_fixtures"], "PASS")
            with zipfile.ZipFile(exp["zip_path"], "r") as zf:
                all_text = "\n".join(zf.read(m).decode("utf-8", errors="replace") for m in zf.namelist())
                for leak in ("TestUser99", "MacUser99", "user99@corp.test", "10.20.30.40", "sk-" + "TestSecretKey1234567890", "S-1-5-21-555555555"):
                    self.assertNotIn(leak, all_text)
                # Critical diagnostic meaning preserved!
                self.assertIn("0x80240438", all_text)
                self.assertIn("WindowsUpdateClient", all_text)

    def test_09_exported_json_references_and_honest_validation_manifest(self) -> None:
        """All exported JSON files, cross-file IDs, SHA-256 hashes, and honest NOT_TESTED manifest statuses validate."""
        brief = reduce_and_gate("v6_val", _exact_seven_wu_collection(), OSDTConfig(), enable_mcp=False)
        triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
        with tempfile.TemporaryDirectory() as tmp:
            exp = export_escalation_dossier(Path(tmp), brief, triage, create_zip=True, verify_privacy_fixtures=False)
            val = validate_escalation_package(Path(tmp) / "escalation")
            self.assertTrue(val["valid"])
            vm = val["validation_manifest"]
            self.assertEqual(vm["validation_schema_version"], VALIDATION_SCHEMA_VERSION)
            self.assertEqual(vm["checks"]["raw_evidence_fidelity"], "PASS")
            self.assertEqual(vm["checks"]["canonical_claim_grounding"], "PASS")
            self.assertEqual(vm["checks"]["escalation_schema_validation"], "PASS")
            # Honesty rule: NOT_TESTED when not executed in this run!
            self.assertEqual(vm["checks"]["privacy_redaction_fixtures"], "NOT_TESTED")
            self.assertEqual(vm["checks"]["gemma_output_validation"], "NOT_TESTED")

    def test_10_export_same_fixed_input_twice_is_deterministic(self) -> None:
        """Exporting the same fixed input twice produces identical canonical evidence, findings, and SHA-256 hashes."""
        col = _exact_seven_wu_collection()
        triage = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="OK")
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = reduce_and_gate("v6_det", col, OSDTConfig(), enable_mcp=False)
            b2 = reduce_and_gate("v6_det", col, OSDTConfig(), enable_mcp=False)
            e1 = export_escalation_dossier(Path(t1), b1, triage, create_zip=True)
            e2 = export_escalation_dossier(Path(t2), b2, triage, create_zip=True)
            self.assertEqual(e1["manifest"]["sha256"], e2["manifest"]["sha256"])


if __name__ == "__main__":
    unittest.main()
