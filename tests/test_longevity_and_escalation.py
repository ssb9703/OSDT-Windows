"""Part C Regression Suite: Longitudinal Multi-Scan Tracking & Portable Escalation Dossier Verification."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from osdt.collectors.synthetic import build_synthetic_collection
from osdt.config import OSDTConfig
from osdt.llm.client import validate_utility_output
from osdt.models import (
    ChangeEvent,
    CollectionResult,
    IncidentEvent,
    SourceStatus,
    TriageResult,
)
from osdt.preprocess.reducer import reduce_and_gate
from osdt.report.escalation_pack import (
    SchemaValidationError,
    export_escalation_dossier,
    validate_escalation_package,
)
from osdt.storage import StateStore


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


def _persist_brief(store: StateStore, brief) -> None:
    ev_to_sig = {eid: s.signature_id for b in brief.bundles for s in b.signatures for eid in s.evidence_ids}
    sig_to_inc = {s.signature_id: b.incident_id for b in brief.bundles for s in b.signatures}
    occs = [
        {
            "evidence_id": ev.evidence_id,
            "signature_id": ev_to_sig.get(ev.evidence_id, ""),
            "incident_id": sig_to_inc.get(ev_to_sig.get(ev.evidence_id, ""), ""),
            "source": ev.source,
            "component": ev.component,
            "occurred_at": ev.timestamp,
        }
        for ev in brief.canonical_events
    ]
    store.record_run(
        run_id=brief.run_id,
        collected_at=brief.collected_at,
        os_family=brief.os_family,
        lookback_days=brief.lookback_days,
        status=brief.gatekeeper.overall_status,
        llm_invoked=False,
        bundle_count=len(brief.bundles),
        report_path=f"runs/{brief.run_id}/report.html",
        signatures=[s.to_dict() for s in brief.top_signatures],
        occurrences=occs,
    )


class TestLongitudinalTracking(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = OSDTConfig()

    def test_same_evidence_scanned_twice_and_three_times_produces_zero_false_new_or_worsening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td) / "state.db")

            def _make_col(scan_ts: str) -> CollectionResult:
                return CollectionResult(
                    os_family="windows",
                    os_version="Windows-11",
                    collected_at=scan_ts,
                    lookback_days=14,
                    elevated=True,
                    sources=_clean_sources(),
                    events=[
                        IncidentEvent(
                            timestamp="2026-12-26T10:00:00Z",
                            source="windows_update",
                            category="update_failure",
                            severity="error",
                            component="WindowsUpdateClient",
                            message="Windows Update check failed 0x80240438",
                            event_id="25",
                            error_code="0x80240438",
                            record_id=9001,
                        ),
                        IncidentEvent(
                            timestamp="2026-12-26T12:00:00Z",
                            source="windows_update",
                            category="update_failure",
                            severity="error",
                            component="WindowsUpdateClient",
                            message="Windows Update check failed 0x80240438",
                            event_id="25",
                            error_code="0x80240438",
                            record_id=9002,
                        ),
                    ],
                )

            # Scan 1 (baseline)
            b1 = reduce_and_gate("scan1", _make_col("2026-12-26T18:00:00Z"), self.cfg, seen_history=store.get_seen_signatures(), enable_mcp=False, store=store)
            _persist_brief(store, b1)
            self.assertEqual(b1.bundles[0].event_count, 2)
            self.assertEqual(b1.bundles[0].lifecycle, "NEW")

            # Scan 2 (identical overlapping 14-day evidence) -> 0 new events, NO worsening!
            b2 = reduce_and_gate("scan2", _make_col("2026-12-27T18:00:00Z"), self.cfg, seen_history=store.get_seen_signatures(), enable_mcp=False, store=store)
            _persist_brief(store, b2)
            self.assertEqual(b2.bundles[0].event_count, 2)
            self.assertEqual(b2.bundles[0].lifecycle, "PERSISTENT")
            self.assertEqual(b2.bundles[0].signatures[0].delta_count, 0)
            self.assertEqual(b2.bundles[0].incident_id, b1.bundles[0].incident_id)
            self.assertEqual(b2.bundles[0].first_observed_at, "2026-12-26T18:00:00Z")
            self.assertEqual(b2.bundles[0].last_observed_at, "2026-12-27T18:00:00Z")

            # Scan 3 (identical evidence again) -> stable counts & findings
            b3 = reduce_and_gate("scan3", _make_col("2026-12-28T18:00:00Z"), self.cfg, seen_history=store.get_seen_signatures(), enable_mcp=False, store=store)
            self.assertEqual(b3.bundles[0].event_count, 2)
            self.assertEqual(b3.bundles[0].lifecycle, "PERSISTENT")
            self.assertEqual(b3.bundles[0].signatures[0].delta_count, 0)

    def test_overlapping_scan_one_new_event_and_historical_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td) / "state.db")

            # Scan 1 on Dec 27
            c1 = CollectionResult(
                os_family="windows",
                os_version="Windows-11",
                collected_at="2026-12-27T12:00:00Z",
                lookback_days=14,
                elevated=True,
                sources=_clean_sources(),
                events=[
                    IncidentEvent("2026-12-27T08:00:00Z", "wer_archive", "crash", "error", "AppA", "AppA crashed", "APPCRASH", bucket_id="b1"),
                ],
            )
            b1 = reduce_and_gate("s1", c1, self.cfg, seen_history=store.get_seen_signatures(), enable_mcp=False, store=store)
            _persist_brief(store, b1)

            # Scan 2 on Dec 28 includes:
            # - existing b1 (already observed)
            # - 1 genuinely new AppA crash on Dec 28 (after prior scan)
            # - 1 previously unseen historical AppOld crash from Dec 20 (before prior scan -> HISTORICAL_DISCOVERY!)
            c2 = CollectionResult(
                os_family="windows",
                os_version="Windows-11",
                collected_at="2026-12-28T12:00:00Z",
                lookback_days=14,
                elevated=True,
                sources=_clean_sources(),
                events=[
                    IncidentEvent("2026-12-27T08:00:00Z", "wer_archive", "crash", "error", "AppA", "AppA crashed", "APPCRASH", bucket_id="b1"),
                    IncidentEvent("2026-12-28T09:00:00Z", "wer_archive", "crash", "error", "AppA", "AppA crashed", "APPCRASH", bucket_id="b2"),
                    IncidentEvent("2026-12-20T09:00:00Z", "wer_archive", "crash", "error", "AppOld", "AppOld crashed", "APPCRASH", bucket_id="old1"),
                ],
            )
            b2 = reduce_and_gate("s2", c2, self.cfg, seen_history=store.get_seen_signatures(), enable_mcp=False, store=store)
            by_comp = {s.component: s for s in b2.top_signatures}
            self.assertEqual(by_comp["AppA"].delta_count, 1)  # Exactly ONE new occurrence!
            self.assertEqual(by_comp["AppOld"].lifecycle, "HISTORICAL_DISCOVERY")
            self.assertEqual(b2.verified_stats["historical_discoveries"], 1)

    def test_aggregated_log_finding_not_double_counted_as_discrete_event(self) -> None:
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=_clean_sources(),
            events=[
                *[
                    IncidentEvent(
                        timestamp=f"2026-12-28T1{i}:00:00Z",
                        source="windows_update",
                        category="update_failure",
                        severity="error",
                        component="WindowsUpdateClient",
                        message="WU check failed 0x80240438",
                        event_id="25",
                        error_code="0x80240438",
                        record_id=100 + i,
                    )
                    for i in range(7)
                ],
                IncidentEvent(
                    timestamp="2026-12-28T20:00:00Z",
                    source="windows_update_log",
                    category="update_failure",
                    severity="error",
                    component="WindowsUpdateLog",
                    message="Get-WindowsUpdateLog extracted 10 error lines",
                    error_code="0x80240438",
                ),
            ],
        )
        brief = reduce_and_gate("agg_test", col, self.cfg, enable_mcp=False)
        self.assertEqual(brief.verified_stats["raw_events_collected"], 7)
        self.assertEqual(brief.verified_stats["aggregated_log_findings"], 1)
        wu_bundle = next(b for b in brief.bundles if "Windows Update" in b.title)
        self.assertEqual(wu_bundle.event_count, 7)
        self.assertEqual(wu_bundle.aggregated_log_finding_count, 1)

    def test_gemma_utility_validator_rejects_unsupported_root_causes_and_contradictions(self) -> None:
        col = build_synthetic_collection("windows", "incident")
        brief = reduce_and_gate("util_val", col, self.cfg, enable_mcp=False)
        # Force a low-count bundle to test count contradiction rejection
        brief.bundles[0].event_count = 2
        bad_output = {
            "executive_summary": "Hardware is failing and malware infection confirmed on this PC.",
            "missing_context_notes": [],
            "escalate_recommended": False,
            "escalation_reason": "",
            "incidents": [
                {
                    "bundle_id": brief.bundles[0].bundle_id,
                    "plain_english_rewrite": "This app is crashing repeatedly and confirmed root cause is broken RAM.",
                    "open_question": "Is RAM broken?",
                    "evidence_refs": [],
                },
                {
                    "bundle_id": "B99_HALLUCINATED",
                    "plain_english_rewrite": "Invented bundle",
                    "open_question": "",
                    "evidence_refs": [],
                },
            ],
        }
        validated, rejections = validate_utility_output(bad_output, brief)
        self.assertGreaterEqual(len(rejections), 3)
        self.assertNotIn("malware infection confirmed", validated["executive_summary"].lower())
        self.assertEqual(len(validated["incidents"]), 1)
        self.assertNotIn("confirmed root cause", validated["incidents"][0]["plain_english_rewrite"].lower())


class TestEscalationDossierExport(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = OSDTConfig()

    def test_identical_evidence_exports_identical_sha256_hashes_and_valid_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d1, d2 = Path(td) / "run1", Path(td) / "run2"
            d1.mkdir(); d2.mkdir()
            col1 = build_synthetic_collection("windows", "incident")
            col2 = build_synthetic_collection("windows", "incident")
            b1 = reduce_and_gate("same_id", col1, self.cfg, enable_mcp=False)
            b2 = reduce_and_gate("same_id", col2, self.cfg, enable_mcp=False)
            tr = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="Deterministic")

            e1 = export_escalation_dossier(d1, b1, tr, create_zip=True)
            e2 = export_escalation_dossier(d2, b2, tr, create_zip=True)
            self.assertTrue(e1["export_eligible"])
            self.assertEqual(e1["manifest"]["sha256"], e2["manifest"]["sha256"])
            self.assertTrue(Path(e1["zip_path"]).is_file())
            with zipfile.ZipFile(e1["zip_path"], "r") as zf:
                names = set(zf.namelist())
                for req in ("manifest.json", "escalation.md", "evidence.json", "timeline.json", "coverage.json", "findings.json", "redaction_audit.json"):
                    self.assertIn(f"escalation/{req}", names)

            # Verify Markdown vs JSON consistency on incident IDs & counts
            findings = json.loads((d1 / "escalation" / "findings.json").read_text(encoding="utf-8"))
            md = (d1 / "escalation" / "escalation.md").read_text(encoding="utf-8")
            for inc in findings["incidents"]:
                self.assertIn(inc["incident_id"], md)
                self.assertIn(inc["bundle_id"], md)

    def test_duplicate_events_collapsed_and_contradictory_observations_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run_dup"
            run_dir.mkdir()
            dup_ev = IncidentEvent(
                timestamp="2026-12-28T10:00:00Z",
                source="windows_update",
                category="update_failure",
                severity="error",
                component="WindowsUpdateClient",
                message="WU check failed 0x80240438",
                event_id="25",
                error_code="0x80240438",
                record_id=777,
            )
            col = CollectionResult(
                os_family="windows",
                os_version="Windows-11",
                collected_at="2026-12-28T20:00:00Z",
                lookback_days=14,
                elevated=True,
                sources=_clean_sources(),
                events=[dup_ev, IncidentEvent(**dup_ev.to_dict())],  # exact duplicate
                changes=[
                    ChangeEvent("2026-12-28T11:00:00Z", "os_update", "Microsoft Defender Intelligence Update", outcome="succeeded"),
                ],
            )
            brief = reduce_and_gate("dup_run", col, self.cfg, enable_mcp=False)
            tr = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="Deterministic")
            export_escalation_dossier(run_dir, brief, tr, create_zip=True)

            evidence = json.loads((run_dir / "escalation" / "evidence.json").read_text(encoding="utf-8"))
            findings = json.loads((run_dir / "escalation" / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(evidence["observation_count"], 1)
            lim = findings["incidents"][0]["limiting_observations"]
            self.assertTrue(any("Defender intelligence updates succeeded" in x for x in lim))

    def test_privacy_gate_blocks_zip_export_when_redaction_disabled_with_secret_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run_leak"
            run_dir.mkdir()
            cfg = OSDTConfig()
            cfg.general.redact_pii = False  # Simulate unredacted secret slipping through
            col = CollectionResult(
                os_family="windows",
                os_version="Windows-11",
                collected_at="2026-12-28T20:00:00Z",
                lookback_days=14,
                elevated=True,
                sources=_clean_sources(),
                events=[
                    IncidentEvent(
                        timestamp="2026-12-28T10:00:00Z",
                        source="wer_archive",
                        category="crash",
                        severity="error",
                        component="MyApp",
                        message="Crash with leaked secret " + "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456",
                    )
                ],
            )
            brief = reduce_and_gate("leak_run", col, cfg, enable_mcp=False)
            tr = TriageResult(invoked=False, provider="none", model="none", status="action_required", executive_summary="Test")
            exp = export_escalation_dossier(run_dir, brief, tr, create_zip=True)
            self.assertFalse(exp["export_eligible"])
            self.assertEqual(exp["zip_path"], "")
            self.assertFalse((run_dir / "escalation.zip").exists())
            self.assertIn("api_secret_token", exp["residual_findings"])

    def test_malformed_escalation_json_rejected_by_validator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pack = Path(td) / "escalation"
            pack.mkdir()
            for fn in ("manifest.json", "escalation.md", "evidence.json", "timeline.json", "coverage.json", "findings.json", "redaction_audit.json"):
                (pack / fn).write_text("{malformed json", encoding="utf-8")
            with self.assertRaises(SchemaValidationError):
                validate_escalation_package(pack)

    def test_human_feedback_stored_separately_and_preserved_without_mutating_events(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td) / "state.db")
            col = build_synthetic_collection("windows", "incident")
            b1 = reduce_and_gate("fb1", col, self.cfg, enable_mcp=False, store=store)
            inc_id = b1.bundles[0].incident_id
            store.set_feedback(inc_id, "confirmed", "Reproduced on monitor wake")

            col2 = build_synthetic_collection("windows", "incident")
            b2 = reduce_and_gate("fb2", col2, self.cfg, enable_mcp=False, store=store)
            self.assertEqual(b2.bundles[0].user_feedback.get("disposition"), "confirmed")
            self.assertEqual(b2.bundles[0].event_count, b1.bundles[0].event_count)


if __name__ == "__main__":
    unittest.main()
