"""OSDT Version 5 Automated Regression Suite (all 13 data-integrity, privacy, and scoping tests)."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from osdt.config import OSDTConfig
from osdt.llm.utility_agent import optimize_escalation_evidence, validate_utility_agent_response
from osdt.models import (
    ChangeEvent,
    CollectionResult,
    IncidentEvent,
    SourceStatus,
    TriageResult,
)
from osdt.preprocess.reducer import (
    RULESET_VERSION,
    attach_scoped_limiting_observation,
    reduce_and_gate,
)
from osdt.report.escalation_pack import export_escalation_dossier
from osdt.storage import StateStore


def _base_wu_and_cbs_collection(collected_at: str = "2026-12-28T20:49:43Z") -> CollectionResult:
    """Realistic Windows Update + CBS fixture reproducing 0x80240438 (x5), 0x8024402c (x1), 0x8024402f (x1)."""
    events = [
        IncidentEvent(
            timestamp="2026-12-18T22:58:04Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=101,
            message="Windows Update failed to check for updates with error 0x80240438.",
        ),
        IncidentEvent(
            timestamp="2026-12-20T01:24:09Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x8024402c",
            record_id=102,
            message="Windows Update failed to check for updates with error 0x8024402C.",
        ),
        IncidentEvent(
            timestamp="2026-12-23T03:07:15Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=103,
            message="Windows Update failed to check for updates with error 0x80240438.",
        ),
        IncidentEvent(
            timestamp="2026-12-24T16:40:00Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=104,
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
            record_id=105,
            message="Windows Update failed to check for updates with error 0x8024402F.",
        ),
        IncidentEvent(
            timestamp="2026-12-24T16:40:46Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=106,
            message="Windows Update failed to check for updates with error 0x80240438.",
        ),
        IncidentEvent(
            timestamp="2026-12-24T16:40:52Z",
            source="windows_update",
            category="update_failure",
            severity="error",
            component="WindowsUpdateClient",
            event_id="25",
            error_code="0x80240438",
            record_id=107,
            message="Windows Update failed to check for updates with error 0x80240438.",
        ),
        # Aggregated CBS finding generated seconds AFTER collected_at (legacy bug scenario)
        IncidentEvent(
            timestamp="2026-12-28T20:49:51Z",
            source="cbs",
            category="update_failure",
            severity="error",
            component="CBS",
            error_code="0x800f0805",
            message="CBS servicing errors matching recent update failure (62 lines)",
            raw_excerpt=(
                "2026-12-24 16:40:10, Info CBS Appl: detect Parent, Package: KB5000001\n"
                "2026-12-24 16:40:50, Info CBS Failed to get next element [HRESULT = 0x800f0805]"
            ),
        ),
        # Aggregated WindowsUpdateLog finding generated seconds AFTER collected_at
        IncidentEvent(
            timestamp="2026-12-28T20:50:00Z",
            source="windows_update_log",
            category="update_failure",
            severity="error",
            component="WindowsUpdateLog",
            message="Get-WindowsUpdateLog extracted 12 error lines",
            raw_excerpt="2026/12/24 16:40:52.100 100 200 Agent *FAILED* [80240438]",
        ),
    ]
    return CollectionResult(
        os_family="windows",
        os_version="Windows-11-10.0.26300",
        collected_at=collected_at,
        lookback_days=14,
        elevated=True,
        sources=[
            SourceStatus(source="windows_update", status="SUCCESS_WITH_EVENTS", record_count=7, required=True),
            SourceStatus(source="cbs_log", status="SUCCESS_WITH_EVENTS", record_count=62, required=False),
            SourceStatus(source="defender", status="SUCCESS_NO_EVENTS", record_count=0, required=True),
        ],
        events=events,
        changes=[
            ChangeEvent(
                timestamp="2026-12-24T17:00:00Z",
                change_type="os_update",
                name="Security Intelligence Update for Microsoft Defender Antivirus",
                outcome="succeeded",
            ),
            ChangeEvent(
                timestamp="2026-12-24T10:00:00Z",
                change_type="os_update",
                name="9PM9DFQRDH3F-B9ECED6F.ArmouryCrate",
                outcome="failed",
            ),
            ChangeEvent(
                timestamp="2026-12-25T02:17:14Z",
                change_type="os_update",
                name="9PM9DFQRDH3F-B9ECED6F.ArmouryCrate",
                outcome="succeeded",
            ),
        ],
    )


class Version5IntegrityTests(unittest.TestCase):
    """Covers all 13 automated regression tests from OSDT Version 5."""

    def test_01_reprocess_identical_evidence_and_no_error_code_mutation(self) -> None:
        """Reprocessing identical evidence preserves exact error codes (0x80240438 x5, 0x8024402c x1, 0x8024402f x1)
        even when MCP fuzzy_dedupe suggests merging similar-text signatures, and never mutates input CollectionResult."""
        col = _base_wu_and_cbs_collection()
        before_json = json.dumps(col.to_dict(), sort_keys=True)
        cfg = OSDTConfig()

        # Simulate MCP fuzzy_dedupe returning a match between 0x8024402c and 0x80240438!
        def fake_has_hook(self, hook: str) -> bool:
            return hook == "fuzzy_dedupe"

        def fake_call_hook(self, hook: str, payload: dict) -> dict:
            docs = payload.get("documents") or []
            wu_docs = [d["id"] for d in docs if "8024402c" in d["text"].lower() or "80240438" in d["text"].lower()]
            if len(wu_docs) >= 2:
                return {"verified_matches": [{"doc_a": wu_docs[0], "doc_b": wu_docs[1], "similarity": 0.91}]}
            return {"verified_matches": []}

        with patch("osdt.preprocess.mcp_bridge.MCPHookManager.has_hook", fake_has_hook), patch(
            "osdt.preprocess.mcp_bridge.MCPHookManager.call_hook", fake_call_hook
        ):
            brief1 = reduce_and_gate("run_a", col, cfg, enable_mcp=True)
            brief2 = reduce_and_gate("run_a", col, cfg, enable_mcp=True)

        # Raw CollectionResult object MUST remain untouched (strict immutability)
        self.assertEqual(before_json, json.dumps(col.to_dict(), sort_keys=True))

        # Exact error-code counts MUST remain distinct (never collapsed 0x80240438 -> 0x8024402c!)
        code_counts = {s.error_code: s.count for s in brief1.top_signatures if s.error_code.startswith("0x8024")}
        self.assertEqual(code_counts, {"0x80240438": 5, "0x8024402c": 1, "0x8024402f": 1})
        self.assertEqual(brief1.verified_stats, brief2.verified_stats)
        self.assertEqual(
            [(b.incident_id, b.event_count, b.aggregated_log_finding_count) for b in brief1.bundles],
            [(b.incident_id, b.event_count, b.aggregated_log_finding_count) for b in brief2.bundles],
        )

    def test_02_normalization_preserves_raw_values_and_records_transformations(self) -> None:
        """Changing/applying normalization rules keeps immutable raw_snapshot and records rule + ruleset_version."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("wer", "SUCCESS_WITH_EVENTS", 1, required=True)],
            events=[
                IncidentEvent(
                    timestamp="2026-12-27T12:00:00Z",
                    source="wer_archive",
                    category="crash",
                    severity="error",
                    component="Host Process for Windows Services",
                    event_id="StoreAgentInstallFailure1",
                    fault_module="10251",
                    error_code="0.0.0.0",
                    message="StoreAgentInstallFailure1: Host Process for Windows Services in module 10251",
                )
            ],
        )
        brief = reduce_and_gate("run_norm", col, OSDTConfig(), enable_mcp=False)
        ev = brief.canonical_events[0]
        # Raw snapshot retains original un-normalized values
        self.assertEqual(ev.raw_snapshot["category"], "crash")
        self.assertEqual(ev.raw_snapshot["fault_module"], "10251")
        self.assertEqual(ev.raw_snapshot["error_code"], "0.0.0.0")
        # Normalized values applied
        self.assertEqual(ev.category, "store_update")
        self.assertEqual(ev.fault_module, "")
        self.assertEqual(ev.error_code, "")
        # Explicit audit trail recorded with rule + ruleset_version
        rules = {t["rule"] for t in ev.transformations}
        self.assertIn("storeagent_classification", rules)
        self.assertIn("strip_placeholder_error_code", rules)
        self.assertTrue(all(t["ruleset_version"] == RULESET_VERSION for t in ev.transformations))

    def test_03_signature_algo_upgrade_preserves_incident_continuity(self) -> None:
        """Upgrading signature_algo_version preserves incident continuity via signature_equivalences (no false NEW)."""
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / "state.db")
            cfg = OSDTConfig()
            col = _base_wu_and_cbs_collection("2026-12-28T20:00:00Z")

            b1 = reduce_and_gate("run_v1", col, cfg, seen_history={}, enable_mcp=False, store=store, signature_algo_version="1.0.0")
            sig_to_inc = {s.signature_id: b.incident_id for b in b1.bundles for s in b.signatures}
            sigs_store = [{**s.to_dict(), "incident_id": sig_to_inc.get(s.signature_id, "")} for s in b1.top_signatures]
            ev_to_sig = {eid: s.signature_id for b in b1.bundles for s in b.signatures for eid in s.evidence_ids}
            occs = [
                {
                    "evidence_id": e.evidence_id,
                    "signature_id": ev_to_sig.get(e.evidence_id, ""),
                    "incident_id": sig_to_inc.get(ev_to_sig.get(e.evidence_id, ""), ""),
                    "source": e.source,
                    "component": e.component,
                    "occurred_at": e.timestamp,
                }
                for e in b1.canonical_events
            ]
            store.record_run("run_v1", b1.collected_at, "windows", 14, b1.gatekeeper.overall_status, False, len(b1.bundles), "r1", sigs_store, occs)

            # Upgrade signature algorithm from 1.0.0 -> 2.0.0 on the next scan with identical evidence
            col2 = _base_wu_and_cbs_collection("2026-12-29T20:00:00Z")
            b2 = reduce_and_gate(
                "run_v2",
                col2,
                cfg,
                seen_history=store.get_seen_signatures(),
                enable_mcp=False,
                store=store,
                signature_algo_version="2.0.0",
            )
            wu_sig_1 = next(s for s in b1.top_signatures if s.error_code == "0x80240438")
            wu_sig_2 = next(s for s in b2.top_signatures if s.error_code == "0x80240438")
            self.assertNotEqual(wu_sig_1.signature_id, wu_sig_2.signature_id)
            self.assertIn(wu_sig_1.signature_id, wu_sig_2.legacy_signature_ids)
            self.assertEqual(wu_sig_2.lifecycle, "PERSISTENT")
            self.assertEqual(b2.early_warning["new_count"], 0)
            self.assertEqual(b2.early_warning["worsening_count"], 0)
            self.assertEqual(b2.early_warning["resolved_since_last_run"], [])

    def test_04_overlapping_lookback_windows_no_duplicate_or_false_worsening(self) -> None:
        """Overlapping lookback windows never inflate counts or trigger false WORSENING."""
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / "state.db")
            cfg = OSDTConfig()
            col1 = _base_wu_and_cbs_collection("2026-12-28T20:00:00Z")
            b1 = reduce_and_gate("scan1", col1, cfg, seen_history={}, enable_mcp=False, store=store)
            ev_to_sig = {eid: s.signature_id for b in b1.bundles for s in b.signatures for eid in s.evidence_ids}
            sig_to_inc = {s.signature_id: b.incident_id for b in b1.bundles for s in b.signatures}
            store.record_run(
                "scan1",
                b1.collected_at,
                "windows",
                14,
                b1.gatekeeper.overall_status,
                False,
                len(b1.bundles),
                "r1",
                [{**s.to_dict(), "incident_id": sig_to_inc.get(s.signature_id, "")} for s in b1.top_signatures],
                [
                    {
                        "evidence_id": e.evidence_id,
                        "signature_id": ev_to_sig.get(e.evidence_id, ""),
                        "incident_id": sig_to_inc.get(ev_to_sig.get(e.evidence_id, ""), ""),
                        "source": e.source,
                        "component": e.component,
                        "occurred_at": e.timestamp,
                    }
                    for e in b1.canonical_events
                ],
            )
            col2 = _base_wu_and_cbs_collection("2026-12-29T20:00:00Z")
            b2 = reduce_and_gate("scan2", col2, cfg, seen_history=store.get_seen_signatures(), enable_mcp=False, store=store)
            self.assertEqual(b2.verified_stats["raw_events_collected"], b1.verified_stats["raw_events_collected"])
            self.assertEqual(b2.early_warning["worsening_count"], 0)
            self.assertEqual(b2.early_warning["new_count"], 0)

    def test_05_aggregated_finding_timestamp_semantics(self) -> None:
        """Aggregated findings (cbs, windows_update_log) preserve underlying source range and never occur after collected_at."""
        col = _base_wu_and_cbs_collection("2026-12-28T20:49:43Z")
        brief = reduce_and_gate("run_ts", col, OSDTConfig(), enable_mcp=False)
        for ev in brief.canonical_events:
            if ev.is_aggregated_finding:
                self.assertLessEqual(ev.timestamp, brief.collected_at)
                self.assertTrue(ev.finding_generated_at >= brief.collected_at)
                self.assertLessEqual(ev.event_window_start, ev.event_window_end)
                self.assertLessEqual(ev.event_window_end, brief.collected_at)
        for b in brief.bundles:
            self.assertLessEqual(b.window_end, brief.collected_at)
            self.assertEqual(b.finding_generated_at, brief.collected_at)

    def test_06_gemma_speculative_root_cause_and_urgency_inflation_rejected(self) -> None:
        """Gemma utility rewrites proposing speculative causes or inflating urgency are rejected and fall back cleanly."""
        col = _base_wu_and_cbs_collection()
        brief = reduce_and_gate("run_gemma", col, OSDTConfig(), enable_mcp=False)
        wu_bundle = next(b for b in brief.bundles if "Windows Update" in b.title)

        speculative_payload = {
            "reporter_status": "OK",
            "executive_summary": "Windows Update errors were observed.",
            "bundle_rewrites": [
                {
                    "bundle_id": wu_bundle.bundle_id,
                    "rewrite": "Windows Update is failing. This could be due to network issues or proxy settings preventing the connection.",
                }
            ],
            "audit_flags": [],
            "escalate_recommended": True,
            "escalation_reason": "High severity incidents require immediate attention to maintain system functionality.",
            "selected_evidence_ids": [],
            "selected_question_ids": [],
            "normalizations": [],
            "privacy_flags": [],
        }
        validated, rejections = validate_utility_agent_response(speculative_payload, brief)
        self.assertGreaterEqual(len(rejections), 2)
        self.assertEqual(
            validated["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"],
            wu_bundle.plain_english_summary,
        )
        self.assertNotIn("immediate attention", validated["escalation_assistant"]["escalation_reason"].lower())
        self.assertEqual(validated["escalation_assistant"]["escalation_urgency"], "routine_review")

    def test_07_gemma_altered_count_or_invented_id_rejected(self) -> None:
        """Gemma utility rewrite altering a count or inventing an EVT-/error ID is rejected."""
        col = _base_wu_and_cbs_collection()
        brief = reduce_and_gate("run_num", col, OSDTConfig(), enable_mcp=False)
        wu_bundle = next(b for b in brief.bundles if "Windows Update" in b.title)

        bad_counts = {
            "reporter_status": "OK",
            "executive_summary": "Summary ok.",
            "bundle_rewrites": [
                {
                    "bundle_id": wu_bundle.bundle_id,
                    "rewrite": "Windows Update logged 99 errors citing EVT-deadbeef9999 and 0xdeadbeef.",
                }
            ],
            "audit_flags": [],
            "escalate_recommended": False,
            "escalation_reason": "",
            "selected_evidence_ids": ["EVT-deadbeef9999"],
            "selected_question_ids": [],
            "normalizations": [],
            "privacy_flags": [],
        }
        validated, rejections = validate_utility_agent_response(bad_counts, brief)
        self.assertGreaterEqual(len(rejections), 2)
        self.assertEqual(
            validated["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"],
            wu_bundle.plain_english_summary,
        )

    def test_08_seeded_sensitive_fixtures_scrubbed_across_every_zip_member_and_blocked_when_unredacted(self) -> None:
        """Seeded username, Windows/macOS paths, IP, email, SID, and API token MUST NOT survive in ANY ZIP member;
        disabling redaction MUST block external export and ZIP creation."""
        seeded_secrets = [
            "C:\\Users\\SeededAlice\\AppData\\Local\\secret.log",
            "/Users/SeededBob/Library/Logs/app.ips",
            "alice.seeded@example.org",
            "S-1-5-21-123456789-987654321-112233445-1001",
            "192.168.42.77",
            "sk-" + "seededSecretToken1234567890ABCDEF",
            "Bearer eyJSeededJwtTokenPayload1234567890",
        ]
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("wer", "SUCCESS_WITH_EVENTS", 1, required=True)],
            events=[
                IncidentEvent(
                    timestamp="2026-12-27T15:00:00Z",
                    source="wer_archive",
                    category="crash",
                    severity="error",
                    component="SeededApp",
                    message="Crash at " + " | ".join(seeded_secrets),
                    raw_excerpt="Trace: " + " ; ".join(seeded_secrets),
                )
            ],
        )

        # Case A: Redaction enabled -> zero seeded values survive in ANY member of escalation.zip
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            cfg_on = OSDTConfig()
            cfg_on.general.redact_pii = True
            brief = reduce_and_gate("run_priv_on", col, cfg_on, enable_mcp=False)
            triage = TriageResult(invoked=False, provider="none", model="none", status="watch", executive_summary="OK")
            exp = export_escalation_dossier(run_dir, brief, triage, create_zip=True)
            self.assertTrue(exp["export_eligible"])
            zip_path = Path(exp["zip_path"])
            self.assertTrue(zip_path.is_file())
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = zf.namelist()
                self.assertGreaterEqual(len(names), 8)
                for member in names:
                    content = zf.read(member).decode("utf-8", errors="replace")
                    for secret in seeded_secrets:
                        self.assertNotIn(secret, content, f"Leaked seeded secret '{secret}' in ZIP member {member}")
                    self.assertNotIn("SeededAlice", content)
                    self.assertNotIn("SeededBob", content)

        # Case B: Redaction disabled -> privacy gate MUST block export and NOT create ZIP!
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            cfg_off = OSDTConfig()
            cfg_off.general.redact_pii = False
            brief_raw = reduce_and_gate("run_priv_off", col, cfg_off, enable_mcp=False)
            triage = TriageResult(invoked=False, provider="none", model="none", status="watch", executive_summary="OK")
            exp_off = export_escalation_dossier(run_dir, brief_raw, triage, create_zip=True)
            self.assertFalse(exp_off["export_eligible"])
            self.assertEqual(exp_off["zip_path"], "")
            self.assertFalse((run_dir / "escalation.zip").exists())

    def test_09_representative_sampling_exact_math_and_explicit_labeling(self) -> None:
        """Large bundle (60 events) has exact selected_count + omitted_count == 60 and explicit sample metadata."""
        events = [
            IncidentEvent(
                timestamp=f"2026-12-20T00:{i:02d}:00Z",
                source="wer_archive",
                category="store_update",
                severity="error",
                component="Microsoft Store Agent",
                event_id="StoreAgentInstallFailure1",
                record_id=2000 + i,
                message="StoreAgentInstallFailure1: Host Process for Windows Services in module 10251",
            )
            for i in range(60)
        ]
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("wer", "SUCCESS_WITH_EVENTS", 60, required=True)],
            events=events,
        )
        brief = reduce_and_gate("run_sample", col, OSDTConfig(), enable_mcp=False)
        curated = optimize_escalation_evidence(brief)
        sel = curated["bundle_selections"][0]
        self.assertEqual(sel["total_canonical_records"], 60)
        self.assertEqual(sel["selected_count"] + sel["omitted_count"], 60)
        self.assertTrue(sel["is_representative_sample"])
        self.assertTrue(sel["complete_canonical_evidence_included_in_zip"])
        self.assertEqual(sel["complete_evidence_file"], "escalation/evidence.json")
        self.assertIn("deterministic_stratified", sel["selection_method"])

    def test_10_unrelated_evidence_relationship_rejected_and_cbs_properly_scoped(self) -> None:
        """CBS bundle never inherits WU network limiting observations; attaching unrelated EVT-* ID is rejected."""
        col = _base_wu_and_cbs_collection()
        brief = reduce_and_gate("run_scope", col, OSDTConfig(), enable_mcp=False)
        cbs_bundle = next(b for b in brief.bundles if "CBS" in b.title)
        wu_bundle = next(b for b in brief.bundles if "Windows Update" in b.title)

        # CBS must NOT contain Windows Update networking limiting observations
        cbs_obs_joined = " ".join(cbs_bundle.limiting_observations).lower()
        self.assertNotIn("router/firewall", cbs_obs_joined)
        self.assertNotIn("defender intelligence updates", cbs_obs_joined)
        self.assertTrue(any(d["rule"] == "cbs_unverified_excerpt_gate" for d in cbs_bundle.limiting_observation_details))

        # Attempting to attach a Windows Update evidence ID onto the CBS bundle MUST be rejected
        wu_eid = wu_bundle.evidence_ids[0]
        ok = attach_scoped_limiting_observation(
            cbs_bundle,
            "Unrelated WU observation",
            rule="bad_cross_attachment",
            linked_evidence_ids=[wu_eid],
        )
        self.assertFalse(ok)
        self.assertNotIn("Unrelated WU observation", cbs_bundle.limiting_observations)

    def test_11_missing_required_collector_prevents_healthy_verdict(self) -> None:
        """Removing/failing a required collector produces `incomplete` quality gate warning, never `healthy`."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[
                SourceStatus("wer", "SUCCESS_NO_EVENTS", 0, required=True),
                SourceStatus("defender", "ACCESS_DENIED", 0, detail="Access denied", required=True),
            ],
            events=[],
        )
        brief = reduce_and_gate("run_gap", col, OSDTConfig(), enable_mcp=False)
        self.assertFalse(brief.collection_quality["passed"])
        self.assertEqual(brief.gatekeeper.overall_status, "incomplete")
        self.assertNotEqual(brief.gatekeeper.overall_status, "healthy")

    def test_12_recovered_package_not_active_and_accurate_asus_wording(self) -> None:
        """Recovered package is labeled RECOVERED (not ACTIVE_FAILURE), and ASUS summary never says 'unresolved/active' when active=0."""
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("wer", "SUCCESS_WITH_EVENTS", 2, required=True)],
            events=[
                IncidentEvent(
                    timestamp="2026-12-24T17:03:51Z",
                    source="wer_archive",
                    category="crash",
                    severity="error",
                    component="ASUS Smart Display Control",
                    fault_module="ucrtbase.dll",
                    error_code="0xc0000409",
                    message="Stopped working: ASUS Smart Display Control in module ucrtbase.dll",
                ),
            ],
            changes=[
                # Recovered package
                ChangeEvent("2026-12-24T10:00:00Z", "os_update", "9PM9DFQRDH3F-B9ECED6F.ArmouryCrate", outcome="failed"),
                ChangeEvent("2026-12-25T02:17:14Z", "os_update", "9PM9DFQRDH3F-B9ECED6F.ArmouryCrate", outcome="succeeded"),
                # Single older unresolved failure (NOT active)
                ChangeEvent("2026-12-24T10:00:00Z", "os_update", "ASUS Framework Service", outcome="failed"),
            ],
        )
        brief = reduce_and_gate("run_asus", col, OSDTConfig(), enable_mcp=False)
        rec = next(c for c in brief.change_summaries if "ArmouryCrate" in c.name)
        self.assertEqual(rec.final_outcome, "RECOVERED")
        self.assertEqual(brief.verified_stats["packages_active_failure"], 0)
        asus_bundle = next(b for b in brief.bundles if "ASUS" in b.title)
        self.assertNotIn("unresolved/active", asus_bundle.plain_english_summary)
        self.assertIn("unresolved package installation failure", asus_bundle.plain_english_summary)

    def test_13_unverified_cbs_not_confirmed_failure(self) -> None:
        """Unverified CBS excerpt without `, Error` is marked unverified, excluded from confirmed error_signatures, and separated clearly."""
        col = _base_wu_and_cbs_collection()
        brief = reduce_and_gate("run_cbs_unver", col, OSDTConfig(), enable_mcp=False)
        cbs_bundle = next(b for b in brief.bundles if "CBS" in b.title)
        self.assertEqual(cbs_bundle.verification_status, "unverified")
        self.assertEqual(cbs_bundle.urgency, "monitor")
        self.assertEqual(cbs_bundle.evidence_strength, "Weak")
        self.assertEqual(cbs_bundle.root_cause_status, "Unknown")
        self.assertEqual(brief.verified_stats["unverified_findings_count"], 1)
        # Compression ratios are explicitly distinguished
        self.assertIn("all_records", brief.verified_stats["compression_ratio_definition"])
        self.assertIn("raw_only", brief.verified_stats["compression_ratio_definition"])


if __name__ == "__main__":
    unittest.main()
