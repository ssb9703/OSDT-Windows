"""Acceptance tests for the constrained 4-role Gemma 4 E4B Utility Agent.

Verifies:
  - Mandatory ABSTAIN behavior across all roles
  - Approved category vocabulary enforcement for semantic normalization
  - Approved diagnostic-question catalog enforcement (zero invented commands)
  - Escalation evidence optimizer preserving first, latest, distinct variants, and recovery
  - Evidence quality auditor & secondary privacy review validation
  - Rejection of unsupported causal claims and hallucinated IDs without mutating canonical evidence
"""

from __future__ import annotations

import unittest

from osdt.collectors.synthetic import build_synthetic_collection
from osdt.config import OSDTConfig
from osdt.llm.utility_agent import (
    APPROVED_CATEGORY_VOCABULARY,
    APPROVED_DIAGNOSTIC_QUESTIONS,
    build_utility_system_prompt,
    optimize_escalation_evidence,
    validate_utility_agent_response,
)
from osdt.models import ChangeEvent, CollectionResult, IncidentEvent, SourceStatus
from osdt.preprocess.command_guard import classify_command
from osdt.preprocess.reducer import reduce_and_gate


class TestGemmaUtilityAgent(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = OSDTConfig()
        self.col = build_synthetic_collection("windows", "incident")
        self.brief = reduce_and_gate("util_test", self.col, self.cfg, enable_mcp=False)

    def test_all_approved_catalog_questions_pass_strict_read_only_guard(self) -> None:
        for qid, q in APPROVED_DIAGNOSTIC_QUESTIONS.items():
            cls = classify_command(q.read_only_command)
            self.assertEqual(
                cls.classification,
                "READ_ONLY",
                f"Approved question {qid} failed READ_ONLY guard: {q.read_only_command}",
            )

    def test_mandatory_abstain_works_cleanly_on_all_roles(self) -> None:
        abstain_payload = {
            "reporter": {"status": "ABSTAIN", "reason": "Insufficient evidence", "executive_summary": "", "bundle_rewrites": []},
            "auditor": {"status": "ABSTAIN", "audit_status": "CLEAN", "flags": []},
            "escalation_assistant": {
                "status": "ABSTAIN",
                "escalate_recommended": False,
                "escalation_reason": "",
                "selected_evidence_ids": [],
                "selected_question_ids": [],
            },
            "normalizer": {"status": "ABSTAIN", "candidates": []},
            "secondary_privacy_review": {"status": "ABSTAIN", "potential_sensitive_items": []},
        }
        res, rejections = validate_utility_agent_response(abstain_payload, self.brief)
        self.assertEqual(rejections, [])
        self.assertEqual(res["reporter"]["status"], "ABSTAIN")
        self.assertEqual(res["auditor"]["audit_status"], "CLEAN")
        # Even when Gemma abstains, deterministic escalation evidence curation still runs!
        self.assertGreater(len(res["escalation_assistant"]["curated_evidence"]["bundle_selections"]), 0)

    def test_escalation_optimizer_preserves_first_latest_variants_and_recovery_from_49_events(self) -> None:
        col = CollectionResult(
            os_family="windows",
            os_version="Windows-11",
            collected_at="2026-12-28T20:00:00Z",
            lookback_days=14,
            elevated=True,
            sources=[SourceStatus("wer", "SUCCESS_WITH_EVENTS", 49)],
            events=[
                IncidentEvent(
                    timestamp=f"2026-12-{15 + (i // 4):02d}T{10 + (i % 4):02d}:00:00Z",
                    source="wer_archive",
                    category="store_update",
                    severity="error",
                    component="Microsoft Store Agent",
                    message=f"StoreAgentInstallFailure1 retry {i}",
                    event_id="StoreAgentInstallFailure1",
                    error_code="0x80240438" if i % 10 == 0 else "0x800705b4",
                    bucket_id=f"store-bkt-{i}",
                )
                for i in range(49)
            ],
            changes=[
                ChangeEvent("2026-12-27T10:00:00Z", "os_update", "Microsoft.WindowsNotepad", outcome="failed"),
                ChangeEvent("2026-12-28T10:00:00Z", "os_update", "Microsoft.WindowsNotepad", outcome="succeeded"),
            ],
        )
        brief = reduce_and_gate("store49", col, self.cfg, enable_mcp=False)
        curated = optimize_escalation_evidence(brief, gemma_selected_ids=["EVT-FAKE-999999"], max_per_bundle=6)
        self.assertEqual(curated["utility_agent_rejected_ids"], ["EVT-FAKE-999999"])
        sel = curated["bundle_selections"][0]
        self.assertEqual(sel["total_discrete_events"], 49)
        self.assertLessEqual(sel["selected_count"], 6)
        # Must preserve both distinct error codes AND the Notepad recovery record!
        selected_codes = {item["error_code"] for item in sel["selected_evidence"]}
        self.assertIn("0x80240438", selected_codes)
        self.assertIn("0x800705b4", selected_codes)
        self.assertEqual(len(sel["preserved_recovery_evidence"]), 1)
        self.assertEqual(sel["preserved_recovery_evidence"][0]["package"], "Microsoft.WindowsNotepad")

    def test_validator_enforces_vocabulary_question_catalog_and_rejects_hallucinations(self) -> None:
        real_ev_id = self.brief.canonical_events[0].evidence_id
        real_bid = self.brief.bundles[0].bundle_id

        mixed_payload = {
            "reporter": {
                "status": "OK",
                "reason": "",
                "executive_summary": "GPU timeouts and an update failure were logged over the 14-day window.",
                "bundle_rewrites": [
                    {"bundle_id": real_bid, "plain_english_rewrite": "Proves hardware failure immediately—reinstall Windows."},
                    {"bundle_id": "B99", "plain_english_rewrite": "Invented bundle."},
                ],
            },
            "auditor": {
                "status": "OK",
                "audit_status": "POTENTIAL_INCONSISTENCY",
                "flags": [
                    {"bundle_id": real_bid, "issue": "Check driver timing correlation", "suggestion": "Clarify correlation vs cause"},
                    {"bundle_id": "B88", "issue": "Unknown bundle", "suggestion": "Drop me"},
                ],
            },
            "escalation_assistant": {
                "status": "OK",
                "escalate_recommended": True,
                "escalation_reason": "Multiple correlated bundles",
                "selected_evidence_ids": [real_ev_id, "EVT-HALLUCINATED"],
                "selected_question_ids": ["Q_WU_PROXY", "Q_MAC_DISK", "Q_INVENTED_RM_RF"],
            },
            "normalizer": {
                "status": "OK",
                "candidates": [
                    {"evidence_id": real_ev_id, "suggested_category": "KERNEL_LIVE_DUMP", "normalized_description": "GPU live kernel timeout"},
                    {"evidence_id": real_ev_id, "suggested_category": "MALWARE_CONFIRMED_BAD", "normalized_description": "Invalid enum"},
                ],
            },
            "secondary_privacy_review": {
                "status": "OK",
                "potential_sensitive_items": [
                    {"evidence_id": real_ev_id, "candidate_type": "LOCAL_USERNAME", "note": "Check custom app folder name"},
                ],
            },
        }
        res, rejections = validate_utility_agent_response(mixed_payload, self.brief)

        # Unsupported causal claim reverted to canonical summary
        self.assertEqual(res["reporter"]["bundle_rewrites"][0]["plain_english_rewrite"], self.brief.bundles[0].plain_english_summary)
        # Unknown bundle_id dropped from both reporter & auditor
        self.assertEqual(len(res["reporter"]["bundle_rewrites"]), 1)
        self.assertEqual(len(res["auditor"]["flags"]), 1)
        # Only valid Windows approved question kept; macOS & invented questions rejected
        self.assertEqual([q["question_id"] for q in res["escalation_assistant"]["selected_questions"]], ["Q_WU_PROXY"])
        # Only approved vocabulary category accepted
        self.assertEqual(len(res["normalizer"]["candidates"]), 1)
        self.assertIn(res["normalizer"]["candidates"][0]["suggested_category"], APPROVED_CATEGORY_VOCABULARY)
        # Secondary privacy warning preserved
        self.assertEqual(len(res["secondary_privacy_review"]["potential_sensitive_items"]), 1)
        self.assertGreaterEqual(len(rejections), 5)

    def test_wording_modes_generate_distinct_prompts(self) -> None:
        p_beg = build_utility_system_prompt("beginner", "windows")
        p_tech = build_utility_system_prompt("technical", "windows")
        p_esc = build_utility_system_prompt("escalation", "macos")
        self.assertIn("BEGINNER", p_beg)
        self.assertIn("TECHNICAL", p_tech)
        self.assertIn("Q_MAC_DISK", p_esc)
        self.assertNotIn("Q_WU_PROXY", p_esc)


if __name__ == "__main__":
    unittest.main()
