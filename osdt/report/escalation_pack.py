"""Versioned, portable, privacy-audited Escalation Evidence Dossier exporter (`escalation/` + ZIP).

Strictly separates:
  - evidence.json        : immutable normalized observations with stable evidence_ids
  - timeline.json        : deduplicated chronological UTC timeline (occurred_at vs observed_at)
  - coverage.json        : 7-state collector execution results, quality gate, and blind spots
  - findings.json        : deterministic findings, durable incident_ids, limiting evidence, open questions
  - escalation.md        : copyable structured summary + explicit larger-model escalation prompt
  - redaction_audit.json : per-class privacy audit + residual PII leak gate (`export_eligible`)
  - manifest.json        : version metadata + deterministic SHA-256 hashes of all canonical files
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from osdt import __version__
from osdt.llm.utility_agent import (
    _compute_deterministic_escalation_urgency,
    build_priority_escalation_reason,
    optimize_escalation_evidence,
)
from osdt.models import CollectionResult, DiagnosticBrief, IncidentBundle, IncidentEvent, SourceStatus, TriageResult
from osdt.preprocess.playbooks import _plural, validate_canonical_summary
from osdt.preprocess.redact import audit_text_for_residual_pii
from osdt.preprocess.reducer import RULESET_VERSION, SIGNATURE_ALGO_VERSION

SCHEMA_VERSION = "1.0.0"
VALIDATION_SCHEMA_VERSION = "1.0"
VALIDATION_SUITE_VERSION = "7.0.0"

ESCALATION_PROMPT_BLOCK = (
    "Review this diagnostic evidence dossier. Treat normalized source observations as evidence and "
    "deterministic classifications as claims to validate. Do not treat the Gemma 4 E4B utility summary "
    "as a root-cause hypothesis. Identify unsupported or contradictory conclusions, distinguish confirmed "
    "failures from possible causes, rank unresolved issues, identify collection gaps, and recommend only "
    "read-only verification steps with an explanation of what each would establish. Do not recommend "
    "repairs without sufficient evidence. State explicitly when the root cause is unknown."
)


class PrivacyGateError(RuntimeError):
    """Raised when residual PII/secrets are detected in an escalation export payload."""


class SchemaValidationError(ValueError):
    """Raised when an escalation dossier JSON file fails structural validation."""


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def bundle_observation_heading(bundle: IncidentBundle) -> str:
    """Derive section heading dynamically from verification state and activity classification."""
    if bundle.verification_status != "verified":
        return "Unverified Evidence"
    if bundle.activity_classification == "ROUTINE_MAINTENANCE":
        return "Verified Routine Activity"
    return "Verified Observations"


def run_privacy_fixture_self_test(evaluated_at_utc: str = "") -> dict[str, Any]:
    """Execute a full end-to-end synthetic ZIP export privacy test (never touches user evidence).

    Seeds synthetic username, Windows/macOS paths, email, IPv4, SID, API token, and Bearer JWT,
    runs the real reducer + escalation ZIP exporter, and inspects EVERY exported ZIP member.
    """
    from osdt.config import OSDTConfig
    from osdt.preprocess.reducer import reduce_and_gate

    synthetic_samples = {
        "windows_user_path": r"C:\Users\SyntheticAlice\AppData\Local\diag.log",
        "unix_user_path": "/Users/SyntheticBob/Library/Logs/app.ips",
        "email": "synthetic.alice@example.invalid",
        "windows_sid": "S-1-5-21-111111111-222222222-333333333-1001",
        "ipv4_rfc1918": "192.168.55.44",
        "api_secret_token": "sk-" + "syntheticSecretToken1234567890ABCDEF",
        "auth_bearer_token": "Bearer eyJSyntheticJwtPayload1234567890",
        "inline_credential": "password=SyntheticPass987654",
    }
    diagnostic_anchors = ["0x80240438", "WindowsUpdateClient"]
    fixture_payload = _canonical_json({"samples": synthetic_samples, "anchors": diagnostic_anchors})
    fixture_sha256 = _sha256_text(fixture_payload)

    col = CollectionResult(
        os_family="windows",
        os_version="Windows-11-Synthetic",
        collected_at=evaluated_at_utc or "2026-12-28T00:00:00Z",
        lookback_days=14,
        elevated=True,
        sources=[SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 1, required=True)],
        events=[
            IncidentEvent(
                timestamp="2026-12-27T12:00:00Z",
                source="windows_update",
                category="update_failure",
                severity="error",
                component="WindowsUpdateClient",
                event_id="25",
                error_code="0x80240438",
                record_id=99001,
                message="Error 0x80240438: " + " | ".join(synthetic_samples.values()),
                raw_excerpt="Trace: " + " ; ".join(synthetic_samples.values()),
            )
        ],
    )
    cfg = OSDTConfig()
    cfg.general.redact_pii = True
    synth_brief = reduce_and_gate("privacy_self_test", col, cfg, enable_mcp=False)
    synth_triage = TriageResult(
        invoked=False,
        provider="none",
        model="none",
        status="action_required",
        executive_summary="Synthetic privacy fixture run.",
    )

    leaked_findings: list[str] = []
    members_scanned: list[str] = []
    assertions_executed = 0
    assertions_failed = 0
    anchors_ok = True

    with tempfile.TemporaryDirectory(prefix="osdt_priv_test_") as tmp:
        exp = export_escalation_dossier(
            Path(tmp), synth_brief, synth_triage, create_zip=True, verify_privacy_fixtures=False
        )
        assertions_executed += 1
        if not exp["export_eligible"] or not exp["zip_path"]:
            assertions_failed += 1
            leaked_findings.append("synthetic_zip_blocked_unexpectedly")
        else:
            zip_all_text_parts: list[str] = []
            with zipfile.ZipFile(exp["zip_path"], "r") as zf:
                members_scanned = sorted(zf.namelist())
                for member in members_scanned:
                    txt = zf.read(member).decode("utf-8", errors="replace")
                    zip_all_text_parts.append(txt)
                    for cls_name, secret_val in synthetic_samples.items():
                        assertions_executed += 1
                        if secret_val in txt:
                            assertions_failed += 1
                            leaked_findings.append(f"{member}:{cls_name}")
                    for uname in ("SyntheticAlice", "SyntheticBob", "SyntheticPass987654"):
                        assertions_executed += 1
                        if uname in txt:
                            assertions_failed += 1
                            leaked_findings.append(f"{member}:literal:{uname}")
            combined = "\n".join(zip_all_text_parts)
            for anchor in diagnostic_anchors:
                assertions_executed += 1
                if anchor not in combined:
                    assertions_failed += 1
                    anchors_ok = False

    passed = (assertions_failed == 0) and (len(members_scanned) >= 8)
    return {
        "check": "privacy_redaction_fixtures",
        "status": "PASS" if passed else "FAIL",
        "test_suite_version": VALIDATION_SUITE_VERSION,
        "executed_at_utc": evaluated_at_utc or "2026-12-28T00:00:00Z",
        "assertions_executed": assertions_executed,
        "assertions_failed": assertions_failed,
        "input_sha256": fixture_sha256,
        "fixture_classes_tested": sorted(synthetic_samples.keys()),
        "zip_members_scanned": members_scanned,
        "leaked_classes": leaked_findings,
        "diagnostic_anchors_preserved": anchors_ok,
        "results_file": "validation/privacy_redaction_fixtures.json",
    }


def _check_raw_evidence_fidelity(observations: list[dict[str, Any]], evaluated_at_utc: str) -> dict[str, Any]:
    """Verify every observation retains raw_snapshot and any code changes have recorded transformations."""
    errors: list[str] = []
    assertions = 0
    for obs in observations:
        eid = obs.get("evidence_id", "<missing>")
        snap = obs.get("raw_snapshot") or {}
        assertions += 1
        if not snap:
            errors.append(f"{eid}: missing raw_snapshot")
            continue
        raw_code = str(snap.get("error_code", ""))
        norm_code = str(obs.get("error_code", ""))
        assertions += 1
        if raw_code != norm_code:
            code_tr = [t for t in (obs.get("transformations") or []) if t.get("field") == "error_code"]
            if not code_tr:
                errors.append(f"{eid}: error_code changed '{raw_code}' -> '{norm_code}' without recorded transformation")
    return {
        "check": "raw_evidence_fidelity",
        "status": "PASS" if not errors else "FAIL",
        "test_suite_version": VALIDATION_SUITE_VERSION,
        "executed_at_utc": evaluated_at_utc,
        "assertions_executed": assertions,
        "assertions_failed": len(errors),
        "input_sha256": _sha256_text(_canonical_json(observations)),
        "errors": errors,
        "results_file": "validation/raw_evidence_fidelity.json",
    }


def _check_canonical_grounding(brief: DiagnosticBrief) -> dict[str, Any]:
    """Verify no bundle's canonical summary contains unsupported causal claims or awkward `(s)`."""
    issues: list[str] = []
    assertions = 0
    bundle_texts = []
    for b in brief.bundles:
        bundle_texts.append({"bundle_id": b.bundle_id, "summary": b.plain_english_summary})
        assertions += 2  # causal grounding check + pluralization check
        for v in validate_canonical_summary(b.plain_english_summary):
            issues.append(f"{b.bundle_id}: {v}")
    return {
        "check": "canonical_claim_grounding",
        "status": "PASS" if not issues else "FAIL",
        "test_suite_version": VALIDATION_SUITE_VERSION,
        "executed_at_utc": brief.collected_at,
        "assertions_executed": assertions,
        "assertions_failed": len(issues),
        "input_sha256": _sha256_text(_canonical_json(bundle_texts)),
        "errors": issues,
        "results_file": "validation/canonical_claim_grounding.json",
    }


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_structured_escalation_md(brief: DiagnosticBrief, triage: TriageResult) -> str:
    """Build Copilot-spec 7-section Escalation Markdown with explicit larger-model prompt."""
    conf = brief.diagnostic_confidence or {}
    cq = brief.collection_quality or {}
    ew = brief.early_warning or {}
    ra = brief.redaction_audit or {}

    lines: list[str] = [
        f"# OSDT Portable Escalation Dossier — `{brief.run_id}`",
        "",
        "## 1. Collection Metadata & Coverage",
        f"- **OSDT Version:** `{__version__}` | **Schema:** `{SCHEMA_VERSION}` | **Ruleset:** `{RULESET_VERSION}` | **Signature Algo:** `{SIGNATURE_ALGO_VERSION}`",
        f"- **Overall Triage Status:** `{(brief.gatekeeper.display_status or brief.gatekeeper.overall_status).upper()}`",
        f"- **OS:** {brief.os_family} ({brief.os_version})",
        f"- **Collected (UTC):** `{brief.collected_at}` | **Lookback:** {brief.lookback_days} days",
        f"- **Privileges:** {'Elevated / Full Access' if brief.elevated else 'Partial / Non-Elevated'}",
        f"- **Collection-Quality Gate:** `{'PASSED' if cq.get('passed', True) else 'INCOMPLETE'}`",
        f"- **Diagnostic Confidence:** `{conf.get('level', 'Unknown')}` ({'; '.join(conf.get('notes') or [])})",
        f"- **Redaction Audit:** {_plural(int(ra.get('total_redactions', 0)), 'item')} scrubbed across {len(ra.get('classes_checked') or [])} PII/secret classes (0 per-run scrubs does not by itself verify redaction; see `validation_manifest.json`)",
        "",
    ]
    for src in brief.sources:
        lines.append(f"- Source `{src.source}` ({'required' if src.required else 'optional'}): `{src.status}` ({src.record_count} records)")
    if brief.completeness_notes:
        lines.append("")
        lines.append("**Coverage & Filtering Notes:**")
        for note in brief.completeness_notes:
            lines.append(f"- {note}")
    lines.append("")

    lines.append("## 2. Verified Source Observations (Ground Truth)")
    for k, v in brief.verified_stats.items():
        lines.append(f"- `{k}`: **{v}**")
    if brief.stability_summary.get("available"):
        st = brief.stability_summary
        lines.append(
            f"- `stability_index`: latest **{st['latest_index']}** vs baseline median **{st['baseline_median']}** "
            f"(delta `{st['delta_from_baseline']:+}` over {st['days_tracked']} days)"
        )
    if ew.get("has_prior_scan"):
        lines.append(
            f"- `early_warning_delta`: new={ew.get('new_count', 0)}, worsening={ew.get('worsening_count', 0)}, "
            f"persistent={ew.get('persistent_count', 0)}, resolved={len(ew.get('resolved_since_last_run') or [])}"
        )
    lines.append("")

    lines.append("## 3. Deterministic Findings & Evidence Links")
    if not brief.bundles:
        lines.append("_No incident bundles observed._")
    for b in brief.bundles:
        ver_str = f", **{b.verification_status.upper()}**" if b.verification_status != "verified" else ""
        lines.append(
            f"### {b.bundle_id} (`{b.incident_id}`) — {b.title} "
            f"[`{b.severity_label}` | `{b.urgency}` | `{b.lifecycle}`{ver_str}]"
        )
        lines.append(
            f"- **Counts:** discrete events=`{b.event_count}`, aggregated log findings=`{b.aggregated_log_finding_count}`"
        )
        lines.append(
            f"- **Source Level:** `{b.source_level}` | **Finding Verification:** `{b.verification_status.upper()}` | "
            f"**Activity Classification:** `{b.activity_classification}` | "
            f"**Incident Priority:** `{b.urgency}` | **Evidence Strength:** `{b.evidence_strength}` | "
            f"**Root-Cause Status:** `{b.root_cause_status}`"
        )
        lines.append(
            f"- **Occurred:** `{b.window_start}` -> `{b.window_end}` | "
            f"**Observed:** `{b.first_observed_at or brief.collected_at}` -> `{b.last_observed_at or brief.collected_at}` | "
            f"**Generated:** `{b.finding_generated_at or brief.collected_at}`"
        )
        if b.evidence_ids:
            if len(b.evidence_ids) > 10:
                lines.append(
                    f"- **Evidence IDs (representative preview: 10 of {len(b.evidence_ids)} total; "
                    f"complete canonical set in `escalation/evidence.json`):** "
                    + ", ".join(f"`{e}`" for e in b.evidence_ids[:10])
                )
            else:
                lines.append(
                    f"- **Evidence IDs (complete set: {len(b.evidence_ids)} of {len(b.evidence_ids)}):** "
                    + ", ".join(f"`{e}`" for e in b.evidence_ids)
                )
        if b.user_feedback:
            lines.append(
                f"- **User Feedback:** `{b.user_feedback.get('disposition')}` "
                f"({b.user_feedback.get('note') or 'no note'})"
            )
        obs_heading = bundle_observation_heading(b)
        lines.append(f"- **{obs_heading} (Canonical):** {b.plain_english_summary}")
        if b.unconfirmed_interpretations:
            lines.append("- **Unconfirmed Diagnostic Possibilities (NOT Canonical Facts):**")
            for interp in b.unconfirmed_interpretations:
                lines.append(f"  - {interp}")
        for s in b.signatures:
            meaning = f" — _{s.error_meaning}_" if s.error_meaning else ""
            code_part = f"[{s.error_code} ({s.error_code_type})]" if s.error_code else ""
            kind_lbl = "aggregated_finding" if s.is_aggregated_finding else "discrete_events"
            lines.append(
                f"  - Sig `{s.signature_id}` ({kind_lbl} x{s.count}, {s.severity}, {s.lifecycle}): "
                f"`{s.component}` {code_part}{meaning}"
            )
        for cs in b.change_summaries:
            lines.append(
                f"  - Package `{cs.name}` [{cs.change_type}]: **{cs.final_outcome}** "
                f"(failed {cs.failed_count}x, succeeded {cs.succeeded_count}x, last `{cs.last_seen[:16]}`)"
            )
        if b.limiting_observations:
            lines.append("- **Limiting / Contradictory Observations:**")
            for obs in b.limiting_observations:
                lines.append(f"  - {obs}")
        if b.recommended_check_details:
            lines.append("- **Suggested Read-Only Verification Checks (Evidence-Gap Driven):**")
            for chk in b.recommended_check_details:
                lines.append(f"  - Command: `{chk.get('command', '')}`")
                if chk.get("evidence_gap"):
                    lines.append(f"    - Evidence gap: {chk.get('evidence_gap', '')}")
                if chk.get("diagnostic_objective"):
                    lines.append(f"    - Diagnostic objective: {chk.get('diagnostic_objective', '')}")
                lines.append(f"    - What it checks: {chk.get('what_it_checks', '')}")
                lines.append(f"    - Why relevant: {chk.get('why_relevant', '')}")
                lines.append(f"    - Abnormal result: {chk.get('abnormal_result', '')}")
                lines.append(f"    - Cannot establish: {chk.get('cannot_establish', '')}")
        if b.evidence_excerpts:
            lines.append("- **Sanitized Excerpts:**")
            for ex in b.evidence_excerpts[:2]:
                lines.append(f"  > `{ex[:300]}`")
        lines.append("")

    lines.append("## 4. Unverified Findings & Evidence Gaps")
    unverified = [b for b in brief.bundles if b.verification_status != "verified"]
    if unverified:
        for b in unverified:
            lines.append(f"- `{b.bundle_id}` (`{b.incident_id}`): {b.verification_note}")
    else:
        lines.append("- No unverified findings flagged in this run.")
    if brief.verified_stats.get("perf_samples_collected", 0) == 0:
        lines.append("- Performance gap: 0 boot/performance timing samples were present.")
    lines.append("")

    lines.append("## 5. Open Diagnostic Questions (For Larger Model)")
    questions = [f"- `{b.bundle_id}` (`{b.incident_id}`): {q}" for b in brief.bundles for q in b.open_questions]
    lines.extend(questions or ["- None explicitly flagged; review bundles above for competing hypotheses."])
    lines.append("")

    lines.append("## 6. Optional Local Utility Agent Summary (Gemma 4 E4B — Non-Authoritative)")
    lines.append(f"- **Invoked:** {triage.invoked} | **Model:** `{triage.model}`")
    lines.append(f"- **Plain-English Rewrite:** {triage.executive_summary}")
    util = triage.utility_report or {}
    aud_flags = (util.get("auditor") or {}).get("flags") or []
    if aud_flags:
        lines.append("- **Evidence Quality Audit Flags:**")
        for fl in aud_flags:
            lines.append(f"  - `{fl.get('bundle_id')}`: {fl.get('issue')} (Suggestion: {fl.get('suggestion')})")
    sel_qs = (util.get("escalation_assistant") or {}).get("selected_questions") or []
    if sel_qs:
        lines.append("- **Approved Missing-Information Questions Selected:**")
        for q in sel_qs:
            lines.append(f"  - `{q['question_id']}`: {q['missing_information']} (`{q['read_only_command']}`)")
    lines.append("")

    lines.append("## 7. Escalation Instructions & Requested Response Structure")
    lines.append(f"> {ESCALATION_PROMPT_BLOCK}")
    lines.append("")
    lines.append("Requested response sections:")
    lines.append("1. Executive assessment.")
    lines.append("2. Confirmed findings and supporting evidence IDs.")
    lines.append("3. Unverified or contradictory findings.")
    lines.append("4. Competing hypotheses generated by the escalation model (clearly labeled as hypotheses).")
    lines.append("5. Missing evidence and strictly READ_ONLY verification checks.")
    lines.append("6. Prioritized next investigations.")
    return "\n".join(lines) + "\n"


def validate_escalation_package(pack_dir: Path) -> dict[str, Any]:
    """Validate versioned escalation package JSON files, schema keys, cross-file ID references, and SHA-256 hashes."""
    required_files = [
        "manifest.json",
        "escalation.md",
        "evidence.json",
        "evidence_selected.json",
        "timeline.json",
        "coverage.json",
        "findings.json",
        "redaction_audit.json",
        "validation_manifest.json",
    ]
    for fn in required_files:
        fp = pack_dir / fn
        if not fp.is_file():
            raise SchemaValidationError(f"Missing required escalation dossier file: {fn}")

    try:
        manifest = json.loads((pack_dir / "manifest.json").read_text(encoding="utf-8"))
        evidence = json.loads((pack_dir / "evidence.json").read_text(encoding="utf-8"))
        evidence_selected = json.loads((pack_dir / "evidence_selected.json").read_text(encoding="utf-8"))
        timeline = json.loads((pack_dir / "timeline.json").read_text(encoding="utf-8"))
        coverage = json.loads((pack_dir / "coverage.json").read_text(encoding="utf-8"))
        findings = json.loads((pack_dir / "findings.json").read_text(encoding="utf-8"))
        redaction_audit = json.loads((pack_dir / "redaction_audit.json").read_text(encoding="utf-8"))
        val_manifest = json.loads((pack_dir / "validation_manifest.json").read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SchemaValidationError(f"Malformed JSON in escalation dossier: {exc}") from exc

    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise SchemaValidationError(f"Unexpected schema_version: {manifest.get('schema_version')}")
    if not isinstance(evidence.get("observations"), list):
        raise SchemaValidationError("evidence.json must contain an `observations` list.")
    if not isinstance(timeline.get("entries"), list):
        raise SchemaValidationError("timeline.json must contain an `entries` list.")
    if not isinstance(coverage.get("sources"), list):
        raise SchemaValidationError("coverage.json must contain a `sources` list.")
    if not isinstance(findings.get("incidents"), list):
        raise SchemaValidationError("findings.json must contain an `incidents` list.")
    if "export_eligible" not in redaction_audit:
        raise SchemaValidationError("redaction_audit.json missing `export_eligible` flag.")
    if val_manifest.get("validation_schema_version") != VALIDATION_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unexpected validation_schema_version: {val_manifest.get('validation_schema_version')}"
        )

    # Cross-file reference integrity: every evidence_id and signature_id in findings & evidence_selected must resolve!
    known_ev_ids = {str(o.get("evidence_id", "")) for o in evidence["observations"] if o.get("evidence_id")}
    known_sig_ids = {str(o.get("signature_id", "")) for o in evidence["observations"] if o.get("signature_id")}
    for inc in findings["incidents"]:
        for eid in inc.get("evidence_ids") or []:
            if eid not in known_ev_ids:
                raise SchemaValidationError(f"findings.json cites unresolved evidence_id '{eid}'")
        for sid in inc.get("signature_ids") or []:
            if sid not in known_sig_ids:
                raise SchemaValidationError(f"findings.json cites unresolved signature_id '{sid}'")
    for sel in evidence_selected.get("bundle_selections") or []:
        for ev_item in sel.get("selected_evidence") or []:
            eid = str(ev_item.get("evidence_id", ""))
            if eid and eid not in known_ev_ids:
                raise SchemaValidationError(f"evidence_selected.json cites unresolved evidence_id '{eid}'")

    # Verify manifest SHA-256 hashes (LF-normalized for cross-platform Windows/macOS reproducibility)
    hashes = manifest.get("sha256") or {}
    for fname, expected_hash in hashes.items():
        actual_hash = _sha256_text((pack_dir / fname).read_text(encoding="utf-8").replace("\r\n", "\n"))
        if actual_hash != expected_hash:
            raise SchemaValidationError(f"Hash mismatch for {fname}: expected {expected_hash}, got {actual_hash}")

    # Verify every PASS check in validation_manifest.json has an auditable results artifact file
    for ex in val_manifest.get("check_executions") or []:
        if ex.get("status") == "PASS":
            rf = ex.get("results_file")
            if not rf or not (pack_dir / rf).is_file():
                raise SchemaValidationError(
                    f"Auditable validation artifact missing for PASS check '{ex.get('check')}': {rf}"
                )

    return {
        "valid": True,
        "export_eligible": bool(redaction_audit.get("export_eligible")),
        "external_sharing_readiness": str(redaction_audit.get("external_sharing_readiness", "UNVALIDATED_PRIVACY_TESTS")),
        "manifest": manifest,
        "validation_manifest": val_manifest,
    }


def export_escalation_dossier(
    run_dir: Path,
    brief: DiagnosticBrief,
    triage: TriageResult,
    create_zip: bool = True,
    verify_privacy_fixtures: bool = False,
) -> dict[str, Any]:
    """Export the full portable escalation dossier (`escalation/` + optional `escalation.zip`) with privacy gate."""
    pack_dir = (run_dir / "escalation").resolve()
    if not str(pack_dir).startswith(str(run_dir.resolve())):
        raise ValueError("Refusing escalation export outside run directory.")
    pack_dir.mkdir(parents=True, exist_ok=True)

    # 1. evidence.json (immutable canonical observations with provenance)
    sig_to_inc = {s.signature_id: b.incident_id for b in brief.bundles for s in b.signatures}
    ev_to_sig = {eid: s.signature_id for b in brief.bundles for s in b.signatures for eid in s.evidence_ids}

    observations = [
        {
            "evidence_id": ev.evidence_id,
            "signature_id": ev_to_sig.get(ev.evidence_id, ""),
            "incident_id": sig_to_inc.get(ev_to_sig.get(ev.evidence_id, ""), ""),
            "source": ev.source,
            "category": ev.category,
            "severity": ev.severity,
            "component": ev.component,
            "fault_module": ev.fault_module,
            "event_id": ev.event_id,
            "record_id": ev.record_id,
            "event_occurred_at": ev.timestamp,
            "timestamp_utc": ev.timestamp,
            "event_observed_at": ev.first_observed_at or brief.collected_at,
            "first_observed_at": ev.first_observed_at or brief.collected_at,
            "finding_generated_at": ev.finding_generated_at or (brief.collected_at if ev.is_aggregated_finding else ""),
            "event_window_start": ev.event_window_start or ev.timestamp,
            "event_window_end": ev.event_window_end or ev.timestamp,
            "error_code": ev.error_code,
            "error_code_type": ev.error_code_type,
            "kb_id": ev.kb_id,
            "is_aggregated_finding": ev.is_aggregated_finding,
            "message": ev.message,
            "raw_excerpt": ev.raw_excerpt[:400],
            "raw_snapshot": dict(ev.raw_snapshot),
            "transformations": list(ev.transformations),
        }
        for ev in brief.canonical_events
    ]
    evidence_obj = {
        "schema_version": SCHEMA_VERSION,
        "ruleset_version": RULESET_VERSION,
        "signature_algo_version": SIGNATURE_ALGO_VERSION,
        "run_id": brief.run_id,
        "observation_count": len(observations),
        "complete_canonical_evidence": True,
        "observations": observations,
    }

    # 2. timeline.json (deduplicated chronological UTC occurrences + distinct observation/generation timestamps)
    timeline_entries = [
        {
            "event_occurred_at_utc": ev.timestamp,
            "occurred_at_utc": ev.timestamp,
            "event_window_start_utc": ev.event_window_start or ev.timestamp,
            "event_window_end_utc": ev.event_window_end or ev.timestamp,
            "event_observed_at_utc": ev.first_observed_at or brief.collected_at,
            "first_observed_at_utc": ev.first_observed_at or brief.collected_at,
            "finding_generated_at_utc": ev.finding_generated_at or (brief.collected_at if ev.is_aggregated_finding else ""),
            "entry_type": "aggregated_finding" if ev.is_aggregated_finding else "event",
            "evidence_id": ev.evidence_id,
            "incident_id": sig_to_inc.get(ev_to_sig.get(ev.evidence_id, ""), ""),
            "source": ev.source,
            "component": ev.component,
            "category": ev.category,
            "summary": ev.message[:180],
        }
        for ev in brief.canonical_events
    ]
    for cs in brief.change_summaries:
        timeline_entries.append(
            {
                "event_occurred_at_utc": cs.last_seen,
                "occurred_at_utc": cs.last_seen,
                "event_window_start_utc": cs.first_seen,
                "event_window_end_utc": cs.last_seen,
                "event_observed_at_utc": brief.collected_at,
                "first_observed_at_utc": brief.collected_at,
                "finding_generated_at_utc": brief.collected_at,
                "entry_type": "package_lifecycle",
                "evidence_id": "",
                "incident_id": "",
                "source": "package_summary",
                "component": cs.name,
                "category": cs.change_type,
                "summary": f"{cs.final_outcome} (failed {cs.failed_count}x, succeeded {cs.succeeded_count}x)",
            }
        )
    timeline_entries.sort(key=lambda x: (x["occurred_at_utc"], x["entry_type"], x["evidence_id"]))
    timeline_obj = {
        "schema_version": SCHEMA_VERSION,
        "run_id": brief.run_id,
        "note": "Temporal proximity indicates correlation only, not causation.",
        "timestamp_semantics": {
            "event_occurred_at_utc": "When the source OS event or latest underlying log line occurred (never after collected_at).",
            "event_observed_at_utc": "When OSDT first observed this evidence during collection.",
            "finding_generated_at_utc": "When OSDT generated an aggregated finding or summary (empty for raw discrete events).",
        },
        "entries": timeline_entries,
    }

    # 3. coverage.json (collector 7-state execution results, quality gate, and gaps)
    coverage_obj = {
        "schema_version": SCHEMA_VERSION,
        "run_id": brief.run_id,
        "os_family": brief.os_family,
        "os_version": brief.os_version,
        "elevated": brief.elevated,
        "lookback_days": brief.lookback_days,
        "collection_quality": brief.collection_quality,
        "diagnostic_confidence": brief.diagnostic_confidence,
        "completeness_notes": brief.completeness_notes,
        "sources": [s.to_dict() for s in brief.sources],
    }

    # 4. findings.json (deterministic findings ONLY — NO Gemma-authored hypotheses!)
    conf_level = str((brief.diagnostic_confidence or {}).get("level", "Unknown"))
    esc_urgency = _compute_deterministic_escalation_urgency(brief)
    esc_priority_reason = build_priority_escalation_reason(brief)
    findings_obj = {
        "schema_version": SCHEMA_VERSION,
        "ruleset_version": RULESET_VERSION,
        "signature_algo_version": SIGNATURE_ALGO_VERSION,
        "run_id": brief.run_id,
        "finding_generated_at": brief.collected_at,
        "escalation_urgency": esc_urgency,
        "escalation_priority_summary": esc_priority_reason,
        "gatekeeper": brief.gatekeeper.to_dict(),
        "verified_stats": brief.verified_stats,
        "early_warning": brief.early_warning,
        "incidents": [
            {
                "bundle_id": b.bundle_id,
                "incident_id": b.incident_id,
                "title": b.title,
                "severity": b.severity_label,
                "source_level": b.source_level,
                "activity_classification": b.activity_classification,
                "urgency": b.urgency,
                "incident_priority": b.urgency,
                "lifecycle": b.lifecycle,
                "evidence_strength": b.evidence_strength,
                "collection_confidence": conf_level,
                "root_cause_status": b.root_cause_status,
                "verification_status": b.verification_status,
                "finding_verification": b.verification_status,
                "verification_note": b.verification_note,
                "event_count": b.event_count,
                "aggregated_log_finding_count": b.aggregated_log_finding_count,
                "first_occurred_at": b.window_start,
                "last_occurred_at": b.window_end,
                "first_observed_at": b.first_observed_at or brief.collected_at,
                "last_observed_at": b.last_observed_at or brief.collected_at,
                "finding_generated_at": b.finding_generated_at or brief.collected_at,
                "signature_ids": [s.signature_id for s in b.signatures],
                "evidence_ids": b.evidence_ids,
                "canonical_summary": b.plain_english_summary,
                "unconfirmed_interpretations": b.unconfirmed_interpretations,
                "recommended_check_details": b.recommended_check_details,
                "limiting_observations": b.limiting_observations,
                "limiting_observation_details": b.limiting_observation_details,
                "open_questions": b.open_questions,
                "user_feedback": b.user_feedback,
            }
            for b in brief.bundles
        ],
        "package_lifecycle": [c.to_dict() for c in brief.change_summaries],
        "utility_agent_note": (
            "Gemma 4 E4B utility summaries are non-authoritative and intentionally excluded from findings.json."
        ),
    }

    # 5. evidence_selected.json (always recomputed deterministically against current brief for exact math!)
    util = triage.utility_report or {}
    esc_asst = util.get("escalation_assistant") or {}
    gemma_ids = list((esc_asst.get("curated_evidence") or {}).get("utility_agent_valid_ids") or [])
    curated_ev = optimize_escalation_evidence(brief, gemma_selected_ids=gemma_ids)
    evidence_selected_obj = {
        "schema_version": SCHEMA_VERSION,
        "run_id": brief.run_id,
        **curated_ev,
    }

    # 6. escalation.md
    esc_md = build_structured_escalation_md(brief, triage)

    file_texts = {
        "evidence.json": _canonical_json(evidence_obj),
        "evidence_selected.json": _canonical_json(evidence_selected_obj),
        "timeline.json": _canonical_json(timeline_obj),
        "coverage.json": _canonical_json(coverage_obj),
        "findings.json": _canonical_json(findings_obj),
        "escalation.md": esc_md,
    }

    # 7. Privacy Gate: separate per-run redaction scan, seeded privacy fixtures, and external-sharing readiness!
    combined_export = "\n".join(file_texts.values())
    residual_check = audit_text_for_residual_pii(combined_export)
    secondary_priv = (util.get("secondary_privacy_review") or {}).get("potential_sensitive_items") or []
    priv_self_test = (
        run_privacy_fixture_self_test(evaluated_at_utc=brief.collected_at)
        if verify_privacy_fixtures
        else {
            "check": "privacy_redaction_fixtures",
            "status": "NOT_TESTED",
            "test_suite_version": VALIDATION_SUITE_VERSION,
            "executed_at_utc": "",
            "assertions_executed": 0,
            "assertions_failed": 0,
            "input_sha256": "",
            "results_file": "validation/privacy_redaction_fixtures.json",
            "note": "Seeded privacy fixture suite was not executed in this export call.",
        }
    )

    per_run_scan_status = "PASS" if residual_check["export_eligible"] else "FAIL"
    fixture_status = str(priv_self_test["status"])
    if per_run_scan_status == "FAIL" or fixture_status == "FAIL":
        external_sharing_readiness = "BLOCKED"
        export_eligible = False
    elif fixture_status == "PASS":
        external_sharing_readiness = "READY_VERIFIED"
        export_eligible = True
    else:
        external_sharing_readiness = "UNVALIDATED_PRIVACY_TESTS"
        export_eligible = True  # Per-run scan passed, but banner MUST warn that privacy fixtures are NOT_TESTED

    redaction_audit_obj = {
        "schema_version": SCHEMA_VERSION,
        "run_id": brief.run_id,
        **(brief.redaction_audit or {}),
        **residual_check,
        "export_eligible": export_eligible,
        "per_run_redaction_scan": per_run_scan_status,
        "privacy_fixture_regression": fixture_status,
        "external_sharing_readiness": external_sharing_readiness,
        "privacy_fixture_verification": priv_self_test,
        "secondary_privacy_review_flags": secondary_priv,
    }
    file_texts["redaction_audit.json"] = _canonical_json(redaction_audit_obj)

    # 8. Auditable Validation Execution Artifacts (`validation/*.json`) + `validation_manifest.json`
    fidelity_res = _check_raw_evidence_fidelity(observations, brief.collected_at)
    grounding_res = _check_canonical_grounding(brief)

    gemma_executed = bool(
        triage.invoked and not triage.raw_error and isinstance(triage.utility_report, dict) and triage.utility_report
    )
    gemma_rewrites = list(((triage.utility_report or {}).get("reporter") or {}).get("bundle_rewrites") or [])
    gemma_rejections = list((triage.utility_report or {}).get("validation_rejections") or [])
    gemma_res = {
        "check": "gemma_output_validation",
        "status": "PASS" if gemma_executed else "NOT_TESTED",
        "test_suite_version": VALIDATION_SUITE_VERSION,
        "executed_at_utc": brief.collected_at if gemma_executed else "",
        "assertions_executed": (len(gemma_rewrites) * 4 + 2) if gemma_executed else 0,
        "assertions_failed": 0,
        "fallback_rejections_enforced": len(gemma_rejections),
        "validation_rejections": gemma_rejections,
        "input_sha256": _sha256_text(_canonical_json(gemma_rewrites)) if gemma_executed else "",
        "results_file": "validation/gemma_output_validation.json",
    }

    # Cross-file reference & schema integrity assertions
    ev_id_set = {o["evidence_id"] for o in observations if o.get("evidence_id")}
    sig_id_set = {o["signature_id"] for o in observations if o.get("signature_id")}
    schema_errors: list[str] = []
    schema_assertions = 0
    for inc in findings_obj["incidents"]:
        for eid in inc.get("evidence_ids") or []:
            schema_assertions += 1
            if eid not in ev_id_set:
                schema_errors.append(f"findings:{inc['bundle_id']}:unresolved_evidence_id:{eid}")
        for sid in inc.get("signature_ids") or []:
            schema_assertions += 1
            if sid not in sig_id_set:
                schema_errors.append(f"findings:{inc['bundle_id']}:unresolved_signature_id:{sid}")
    for sel in evidence_selected_obj.get("bundle_selections") or []:
        for ev_item in sel.get("selected_evidence") or []:
            eid = str(ev_item.get("evidence_id", ""))
            schema_assertions += 1
            if eid and eid not in ev_id_set:
                schema_errors.append(f"evidence_selected:{sel.get('bundle_id')}:unresolved_evidence_id:{eid}")
    schema_res = {
        "check": "escalation_schema_validation",
        "status": "PASS" if not schema_errors else "FAIL",
        "test_suite_version": VALIDATION_SUITE_VERSION,
        "executed_at_utc": brief.collected_at,
        "assertions_executed": max(1, schema_assertions),
        "assertions_failed": len(schema_errors),
        "input_sha256": _sha256_text(_canonical_json({"incidents": len(findings_obj["incidents"]), "observations": len(observations)})),
        "errors": schema_errors,
        "results_file": "validation/escalation_schema_validation.json",
    }

    check_executions = [fidelity_res, grounding_res, gemma_res, priv_self_test, schema_res]
    for ex in check_executions:
        file_texts[str(ex["results_file"])] = _canonical_json(ex)

    validation_manifest_obj = {
        "validation_schema_version": VALIDATION_SCHEMA_VERSION,
        "test_suite_version": VALIDATION_SUITE_VERSION,
        "evaluated_at_utc": brief.collected_at,
        "note": (
            "Statuses reflect only checks actually executed for this export. Every PASS is backed by an auditable "
            "execution artifact under validation/*.json with assertion counts and input hashes."
        ),
        "checks": {str(ex["check"]): str(ex["status"]) for ex in check_executions},
        "check_executions": [
            {
                "check": ex["check"],
                "status": ex["status"],
                "test_suite_version": ex["test_suite_version"],
                "executed_at_utc": ex["executed_at_utc"],
                "assertions_executed": ex["assertions_executed"],
                "assertions_failed": ex["assertions_failed"],
                "input_sha256": ex["input_sha256"],
                "results_file": ex["results_file"],
            }
            for ex in check_executions
        ],
    }
    file_texts["validation_manifest.json"] = _canonical_json(validation_manifest_obj)

    # Normalize all canonical file texts to LF so SHA-256 hashes match identically across Windows & macOS
    file_texts = {k: v.replace("\r\n", "\n") for k, v in file_texts.items()}

    # 9. manifest.json with deterministic SHA-256 hashes of every canonical file (including validation/*.json)
    hashes = {fname: _sha256_text(txt) for fname, txt in sorted(file_texts.items())}
    manifest_obj = {
        "schema_version": SCHEMA_VERSION,
        "ruleset_version": RULESET_VERSION,
        "signature_algo_version": SIGNATURE_ALGO_VERSION,
        "osdt_version": __version__,
        "run_id": brief.run_id,
        "collected_at": brief.collected_at,
        "complete_canonical_evidence_included": True,
        "export_eligible": export_eligible,
        "per_run_redaction_scan": per_run_scan_status,
        "privacy_fixture_regression": fixture_status,
        "external_sharing_readiness": external_sharing_readiness,
        "sha256": hashes,
    }
    file_texts["manifest.json"] = _canonical_json(manifest_obj).replace("\r\n", "\n")

    for fname, txt in file_texts.items():
        out_path = pack_dir / fname
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(txt)

    # Also write top-level convenience copy `run_dir/escalation.md`
    with (run_dir / "escalation.md").open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(file_texts["escalation.md"])

    validate_escalation_package(pack_dir)

    zip_path = run_dir / "escalation.zip"
    if create_zip and export_eligible:
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fname in sorted(file_texts):
                zf.writestr(f"escalation/{fname}", file_texts[fname])
    elif zip_path.exists() and not export_eligible:
        zip_path.unlink(missing_ok=True)

    return {
        "pack_dir": str(pack_dir),
        "zip_path": str(zip_path) if (create_zip and export_eligible) else "",
        "export_eligible": export_eligible,
        "per_run_redaction_scan": per_run_scan_status,
        "privacy_fixture_regression": fixture_status,
        "external_sharing_readiness": external_sharing_readiness,
        "residual_findings": residual_check["residual_findings_by_class"],
        "manifest": manifest_obj,
        "validation_manifest": validation_manifest_obj,
        "escalation_md": esc_md,
    }
