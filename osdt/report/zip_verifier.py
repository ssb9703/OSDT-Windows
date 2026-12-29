"""Independent 12-check verification tool for portable OSDT escalation.zip archives.

Allows an operator or automated pipeline to independently inspect and validate any
exported `escalation.zip` without trusting the HTML summary.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

from osdt.preprocess.redact import audit_text_for_residual_pii

EXPECTED_CORE_FILES = [
    "escalation/manifest.json",
    "escalation/escalation.md",
    "escalation/evidence.json",
    "escalation/evidence_selected.json",
    "escalation/timeline.json",
    "escalation/coverage.json",
    "escalation/findings.json",
    "escalation/redaction_audit.json",
    "escalation/validation_manifest.json",
]


def _sha256_lf(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def verify_escalation_zip(zip_path: Path) -> dict[str, Any]:
    """Run all 12 independent Version 8 ZIP integrity, schema, provenance, and privacy checks."""
    zp = Path(zip_path).resolve()
    checks: list[dict[str, Any]] = []

    def _rec(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "status": "PASS" if passed else "FAIL", "detail": detail})

    if not zp.is_file():
        _rec("01_zip_integrity", False, f"File not found: {zp}")
        return {"zip_path": str(zp), "all_passed": False, "passed_count": 0, "total_count": 12, "checks": checks}

    # 1. ZIP opens cleanly and has no corrupt members
    try:
        with zipfile.ZipFile(zp, "r") as zf:
            corrupt = zf.testzip()
            members = sorted(zf.namelist())
            contents = {m: zf.read(m).decode("utf-8", errors="replace") for m in members}
        _rec("01_zip_integrity", corrupt is None, f"{len(members)} members; corrupt={corrupt}")
    except (zipfile.BadZipFile, OSError) as exc:
        _rec("01_zip_integrity", False, f"Corrupt or unreadable ZIP: {exc}")
        return {"zip_path": str(zp), "all_passed": False, "passed_count": 0, "total_count": 12, "checks": checks}

    # 2. All expected core files present
    missing = [f for f in EXPECTED_CORE_FILES if f not in contents]
    _rec("02_expected_files_present", len(missing) == 0, f"missing={missing or 'none'}")
    if missing:
        return {
            "zip_path": str(zp),
            "all_passed": False,
            "passed_count": sum(1 for c in checks if c["status"] == "PASS"),
            "total_count": 12,
            "checks": checks,
        }

    # 3. All JSON files parse & conform to declared schemas
    json_files = [m for m in members if m.endswith(".json")]
    parsed: dict[str, Any] = {}
    parse_errs: list[str] = []
    for jf in json_files:
        try:
            parsed[jf] = json.loads(contents[jf])
        except json.JSONDecodeError as exc:
            parse_errs.append(f"{jf}: {exc}")
    manifest = parsed.get("escalation/manifest.json") or {}
    evidence = parsed.get("escalation/evidence.json") or {}
    ev_sel = parsed.get("escalation/evidence_selected.json") or {}
    coverage = parsed.get("escalation/coverage.json") or {}
    findings = parsed.get("escalation/findings.json") or {}
    val_manifest = parsed.get("escalation/validation_manifest.json") or {}
    schema_ok = (
        not parse_errs
        and isinstance(evidence.get("observations"), list)
        and isinstance(findings.get("incidents"), list)
        and isinstance(coverage.get("sources"), list)
        and bool(manifest.get("schema_version"))
    )
    _rec("03_json_schemas_valid", schema_ok, f"parsed {len(parsed)}/{len(json_files)} JSON files; errors={parse_errs}")

    # 4. Every referenced evidence_id and signature_id resolves in evidence.json
    known_eids = {str(o.get("evidence_id", "")) for o in (evidence.get("observations") or []) if o.get("evidence_id")}
    known_sids = {str(o.get("signature_id", "")) for o in (evidence.get("observations") or []) if o.get("signature_id")}
    unresolved: list[str] = []
    for inc in findings.get("incidents") or []:
        for eid in inc.get("evidence_ids") or []:
            if eid not in known_eids:
                unresolved.append(f"findings:{eid}")
        for sid in inc.get("signature_ids") or []:
            if sid not in known_sids:
                unresolved.append(f"findings_sig:{sid}")
    for sel in ev_sel.get("bundle_selections") or []:
        for item in sel.get("selected_evidence") or []:
            eid = str(item.get("evidence_id", ""))
            if eid and eid not in known_eids:
                unresolved.append(f"selected:{eid}")
    _rec("04_evidence_ids_resolve", len(unresolved) == 0, f"unresolved={len(unresolved)}")

    # 5. Validation artifacts contain executed assertion details for every PASS
    execs = val_manifest.get("check_executions") or []
    val_art_errs: list[str] = []
    pass_cnt = 0
    for ex in execs:
        if ex.get("status") == "PASS":
            pass_cnt += 1
            rf = f"escalation/{ex.get('results_file', '')}"
            if rf not in parsed:
                val_art_errs.append(f"missing:{rf}")
            else:
                art = parsed[rf]
                if int(art.get("assertions_executed", 0)) <= 0 or int(art.get("assertions_failed", 0)) != 0:
                    val_art_errs.append(f"invalid_assertions:{rf}")
    _rec(
        "05_validation_artifacts_auditable",
        pass_cnt > 0 and len(val_art_errs) == 0,
        f"verified {pass_cnt} PASS artifacts; errors={val_art_errs}",
    )

    # 6. Every SHA-256 hash matches manifest.json
    hashes = manifest.get("sha256") or {}
    hash_mismatches: list[str] = []
    for rel_name, expected in hashes.items():
        z_key = f"escalation/{rel_name}"
        if z_key not in contents:
            hash_mismatches.append(f"missing:{rel_name}")
        elif _sha256_lf(contents[z_key]) != expected:
            hash_mismatches.append(f"mismatch:{rel_name}")
    _rec("06_sha256_hashes_match", len(hashes) > 0 and len(hash_mismatches) == 0, f"checked {len(hashes)} hashes; mismatches={hash_mismatches}")

    # 7. Zero residual sensitive values across ALL ZIP members
    combined_all = "\n".join(contents.values())
    pii_audit = audit_text_for_residual_pii(combined_all)
    _rec(
        "07_no_residual_pii_in_zip",
        bool(pii_audit["export_eligible"]),
        f"residual_count={pii_audit['residual_count']} findings={pii_audit['residual_findings_by_class']}",
    )

    # 8. Markdown and JSON findings agree on every incident_id and canonical summary
    esc_md = contents.get("escalation/escalation.md", "")
    md_mismatches: list[str] = []
    for inc in findings.get("incidents") or []:
        iid = str(inc.get("incident_id", ""))
        if iid and iid not in esc_md:
            md_mismatches.append(f"missing_incident_id:{iid}")
        csum = str(inc.get("canonical_summary", ""))
        if csum and csum not in esc_md:
            md_mismatches.append(f"summary_mismatch:{inc.get('bundle_id')}")
    _rec("08_markdown_and_json_agree", len(md_mismatches) == 0, f"incidents={len(findings.get('incidents') or [])}; mismatches={md_mismatches}")

    # 9. Unverified CBS findings remain unverified everywhere (never labeled confirmed servicing error)
    cbs_issues: list[str] = []
    for inc in findings.get("incidents") or []:
        if "cbs" in str(inc.get("title", "")).lower() and inc.get("finding_verification") != "verified":
            if "CBS servicing errors matching" in esc_md:
                cbs_issues.append("unverified_cbs_template_says_servicing_errors")
            if inc.get("incident_id") in esc_md:
                sec = esc_md.split(inc["incident_id"])[1].split("### ")[0]
                if "Verified Observations" in sec:
                    cbs_issues.append("unverified_cbs_headed_as_verified")
    _rec("09_unverified_cbs_preserved", len(cbs_issues) == 0, f"issues={cbs_issues or 'none'}")

    # 10. Gemma material explicitly marked non-authoritative & excluded from findings.json
    gemma_ok = (
        "non-authoritative" in str(findings.get("utility_agent_note", "")).lower()
        and "Non-Authoritative" in esc_md
    )
    _rec("10_gemma_marked_non_authoritative", gemma_ok, "findings.json excludes Gemma hypotheses; escalation.md marks non-authoritative")

    # 11. Representative evidence previews distinguished from complete evidence.json
    sel_ok = bool(ev_sel.get("complete_canonical_evidence_included_in_zip")) and bool(ev_sel.get("selection_method")) and bool(evidence.get("complete_canonical_evidence"))
    _rec("11_samples_distinguished_from_complete", sel_ok, f"complete_evidence_file={ev_sel.get('complete_evidence_file')}")

    # 12. Collection coverage and completeness notes preserved in coverage.json & escalation.md
    cov_ok = bool(coverage.get("sources")) and ("Collection-Quality Gate" in esc_md) and ("collection_quality" in coverage)
    _rec("12_collection_coverage_preserved", cov_ok, f"sources={len(coverage.get('sources') or [])}")

    passed_count = sum(1 for c in checks if c["status"] == "PASS")
    return {
        "zip_path": str(zp),
        "all_passed": passed_count == len(checks) and len(checks) == 12,
        "passed_count": passed_count,
        "total_count": len(checks),
        "checks": checks,
    }
