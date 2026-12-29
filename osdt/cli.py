"""OSDT command-line interface (`osdt run`, `osdt demo`, `osdt escalate`, `osdt check-env`)."""

from __future__ import annotations

import argparse
from dataclasses import fields as dc_fields
import json
import platform
import shutil
import sys
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from osdt import __version__
from osdt.collectors.base import get_collector
from osdt.collectors.synthetic import build_synthetic_collection
from osdt.config import OSDTConfig, load_config
from osdt.llm.client import run_edge_triage, run_escalation_analysis
from osdt.models import (
    ChangeEvent,
    CollectionResult,
    DiagnosticBrief,
    IncidentEvent,
    PerfSample,
    SourceStatus,
    StabilityPoint,
    TriageResult,
)
from osdt.preprocess.reducer import reduce_and_gate
from osdt.report.escalation_pack import (
    PrivacyGateError,
    export_escalation_dossier,
    validate_escalation_package,
)
from osdt.report.html_builder import build_html_report
from osdt.report.zip_verifier import verify_escalation_zip
from osdt.storage import StateStore


def _make_run_id(prefix: str = "") -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"{prefix}_{stamp}" if prefix else stamp


def _safe_run_dir(base_runs_dir: Path, run_id: str) -> Path:
    root = base_runs_dir.resolve()
    target = (root / run_id).resolve()
    if not str(target).startswith(str(root)):
        raise ValueError(f"Refusing path traversal outside runs directory: {run_id}")
    target.mkdir(parents=True, exist_ok=True)
    return target


def _write_run_artifacts(
    run_dir: Path,
    collection: CollectionResult,
    brief: DiagnosticBrief,
    triage: TriageResult,
    write_collection: bool = True,
    verify_privacy_fixtures: bool = True,
) -> tuple[Path, Path, dict[str, Any]]:
    if write_collection:
        (run_dir / "collection.json").write_text(json.dumps(collection.to_dict(), indent=2), encoding="utf-8")
    (run_dir / "brief.json").write_text(json.dumps(brief.to_dict(), indent=2), encoding="utf-8")
    (run_dir / "brief_llm.json").write_text(
        json.dumps(brief.to_compact_llm_payload(), indent=2), encoding="utf-8"
    )
    (run_dir / "triage.json").write_text(json.dumps(triage.to_dict(), indent=2), encoding="utf-8")

    esc_export = export_escalation_dossier(
        run_dir, brief, triage, create_zip=True, verify_privacy_fixtures=verify_privacy_fixtures
    )
    esc_md = str(esc_export["escalation_md"])
    esc_path = run_dir / "escalation.md"

    html_doc = build_html_report(brief, collection, triage, esc_md, escalation_export=esc_export)
    report_path = run_dir / "report.html"
    report_path.write_text(html_doc, encoding="utf-8")
    return report_path, esc_path, esc_export


def _print_summary(
    brief: DiagnosticBrief,
    triage: TriageResult,
    report_path: Path,
    esc_path: Path,
    esc_export: dict[str, Any] | None = None,
) -> None:
    print(f"\n=== OSDT Run Complete ({brief.run_id}) ===")
    print(f"OS:           {brief.os_family} ({brief.os_version})")
    print(
        f"Status:       {(brief.gatekeeper.display_status or brief.gatekeeper.overall_status).upper()} "
        f"(quality gate: {'PASS' if brief.collection_quality.get('passed', True) else 'INCOMPLETE'})"
    )
    print(
        f"Events:       {brief.verified_stats['raw_events_collected']} discrete + "
        f"{brief.verified_stats.get('aggregated_log_findings', 0)} aggregated -> "
        f"{brief.verified_stats['deduplicated_signatures']} unique signatures -> "
        f"{brief.verified_stats['incident_bundles']} incident bundle(s)"
    )
    print(
        f"Edge Utility: {'invoked' if triage.invoked else 'skipped'} "
        f"({triage.model}, {triage.prompt_tokens}+{triage.completion_tokens} tokens, {triage.latency_seconds:.1f}s)"
    )
    print(f"Summary:      {triage.executive_summary}")
    if triage.escalate_recommended:
        print(f"Escalation:   RECOMMENDED — {triage.escalation_reason}")
    print(f"HTML Report:  {report_path}")
    print(f"Escalation:   {esc_path}")
    if esc_export:
        print(
            f"Dossier ZIP:  {esc_export.get('zip_path') or 'BLOCKED (privacy gate)'} "
            f"[readiness={esc_export.get('external_sharing_readiness')}, "
            f"privacy_fixtures={esc_export.get('privacy_fixture_regression')}]"
        )
    print()


def _cmd_check_env(cfg: OSDTConfig) -> int:
    sys_name = platform.system()
    print(f"OSDT v{__version__}")
    print(f"Platform:       {platform.platform()} ({platform.machine()})")
    print(f"Python:         {sys.version.split()[0]}")
    print(f"Config source:  {cfg.config_source}")
    try:
        col = get_collector(cfg)
        elevated = col.is_elevated()
    except NotImplementedError:
        elevated = False
    print(f"Elevated / FDA: {'YES' if elevated else 'NO'}")
    llama_bin = shutil.which(cfg.edge_llm.llama_server_bin) or (
        cfg.edge_llm.llama_server_bin if Path(cfg.edge_llm.llama_server_bin).is_file() else ""
    )
    print(f"llama-server:   {llama_bin or 'NOT FOUND on PATH'}")
    model_ok = bool(cfg.edge_llm.model_path and Path(cfg.edge_llm.model_path).is_file())
    print(f"Edge model:     {cfg.edge_llm.model_path or '(not set)'} [{'OK' if model_ok else 'MISSING'}]")
    print(f"MCP servers:    {list(cfg.mcp.servers.keys()) or 'none (standalone built-in preprocessing)'}")
    print(f"MCP hooks:      {cfg.mcp.hooks or 'none'}")
    print(f"Escalation URL: {cfg.escalation_llm.base_url} (key env: {cfg.escalation_llm.api_key_env})")
    return 0


def _cmd_run(args: argparse.Namespace, cfg: OSDTConfig) -> int:
    if args.days is not None and not (1 <= args.days <= 365):
        print(f"[OSDT] Invalid --days value '{args.days}': must be between 1 and 365.", file=sys.stderr)
        return 2
    lookback = args.days if args.days is not None else cfg.general.lookback_days
    collector = get_collector(cfg)
    run_id = _make_run_id(platform.system().lower())
    run_dir = _safe_run_dir(Path(cfg.general.runs_dir), run_id)

    try:
        collection = collector.collect(lookback_days=lookback, run_dir=run_dir, allow_partial=args.allow_partial)
    except PermissionError as exc:
        print(f"[OSDT] Permission error: {exc}", file=sys.stderr)
        return 2

    store = StateStore(Path(cfg.general.state_db))
    seen = store.get_seen_signatures()
    brief = reduce_and_gate(
        run_id=run_id,
        collection=collection,
        cfg=cfg,
        seen_history=seen,
        enable_mcp=not args.no_mcp,
        store=store,
        allow_online_lookup=args.lookup_codes or cfg.general.allow_online_code_lookup,
    )
    triage = run_edge_triage(
        brief=brief,
        cfg=cfg,
        run_dir=run_dir,
        force_llm=args.force_llm,
        disable_llm=args.no_llm,
        tone=args.tone,
    )
    report_path, esc_path, esc_export = _write_run_artifacts(run_dir, collection, brief, triage)
    ev_to_sig = {eid: s.signature_id for b in brief.bundles for s in b.signatures for eid in s.evidence_ids}
    sig_to_inc = {s.signature_id: b.incident_id for b in brief.bundles for s in b.signatures}
    occurrences = [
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
    sigs_for_store = []
    for s in brief.top_signatures:
        sd = s.to_dict()
        sd["incident_id"] = sig_to_inc.get(s.signature_id, "")
        sigs_for_store.append(sd)
    store.record_run(
        run_id=run_id,
        collected_at=brief.collected_at,
        os_family=brief.os_family,
        lookback_days=brief.lookback_days,
        status=brief.gatekeeper.overall_status,
        llm_invoked=triage.invoked,
        bundle_count=len(brief.bundles),
        report_path=str(report_path),
        signatures=sigs_for_store,
        occurrences=occurrences,
    )
    _print_summary(brief, triage, report_path, esc_path, esc_export)
    if args.open or cfg.general.open_report:
        webbrowser.open(report_path.as_uri())
    return 0


def _cmd_demo(args: argparse.Namespace, cfg: OSDTConfig) -> int:
    run_id = _make_run_id(f"demo_{args.os}_{args.scenario}")
    run_dir = _safe_run_dir(Path(cfg.general.runs_dir), run_id)
    collection = build_synthetic_collection(os_family=args.os, scenario=args.scenario)
    store = StateStore(Path(cfg.general.state_db))
    brief = reduce_and_gate(
        run_id=run_id,
        collection=collection,
        cfg=cfg,
        seen_history={},
        enable_mcp=not args.no_mcp,
        store=store,
        allow_online_lookup=args.lookup_codes or cfg.general.allow_online_code_lookup,
    )
    triage = run_edge_triage(
        brief=brief,
        cfg=cfg,
        run_dir=run_dir,
        force_llm=args.with_llm,
        disable_llm=not args.with_llm,
        tone=args.tone,
    )
    report_path, esc_path, esc_export = _write_run_artifacts(run_dir, collection, brief, triage)
    _print_summary(brief, triage, report_path, esc_path, esc_export)
    if args.open:
        webbrowser.open(report_path.as_uri())
    return 0


def _filter_dc(cls: type, data: dict[str, Any]) -> dict[str, Any]:
    allowed = {f.name for f in dc_fields(cls)}
    return {k: v for k, v in data.items() if k in allowed}


def _load_collection_from_json(path: Path) -> CollectionResult:
    raw = json.loads(path.read_text(encoding="utf-8"))
    sources = []
    for s in raw.get("sources") or []:
        s_copy = _filter_dc(SourceStatus, dict(s))
        s_copy.setdefault("required", s_copy.get("source") not in ("diagnostics_performance", "cbs_log", "macos_pmset", "macos_install_log"))
        sources.append(SourceStatus(**s_copy))
    events = []
    for e in raw.get("events") or []:
        e_copy = _filter_dc(IncidentEvent, dict(e))
        e_copy.setdefault("error_code_type", "")
        events.append(IncidentEvent(**e_copy))
    return CollectionResult(
        os_family=str(raw.get("os_family", "windows")),
        os_version=str(raw.get("os_version", "")),
        collected_at=str(raw.get("collected_at", "")),
        lookback_days=int(raw.get("lookback_days", 14)),
        elevated=bool(raw.get("elevated", False)),
        completeness_notes=list(raw.get("completeness_notes") or []),
        sources=sources,
        events=events,
        perf_samples=[PerfSample(**_filter_dc(PerfSample, p)) for p in (raw.get("perf_samples") or [])],
        stability_points=[StabilityPoint(**_filter_dc(StabilityPoint, s)) for s in (raw.get("stability_points") or [])],
        changes=[ChangeEvent(**_filter_dc(ChangeEvent, c)) for c in (raw.get("changes") or [])],
        system_snapshot=dict(raw.get("system_snapshot") or {}),
    )


def _cmd_reprocess(args: argparse.Namespace, cfg: OSDTConfig) -> int:
    run_dir = Path(args.run_dir).resolve()
    col_file = run_dir / "collection.json"
    if not col_file.is_file():
        print(f"[OSDT] collection.json not found in {run_dir}", file=sys.stderr)
        return 2
    collection = _load_collection_from_json(col_file)
    run_id = run_dir.name
    store = StateStore(Path(cfg.general.state_db))
    brief = reduce_and_gate(
        run_id=run_id,
        collection=collection,
        cfg=cfg,
        seen_history={},
        enable_mcp=not args.no_mcp,
        store=store,
        allow_online_lookup=args.lookup_codes or cfg.general.allow_online_code_lookup,
    )
    triage_file = run_dir / "triage.json"
    if args.reuse_triage and not args.with_llm and triage_file.is_file():
        raw_t = json.loads(triage_file.read_text(encoding="utf-8"))
        from osdt.llm.utility_agent import validate_utility_agent_response
        from osdt.preprocess.command_guard import enforce_read_only_triage

        saved_util = dict(raw_t.get("utility_report") or {})
        if saved_util and isinstance(saved_util.get("reporter"), dict):
            # Re-validate cached Gemma utility output against current strict utility-only rules!
            validated_util, _ = validate_utility_agent_response(saved_util, brief)
            exec_sum = str(validated_util["reporter"]["executive_summary"])
            esc_rec = bool(validated_util["escalation_assistant"]["escalate_recommended"])
            esc_reason = str(validated_util["escalation_assistant"]["escalation_reason"])
            incidents_out = list(validated_util["reporter"]["bundle_rewrites"])
            util_out = validated_util
        else:
            exec_sum = str(raw_t.get("executive_summary", ""))
            esc_rec = bool(raw_t.get("escalate_recommended", False))
            esc_reason = str(raw_t.get("escalation_reason", ""))
            incidents_out = enforce_read_only_triage(list(raw_t.get("incidents") or []))
            util_out = saved_util

        triage = TriageResult(
            invoked=bool(raw_t.get("invoked", False)),
            provider=str(raw_t.get("provider", "")),
            model=str(raw_t.get("model", "")),
            status=str(raw_t.get("status", brief.gatekeeper.overall_status)),
            executive_summary=exec_sum,
            escalate_recommended=esc_rec,
            escalation_reason=esc_reason,
            incidents=incidents_out,
            latency_seconds=float(raw_t.get("latency_seconds", 0.0)),
            prompt_tokens=int(raw_t.get("prompt_tokens", 0)),
            completion_tokens=int(raw_t.get("completion_tokens", 0)),
            raw_error=str(raw_t.get("raw_error", "")),
            utility_report=util_out,
        )
    else:
        triage = run_edge_triage(
            brief=brief,
            cfg=cfg,
            run_dir=run_dir,
            force_llm=args.with_llm,
            disable_llm=not args.with_llm,
            tone=args.tone,
        )
    # CRITICAL: Never overwrite raw collection.json during reprocess!
    report_path, esc_path, esc_export = _write_run_artifacts(
        run_dir, collection, brief, triage, write_collection=False
    )
    _print_summary(brief, triage, report_path, esc_path, esc_export)
    if args.open:
        webbrowser.open(report_path.as_uri())
    return 0


def _cmd_escalate(args: argparse.Namespace, cfg: OSDTConfig) -> int:
    run_dir = Path(args.run_dir).resolve()
    pack_dir = run_dir / "escalation"
    if not pack_dir.is_dir():
        print(f"[OSDT] escalation/ dossier directory not found in {run_dir}. Run `osdt reprocess {run_dir}` first.", file=sys.stderr)
        return 2

    val = validate_escalation_package(pack_dir)
    if not val["export_eligible"]:
        raise PrivacyGateError(
            f"Blocked external escalation for {run_dir}: redaction_audit.json flagged residual PII/secrets."
        )

    dossier = {
        "manifest": json.loads((pack_dir / "manifest.json").read_text(encoding="utf-8")),
        "coverage": json.loads((pack_dir / "coverage.json").read_text(encoding="utf-8")),
        "findings": json.loads((pack_dir / "findings.json").read_text(encoding="utf-8")),
        "evidence": json.loads((pack_dir / "evidence.json").read_text(encoding="utf-8")),
    }
    esc_res = run_escalation_analysis(
        escalation_dossier=dossier,
        cfg=cfg,
        base_url_override=args.base_url,
        model_override=args.model,
    )
    out_json = run_dir / "escalation_triage.json"
    out_json.write_text(json.dumps(esc_res.to_dict(), indent=2), encoding="utf-8")
    print(f"Escalated external analysis saved to {out_json} (canonical evidence unchanged)")
    print(f"Status: {esc_res.status} | Model: {esc_res.model} | Latency: {esc_res.latency_seconds}s")
    print(f"Summary: {esc_res.executive_summary}")
    return 0


def _cmd_feedback(args: argparse.Namespace, cfg: OSDTConfig) -> int:
    store = StateStore(Path(cfg.general.state_db))
    rec = store.set_feedback(args.incident_id, args.disposition, args.note or "")
    print(f"Recorded feedback for {rec['incident_id']}: {rec['disposition']} ({rec['note'] or 'no note'})")
    return 0


def _cmd_verify_zip(args: argparse.Namespace) -> int:
    report = verify_escalation_zip(Path(args.zip_path))
    print(f"\n=== OSDT Independent ZIP Verification ({report['passed_count']}/{report['total_count']} PASS) ===")
    print(f"Archive: {report['zip_path']}")
    for ch in report["checks"]:
        print(f"  [{ch['status']}] {ch['check']}: {ch['detail']}")
    print()
    return 0 if report["all_passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="osdt",
        description="OSDT (Open Source Diagnostic Triage) — read-only edge diagnostic preprocessor & LLM triage.",
    )
    p.add_argument("--config", help="Path to TOML configuration file (defaults to osdt.local.toml / osdt.toml)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("check-env", help="Check OS privileges, llama-server, model path, and optional MCP hooks")

    p_run = sub.add_parser("run", help="Collect live read-only OS telemetry, reduce deterministically, and triage")
    p_run.add_argument("--days", type=int, help="Lookback window in days (1-365)")
    p_run.add_argument("--allow-partial", action="store_true", help="Proceed with accessible sources if not elevated")
    p_run.add_argument("--no-llm", action="store_true", help="Deterministic Evidence Dossier only (skip LLM)")
    p_run.add_argument("--force-llm", action="store_true", help="Invoke edge LLM even if gatekeeper reports healthy")
    p_run.add_argument("--no-mcp", action="store_true", help="Disable optional MCP hooks and use built-in Python only")
    p_run.add_argument("--lookup-codes", action="store_true", help="Allow trusted official vendor API lookup (Microsoft Learn) for unknown error codes")
    p_run.add_argument("--tone", choices=["beginner", "technical", "escalation"], default="beginner", help="Plain-language wording mode for optional Gemma 4 E4B utility reporter")
    p_run.add_argument("--open", action="store_true", help="Open the generated HTML report in your default browser")

    p_demo = sub.add_parser("demo", help="Run full pipeline on synthetic Windows or macOS diagnostic fixtures")
    p_demo.add_argument("--os", choices=["windows", "macos"], default="windows")
    p_demo.add_argument("--scenario", choices=["incident", "healthy"], default="incident")
    p_demo.add_argument("--with-llm", action="store_true", help="Also run on-demand edge LLM over the demo brief")
    p_demo.add_argument("--no-mcp", action="store_true", help="Disable optional MCP hooks")
    p_demo.add_argument("--lookup-codes", action="store_true", help="Allow trusted official vendor API lookup for unknown error codes")
    p_demo.add_argument("--tone", choices=["beginner", "technical", "escalation"], default="beginner", help="Plain-language wording mode for optional Gemma 4 E4B utility reporter")
    p_demo.add_argument("--open", action="store_true", help="Open generated HTML report")

    p_re = sub.add_parser("reprocess", help="Re-run deterministic preprocessing and HTML report rendering on a saved run folder")
    p_re.add_argument("run_dir", help="Path to an existing run folder containing collection.json")
    p_re.add_argument("--with-llm", action="store_true", help="Also re-run edge LLM triage")
    p_re.add_argument("--reuse-triage", action="store_true", help="Reuse and re-sanitize existing triage.json when regenerating report")
    p_re.add_argument("--no-mcp", action="store_true", help="Disable optional MCP hooks")
    p_re.add_argument("--lookup-codes", action="store_true", help="Allow trusted official vendor API lookup for unknown error codes")
    p_re.add_argument("--tone", choices=["beginner", "technical", "escalation"], default="beginner", help="Plain-language wording mode for optional Gemma 4 E4B utility reporter")
    p_re.add_argument("--open", action="store_true", help="Open regenerated HTML report")

    p_esc = sub.add_parser("escalate", help="Escalate a completed run's privacy-audited dossier to an OpenAI-compatible endpoint")
    p_esc.add_argument("run_dir", help="Path to an existing run folder containing escalation/")
    p_esc.add_argument("--base-url", help="Override OpenAI-compatible base URL")
    p_esc.add_argument("--model", help="Override escalation model name")

    p_fb = sub.add_parser("feedback", help="Record human disposition for a durable incident_id (stored separately from immutable evidence)")
    p_fb.add_argument("incident_id", help="Durable incident ID (e.g. INC-a1b2c3d4e5)")
    p_fb.add_argument("disposition", choices=["confirmed", "false_positive", "expected_behavior", "unresolved", "resolved"])
    p_fb.add_argument("--note", default="", help="Optional context note")

    p_vz = sub.add_parser("verify-zip", help="Independently run all 12 integrity, schema, provenance, and privacy checks on an escalation.zip")
    p_vz.add_argument("zip_path", help="Path to escalation.zip to verify")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(config_path=args.config)

    if args.command == "check-env":
        return _cmd_check_env(cfg)
    if args.command == "run":
        return _cmd_run(args, cfg)
    if args.command == "demo":
        return _cmd_demo(args, cfg)
    if args.command == "reprocess":
        return _cmd_reprocess(args, cfg)
    if args.command == "escalate":
        return _cmd_escalate(args, cfg)
    if args.command == "feedback":
        return _cmd_feedback(args, cfg)
    if args.command == "verify-zip":
        return _cmd_verify_zip(args)
    return 1
