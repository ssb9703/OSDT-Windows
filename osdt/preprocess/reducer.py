"""Deterministic diagnostic reducer, correlator, baseline analyzer, and zero-token gatekeeper."""

from __future__ import annotations

import copy
import hashlib
import math
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from itertools import combinations
from typing import Any

RULESET_VERSION = "2.0.0"
SIGNATURE_ALGO_VERSION = "2.0.0"

from osdt.config import OSDTConfig
from osdt.models import (
    AssociationRule,
    ChangeEvent,
    ChangeSummary,
    CollectionResult,
    DeduplicatedSignature,
    DiagnosticBrief,
    GatekeeperDecision,
    IncidentBundle,
    IncidentEvent,
    PerfSample,
)
from osdt.preprocess.code_lookup import classify_error_code_type, resolve_error_code
from osdt.preprocess.error_codes import normalize_hex_code
from osdt.preprocess.mcp_bridge import MCPHookManager
from osdt.preprocess.playbooks import _plural, advise_bundle
from osdt.preprocess.redact import Redactor
from osdt.preprocess.templates import DrainTemplateMiner
from osdt.storage import StateStore

_SEV_WEIGHT = {"critical": 4.5, "error": 2.4, "warning": 1.0, "info": 0.2}
_NON_FATAL_LKD_CODES = {"0x000001a8", "0x00000193", "0x000001b8", "0x00000144"}
_MODULE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.(?:dll|exe|sys|ocx|cpl|drv)(?:_unloaded)?$", re.IGNORECASE)
_VENDOR_FAMILIES: list[tuple[str, tuple[str, ...]]] = [
    ("asus_armoury", ("asus", "armoury", "aura", "rog live", "roglive")),
    ("microsoft_store", ("storeagent", "microsoft store", "windowsstore")),
    ("microsoft_edge", ("microsoft edge", "edgeupdate", "msedge")),
    ("nvidia_gpu", ("nvlddmkm", "nvidia", "nvcontainer")),
    ("amd_gpu", ("amdkmdag", "amdwddmg", "radeon", "amd")),
    ("intel_gpu", ("igdkmd", "intel graphics", "igfx")),
]


def _parse_ts(ts: str) -> datetime | None:
    if not ts:
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


_AGGREGATED_SOURCES = {"cbs", "windows_update_log"}


def _stable_evidence_id(ev: IncidentEvent) -> str:
    """Compute a stable canonical occurrence ID from source-native fields (independent of scan order)."""
    native_key = str(ev.record_id) if ev.record_id is not None else (ev.bucket_id or "")
    parts = [
        ev.source.lower().strip(),
        native_key.strip(),
        ev.timestamp.strip(),
        ev.component.lower().strip(),
        str(ev.event_id).strip(),
        (ev.error_code or "").lower().strip(),
        (ev.kb_id or "").upper().strip(),
        ev.message[:120].lower().strip() if not native_key else "",
    ]
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]
    return f"EVT-{digest}"


def _stable_incident_id(anchor_id: str) -> str:
    digest = hashlib.sha256(anchor_id.lower().encode("utf-8")).hexdigest()[:10]
    return f"INC-{digest}"


def _deduplicate_occurrences(events: list[IncidentEvent]) -> list[IncidentEvent]:
    """Collapse exact duplicate occurrences within the same scan into canonical events."""
    seen: dict[str, IncidentEvent] = {}
    for ev in events:
        if ev.source.lower() in _AGGREGATED_SOURCES:
            ev.is_aggregated_finding = True
        if not ev.evidence_id:
            ev.evidence_id = _stable_evidence_id(ev)
        if ev.evidence_id not in seen:
            seen[ev.evidence_id] = ev
    return sorted(seen.values(), key=lambda e: (e.timestamp, e.evidence_id))
def _vendor_family(text: str) -> str:
    low = (text or "").lower()
    for fam, needles in _VENDOR_FAMILIES:
        if any(n in low for n in needles):
            return fam
    return ""


def _record_transform(ev: IncidentEvent, field_name: str, raw_val: Any, norm_val: Any, rule: str) -> None:
    if raw_val != norm_val:
        ev.transformations.append(
            {
                "field": field_name,
                "raw": str(raw_val),
                "normalized": str(norm_val),
                "rule": rule,
                "ruleset_version": RULESET_VERSION,
            }
        )


def _capture_raw_snapshot(ev: IncidentEvent) -> None:
    """Preserve immutable raw source field values before any deterministic normalization."""
    if not ev.raw_snapshot:
        ev.raw_snapshot = {
            "timestamp": ev.timestamp,
            "source": ev.source,
            "category": ev.category,
            "severity": ev.severity,
            "component": ev.component,
            "error_code": ev.error_code,
            "fault_module": ev.fault_module,
            "message": ev.message,
        }


def _normalize_aggregate_timestamps(events: list[IncidentEvent], collected_at: str) -> None:
    """Ensure aggregated findings preserve underlying source event ranges and never occur after collected_at."""
    wu_ts = sorted(
        e.timestamp
        for e in events
        if e.source.lower() == "windows_update" and e.timestamp and e.timestamp <= collected_at
    )
    for ev in events:
        if ev.source.lower() not in _AGGREGATED_SOURCES and not ev.is_aggregated_finding:
            continue
        ev.is_aggregated_finding = True
        ex = ev.raw_excerpt or ""
        parsed_ts = [
            f"{m.group(1).replace('/', '-')}T{m.group(2)}Z"
            for m in re.finditer(r"\b(\d{4}[/-]\d{2}[/-]\d{2})\s+(\d{2}:\d{2}:\d{2})\b", ex)
        ]
        # Filter out clearly bogus future timestamps beyond collected_at
        parsed_valid = sorted(t for t in parsed_ts if t <= collected_at)

        win_start = ev.event_window_start or (parsed_valid[0] if parsed_valid else (wu_ts[0] if wu_ts else collected_at))
        win_end = ev.event_window_end or (parsed_valid[-1] if parsed_valid else (wu_ts[-1] if wu_ts else collected_at))
        if win_end > collected_at:
            win_end = collected_at
        if win_start > win_end:
            win_start = win_end

        if not ev.finding_generated_at:
            ev.finding_generated_at = ev.timestamp if ev.timestamp >= collected_at else collected_at
        ev.event_window_start = win_start
        ev.event_window_end = win_end

        if ev.timestamp != win_end:
            old_ts = ev.timestamp
            ev.timestamp = win_end
            _record_transform(ev, "timestamp", old_ts, win_end, "aggregate_timestamp_semantics")


def attach_scoped_limiting_observation(
    bundle: IncidentBundle,
    observation: str,
    rule: str,
    linked_evidence_ids: list[str] | None = None,
    scope: str = "bundle_evidence",
) -> bool:
    """Attach a traceable limiting/contradictory observation to a bundle, rejecting unrelated evidence IDs."""
    valid_ids = set(bundle.evidence_ids)
    req_ids = [str(eid).strip() for eid in (linked_evidence_ids or []) if str(eid).strip()]
    if req_ids:
        invalid = [eid for eid in req_ids if eid not in valid_ids]
        if invalid:
            return False
    elif scope == "bundle_evidence" and valid_ids:
        req_ids = list(bundle.evidence_ids[:5])

    if observation not in bundle.limiting_observations:
        bundle.limiting_observations.append(observation)
        bundle.limiting_observation_details.append(
            {
                "incident_id": bundle.incident_id,
                "rule": rule,
                "scope": scope,
                "linked_evidence_ids": req_ids,
                "observation": observation,
            }
        )
    return True


def _sanitize_legacy_event(ev: IncidentEvent) -> None:
    """Normalize known noisy Windows WER/Defender/CBS patterns while recording every transformation."""
    _capture_raw_snapshot(ev)
    msg_low = (ev.message + " " + ev.raw_excerpt).lower()
    et_low = (ev.event_id or "").lower()

    def _set(attr: str, new_val: str, rule: str) -> None:
        old_val = getattr(ev, attr)
        if old_val != new_val:
            setattr(ev, attr, new_val)
            _record_transform(ev, attr, old_val, new_val, rule)

    # Ignore placeholder version strings like 0.0.0.0 mistakenly placed in error_code
    if ev.error_code in ("0.0.0.0", "0"):
        _set("error_code", "", "strip_placeholder_error_code")

    # Separate CBS servicing logs from Windows Update network failures so limiting evidence scopes cleanly
    if ev.source.lower() == "cbs":
        _set("category", "cbs_servicing", "cbs_category_scoping")
        ev.is_aggregated_finding = True
        if not re.search(r",\s*Error\b", ev.raw_excerpt or "", re.I):
            m_lines = re.search(r"\((\d+)\s+lines", ev.message or "")
            line_cnt = m_lines.group(1) if m_lines else "excerpt"
            new_msg = (
                f"CBS log references collected during Windows Update investigation "
                f"({line_cnt} lines examined; servicing failure unverified)"
            )
            _set("message", new_msg, "cbs_unverified_template_wording")
        return

    # Require genuinely error-bearing non-zero lines in windows_update_log aggregated findings!
    if ev.source.lower() == "windows_update_log":
        ev.is_aggregated_finding = True
        ex_lines = [ln.strip() for ln in (ev.raw_excerpt or "").splitlines() if ln.strip()]
        non_zero_err_re = re.compile(
            r"(?i)(?:0x[8c][0-9a-f]{7}|\*FAILED\*|\bfailed\b(?!\s*=\s*0\b)|\berror\s+(?:0x)?[1-9a-f][0-9a-f]*\b)"
        )
        benign_zero_re = re.compile(
            r"(?i)(?:\berror\s+0\b|\bhr\s*=\s*0x?0+\b|\bcall\s+progress\b|\bupdate\s+success\b|\bfailed\s*=\s*0\b)"
        )
        error_bearing = [ln for ln in ex_lines if non_zero_err_re.search(ln) and not benign_zero_re.search(ln)]
        if error_bearing:
            if len(error_bearing) < len(ex_lines):
                new_ex = "\n".join(error_bearing[:20])
                _set("raw_excerpt", new_ex, "wu_log_filter_non_zero_errors")
        else:
            # Excerpt only had benign progress / `error 0` lines -> downgrade to supporting log reference!
            _set("severity", "info", "wu_log_supporting_reference_gate")
            _set(
                "message",
                "Windows Update supporting log reference (no non-zero error line confirmed in excerpt)",
                "wu_log_supporting_reference_gate",
            )
        return

    # Three-tier Defender classification
    if ev.source == "defender":
        if ev.event_id == "5007" and any(
            tok in msg_low for tok in ("wdconfighash", "signatureupdates", "lastquickscantime", "lastfullscantime")
        ):
            _set("category", "defender_maintenance", "defender_tier1_maintenance")
            _set("severity", "info", "defender_tier1_maintenance")
            _set("error_code", "", "defender_tier1_maintenance")
            return
        if ev.event_id == "5007" or ev.event_id in ("2001", "2003"):
            _set("category", "defender_config_change", "defender_tier2_config_change")
            _set("severity", "warning", "defender_tier2_config_change")
            if ev.error_code and not normalize_hex_code(ev.error_code).startswith(("0x8", "0xc")):
                _set("error_code", "", "defender_strip_non_hresult")
            return

    # StoreAgent WER events are Store update retries, not svchost.exe crashes
    if "storeagent" in et_low or "storeagent" in msg_low:
        _set("category", "store_update", "storeagent_classification")
        _set("severity", "warning" if "scan" in msg_low else "error", "storeagent_classification")
        _set("component", "Microsoft Store Agent", "storeagent_classification")
        if ev.fault_module and not _MODULE_NAME_RE.match(ev.fault_module):
            _set("fault_module", "", "strip_non_module_name")
        return

    # CameraStartupFailureEvent is a service/device startup timeout, not a process crash
    if "camerastartupfailureevent" in et_low or "camerastartupfailureevent" in msg_low:
        _set("category", "timeout", "camera_timeout_classification")
        _set("severity", "warning", "camera_timeout_classification")
        _set("component", "Windows Camera Service", "camera_timeout_classification")
        _set("fault_module", "", "strip_non_module_name")
        return

    # ShellViewReentered is a Windows Explorer UI warning, not a crash
    if "shellviewreentered" in et_low or "shellviewreentered" in msg_low:
        _set("category", "shell_warning", "shell_reentrancy_classification")
        _set("severity", "warning", "shell_reentrancy_classification")
        _set("component", "Windows Explorer", "shell_reentrancy_classification")
        _set("fault_module", "", "strip_non_module_name")
        _set("error_code", "", "shell_strip_error_code")
        return

    # Crashpad diagnostic logs carry app-specific identifiers (e.g. 0x3f, 0x21f), NOT Windows HRESULTs
    if "crashpad_log" in et_low or "crashpad_log" in msg_low:
        _set("category", "installer_diagnostic", "crashpad_diagnostic_classification")
        _set("severity", "warning", "crashpad_diagnostic_classification")
        _set("fault_module", "", "strip_non_module_name")
        _set("error_code", "", "crashpad_strip_app_specific_code")
        ev.error_code_type = "app_specific"
        return

    # LiveKernelEvent numeric parameters (like '1' or '80e') are not DLL/driver names
    if et_low == "livekernelevent" or "livekernelevent" in msg_low:
        _set("category", "kernel", "live_kernel_classification")
        if ev.fault_module and not _MODULE_NAME_RE.match(ev.fault_module):
            _set("fault_module", "", "strip_non_module_name")
        norm_code = normalize_hex_code(ev.error_code) if ev.error_code else ""
        if norm_code in _NON_FATAL_LKD_CODES:
            _set("severity", "warning", "non_fatal_lkd_severity")
            if ev.component.lower() in ("windows", "kernel", ""):
                _set("component", f"LiveKernelEvent ({norm_code})", "non_fatal_lkd_component")

    # Strip bogus non-module FaultModule strings without blindly turning them into OS error codes
    if ev.fault_module and not _MODULE_NAME_RE.match(ev.fault_module):
        _set("fault_module", "", "strip_non_module_name")


_LEGACY_SOURCE_STATUS_MAP: dict[str, str] = {
    "ok": "SUCCESS_WITH_EVENTS",
    "empty": "SUCCESS_NO_EVENTS",
    "skipped_permission": "ACCESS_DENIED",
    "partial": "ACCESS_DENIED",
    "unavailable": "SOURCE_UNAVAILABLE",
    "error": "COLLECTION_FAILED",
}
_FAILED_COLLECTOR_STATES = {"ACCESS_DENIED", "COLLECTION_FAILED", "COLLECTION_TIMEOUT", "SOURCE_UNAVAILABLE"}


def _normalize_source_status(status: str) -> str:
    return _LEGACY_SOURCE_STATUS_MAP.get((status or "").lower(), status)


def _summarize_changes(changes: list[ChangeEvent], collected_dt: datetime) -> list[ChangeSummary]:
    """Collapse repeated package/driver install records into the 5-state lifecycle:
    ACTIVE_FAILURE | RECOVERED | UNRESOLVED | STALE | SUCCEEDED | UNKNOWN.
    """
    grouped: dict[tuple[str, str], list[ChangeEvent]] = defaultdict(list)
    for ch in changes:
        key = (ch.name.strip().lower(), ch.change_type)
        grouped[key].append(ch)

    active_cutoff = collected_dt - timedelta(hours=48)
    stale_cutoff = collected_dt - timedelta(days=7)

    summaries: list[ChangeSummary] = []
    for (_, ctype), items in grouped.items():
        items.sort(key=lambda c: c.timestamp)
        failed = sum(1 for c in items if c.outcome == "failed")
        succeeded = sum(1 for c in items if c.outcome == "succeeded")
        last_outcome = items[-1].outcome
        last_dt = _parse_ts(items[-1].timestamp)

        if failed > 0 and last_outcome == "succeeded":
            final_outcome = "RECOVERED"
        elif last_outcome == "failed":
            if last_dt is not None and last_dt < stale_cutoff:
                final_outcome = "STALE"
            elif last_dt is not None and last_dt >= active_cutoff and failed >= 2:
                final_outcome = "ACTIVE_FAILURE"
            else:
                final_outcome = "UNRESOLVED"
        elif succeeded > 0:
            final_outcome = "SUCCEEDED"
        else:
            final_outcome = "UNKNOWN"

        kb = next((c.kb_id for c in items if c.kb_id), "")
        summaries.append(
            ChangeSummary(
                name=items[-1].name,
                change_type=ctype,
                kb_id=kb,
                total_events=len(items),
                failed_count=failed,
                succeeded_count=succeeded,
                final_outcome=final_outcome,
                first_seen=items[0].timestamp,
                last_seen=items[-1].timestamp,
            )
        )

    order = {"ACTIVE_FAILURE": 0, "UNRESOLVED": 1, "RECOVERED": 2, "STALE": 3, "UNKNOWN": 4, "SUCCEEDED": 5}
    summaries.sort(key=lambda c: (order.get(c.final_outcome, 9), -c.failed_count, c.name.lower()))
    return summaries


def _builtin_apriori(
    baskets: list[list[str]],
    min_support_count: int = 2,
    min_confidence: float = 0.5,
    min_interest: float = 0.08,
) -> list[AssociationRule]:
    n = len(baskets)
    if n < 2:
        return []
    bsets = [frozenset(b) for b in baskets if len(b) >= 2]
    if not bsets:
        return []

    item_counts: Counter[str] = Counter()
    for b in bsets:
        for item in b:
            item_counts[item] += 1

    freq_items = [it for it, c in item_counts.items() if c >= min_support_count]
    if len(freq_items) < 2 or len(freq_items) > 120:
        return []

    pair_counts: Counter[tuple[str, str]] = Counter()
    for b in bsets:
        present = sorted(it for it in freq_items if it in b)
        for pair in combinations(present, 2):
            pair_counts[pair] += 1

    rules: list[AssociationRule] = []
    for (a, b), sup_ab in pair_counts.items():
        if sup_ab < min_support_count:
            continue
        for ant, cons in ((a, b), (b, a)):
            conf = sup_ab / item_counts[ant]
            p_cons = item_counts[cons] / n
            interest = conf - p_cons
            if conf >= min_confidence and interest >= min_interest:
                rules.append(
                    AssociationRule(
                        antecedent=[ant],
                        consequent=cons,
                        support_count=sup_ab,
                        support=round(sup_ab / n, 4),
                        confidence=round(conf, 4),
                        interest=round(interest, 4),
                        engine="builtin",
                    )
                )

    rules.sort(key=lambda r: (r.interest, r.confidence, r.support_count), reverse=True)
    return rules[:12]


def _detect_perf_outliers(
    samples: list[PerfSample],
    cfg: OSDTConfig,
    mcp_hooks: MCPHookManager,
) -> dict[str, Any]:
    by_phase: dict[str, list[PerfSample]] = defaultdict(list)
    for s in samples:
        if s.total_ms > 0:
            by_phase[s.phase_type].append(s)

    summary: dict[str, Any] = {"phases": {}, "outlier_count": 0, "degraded_count": 0}

    mcp_outlier_indices: set[int] = set()
    boot_samples = [s for s in samples if s.phase_type == "boot" and s.total_ms > 0]
    if len(boot_samples) >= 8 and mcp_hooks.has_hook("perf_outliers"):
        recs = [
            {
                "total_ms": s.total_ms,
                "main_path_ms": s.main_path_ms or s.total_ms,
                "post_boot_ms": s.post_boot_ms,
                "culprit_delta_ms": s.culprit_delta_ms,
            }
            for s in boot_samples
        ]
        mcp_res = mcp_hooks.call_hook(
            "perf_outliers",
            {
                "records": recs,
                "feature_cols": ["total_ms", "main_path_ms", "post_boot_ms", "culprit_delta_ms"],
                "min_pts": 4,
                "scale_features": True,
            },
        )
        if isinstance(mcp_res, dict):
            clusters = (
                mcp_res.get("assignments")
                or mcp_res.get("clusters")
                or mcp_res.get("cluster_assignments")
                or []
            )
            if isinstance(clusters, list) and len(clusters) == len(boot_samples):
                for idx, cid in enumerate(clusters):
                    if cid == 0 or cid == -1:
                        mcp_outlier_indices.add(idx)

    boot_idx_map = {id(s): i for i, s in enumerate(boot_samples)}

    for phase, items in by_phase.items():
        vals = [s.total_ms for s in items]
        med = statistics.median(vals)
        deviations = [abs(v - med) for v in vals]
        mad = statistics.median(deviations) if deviations else 0.0
        robust_sigma = 1.4826 * mad if mad > 0 else (statistics.stdev(vals) if len(vals) > 1 else 0.0)
        p90 = sorted(vals)[min(len(vals) - 1, int(math.floor(0.9 * len(vals))))]

        phase_outliers = 0
        for s in items:
            ratio = s.total_ms / med if med > 0 else 1.0
            delta = s.total_ms - med
            is_ratio_reg = (
                ratio >= cfg.gatekeeper.boot_regression_ratio
                and delta >= cfg.gatekeeper.boot_regression_min_delta_ms
            )
            is_mad_outlier = robust_sigma > 0 and (s.total_ms - med) > max(3.5 * robust_sigma, 4000.0)
            is_mcp_outlier = boot_idx_map.get(id(s), -1) in mcp_outlier_indices

            if is_ratio_reg or is_mad_outlier or is_mcp_outlier:
                s.is_outlier = True
                methods = []
                if is_ratio_reg:
                    methods.append("median_ratio")
                if is_mad_outlier:
                    methods.append("robust_mad")
                if is_mcp_outlier:
                    methods.append("mcp_dbscan")
                s.outlier_method = "+".join(methods)
                phase_outliers += 1

        summary["phases"][phase] = {
            "count": len(items),
            "median_ms": round(med, 1),
            "p90_ms": round(p90, 1),
            "max_ms": round(max(vals), 1),
            "latest_ms": round(items[-1].total_ms, 1),
            "outliers": phase_outliers,
        }
        summary["outlier_count"] += phase_outliers

    summary["degraded_count"] = sum(1 for s in samples if s.is_degraded or s.is_outlier)
    return summary


def _summarize_stability(collection: CollectionResult) -> dict[str, Any]:
    pts = sorted(collection.stability_points, key=lambda p: p.timestamp)
    if not pts:
        return {"available": False}
    latest = pts[-1].index
    baseline_window = [p.index for p in pts[:-2]] or [p.index for p in pts]
    baseline_med = statistics.median(baseline_window)
    delta = round(latest - baseline_med, 2)
    return {
        "available": True,
        "days_tracked": len(pts),
        "latest_index": round(latest, 2),
        "baseline_median": round(baseline_med, 2),
        "min_index": round(min(p.index for p in pts), 2),
        "delta_from_baseline": delta,
    }


def _deduplicate_events(
    events: list[IncidentEvent],
    os_family: str,
    collected_at: str,
    seen_history: dict[str, dict[str, Any]],
    known_occurrences: dict[str, dict[str, Any]],
    prior_run_at: str | None,
    mcp_hooks: MCPHookManager,
    store: StateStore | None,
    allow_online_lookup: bool,
    signature_algo_version: str = SIGNATURE_ALGO_VERSION,
    signature_equivalences: dict[str, list[dict[str, Any]]] | None = None,
) -> list[DeduplicatedSignature]:
    miner = DrainTemplateMiner(sim_threshold=0.6)
    groups: dict[str, list[tuple[IncidentEvent, Any, str]]] = defaultdict(list)
    prior_run_dt = _parse_ts(prior_run_at) if prior_run_at else None
    eq_map = signature_equivalences or {}

    # Build anchor-key fallback lookup over seen_history so signature algo upgrades preserve continuity!
    seen_by_anchor: dict[str, tuple[str, dict[str, Any]]] = {}
    for old_sid, meta in seen_history.items():
        ak = str(meta.get("canonical_anchor_key") or "")
        if ak:
            seen_by_anchor[ak] = (old_sid, meta)

    for ev in events:
        cluster = miner.add_message(ev.message)
        norm_code = normalize_hex_code(ev.error_code) if ev.error_code else ""
        canonical_anchor = "|".join(
            [
                ev.category.lower(),
                ev.component.lower(),
                ev.fault_module.lower(),
                norm_code.lower(),
                ev.kb_id.upper(),
                "agg" if ev.is_aggregated_finding else "evt",
            ]
        )
        key_parts = [
            canonical_anchor,
            cluster.cluster_id,
        ]
        if signature_algo_version != "1.0.0":
            key_parts.append(f"algo:{signature_algo_version}")
        sig_id = hashlib.sha256("|".join(key_parts).encode("utf-8")).hexdigest()[:12]
        groups[sig_id].append((ev, cluster, canonical_anchor))

    signatures: list[DeduplicatedSignature] = []
    for sig_id, items in groups.items():
        items.sort(key=lambda pair: pair[0].timestamp)
        first_ev = items[0][0]
        last_ev = items[-1][0]
        cluster = items[-1][1]
        canonical_anchor = items[0][2]
        best_sev = max((p[0].severity for p in items), key=lambda s: _SEV_WEIGHT.get(s, 0.5))
        sources = sorted({p[0].source for p in items})
        ev_ids = [p[0].evidence_id for p in items if p[0].evidence_id]
        is_agg = all(p[0].is_aggregated_finding for p in items)
        code = normalize_hex_code(first_ev.error_code) if first_ev.error_code else ""
        code_type = first_ev.error_code_type or classify_error_code_type(code, first_ev.source, first_ev.event_id)

        code_info = resolve_error_code(
            raw_code=code or first_ev.error_code,
            os_family=os_family,
            source=first_ev.source,
            event_id=first_ev.event_id,
            code_type=code_type,
            store=store,
            mcp_hooks=mcp_hooks,
            allow_online_lookup=allow_online_lookup,
        )
        meaning = (code_info.meaning if code_info else "") or first_ev.error_meaning
        plain = code_info.plain_english if code_info else ""
        doc_url = code_info.doc_url if code_info else ""

        # Overlapping-window deduplication + 4 distinct timestamps
        unseen_new_occurring = 0
        unseen_historical = 0
        earliest_obs = collected_at
        has_real_prior = bool(seen_history) and prior_run_dt is not None
        for ev, _, _ in items:
            prev_occ = known_occurrences.get(ev.evidence_id)
            if prev_occ is not None:
                occ_first_obs = str(prev_occ.get("first_observed_at") or collected_at)
                ev.first_observed_at = occ_first_obs
                if occ_first_obs < earliest_obs:
                    earliest_obs = occ_first_obs
            else:
                ev.first_observed_at = collected_at
                ev_dt = _parse_ts(ev.timestamp)
                if has_real_prior and ev_dt is not None and ev_dt < prior_run_dt:
                    unseen_historical += 1
                else:
                    unseen_new_occurring += 1

        # Match prior history directly OR via canonical_anchor_key equivalence (survives signature algo upgrades!)
        legacy_ids: list[str] = []
        prev = seen_history.get(sig_id)
        if prev is None and canonical_anchor:
            eq_hit = seen_by_anchor.get(canonical_anchor)
            if eq_hit is not None:
                old_sid, prev = eq_hit
                if old_sid != sig_id:
                    legacy_ids.append(old_sid)
            else:
                for eq in eq_map.get(canonical_anchor) or []:
                    old_sid = str(eq.get("signature_id", ""))
                    if old_sid and old_sid in seen_history:
                        prev = seen_history[old_sid]
                        if old_sid != sig_id:
                            legacy_ids.append(old_sid)
                        break

        cur_cnt = len(items)
        if prev is None:
            prev_cnt = 0
            delta = unseen_new_occurring if has_real_prior else cur_cnt
            delta_pct = None
            runs_unres = 1
            if has_real_prior and unseen_new_occurring == 0 and unseen_historical > 0:
                lifecycle = "HISTORICAL_DISCOVERY"
                is_new = False
            else:
                lifecycle = "NEW"
                is_new = True
            first_obs_ts = collected_at
        else:
            prev_cnt = int(prev.get("last_count", 0))
            runs_unres = int(prev.get("total_runs_seen", 1)) + 1
            first_obs_ts = str(prev.get("first_observed_at") or earliest_obs or collected_at)
            # When identical evidence is rescanned, unseen_new_occurring == 0 -> NO false worsening!
            if known_occurrences:
                delta = unseen_new_occurring
            else:
                delta = cur_cnt - prev_cnt
            delta_pct = round(((cur_cnt - prev_cnt) / prev_cnt) * 100.0, 1) if prev_cnt > 0 else None

            if unseen_new_occurring == 0 and cur_cnt == prev_cnt and known_occurrences:
                lifecycle = "PERSISTENT"
                is_new = False
            elif (cur_cnt - prev_cnt) >= 2 and (prev_cnt == 0 or ((cur_cnt - prev_cnt) / prev_cnt) >= 0.5) and (not known_occurrences or unseen_new_occurring > 0):
                lifecycle = "WORSENING"
                is_new = True
            elif prev_cnt > 0 and (cur_cnt - prev_cnt) < 0 and abs(cur_cnt - prev_cnt) / prev_cnt >= 0.5:
                lifecycle = "RECOVERING"
                is_new = False
            elif runs_unres >= 2:
                lifecycle = "PERSISTENT"
                is_new = unseen_new_occurring > 0
            else:
                lifecycle = "RECURRING"
                is_new = unseen_new_occurring > 0

        signatures.append(
            DeduplicatedSignature(
                signature_id=sig_id,
                category=first_ev.category,
                severity=best_sev,
                component=first_ev.component or first_ev.fault_module or "unknown",
                fault_module=first_ev.fault_module,
                error_code=code,
                error_meaning=meaning,
                kb_id=first_ev.kb_id,
                template=cluster.render_template(),
                count=cur_cnt,
                first_seen=first_ev.event_window_start or first_ev.timestamp,
                last_seen=last_ev.event_window_end or last_ev.timestamp,
                sources=sources,
                slot_stats=cluster.summarize_slots(),
                exemplar_excerpt=last_ev.raw_excerpt or last_ev.message,
                is_new_since_last_run=is_new,
                plain_english=plain,
                doc_url=doc_url,
                error_code_type=code_type,
                lifecycle=lifecycle,
                previous_count=prev_cnt,
                delta_count=delta,
                delta_pct=delta_pct,
                runs_unresolved=runs_unres,
                first_observed_at=first_obs_ts,
                last_observed_at=collected_at,
                evidence_ids=ev_ids,
                is_aggregated_finding=is_agg,
                signature_algo_version=signature_algo_version,
                canonical_anchor_key=canonical_anchor,
                legacy_signature_ids=sorted(set(legacy_ids)),
            )
        )

    if len(signatures) >= 2 and mcp_hooks.has_hook("fuzzy_dedupe"):
        docs = [
            {
                "id": s.signature_id,
                "text": f"{s.category} {s.component} {s.fault_module} {s.error_code} {s.kb_id} {s.template}",
            }
            for s in signatures
        ]
        mcp_res = mcp_hooks.call_hook(
            "fuzzy_dedupe",
            {"documents": docs, "shingle_k": 5, "num_hashes": 100, "target_threshold": 0.82},
        )
        if isinstance(mcp_res, dict) and isinstance(mcp_res.get("verified_matches"), list):
            sig_map = {s.signature_id: s for s in signatures}
            merged_away: set[str] = set()
            for match in mcp_res["verified_matches"]:
                a, b = str(match.get("doc_a", "")), str(match.get("doc_b", ""))
                if a in sig_map and b in sig_map and a not in merged_away and b not in merged_away:
                    sa, sb = sig_map[a], sig_map[b]
                    # Strict evidence-integrity guard: NEVER merge signatures with distinct error codes,
                    # fault modules, or discrete-vs-aggregated kinds!
                    if (
                        sa.category == sb.category
                        and sa.kb_id == sb.kb_id
                        and sa.component.lower() == sb.component.lower()
                        and sa.error_code.lower() == sb.error_code.lower()
                        and sa.fault_module.lower() == sb.fault_module.lower()
                        and sa.is_aggregated_finding == sb.is_aggregated_finding
                    ):
                        sa.count += sb.count
                        sa.first_seen = min(sa.first_seen, sb.first_seen)
                        sa.last_seen = max(sa.last_seen, sb.last_seen)
                        sa.sources = sorted(set(sa.sources) | set(sb.sources))
                        sa.evidence_ids = list(dict.fromkeys(sa.evidence_ids + sb.evidence_ids))
                        sa.legacy_signature_ids = sorted(
                            set(sa.legacy_signature_ids) | set(sb.legacy_signature_ids) | {sb.signature_id}
                        )
                        sa.is_new_since_last_run = sa.is_new_since_last_run or sb.is_new_since_last_run
                        merged_away.add(b)
            signatures = [s for s in signatures if s.signature_id not in merged_away]

    signatures.sort(
        key=lambda s: (_SEV_WEIGHT.get(s.severity, 1.0) * math.log2(s.count + 1), s.count, s.last_seen),
        reverse=True,
    )
    return signatures


def _is_trivial_rule(rule: AssociationRule) -> bool:
    """Filter out tautological single-event metadata rules (e.g. code:0x80240438 -> comp:windowsupdateclient)."""
    all_toks = list(rule.antecedent) + [rule.consequent]
    prefixes = {t.split(":", 1)[0] for t in all_toks if ":" in t}
    # Rules that only relate an event's own code/cat/comp without involving perf, change, kb, or two distinct components
    has_cross_signal = bool(prefixes & {"perf", "change", "kb"})
    comp_tokens = [t for t in all_toks if t.startswith(("comp:", "mod:"))]
    has_two_distinct_comps = len(set(comp_tokens)) >= 2
    return not (has_cross_signal or has_two_distinct_comps)


def _mine_co_occurrence(
    events: list[IncidentEvent],
    perf_samples: list[PerfSample],
    changes: list[ChangeEvent],
    window_minutes: int,
    mcp_hooks: MCPHookManager,
) -> list[AssociationRule]:
    buckets: dict[int, set[str]] = defaultdict(set)
    bucket_secs = max(60, window_minutes * 60)

    for ev in events:
        if ev.severity == "info" or ev.category in ("defender_maintenance", "defender_config_change"):
            continue
        dt = _parse_ts(ev.timestamp)
        if dt is None:
            continue
        bkey = int(dt.timestamp()) // bucket_secs
        if ev.component:
            buckets[bkey].add(f"comp:{ev.component.lower()}")
        if ev.fault_module and ev.fault_module.lower() != ev.component.lower():
            buckets[bkey].add(f"mod:{ev.fault_module.lower()}")
        if ev.kb_id:
            buckets[bkey].add(f"kb:{ev.kb_id.upper()}")

    for p in perf_samples:
        if p.is_outlier or p.is_degraded:
            dt = _parse_ts(p.timestamp)
            if dt is None:
                continue
            bkey = int(dt.timestamp()) // bucket_secs
            buckets[bkey].add(f"perf:{p.phase_type}_slow")
            if p.culprit_component:
                buckets[bkey].add(f"comp:{p.culprit_component.lower()}")

    for c in changes:
        if c.outcome != "failed":
            continue
        dt = _parse_ts(c.timestamp)
        if dt is None:
            continue
        bkey = int(dt.timestamp()) // bucket_secs
        buckets[bkey].add(f"change:{c.change_type}")
        if c.kb_id:
            buckets[bkey].add(f"kb:{c.kb_id.upper()}")

    baskets = [sorted(tokens) for tokens in buckets.values() if len(tokens) >= 2]
    if len(baskets) < 2:
        return []

    raw_rules: list[AssociationRule]
    if mcp_hooks.has_hook("co_occurrence"):
        mcp_res = mcp_hooks.call_hook(
            "co_occurrence",
            {
                "baskets": baskets,
                "min_support": 2,
                "min_confidence": 0.5,
                "min_interest": 0.05,
                "max_itemset_size": 3,
            },
        )
        if isinstance(mcp_res, dict) and isinstance(mcp_res.get("rules"), list):
            raw_rules = [
                AssociationRule(
                    antecedent=[str(x) for x in (r.get("antecedent") or [])],
                    consequent=str(r.get("consequent", "")),
                    support_count=int(r.get("support_count", 0)),
                    support=float(r.get("support", 0.0)),
                    confidence=float(r.get("confidence", 0.0)),
                    interest=float(r.get("interest", 0.0)),
                    engine="mcp",
                )
                for r in mcp_res["rules"]
            ]
        else:
            raw_rules = _builtin_apriori(baskets, min_support_count=2, min_confidence=0.5, min_interest=0.05)
    else:
        raw_rules = _builtin_apriori(baskets, min_support_count=2, min_confidence=0.5, min_interest=0.05)

    filtered = [r for r in raw_rules if not _is_trivial_rule(r)]
    return filtered[:10]


def _bundle_anchor(sig: DeduplicatedSignature) -> tuple[str, str]:
    """Deterministic grouping anchor so unrelated apps never merge into one giant bundle."""
    if sig.kb_id:
        return (f"kb:{sig.kb_id.upper()}", f"{sig.kb_id.upper()}: Update Failure")
    if sig.category == "defender_maintenance":
        return ("defender_maintenance", "Microsoft Defender: Routine Config Updates")
    if sig.category == "defender_config_change":
        return ("defender_config_change", "Microsoft Defender: Config Changes Requiring Verification")
    if sig.category == "store_update":
        return ("microsoft_store", "Microsoft Store: App Update Failures")
    if sig.category == "timeout":
        return (f"timeout:{sig.component.lower()}", f"{sig.component}: Startup / Operation Timeout")
    if sig.category == "shell_warning":
        return (f"shell:{sig.component.lower()}", f"{sig.component}: Shell View Reentrancy")
    if sig.category == "installer_diagnostic":
        return (f"instdiag:{sig.component.lower()}", f"{sig.component}: Installer Diagnostic Log")
    if sig.category == "cbs_servicing":
        return ("windows_cbs", "Windows Servicing (CBS): Component Log Reference")
    if sig.category == "update_failure":
        if "cbs" in sig.sources:
            return ("windows_cbs", "Windows Servicing (CBS): Component Log Reference")
        return ("windows_update", "Windows Update: Check / Install Failures")

    fam = _vendor_family(f"{sig.component} {sig.fault_module} {sig.template}")
    if fam:
        labels = {
            "asus_armoury": "ASUS Armoury Crate / Utilities",
            "microsoft_store": "Microsoft Store Agent",
            "microsoft_edge": "Microsoft Edge Installer",
            "nvidia_gpu": "NVIDIA Display Driver (nvlddmkm.sys)",
            "amd_gpu": "AMD Display Driver",
            "intel_gpu": "Intel Display Driver",
        }
        return (f"fam:{fam}", f"{labels.get(fam, fam)}: {sig.category.replace('_', ' ').title()}")

    if sig.category == "kernel":
        mod = sig.fault_module.lower() if sig.fault_module else "live_kernel"
        return (f"kernel:{mod}", f"Kernel / Graphics Events ({sig.fault_module or sig.error_code or 'System'})")

    comp_clean = (sig.component or "unknown").strip()
    return (
        f"comp:{comp_clean.lower()}:{sig.category}",
        f"{comp_clean}: {sig.category.replace('_', ' ').title()}",
    )


def _correlate_bundles(
    signatures: list[DeduplicatedSignature],
    perf_samples: list[PerfSample],
    change_summaries: list[ChangeSummary],
    os_family: str,
    window_minutes: int,
    collected_at: str = "",
    feedback_map: dict[str, dict[str, Any]] | None = None,
    system_snapshot: dict[str, Any] | None = None,
    sources: list[Any] | None = None,
) -> list[IncidentBundle]:
    """Group signatures cleanly by stable anchor, tracking durable incident_id, limiting evidence, and open questions."""
    by_anchor: dict[str, IncidentBundle] = {}
    window_secs = max(60, window_minutes * 60)
    fb_lookup = feedback_map or {}

    def sig_keys(s: DeduplicatedSignature) -> set[str]:
        keys: dict[str, str] = {}
        if s.kb_id:
            keys[s.kb_id.lower()] = s.kb_id.upper()
        if s.fault_module:
            keys.setdefault(s.fault_module.lower(), s.fault_module.lower())
        if s.component and s.component.lower() not in ("unknown", "system", "windows"):
            keys.setdefault(s.component.lower(), s.component.lower())
        fam = _vendor_family(f"{s.component} {s.fault_module}")
        if fam:
            keys.setdefault(fam, fam)
        return set(keys.values())

    for sig in signatures:
        anchor_id, title = _bundle_anchor(sig)
        skeys = sig_keys(sig)
        b = by_anchor.get(anchor_id)
        if b is None:
            if sig.error_code and sig.error_code not in title:
                title = f"{title} ({sig.error_code})"
            inc_id = _stable_incident_id(anchor_id)
            b = IncidentBundle(
                bundle_id="B00",
                incident_id=inc_id,
                title=title,
                severity_score=0.0,
                severity_label="low",
                window_start=sig.first_seen,
                window_end=sig.last_seen,
                first_observed_at=sig.first_observed_at,
                last_observed_at=sig.last_observed_at,
                shared_keys=sorted(skeys),
                signatures=[sig],
                evidence_excerpts=[sig.exemplar_excerpt] if sig.exemplar_excerpt else [],
                user_feedback=dict(fb_lookup.get(inc_id) or {}),
            )
            by_anchor[anchor_id] = b
        else:
            b.signatures.append(sig)
            b.window_start = min(b.window_start, sig.first_seen)
            b.window_end = max(b.window_end, sig.last_seen)
            if sig.first_observed_at and (not b.first_observed_at or sig.first_observed_at < b.first_observed_at):
                b.first_observed_at = sig.first_observed_at
            if sig.last_observed_at and sig.last_observed_at > b.last_observed_at:
                b.last_observed_at = sig.last_observed_at
            merged = {k.lower(): k for k in b.shared_keys}
            for k in skeys:
                merged.setdefault(k.lower(), k)
            b.shared_keys = sorted(merged.values())
            if sig.exemplar_excerpt and sig.exemplar_excerpt not in b.evidence_excerpts:
                b.evidence_excerpts.append(sig.exemplar_excerpt)

    bundles = list(by_anchor.values())

    # Attach correlated performance anomalies strictly by culprit match or tight temporal proximity
    anomalous_perf = [p for p in perf_samples if p.is_outlier or p.is_degraded]
    unassigned_perf: list[PerfSample] = []
    for p in anomalous_perf:
        pdt = _parse_ts(p.timestamp)
        attached = False
        for b in bundles:
            b_keys = {k.lower() for k in b.shared_keys}
            b_start_dt = _parse_ts(b.window_start)
            b_end_dt = _parse_ts(b.window_end)
            culprit_match = bool(p.culprit_component and p.culprit_component.lower() in b_keys)
            time_match = bool(
                pdt and b_start_dt and b_end_dt
                and (b_start_dt.timestamp() - window_secs) <= pdt.timestamp() <= (b_end_dt.timestamp() + window_secs)
            )
            if culprit_match or time_match:
                b.related_perf_anomalies.append(p)
                attached = True
        if not attached:
            unassigned_perf.append(p)

    if unassigned_perf:
        unassigned_perf.sort(key=lambda p: p.timestamp)
        culprits = sorted({p.culprit_component for p in unassigned_perf if p.culprit_component})
        bundles.append(
            IncidentBundle(
                bundle_id="B00",
                title=f"Performance Regression ({unassigned_perf[0].phase_type}: {', '.join(culprits[:2]) or 'system'})",
                severity_score=0.0,
                severity_label="medium",
                window_start=unassigned_perf[0].timestamp,
                window_end=unassigned_perf[-1].timestamp,
                shared_keys=culprits,
                related_perf_anomalies=unassigned_perf,
            )
        )

    # Attach ONLY deduplicated, genuinely matching ChangeSummaries (never 100 unrelated Store runtimes!)
    for b in bundles:
        b_keys = {k.lower() for k in b.shared_keys}
        b_cats = {s.category for s in b.signatures}
        b_fams = {_vendor_family(k) for k in b_keys} - {""}
        b_start_dt = _parse_ts(b.window_start)
        b_end_dt = _parse_ts(b.window_end)

        for cs in change_summaries:
            # Skip routine succeeded unrelated changes unless exact KB/vendor match
            cs_low = cs.name.lower()
            cs_fam = _vendor_family(cs.name)
            kb_match = bool(cs.kb_id and cs.kb_id.lower() in b_keys)
            fam_match = bool(cs_fam and cs_fam in b_fams)
            name_match = any(k in cs_low for k in b_keys if len(k) >= 5 and k not in ("windows", "system"))

            is_store_bundle = "store_update" in b_cats and cs.final_outcome in ("ACTIVE_FAILURE", "UNRESOLVED", "RECOVERED")
            is_wu_bundle = "update_failure" in b_cats and cs.change_type == "os_update" and cs.final_outcome in ("ACTIVE_FAILURE", "UNRESOLVED", "RECOVERED")

            cs_last_dt = _parse_ts(cs.last_seen)
            cs_first_dt = _parse_ts(cs.first_seen)
            post_pad = 48 * 3600 if cs.final_outcome == "RECOVERED" else 2 * 3600
            near_window = bool(
                b_start_dt and b_end_dt and (
                    (cs_last_dt and (b_start_dt.timestamp() - 48 * 3600) <= cs_last_dt.timestamp() <= (b_end_dt.timestamp() + post_pad))
                    or (cs_first_dt and (b_start_dt.timestamp() - 48 * 3600) <= cs_first_dt.timestamp() <= (b_end_dt.timestamp() + 2 * 3600))
                )
            )
            if (kb_match or fam_match or name_match or is_store_bundle or is_wu_bundle) and near_window:
                b.change_summaries.append(cs)

        # Keep concise top 8 change summaries per bundle
        b.change_summaries = b.change_summaries[:8]

        # CBS verification gate: require an actual `, Error` line in CBS excerpts before asserting servicing failure
        b_sources = {src for s in b.signatures for src in s.sources}
        b.source_level = max(
            (s.severity for s in b.signatures),
            key=lambda s: _SEV_WEIGHT.get(s, 0.2),
            default="info",
        )
        if "cbs" in b_sources:
            joined_ex = "\n".join(b.evidence_excerpts)
            has_real_cbs_err = bool(re.search(r",\s*Error\b", joined_ex, re.I))
            if not has_real_cbs_err:
                b.verification_status = "unverified"
                b.title = b.title.replace("Component Log Reference", "Unverified Component Log Reference")
                b.verification_note = (
                    "CBS excerpt contains informational/applicability lines without a confirmed `, Error` line; "
                    "inspect CBS.log directly before running DISM repairs."
                )

        # Calibrated severity scoring (never label routine warnings/info or unverified CBS as "critical")
        has_critical_sig = any(s.severity == "critical" for s in b.signatures)
        has_error_sig = any(s.severity == "error" for s in b.signatures)
        has_active_pkg = any(c.final_outcome == "ACTIVE_FAILURE" for c in b.change_summaries)
        has_unres_pkg = any(c.final_outcome == "UNRESOLVED" for c in b.change_summaries)
        is_maintenance_only = bool(b.signatures) and all(s.category == "defender_maintenance" for s in b.signatures)
        total_faults = sum(s.count for s in b.signatures)

        sig_score = sum(_SEV_WEIGHT.get(s.severity, 0.5) * (1.0 + math.log2(min(s.count, 32) + 1)) for s in b.signatures)
        perf_score = 2.5 * len(b.related_perf_anomalies)
        change_bonus = 1.5 if has_active_pkg else (0.75 if has_unres_pkg else 0.0)
        b.severity_score = round(sig_score + perf_score + change_bonus, 2)

        if is_maintenance_only:
            b.severity_label = "low"
            b.severity_score = min(b.severity_score, 1.5)
        elif b.verification_status == "unverified":
            b.severity_label = "medium"
            b.severity_score = min(b.severity_score, 4.0)
        elif has_critical_sig or (has_error_sig and b.related_perf_anomalies and total_faults >= 2):
            b.severity_label = "critical"
        elif has_error_sig and (total_faults >= 2 or has_active_pkg or b.related_perf_anomalies or "update_failure" in b_cats):
            b.severity_label = "high"
        elif has_error_sig or b.related_perf_anomalies or total_faults >= 3:
            b.severity_label = "medium"
        else:
            b.severity_label = "low"

        # Deterministic verified observations + separate unconfirmed interpretations + evidence-gap-driven READ_ONLY checks
        advice = advise_bundle(
            b,
            os_family=os_family,
            system_snapshot=system_snapshot,
            sources=sources,
        )
        b.urgency = advice.urgency
        b.plain_english_summary = advice.plain_english
        b.unconfirmed_interpretations = list(advice.unconfirmed_interpretations)
        b.recommended_checks = advice.read_only_checks
        b.recommended_check_details = [c.to_dict() for c in advice.check_details]

        # Separate activity_classification from root_cause_status!
        # Routine maintenance classification requires every constituent signature to have matched the maintenance rule
        # and STILL keeps root_cause_status = "Unknown" (classification != confirmed causal diagnosis).
        if b.verification_status == "unverified":
            b.activity_classification = "UNVERIFIED_REFERENCE"
        elif is_maintenance_only:
            b.activity_classification = "ROUTINE_MAINTENANCE"
        elif "defender_config_change" in b_cats:
            b.activity_classification = "CONFIG_CHANGE"
        else:
            b.activity_classification = "FAULT_OBSERVATION"

        # Separate Evidence Strength vs Root-Cause Status (root cause is UNKNOWN unless independently established!)
        if b.verification_status == "unverified":
            b.evidence_strength = "Weak"
            b.root_cause_status = "Unknown"
        elif is_maintenance_only:
            b.evidence_strength = "Moderate"
            b.root_cause_status = "Unknown"
        elif total_faults >= 3 or (b.related_perf_anomalies and has_error_sig) or has_critical_sig:
            b.evidence_strength = "Strong"
            b.root_cause_status = (
                "Confirmed"
                if (has_critical_sig and ("security" in b_cats or "hardware" in b_cats))
                else "Unknown"
            )
        elif total_faults >= 2 or any(s.error_meaning for s in b.signatures):
            b.evidence_strength = "Moderate"
            b.root_cause_status = "Unknown"
        else:
            b.evidence_strength = "Weak"
            b.root_cause_status = "Unknown"

        # Separate discrete event_count from aggregated_log_finding_count (prevents double counting!)
        b.event_count = sum(s.count for s in b.signatures if not s.is_aggregated_finding)
        b.aggregated_log_finding_count = sum(s.count for s in b.signatures if s.is_aggregated_finding)
        # Preserve ALL canonical evidence IDs for accurate sampling math & traceability
        b.evidence_ids = list(dict.fromkeys(eid for s in b.signatures for eid in s.evidence_ids))
        b.finding_generated_at = collected_at or b.last_observed_at or b.window_end
        total_faults = b.event_count if b.event_count > 0 else b.aggregated_log_finding_count

        # Build strictly scoped limiting/contradictory observations with explicit rule & evidence links
        recovered_all = [c for c in change_summaries if c.final_outcome == "RECOVERED"]
        succeeded_defender = any(
            c.final_outcome in ("SUCCEEDED", "RECOVERED") and "defender" in c.name.lower()
            for c in change_summaries
        )
        if "cbs_servicing" in b_cats:
            if b.verification_status == "unverified":
                attach_scoped_limiting_observation(
                    b,
                    b.verification_note,
                    rule="cbs_unverified_excerpt_gate",
                    linked_evidence_ids=b.evidence_ids[:5],
                    scope="bundle_evidence",
                )
            else:
                attach_scoped_limiting_observation(
                    b,
                    "Not established: CBS error lines require DISM /CheckHealth to confirm component store corruption.",
                    rule="cbs_dism_verification_required",
                    linked_evidence_ids=b.evidence_ids[:5],
                    scope="bundle_evidence",
                )
            b.open_questions.append("Does CBS.log contain a confirmed `, Error` line tied to a specific failed KB package?")
        elif "update_failure" in b_cats:
            if succeeded_defender:
                attach_scoped_limiting_observation(
                    b,
                    "Also observed: Microsoft Defender intelligence updates succeeded during the same period.",
                    rule="wu_defender_updates_succeeded",
                    linked_evidence_ids=b.evidence_ids[:5],
                    scope="system_change_context",
                )
            if recovered_all:
                attach_scoped_limiting_observation(
                    b,
                    f"Also observed: {len(recovered_all)} package(s) later succeeded after earlier failures.",
                    rule="wu_packages_recovered",
                    linked_evidence_ids=b.evidence_ids[:5],
                    scope="system_change_context",
                )
            attach_scoped_limiting_observation(
                b,
                "Not collected: router/firewall block logs proving network interference.",
                rule="wu_missing_firewall_logs",
                linked_evidence_ids=[],
                scope="collection_gap",
            )
            b.open_questions.append("Are update failures caused by transient network/DNS filtering, servicing state, or local WU cache?")
        elif "defender_config_change" in b_cats:
            attach_scoped_limiting_observation(
                b,
                "Not established: registry value change alone does not prove disabled protection or malware.",
                rule="defender_5007_not_proof",
                linked_evidence_ids=b.evidence_ids[:5],
                scope="bundle_evidence",
            )
            b.open_questions.append("Are Real-Time Protection, Tamper Protection, and Defender exclusions currently in expected state?")
        elif any(k in b.title.lower() for k in ("asus", "armoury")):
            attach_scoped_limiting_observation(
                b,
                "Not excluded: underlying OS dependencies or hardware factors have not been ruled out.",
                rule="asus_non_exclusion_caveat",
                linked_evidence_ids=b.evidence_ids[:5],
                scope="bundle_evidence",
            )
            b.open_questions.append("Did the ASUS crashes precede or follow the unresolved ASUS component install failures?")
        elif b.verification_status == "unverified":
            attach_scoped_limiting_observation(
                b,
                b.verification_note,
                rule="generic_unverified_gate",
                linked_evidence_ids=b.evidence_ids[:5],
                scope="bundle_evidence",
            )
            b.open_questions.append("Can direct log inspection confirm an actual error entry for this unverified finding?")

        b.open_questions = list(dict.fromkeys(b.open_questions))

        # Roll up longitudinal lifecycle across constituent signatures
        lc_priority = {
            "WORSENING": 6,
            "NEW": 5,
            "PERSISTENT": 4,
            "RECURRING": 3,
            "HISTORICAL_DISCOVERY": 2,
            "RECOVERING": 1,
        }
        b.lifecycle = max((s.lifecycle for s in b.signatures), key=lambda l: lc_priority.get(l, 0), default="NEW")

        # Separate severity from urgency: a purely historical discovery with no active failures
        # is never escalated to immediate `fix_now` urgency automatically.
        if b.lifecycle == "HISTORICAL_DISCOVERY" and not has_active_pkg and b.urgency == "fix_now":
            b.urgency = "monitor"

        # Single-source-of-truth canonical facts dict shared by Overview, Bundles, Charts, and Escalation
        b.canonical_facts = {
            "incident_id": b.incident_id,
            "component": b.signatures[0].component if b.signatures else b.title,
            "incident_type": sorted(b_cats)[0] if b_cats else "performance",
            "activity_classification": b.activity_classification,
            "event_count": b.event_count,
            "aggregated_log_finding_count": b.aggregated_log_finding_count,
            "distinct_signatures": len(b.signatures),
            "active_package_failures": sum(1 for c in b.change_summaries if c.final_outcome == "ACTIVE_FAILURE"),
            "unresolved_packages": sum(1 for c in b.change_summaries if c.final_outcome == "UNRESOLVED"),
            "recovered_packages": sum(1 for c in b.change_summaries if c.final_outcome == "RECOVERED"),
            "severity": b.severity_label,
            "source_level": b.source_level,
            "urgency": b.urgency,
            "incident_priority": b.urgency,
            "lifecycle": b.lifecycle,
            "evidence_strength": b.evidence_strength,
            "root_cause_status": b.root_cause_status,
            "verification_status": b.verification_status,
            "finding_verification": b.verification_status,
        }

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    bundles.sort(key=lambda b: (sev_rank.get(b.severity_label, 0), b.severity_score), reverse=True)
    for idx, b in enumerate(bundles, 1):
        b.bundle_id = f"B{idx:02d}"
    return bundles


def reduce_and_gate(
    run_id: str,
    collection: CollectionResult,
    cfg: OSDTConfig,
    seen_history: dict[str, dict[str, Any]] | None = None,
    enable_mcp: bool = True,
    store: StateStore | None = None,
    allow_online_lookup: bool | None = None,
    signature_algo_version: str = SIGNATURE_ALGO_VERSION,
) -> DiagnosticBrief:
    """Run the full deterministic preprocessing funnel without mutating the caller's raw CollectionResult."""
    work_col = copy.deepcopy(collection)
    redactor = Redactor(enabled=cfg.general.redact_pii)
    online_lookup = (
        cfg.general.allow_online_code_lookup if allow_online_lookup is None else bool(allow_online_lookup)
    )

    # 1. Enforce strict lookback cutoff (defense-in-depth so stale archived WER files never contaminate lookback)
    collected_dt = _parse_ts(work_col.collected_at) or datetime.now(timezone.utc)
    cutoff_dt = collected_dt - timedelta(days=max(1, int(work_col.lookback_days)))
    in_window_events: list[IncidentEvent] = []
    stale_count = 0
    for ev in work_col.events:
        ev_dt = _parse_ts(ev.timestamp)
        if ev_dt is not None and ev_dt < cutoff_dt:
            stale_count += 1
            continue
        in_window_events.append(ev)

    completeness_notes = list(work_col.completeness_notes)
    if stale_count > 0:
        completeness_notes.append(
            f"Filtered out {stale_count} historical event(s) older than the {work_col.lookback_days}-day window so old logs are not conflated with recent activity."
        )

    # 2. Deterministic sanitization, timestamp semantics, PII redaction, and canonical occurrence deduplication
    for ev in in_window_events:
        _sanitize_legacy_event(ev)
        if ev.error_code:
            norm_code = normalize_hex_code(ev.error_code)
            if norm_code != ev.error_code:
                old_c = ev.error_code
                ev.error_code = norm_code
                _record_transform(ev, "error_code", old_c, norm_code, "hex_code_normalization")

    _normalize_aggregate_timestamps(in_window_events, work_col.collected_at)

    for ev in in_window_events:
        ev.message = redactor.scrub(ev.message)
        ev.raw_excerpt = redactor.scrub(ev.raw_excerpt)
        ev.component = redactor.scrub(ev.component)
        ev.fault_module = redactor.scrub(ev.fault_module)
        # Scrub any PII inside raw_snapshot & transformations so audit trails never leak sensitive strings
        if ev.raw_snapshot:
            for rk in ("component", "fault_module", "message"):
                if rk in ev.raw_snapshot and isinstance(ev.raw_snapshot[rk], str):
                    ev.raw_snapshot[rk] = redactor.scrub(ev.raw_snapshot[rk])
        for tr in ev.transformations:
            if isinstance(tr.get("raw"), str):
                tr["raw"] = redactor.scrub(tr["raw"])
            if isinstance(tr.get("normalized"), str):
                tr["normalized"] = redactor.scrub(tr["normalized"])

    canonical_events = _deduplicate_occurrences(in_window_events)
    dup_dropped = len(in_window_events) - len(canonical_events)
    if dup_dropped > 0:
        completeness_notes.append(f"Deduplicated {dup_dropped} duplicate event occurrence(s) using stable event identities.")

    for p in work_col.perf_samples:
        p.culprit_component = redactor.scrub(p.culprit_component)

    for c in work_col.changes:
        c.name = redactor.scrub(c.name)

    # Normalize source statuses cleanly (supports both 7-state and legacy saved captures)
    for src in work_col.sources:
        src.status = _normalize_source_status(src.status)

    change_summaries = _summarize_changes(work_col.changes, collected_dt)
    known_occurrences = store.get_known_occurrences() if (store is not None and seen_history) else {}
    prior_run_at = store.get_last_run_timestamp(exclude_run_id=run_id) if (store is not None and seen_history) else None
    sig_equivalences = store.get_signature_equivalences() if (store is not None and seen_history) else {}
    feedback_map = store.get_all_feedback() if store is not None else {}

    # 3. Deterministic reduction + optional generic MCP hooks + cached error-code resolution
    with MCPHookManager(cfg.mcp, enabled=enable_mcp) as mcp_hooks:
        signatures = _deduplicate_events(
            events=canonical_events,
            os_family=work_col.os_family,
            collected_at=work_col.collected_at,
            seen_history=seen_history or {},
            known_occurrences=known_occurrences,
            prior_run_at=prior_run_at,
            mcp_hooks=mcp_hooks,
            store=store,
            allow_online_lookup=online_lookup,
            signature_algo_version=signature_algo_version,
            signature_equivalences=sig_equivalences,
        )
        perf_summary = _detect_perf_outliers(work_col.perf_samples, cfg, mcp_hooks)
        stability_summary = _summarize_stability(work_col)
        assoc_rules = _mine_co_occurrence(
            events=canonical_events,
            perf_samples=work_col.perf_samples,
            changes=work_col.changes,
            window_minutes=cfg.collectors.correlation_window_minutes,
            mcp_hooks=mcp_hooks,
        )
        mcp_audit = list(mcp_hooks.audit_log)

    bundles = _correlate_bundles(
        signatures=signatures,
        perf_samples=work_col.perf_samples,
        change_summaries=change_summaries,
        os_family=work_col.os_family,
        window_minutes=cfg.collectors.correlation_window_minutes,
        collected_at=work_col.collected_at,
        feedback_map=feedback_map,
        system_snapshot=work_col.system_snapshot,
        sources=work_col.sources,
    )

    # 4. Pre-compute verified stats deterministically (discrete events vs aggregated log findings!)
    raw_event_count = sum(1 for e in canonical_events if not e.is_aggregated_finding)
    agg_finding_count = sum(1 for e in canonical_events if e.is_aggregated_finding)
    total_canonical_records = raw_event_count + agg_finding_count
    dedup_sig_count = len(signatures)
    discrete_sig_count = sum(1 for s in signatures if not s.is_aggregated_finding)
    unverified_sig_ids = {
        s.signature_id for b in bundles if b.verification_status != "verified" for s in b.signatures
    }
    actionable_sigs = [
        s for s in signatures if s.category != "defender_maintenance" and s.signature_id not in unverified_sig_ids
    ]
    compression_ratio = round(total_canonical_records / dedup_sig_count, 2) if dedup_sig_count else 1.0
    raw_to_all_signatures_ratio = round(raw_event_count / dedup_sig_count, 2) if dedup_sig_count else 1.0
    discrete_compression_ratio = round(raw_event_count / discrete_sig_count, 2) if discrete_sig_count else 1.0
    active_failing_pkgs = sum(1 for c in change_summaries if c.final_outcome == "ACTIVE_FAILURE")
    unresolved_pkgs = sum(1 for c in change_summaries if c.final_outcome == "UNRESOLVED")
    recovered_pkgs = sum(1 for c in change_summaries if c.final_outcome == "RECOVERED")
    stale_pkgs = sum(1 for c in change_summaries if c.final_outcome == "STALE")
    unverified_bundles_count = sum(1 for b in bundles if b.verification_status != "verified")

    verified_error_sigs = sum(1 for s in actionable_sigs if s.severity == "error")
    source_error_sigs_total = sum(1 for s in signatures if s.severity == "error" and s.category != "defender_maintenance")
    verified_critical_sigs = sum(1 for s in actionable_sigs if s.severity == "critical")
    verified_warning_sigs = sum(1 for s in actionable_sigs if s.severity == "warning")

    verified_stats = {
        "raw_events_collected": raw_event_count,
        "aggregated_log_findings": agg_finding_count,
        "total_canonical_records": total_canonical_records,
        "stale_events_excluded": stale_count,
        "deduplicated_signatures": dedup_sig_count,
        "compression_ratio": compression_ratio,
        "raw_to_all_signatures_ratio": raw_to_all_signatures_ratio,
        "discrete_compression_ratio": discrete_compression_ratio,
        "compression_ratio_definition": (
            f"all_records ({raw_event_count} raw + {agg_finding_count} aggregated = {total_canonical_records}) / "
            f"{dedup_sig_count} signatures = {compression_ratio}x; "
            f"raw_only ({raw_event_count} / {dedup_sig_count}) = {raw_to_all_signatures_ratio}x"
        ),
        "incident_bundles": len(bundles),
        "unverified_findings_count": unverified_bundles_count,
        "critical_signatures": verified_critical_sigs,
        "error_signatures": verified_error_sigs,
        "verified_error_signatures": verified_error_sigs,
        "source_error_signatures_total": source_error_sigs_total,
        "warning_signatures": verified_warning_sigs,
        "error_signatures_definition": (
            f"{dedup_sig_count} unique signatures total: {verified_critical_sigs} verified critical, "
            f"{verified_error_sigs} verified error-level (excludes {unverified_bundles_count} unverified finding and routine maintenance), "
            f"{verified_warning_sigs} warning-level."
        ),
        "new_or_growing_signatures": sum(1 for s in actionable_sigs if s.lifecycle in ("NEW", "WORSENING")),
        "historical_discoveries": sum(1 for s in actionable_sigs if s.lifecycle == "HISTORICAL_DISCOVERY"),
        "perf_samples_collected": len(work_col.perf_samples),
        "perf_outliers_detected": perf_summary.get("outlier_count", 0),
        "unique_packages_changed": len(change_summaries),
        "packages_active_failure": active_failing_pkgs,
        "packages_unresolved": unresolved_pkgs,
        "packages_recovered": recovered_pkgs,
        "packages_stale": stale_pkgs,
        "co_occurrence_rules_found": len(assoc_rules),
    }

    # Longitudinal Early-Warning diff vs previous scan (accounting for signature algo migrations!)
    prior = seen_history or {}
    current_sig_ids = {s.signature_id for s in signatures} | {
        lid for s in signatures for lid in s.legacy_signature_ids
    }
    current_anchors = {s.canonical_anchor_key for s in signatures if s.canonical_anchor_key}
    resolved_since_last = [
        {
            "signature_id": sid,
            "component": str(meta.get("component", "unknown")),
            "previous_count": int(meta.get("last_count", 0)),
            "last_seen": str(meta.get("last_seen", "")),
        }
        for sid, meta in prior.items()
        if sid not in current_sig_ids and str(meta.get("canonical_anchor_key") or "") not in current_anchors
    ]
    early_warning = {
        "has_prior_scan": bool(prior),
        "new_count": sum(1 for s in actionable_sigs if s.lifecycle == "NEW"),
        "worsening_count": sum(1 for s in actionable_sigs if s.lifecycle == "WORSENING"),
        "persistent_count": sum(1 for s in actionable_sigs if s.lifecycle == "PERSISTENT"),
        "recovering_count": sum(1 for s in actionable_sigs if s.lifecycle == "RECOVERING"),
        "resolved_since_last_run": resolved_since_last[:15],
        "highlights": [
            {
                "signature_id": s.signature_id,
                "component": s.component,
                "category": s.category,
                "lifecycle": s.lifecycle,
                "count": s.count,
                "previous_count": s.previous_count,
                "delta_count": s.delta_count,
                "delta_pct": s.delta_pct,
                "severity": s.severity,
            }
            for s in actionable_sigs
            if s.lifecycle in ("NEW", "WORSENING")
        ][:10],
    }

    # 5. Collection-Quality Gate (missing/failed required collectors cannot produce a false healthy verdict)
    failed_required = [
        {"source": s.source, "status": s.status, "detail": s.detail or s.completeness_warning}
        for s in work_col.sources
        if s.required and s.status in _FAILED_COLLECTOR_STATES
    ]
    missing_optional = [
        s.source for s in work_col.sources if not s.required and s.status in _FAILED_COLLECTOR_STATES
    ]
    quality_passed = len(failed_required) == 0 and (work_col.elevated or not cfg.collectors.require_elevation_windows or work_col.os_family != "windows")
    collection_quality = {
        "passed": quality_passed,
        "failed_required_sources": failed_required,
        "missing_optional_sources": missing_optional,
    }

    # 6. Zero-token Gatekeeper (ignores benign Defender WdConfigHash maintenance!)
    reasons: list[str] = []
    if verified_stats["critical_signatures"] > 0:
        reasons.append(f"{_plural(verified_stats['critical_signatures'], 'verified critical fault signature')} detected.")
    if verified_stats["error_signatures"] >= cfg.gatekeeper.min_new_crash_count:
        reasons.append(f"{_plural(verified_stats['error_signatures'], 'verified error-level fault signature')} detected.")
    if verified_stats["perf_outliers_detected"] > 0:
        reasons.append(f"{_plural(verified_stats['perf_outliers_detected'], 'boot/performance outlier')} exceeded baseline.")
    if stability_summary.get("available") and stability_summary.get("delta_from_baseline", 0.0) <= -cfg.gatekeeper.stability_drop_threshold:
        reasons.append(
            f"Stability index dropped by {stability_summary['delta_from_baseline']} "
            f"(baseline {stability_summary['baseline_median']} -> {stability_summary['latest_index']})."
        )
    if active_failing_pkgs > 0:
        reasons.append(f"{_plural(active_failing_pkgs, 'unique package')} actively failing to install/update.")
    elif unresolved_pkgs > 0:
        reasons.append(f"{_plural(unresolved_pkgs, 'unique package')} with unresolved installation failures.")

    should_invoke = bool(reasons)
    if verified_stats["critical_signatures"] > 0 or any(b.severity_label == "critical" for b in bundles):
        overall_status = "action_required"
    elif any(b.severity_label == "high" for b in bundles):
        overall_status = "action_required"
    elif should_invoke:
        overall_status = "watch"
    elif not quality_passed:
        overall_status = "incomplete"
        reasons.append(
            "Collection-quality gate failed: one or more required diagnostic sources were unavailable or denied access, "
            "so OSDT cannot confirm the system is healthy."
        )
    else:
        overall_status = "healthy"
        reasons.append("All required collectors succeeded; no actionable crashes, unresolved failures, stability drops, or regressions detected.")

    # Derive refined priority- & verification-driven display_status (NOT severity alone!)
    has_active_fix_now = any(
        b.urgency == "fix_now" and b.verification_status == "verified" and b.lifecycle != "HISTORICAL_DISCOVERY"
        for b in bundles
    )
    has_check_soon = any(b.urgency == "check_soon" and b.verification_status == "verified" for b in bundles)
    has_monitor_or_unver = any(
        b.urgency == "monitor" or b.verification_status != "verified" for b in bundles
    )

    if has_active_fix_now:
        display_status = "IMMEDIATE_ACTION_REQUIRED"
    elif has_check_soon or verified_stats["perf_outliers_detected"] > 0 or (
        stability_summary.get("available")
        and stability_summary.get("delta_from_baseline", 0.0) <= -cfg.gatekeeper.stability_drop_threshold
    ):
        display_status = "INVESTIGATION_RECOMMENDED"
    elif not quality_passed:
        display_status = "INCOMPLETE_COVERAGE"
    elif has_monitor_or_unver:
        display_status = "MONITORING_RECOMMENDED"
    else:
        display_status = "NO_SIGNIFICANT_FINDINGS"

    gatekeeper = GatekeeperDecision(
        should_invoke_llm=should_invoke,
        overall_status=overall_status,
        reasons=reasons,
        display_status=display_status,
    )

    # Separate Diagnostic Confidence from System Stability Score
    conf_notes: list[str] = []
    if not work_col.elevated:
        conf_notes.append("Non-elevated / partial permissions: protected logs may be missing.")
    if failed_required:
        conf_notes.append(
            "Required sources unavailable/failed: "
            + ", ".join(f"{f['source']} ({f['status']})" for f in failed_required)
            + "."
        )
    if verified_stats["perf_samples_collected"] == 0:
        conf_notes.append("No boot/performance timing samples were present, so performance degradation cannot be assessed.")
    if not stability_summary.get("available"):
        conf_notes.append("Stability trend history was unavailable.")

    if not work_col.elevated or len(failed_required) >= 1:
        conf_level = "Low"
    elif conf_notes:
        conf_level = "Medium"
    else:
        conf_level = "High"

    diagnostic_confidence = {
        "level": conf_level,
        "notes": conf_notes or ["All core diagnostic channels were accessible with elevated/full permissions."],
    }

    # Stamp collection_confidence onto every bundle's canonical_facts
    for b in bundles:
        b.canonical_facts["collection_confidence"] = conf_level
        b.canonical_facts["finding_generated_at"] = b.finding_generated_at

    return DiagnosticBrief(
        run_id=run_id,
        os_family=work_col.os_family,
        os_version=work_col.os_version,
        collected_at=work_col.collected_at,
        lookback_days=work_col.lookback_days,
        elevated=work_col.elevated,
        redacted=cfg.general.redact_pii,
        verified_stats=verified_stats,
        completeness_notes=completeness_notes,
        sources=list(work_col.sources),
        gatekeeper=gatekeeper,
        bundles=bundles,
        top_signatures=signatures[:15],
        perf_summary=perf_summary,
        stability_summary=stability_summary,
        association_rules=assoc_rules,
        mcp_enrichments=mcp_audit,
        recent_changes=list(work_col.changes),
        change_summaries=change_summaries,
        diagnostic_confidence=diagnostic_confidence,
        early_warning=early_warning,
        collection_quality=collection_quality,
        system_snapshot=dict(work_col.system_snapshot),
        redaction_audit=redactor.build_audit(),
        canonical_events=canonical_events,
    )
