"""Single-source-of-truth offline tabbed HTML Evidence Dossier and redacted Escalation Markdown builder."""

from __future__ import annotations

import html
from typing import Any

from osdt.models import CollectionResult, DiagnosticBrief, IncidentBundle, TriageResult
from osdt.preprocess.command_guard import classify_command, enforce_read_only_triage
from osdt.report.charts import render_perf_chart, render_signature_chart, render_stability_chart
from osdt.report.escalation_pack import build_structured_escalation_md, bundle_observation_heading

_ESC = lambda s: html.escape(str(s), quote=True)

_URGENCY_LABELS: dict[str, tuple[str, str]] = {
    "fix_now": ("Fix Soon", "badge-crit"),
    "check_soon": ("Check Soon", "badge-warn"),
    "monitor": ("Monitor", "badge-info"),
    "ignore_normal": ("Normal / Ignore", "badge-ok"),
}

_CMD_BADGE_MAP: dict[str, str] = {
    "READ_ONLY": "badge-ok",
    "ADVISORY": "badge-info",
    "LOW_IMPACT": "badge-warn",
    "MODIFIES_SYSTEM": "badge-crit",
    "HIGH_IMPACT": "badge-crit",
}


def build_escalation_markdown(brief: DiagnosticBrief, triage: TriageResult) -> str:
    """Build the canonical structured Escalation Markdown (shared identically with escalation/escalation.md)."""
    return build_structured_escalation_md(brief, triage)


def _badge_class(status: str) -> str:
    s = (status or "").lower()
    if s in (
        "healthy",
        "no_significant_findings",
        "ok",
        "succeeded",
        "recovered",
        "ignore_normal",
        "read_only",
        "success_with_events",
        "success_no_events",
        "recovering",
        "confirmed",
        "strong",
        "passed",
    ):
        return "badge-ok"
    if s in (
        "watch",
        "investigation_recommended",
        "monitoring_recommended",
        "incomplete_coverage",
        "partial",
        "medium",
        "warning",
        "check_soon",
        "unverified",
        "low_impact",
        "unresolved",
        "persistent",
        "recurring",
        "moderate",
        "probable",
        "possible",
        "incomplete",
        "source_unavailable",
        "stale",
    ):
        return "badge-warn"
    if s in (
        "action_required",
        "immediate_action_required",
        "critical",
        "high",
        "error",
        "skipped_permission",
        "access_denied",
        "collection_failed",
        "collection_timeout",
        "active_failure",
        "failed",
        "fix_now",
        "modifies_system",
        "high_impact",
        "worsening",
    ):
        return "badge-crit"
    if s in ("monitor", "info", "advisory", "new"):
        return "badge-info"
    return "badge-muted"


def _confidence_badge(level: str) -> str:
    lv = (level or "").lower()
    if lv == "high":
        return "badge-ok"
    if lv == "medium":
        return "badge-warn"
    return "badge-crit"


def _render_overview_rows(bundles: list[IncidentBundle]) -> str:
    """Render Overview table rows strictly from canonical deterministic bundle facts (zero LLM contradiction)."""
    if not bundles:
        return ""
    rows = []
    for b in bundles:
        urg_label, urg_cls = _URGENCY_LABELS.get(b.urgency, ("Monitor", "badge-info"))
        ver_pill = (
            ' <span class="badge badge-warn" title="Insufficient error lines in excerpt">UNVERIFIED</span>'
            if b.verification_status != "verified"
            else ""
        )
        rows.append(
            "<tr>"
            f'<td><button type="button" class="link-btn" data-jump-bundle="{_ESC(b.bundle_id)}">{_ESC(b.bundle_id)}</button></td>'
            f"<td><strong>{_ESC(b.title)}</strong>{ver_pill}<br>"
            f'<small>Verification: <strong>{_ESC(b.verification_status.upper())}</strong> &bull; '
            f'Activity: <code>{_ESC(b.activity_classification)}</code> &bull; '
            f'Source level: <code>{_ESC(b.source_level)}</code> &bull; '
            f'Evidence: <strong>{_ESC(b.evidence_strength)}</strong> &bull; '
            f'Root cause: <strong>{_ESC(b.root_cause_status)}</strong> &bull; '
            f'Lifecycle: <code>{_ESC(b.lifecycle)}</code></small></td>'
            f'<td><span class="badge {urg_cls}">{_ESC(urg_label)}</span></td>'
            f'<td><span class="badge {_badge_class(b.severity_label)}">{_ESC(b.severity_label)}</span></td>'
            f"<td>{_ESC(b.plain_english_summary)}</td>"
            "</tr>"
        )
    return "".join(rows)


def build_html_report(
    brief: DiagnosticBrief,
    collection: CollectionResult,
    triage: TriageResult,
    escalation_md: str,
    escalated_triage: TriageResult | None = None,
    escalation_export: dict[str, Any] | None = None,
) -> str:
    """Render a tabbed, compact, single-source-of-truth offline HTML Evidence Dossier."""
    stab_svg = render_stability_chart(
        collection.stability_points,
        collection.changes,
        baseline_median=brief.stability_summary.get("baseline_median"),
    )
    perf_svg = render_perf_chart(collection.perf_samples, brief.perf_summary)
    sig_svg = render_signature_chart(brief.top_signatures)

    active_triage = escalated_triage or triage
    sanitized_incidents = enforce_read_only_triage(list(active_triage.incidents or []))

    # Overall display status derives from priority, verification, and coverage (NOT severity alone)
    overall_display = brief.gatekeeper.display_status or brief.gatekeeper.overall_status.upper()
    overall_label = overall_display.replace("_", " ")
    banner_cls = _badge_class(overall_display)

    triage_by_bundle: dict[str, dict[str, Any]] = {
        str(inc.get("bundle_id", "")): inc for inc in sanitized_incidents
    }

    # --- Section 10 Overview Partition: Needs Attention | Monitoring | Resolved & Routine ---
    needs_attention = [b for b in brief.bundles if b.urgency in ("fix_now", "check_soon")]
    monitoring = [b for b in brief.bundles if b.urgency == "monitor"]
    routine_bundles = [b for b in brief.bundles if b.urgency == "ignore_normal"]

    # Collect strictly READ_ONLY commands with their 4-part explanations from Needs Attention & Monitoring
    unique_commands: list[tuple[str, str, dict[str, str]]] = []
    seen_cmds: set[str] = set()
    for b in needs_attention + monitoring:
        detail_map = {str(d.get("command", "")): d for d in (b.recommended_check_details or [])}
        for cmd in b.recommended_checks:
            if classify_command(cmd).classification == "READ_ONLY" and cmd not in seen_cmds:
                seen_cmds.add(cmd)
                unique_commands.append((f"{b.bundle_id} — {b.title}", cmd, detail_map.get(cmd) or {}))

    # Early-Warning Panel (New / Worsening / Resolved Since Previous Scan)
    ew = brief.early_warning or {}
    ew_html = ""
    if ew.get("has_prior_scan"):
        ew_row_list = []
        for h in ew.get("highlights") or []:
            pct_str = f", {h['delta_pct']:+.0f}%" if h.get("delta_pct") is not None else ""
            ew_row_list.append(
                "<tr>"
                f"<td><strong>{_ESC(h['component'])}</strong></td>"
                f'<td><span class="badge {_badge_class(h["lifecycle"])}">{_ESC(h["lifecycle"])}</span></td>'
                f"<td>{h['previous_count']} &rarr; <strong>{h['count']}</strong> ({h['delta_count']:+d}{pct_str})</td>"
                f'<td><span class="badge {_badge_class(h["severity"])}">{_ESC(h["severity"])}</span></td>'
                "</tr>"
            )
        ew_rows = "".join(ew_row_list)
        ew_html = (
            '<section class="card">'
            "<h2>Early Warning: Changes Since Previous Scan</h2>"
            f'<p class="meta-line">New: <strong>{ew.get("new_count", 0)}</strong> &bull; '
            f'Worsening: <strong>{ew.get("worsening_count", 0)}</strong> &bull; '
            f'Persistent: <strong>{ew.get("persistent_count", 0)}</strong> &bull; '
            f'Recovering: <strong>{ew.get("recovering_count", 0)}</strong> &bull; '
            f'Resolved since last scan: <strong>{len(ew.get("resolved_since_last_run") or [])}</strong></p>'
            + (
                '<table><thead><tr><th>Component</th><th>Change</th><th>Count Delta</th><th>Severity</th></tr></thead>'
                f"<tbody>{ew_rows}</tbody></table>"
                if ew_rows
                else '<p class="meta-line">No new or worsening fault signatures compared to your previous scan.</p>'
            )
            + "</section>"
        )
    else:
        ew_html = (
            '<div class="explainer-note" style="margin-bottom:14px;">'
            "<strong>Baseline Scan:</strong> This is the first scan recorded in your local state database. "
            "Future scans will automatically compare against this baseline to highlight <em>New</em>, <em>Worsening</em>, "
            "<em>Persistent</em>, and <em>Resolved</em> issues.</div>"
        )

    # Surface Gemma 4 E4B Evidence Quality Audit flags & Approved Questions if present
    util_rep = active_triage.utility_report or {}
    aud_flags = (util_rep.get("auditor") or {}).get("flags") or []
    audit_card_html = ""
    if aud_flags:
        a_items = "".join(
            f"<li><code>{_ESC(fl.get('bundle_id', 'OVERVIEW'))}</code>: "
            f"<strong>{_ESC(fl.get('issue', ''))}</strong> &mdash; {_ESC(fl.get('suggestion', ''))}</li>"
            for fl in aud_flags
        )
        audit_card_html = (
            '<div class="alert-warn" style="margin:0 0 14px;">'
            f"<strong>Evidence Quality Audit Flags ({len(aud_flags)})</strong>"
            f"<ul>{a_items}</ul></div>"
        )

    sec_priv_flags = (util_rep.get("secondary_privacy_review") or {}).get("potential_sensitive_items") or []
    priv_warn_html = ""
    if sec_priv_flags:
        p_items = "".join(
            f"<li><code>{_ESC(pf.get('evidence_id', ''))}</code> ({_ESC(pf.get('candidate_type', ''))}): {_ESC(pf.get('note', ''))}</li>"
            for pf in sec_priv_flags
        )
        priv_warn_html = (
            '<div class="alert-warn" style="margin:0 0 12px;">'
            "<strong>Secondary Privacy Review Flags (Manual Check Suggested Before External Escalation):</strong>"
            f"<ul>{p_items}</ul></div>"
        )

    # Collection-Quality Gate banner when incomplete
    cq = brief.collection_quality or {"passed": True, "failed_required_sources": []}
    cq_banner = ""
    if not cq.get("passed", True):
        failed_list = ", ".join(
            f"{f['source']} ({f['status']})" for f in (cq.get("failed_required_sources") or [])
        ) or "elevation required"
        cq_banner = (
            '<div class="alert-warn" style="margin:0 0 14px;">'
            f"<strong>Collection-Quality Gate Incomplete:</strong> Required sources failed or were denied ({_ESC(failed_list)}). "
            "Missing telemetry reduces Diagnostic Confidence and prevents OSDT from declaring the system healthy.</div>"
        )

    def _section_table(title: str, subtitle: str, items: list[IncidentBundle], empty_msg: str) -> str:
        if not items:
            return f'<section class="card"><h2>{_ESC(title)}</h2><p class="meta-line">{_ESC(empty_msg)}</p></section>'
        return (
            f'<section class="card"><h2>{_ESC(title)} ({len(items)})</h2>'
            f'<p class="meta-line">{_ESC(subtitle)}</p>'
            "<table><thead><tr><th>ID</th><th>Finding &amp; Evidence Basis</th><th>Action</th><th>Severity</th>"
            f'<th>Canonical Summary</th></tr></thead><tbody>{_render_overview_rows(items)}</tbody></table></section>'
        )

    recovered_pkgs = [c for c in brief.change_summaries if c.final_outcome == "RECOVERED"]
    resolved_sigs = ew.get("resolved_since_last_run") or []
    resolved_parts: list[str] = []
    if recovered_pkgs:
        rec_items = "".join(
            f"<li><strong>{_ESC(c.name)}</strong> &mdash; "
            f'<span class="badge badge-ok">RECOVERED</span> '
            f"<small>(failed {c.failed_count}x, then succeeded on {_ESC(c.last_seen[:16])})</small></li>"
            for c in recovered_pkgs[:8]
        )
        resolved_parts.append(f"<h4>Recovered Software / Update Installs ({len(recovered_pkgs)})</h4><ul>{rec_items}</ul>")
    if resolved_sigs:
        rs_items = "".join(
            f"<li><strong>{_ESC(r['component'])}</strong> (<code>{_ESC(r['signature_id'])}</code>, previously x{r['previous_count']}) &mdash; "
            '<span class="badge badge-ok">RESOLVED</span></li>'
            for r in resolved_sigs[:8]
        )
        resolved_parts.append(f"<h4>Fault Signatures No Longer Occurring ({len(resolved_sigs)})</h4><ul>{rs_items}</ul>")
    if routine_bundles:
        rt_items = "".join(
            f'<li><button type="button" class="link-btn" data-jump-bundle="{_ESC(b.bundle_id)}">{_ESC(b.bundle_id)}</button> '
            f"<strong>{_ESC(b.title)}</strong> &mdash; {_ESC(b.plain_english_summary)}</li>"
            for b in routine_bundles
        )
        resolved_parts.append(f"<h4>Routine / Isolated Observations ({len(routine_bundles)})</h4><ul>{rt_items}</ul>")

    resolved_card = (
        '<section class="card"><h2>Resolved, Recovered &amp; Routine</h2>'
        + ("".join(resolved_parts) if resolved_parts else '<p class="meta-line">No recovered packages or routine observations recorded.</p>')
        + "</section>"
    )

    def _render_cmd_guide_html(detail: dict[str, str]) -> str:
        if not detail:
            return ""
        gap = detail.get("evidence_gap", "")
        summary_text = f"Why run this check & how to read results ({gap})" if gap else "Why run this check & how to read results"
        rows = [
            ("Evidence gap", gap),
            ("Diagnostic objective", detail.get("diagnostic_objective", "")),
            ("What it checks", detail.get("what_it_checks", "")),
            ("Why the check is relevant", detail.get("why_relevant", "")),
            ("What an abnormal result means", detail.get("abnormal_result", "")),
            ("What the command cannot establish", detail.get("cannot_establish", "")),
        ]
        items = "".join(
            f'<div class="cmd-guide-row"><strong>{_ESC(k)}:</strong> {_ESC(v)}</div>'
            for k, v in rows
            if v
        )
        if not items:
            return ""
        return (
            '<details class="cmd-guide-details">'
            f"<summary>{_ESC(summary_text)}</summary>"
            f'<div class="cmd-guide">{items}</div>'
            "</details>"
        )

    cmd_cards_html = ""
    if unique_commands:
        shell_name = "PowerShell (Run as Administrator)" if brief.os_family == "windows" else "Terminal"
        blocks = []
        for idx, (label, cmd, detail) in enumerate(unique_commands[:8], 1):
            blocks.append(
                f'<div class="cmd-item">'
                f'<div class="cmd-head"><span><strong>Step {idx}:</strong> {_ESC(label)} '
                '<span class="badge badge-ok">READ_ONLY</span></span>'
                f'<button type="button" class="btn-sm copy-cmd-btn" data-cmd-id="cmd_{idx}">Copy</button></div>'
                f'<pre id="cmd_{idx}" class="cmd-pre">{_ESC(cmd)}</pre>'
                f"{_render_cmd_guide_html(detail)}"
                "</div>"
            )
        cmd_cards_html = (
            '<section class="card">'
            f"<h2>Suggested Read-Only Checks ({_ESC(shell_name)})</h2>"
            '<p class="meta-line">Every command below passed OSDT\'s adversarially tested <code>READ_ONLY</code> filter—they inspect state without modifying settings, packages, or services.</p>'
            f'{"".join(blocks)}</section>'
        )

    # --- KPI Strip ---
    st_latest = (
        f"{brief.stability_summary['latest_index']:.1f} / 10"
        if brief.stability_summary.get("available")
        else "N/A"
    )
    conf_info = brief.diagnostic_confidence or {"level": "Medium", "notes": []}
    conf_level = str(conf_info.get("level", "Medium"))
    agg_cnt = brief.verified_stats.get("aggregated_log_findings", 0)
    raw_ratio = brief.verified_stats.get("raw_to_all_signatures_ratio", brief.verified_stats["compression_ratio"])
    ev_val_str = f"{brief.verified_stats['raw_events_collected']} (+{agg_cnt} agg)" if agg_cnt else str(brief.verified_stats["raw_events_collected"])
    ev_sub_str = (
        f"{brief.verified_stats['compression_ratio']}x all / {raw_ratio}x raw"
        if agg_cnt
        else f"{brief.verified_stats['compression_ratio']}x compressed"
    )
    kpis = [
        ("Events Collected", ev_val_str, ev_sub_str),
        ("Unique Faults", str(brief.verified_stats["deduplicated_signatures"]), f"{brief.verified_stats['error_signatures']} verified error, {brief.verified_stats.get('unverified_findings_count', 0)} unverified"),
        ("Package Lifecycle", f"{brief.verified_stats.get('packages_active_failure', 0)} active / {brief.verified_stats.get('packages_unresolved', 0)} unres", f"{brief.verified_stats.get('packages_recovered', 0)} recovered"),
        ("Stability Index", st_latest, f"delta {brief.stability_summary.get('delta_from_baseline', 0):+}" if brief.stability_summary.get("available") else "unavailable"),
        ("Diag. Confidence", conf_level, f"Quality gate: {'PASS' if cq.get('passed', True) else 'INCOMPLETE'}"),
        ("Edge LLM", f"{active_triage.prompt_tokens + active_triage.completion_tokens} tok", f"{active_triage.latency_seconds:.1f}s" if active_triage.invoked else "Skipped (0 tok)"),
    ]
    kpi_html = "".join(
        f'<div class="kpi"><div class="kpi-label">{_ESC(lbl)}</div>'
        f'<div class="kpi-val">{_ESC(val)}</div><div class="kpi-sub">{_ESC(sub)}</div></div>'
        for lbl, val, sub in kpis
    )

    # --- Tab 2: Incident Bundles (Canonical Facts + Separate Advisory LLM Box) ---
    bundle_cards = []
    for b in brief.bundles:
        ai_inc = triage_by_bundle.get(b.bundle_id)
        urg_label, urg_cls = _URGENCY_LABELS.get(b.urgency, ("Monitor", "badge-info"))
        open_attr = " open" if b.severity_label in ("critical", "high") else ""

        sig_rows = []
        for s in b.signatures:
            code_label = s.error_code or "—"
            type_sub = f" <small>({_ESC(s.error_code_type)})</small>" if s.error_code and s.error_code_type else ""
            code_cell = f"<code>{_ESC(code_label)}</code>{type_sub}"
            if s.doc_url and s.doc_url.startswith("https://"):
                code_cell = (
                    f'<a href="{_ESC(s.doc_url)}" target="_blank" rel="noopener noreferrer" class="doc-link">'
                    f"<code>{_ESC(code_label)}</code> &#8599;</a>{type_sub}"
                )
            meaning_html = f"<br><small>{_ESC(s.error_meaning)}</small>" if s.error_meaning else ""
            delta_sub = f"<br><small>{s.delta_count:+d} vs prior</small>" if s.previous_count > 0 else ""
            sev_badge_html = (
                f'<span class="badge badge-warn">UNVERIFIED</span><br><small>source: <code>{_ESC(s.severity)}</code></small>'
                if b.verification_status != "verified"
                else f'<span class="badge {_badge_class(s.severity)}">{_ESC(s.severity)}</span>'
            )
            sig_rows.append(
                "<tr>"
                f'<td><code>{_ESC(s.signature_id)}</code><br><span class="badge {_badge_class(s.lifecycle)}">{_ESC(s.lifecycle)}</span></td>'
                f"<td>{sev_badge_html}</td>"
                f"<td><strong>{_ESC(s.component)}</strong>"
                f"{f'<br><small>{_ESC(s.fault_module)}</small>' if s.fault_module and s.fault_module != s.component else ''}</td>"
                f"<td>{code_cell}{meaning_html}</td>"
                f"<td><strong>x{s.count}</strong>{delta_sub}</td>"
                f"<td><code>{_ESC(s.template[:160])}</code></td>"
                "</tr>"
            )

        perf_block = ""
        if b.related_perf_anomalies:
            pli = "".join(
                f"<li><strong>{_ESC(p.phase_type)}</strong>: {p.total_ms / 1000.0:.1f}s "
                f"(culprit <code>{_ESC(p.culprit_component or 'unknown')}</code> +{p.culprit_delta_ms / 1000.0:.1f}s, "
                f"{_ESC(p.outlier_method or 'degraded')})</li>"
                for p in b.related_perf_anomalies
            )
            perf_block = f'<div class="sub-block"><h4>Correlated Performance Anomalies</h4><ul>{pli}</ul></div>'

        chg_block = ""
        if b.change_summaries:
            cli = "".join(
                f"<li><strong>{_ESC(cs.name)}</strong> [{_ESC(cs.change_type)}] &mdash; "
                f'<span class="badge {_badge_class(cs.final_outcome)}">{_ESC(cs.final_outcome.replace("_", " "))}</span> '
                f"<small>(failed {cs.failed_count}x, succeeded {cs.succeeded_count}x; last {_ESC(cs.last_seen[:16])})</small></li>"
                for cs in b.change_summaries
            )
            chg_block = f'<div class="sub-block"><h4>Related Software / Update Changes (5-State Lifecycle)</h4><ul>{cli}</ul></div>'

        ver_banner = (
            f'<div class="alert-warn" style="margin:0 0 10px;"><strong>Unverified Finding:</strong> {_ESC(b.verification_note)}</div>'
            if b.verification_status != "verified" and b.verification_note
            else ""
        )

        # Dynamic verification-aware heading (NEVER say "Verified Observations" on UNVERIFIED B08!)
        obs_heading = bundle_observation_heading(b)
        box_cls = "explainer-note" if b.verification_status != "verified" else "plain-box"
        plain_block = (
            f'<div class="{box_cls}"><strong>{_ESC(obs_heading)} (Canonical &mdash; '
            f'Verification: {_ESC(b.verification_status.upper())} | Activity: {_ESC(b.activity_classification)} | '
            f'Source Level: {_ESC(b.source_level)} | Evidence: {_ESC(b.evidence_strength)} | '
            f'Root Cause: {_ESC(b.root_cause_status)}):</strong> '
            f"{_ESC(b.plain_english_summary)}</div>"
        )
        interp_block = ""
        if b.unconfirmed_interpretations:
            i_items = "".join(f"<li>{_ESC(x)}</li>" for x in b.unconfirmed_interpretations)
            interp_block = (
                '<div class="explainer-note" style="margin:0 0 10px;">'
                "<strong>Unconfirmed Diagnostic Possibilities (NOT Canonical Facts &mdash; Requires Independent Verification):</strong>"
                f"<ul style='margin:4px 0 0;padding-left:18px;'>{i_items}</ul></div>"
            )

        ai_block = ""
        if ai_inc:
            ro_checks = "".join(
                f'<li><span class="badge badge-ok">READ_ONLY</span> <code>{_ESC(c)}</code></li>'
                for c in (ai_inc.get("read_only_checks") or [])
            )
            flagged = ai_inc.get("flagged_modifying_commands") or []
            flagged_html = ""
            if flagged:
                f_items = "".join(
                    f'<li><span class="badge {_CMD_BADGE_MAP.get(str(fc.get("classification")), "badge-crit")}">'
                    f'{_ESC(fc.get("classification", "MODIFIES_SYSTEM"))}</span> '
                    f'<code>{_ESC(fc.get("command", ""))}</code>'
                    f'<br><small>{_ESC(fc.get("reason", ""))}</small></li>'
                    for fc in flagged
                )
                flagged_html = (
                    '<details class="nested-details mod-warn">'
                    f"<summary>Filtered Non-Read-Only LLM Suggestions ({len(flagged)}) — Manual Review Required</summary>"
                    '<p class="meta-line">OSDT removed these commands from Read-Only Checks because they alter system state or caches. Do not run without reviewing first.</p>'
                    f"<ul>{f_items}</ul></details>"
                )
            classified_steps = ai_inc.get("classified_next_steps") or []
            steps_html = "".join(
                f'<li><span class="badge {_CMD_BADGE_MAP.get(str(st.get("classification")), "badge-info")}">'
                f'{_ESC(st.get("classification", "ADVISORY"))}</span> {_ESC(st.get("text", ""))}</li>'
                for st in classified_steps
            )
            if ai_inc.get("role") == "utility_rewrite_non_authoritative":
                ai_block = (
                    '<div class="ai-box">'
                    f'<div class="ai-head"><strong>Local Utility Agent Rewrite ({_ESC(active_triage.model)} — Non-Authoritative)</strong> '
                    '<span class="badge badge-muted">Utility Formatter Only</span></div>'
                    f"<p>{_ESC(ai_inc.get('plain_english_rewrite', ''))}</p>"
                    + (
                        f"<p><strong>Open Question:</strong> {_ESC(ai_inc.get('open_question', ''))}</p>"
                        if ai_inc.get("open_question")
                        else ""
                    )
                    + "</div>"
                )
            else:
                ai_block = (
                    '<div class="ai-box">'
                    f'<div class="ai-head"><strong>Edge LLM Interpretation ({_ESC(active_triage.model)} — Advisory Only)</strong> '
                    f'<span class="badge badge-muted">AI Confidence (uncalibrated): {_ESC(ai_inc.get("confidence", "low"))}</span></div>'
                    f"<p><strong>Hypothesis:</strong> {_ESC(ai_inc.get('likely_root_cause', ''))}</p>"
                    + (f"<div><strong>Verified Read-Only Checks:</strong><ul>{ro_checks}</ul></div>" if ro_checks else "")
                    + (f"<div><strong>Next Steps (Classified by Risk):</strong><ul>{steps_html}</ul></div>" if steps_html else "")
                    + flagged_html
                    + "</div>"
                )

        lim_block = ""
        if b.limiting_observations or b.open_questions:
            if b.limiting_observation_details:
                lim_li = "".join(
                    f"<li>{_ESC(d.get('observation', ''))} "
                    f"<small><code>{_ESC(d.get('rule', ''))}</code></small></li>"
                    for d in b.limiting_observation_details
                )
            else:
                lim_li = "".join(f"<li>{_ESC(x)}</li>" for x in b.limiting_observations)
            q_li = "".join(f"<li>{_ESC(q)}</li>" for q in b.open_questions)
            lim_block = (
                '<div class="sub-block">'
                + (f"<h4>Limiting &amp; Contradictory Observations</h4><ul>{lim_li}</ul>" if lim_li else "")
                + (f"<h4>Open Diagnostic Questions</h4><ul>{q_li}</ul>" if q_li else "")
                + "</div>"
            )

        bundle_checks_html = ""
        if b.recommended_checks:
            b_detail_map = {str(d.get("command", "")): d for d in (b.recommended_check_details or [])}
            b_cmd_blocks = []
            for c_idx, bcmd in enumerate(b.recommended_checks, 1):
                if classify_command(bcmd).classification != "READ_ONLY":
                    continue
                cid = f"bcmd_{b.bundle_id}_{c_idx}"
                b_cmd_blocks.append(
                    f'<div class="cmd-item">'
                    f'<div class="cmd-head"><span><strong>Check {c_idx}</strong> '
                    '<span class="badge badge-ok">READ_ONLY</span></span>'
                    f'<button type="button" class="btn-sm copy-cmd-btn" data-cmd-id="{_ESC(cid)}">Copy</button></div>'
                    f'<pre id="{_ESC(cid)}" class="cmd-pre">{_ESC(bcmd)}</pre>'
                    f"{_render_cmd_guide_html(b_detail_map.get(bcmd) or {})}"
                    "</div>"
                )
            if b_cmd_blocks:
                bundle_checks_html = (
                    '<details class="nested-details">'
                    f"<summary>Suggested Read-Only Verification Checks ({len(b_cmd_blocks)})</summary>"
                    f'<div style="margin-top:8px;">{"".join(b_cmd_blocks)}</div></details>'
                )

        excerpts = "".join(f"<pre>{_ESC(ex[:450])}</pre>" for ex in b.evidence_excerpts[:2])
        sample_note = (
            f" (previewing {min(2, len(b.evidence_excerpts))} excerpt(s); complete canonical set of "
            f"{len(b.evidence_ids)} record(s) in escalation/evidence.json)"
            if len(b.evidence_ids) > 2
            else ""
        )
        ver_summary_pill = ' <span class="badge badge-warn">UNVERIFIED</span>' if b.verification_status != "verified" else ""
        fb_pill = (
            f' <span class="badge badge-info">User: {_ESC(b.user_feedback.get("disposition"))}</span>'
            if b.user_feedback
            else ""
        )
        bundle_cards.append(
            f'<details class="card bundle-details" id="bundle_{_ESC(b.bundle_id)}"{open_attr}>'
            f'<summary class="bundle-summary">'
            f'<span><strong>{_ESC(b.bundle_id)}</strong> (<code>{_ESC(b.incident_id)}</code>) &mdash; {_ESC(b.title)}{ver_summary_pill}{fb_pill}</span>'
            f'<span class="summary-badges">'
            f'<span class="badge {_badge_class(b.lifecycle)}">{_ESC(b.lifecycle)}</span> '
            f'<span class="badge {urg_cls}">{_ESC(urg_label)}</span> '
            f'<span class="badge {_badge_class(b.severity_label)}">{_ESC(b.severity_label)}</span>'
            f"</span></summary>"
            f'<div class="bundle-body">'
            f'<div class="meta-line">Occurred: <code>{_ESC(b.window_start[:19])}</code> &rarr; <code>{_ESC(b.window_end[:19])}</code> '
            f'| Observed: <code>{_ESC((b.first_observed_at or brief.collected_at)[:19])}</code> '
            f'| Generated: <code>{_ESC((b.finding_generated_at or brief.collected_at)[:19])}</code> '
            f'| Discrete Events: <strong>{b.event_count}</strong>, Aggregated Log Findings: <strong>{b.aggregated_log_finding_count}</strong></div>'
            f"{ver_banner}{plain_block}{interp_block}{ai_block}{lim_block}"
            + (
                '<table><thead><tr><th>Sig &amp; Lifecycle</th><th>Verification / Source Level</th><th>Component</th><th>Error Code &amp; Docs</th>'
                f'<th>Count</th><th>Template</th></tr></thead><tbody>{"".join(sig_rows)}</tbody></table>'
                if sig_rows
                else ""
            )
            + perf_block
            + chg_block
            + bundle_checks_html
            + (f'<details class="nested-details"><summary>Sanitized Evidence Excerpts{_ESC(sample_note)}</summary>{excerpts}</details>' if excerpts else "")
            + "</div></details>"
        )

    if not bundle_cards:
        bundle_cards.append(
            '<section class="card"><p><strong>No incident bundles detected.</strong> '
            "All collected OS sources were within normal thresholds.</p></section>"
        )

    # --- Tab 3: Stability Transparency + Co-Occurrence Rules ---
    if brief.os_family == "windows":
        stab_explainer = (
            "<strong>How this score is calculated:</strong> Read directly from Windows Reliability Monitor "
            "(<code>Win32_ReliabilityStabilityMetrics</code>), Microsoft's rolling 28-day weighted 1–10 index. "
            "Application crashes, hardware/OS faults, and failed installs cause immediate drops; trouble-free "
            "days gradually age older events out so the curve climbs back toward 10. Missing telemetry does "
            "<em>not</em> lower this score—it is tracked separately under Diagnostic Confidence."
        )
    else:
        stab_explainer = (
            "<strong>How this score is calculated:</strong> Derived by OSDT on macOS from DiagnosticReports "
            "using a 0–10 rolling decay model (critical panics deduct 2.5 points, app crashes deduct 0.8 points, "
            "with daily recovery toward 10 on clean days). Telemetry completeness is tracked separately under Diagnostic Confidence."
        )

    if brief.association_rules:
        r_rows = "".join(
            "<tr>"
            f"<td><code>{_ESC(' + '.join(r.antecedent))}</code></td>"
            f"<td><code>{_ESC(r.consequent)}</code></td>"
            f"<td>{r.support_count}</td>"
            f"<td>{r.confidence:.2f}</td>"
            f"<td>{r.interest:+.2f}</td>"
            f'<td><span class="badge badge-muted">{_ESC(r.engine)}</span></td>'
            "</tr>"
            for r in brief.association_rules[:10]
        )
        rules_html = (
            '<section class="card"><h2>Cross-Component Co-Occurrence Patterns</h2>'
            '<p class="meta-line">Independent components/events appearing in the same time window (trivial single-event metadata correlations filtered out). <strong>Note:</strong> co-occurrence suggests correlation, not proven causation.</p>'
            "<table><thead><tr><th>When Seen</th><th>Often Seen With</th><th>Count</th>"
            f'<th>Confidence</th><th>Interest</th><th>Engine</th></tr></thead><tbody>{r_rows}</tbody></table></section>'
        )
    else:
        rules_html = (
            '<section class="card"><h2>Cross-Component Co-Occurrence Patterns</h2>'
            '<p class="meta-line">No non-trivial cross-component co-occurrence patterns exceeded threshold in this window '
            "(tautological single-event code-to-component rules were filtered out).</p></section>"
        )

    # --- Tab 4: Sources, Live Hardware/Defender Snapshots, Package Lifecycle & MCP ---
    source_pills = []
    for src in brief.sources:
        pill_cls = _badge_class(src.status)
        req_lbl = "required" if src.required else "optional"
        source_pills.append(
            f'<div class="source-pill {pill_cls}" title="{_ESC(src.detail)} ({req_lbl})">'
            f"<strong>{_ESC(src.source)}</strong> "
            f"<span>{_ESC(src.status)} ({src.record_count})</span></div>"
        )

    conf_notes_li = "".join(f"<li>{_ESC(n)}</li>" for n in (conf_info.get("notes") or []))
    conf_box_html = (
        '<div class="conf-box">'
        f'<strong>Diagnostic Confidence:</strong> <span class="badge {_confidence_badge(conf_level)}">{_ESC(conf_level)}</span> &nbsp; '
        f'<strong>Collection-Quality Gate:</strong> <span class="badge {_badge_class("passed" if cq.get("passed", True) else "incomplete")}">'
        f'{"PASSED" if cq.get("passed", True) else "INCOMPLETE"}</span>'
        f"<ul>{conf_notes_li}</ul></div>"
    )

    completeness_html = ""
    if brief.completeness_notes:
        items = "".join(f"<li>{_ESC(n)}</li>" for n in brief.completeness_notes)
        completeness_html = f'<div class="alert-warn"><strong>Collection &amp; Filtering Notes</strong><ul>{items}</ul></div>'

    snap_html = ""
    snap = brief.system_snapshot or {}
    snap_blocks = []
    if isinstance(snap.get("defender_status"), dict):
        ds = snap["defender_status"]
        snap_blocks.append(
            f"<li><strong>Live Defender Protection:</strong> AMService={_ESC(ds.get('AMServiceEnabled'))}, "
            f"Antivirus={_ESC(ds.get('AntivirusEnabled'))}, RealTime={_ESC(ds.get('RealTimeProtectionEnabled'))}, "
            f"TamperProtected={_ESC(ds.get('IsTamperProtected'))}</li>"
        )
    if isinstance(snap.get("storage_health"), dict):
        sh = snap["storage_health"]
        if sh.get("disks"):
            disk_str = "; ".join(f"{d.get('FriendlyName')} ({d.get('HealthStatus')})" for d in sh["disks"][:4])
            snap_blocks.append(f"<li><strong>Physical Disks:</strong> {_ESC(disk_str)}</li>")
        if sh.get("volumes"):
            vol_str = "; ".join(f"{v.get('DriveLetter')}: {v.get('FreeGB')} GB free ({v.get('FreePct')}%)" for v in sh["volumes"][:4])
            snap_blocks.append(f"<li><strong>Volumes:</strong> {_ESC(vol_str)}</li>")
        if sh.get("root_free_gb") is not None:
            snap_blocks.append(f"<li><strong>macOS Root Volume:</strong> {_ESC(sh.get('root_free_gb'))} GB free ({_ESC(sh.get('root_free_pct'))}%)</li>")
    if snap_blocks:
        snap_html = f'<section class="card"><h2>Live Hardware &amp; Protection Snapshot</h2><ul>{"".join(snap_blocks)}</ul></section>'

    mcp_html = ""
    if brief.mcp_enrichments:
        m_items = "".join(
            f"<li><code>{_ESC(m.get('hook', ''))}</code> &rarr; {_ESC(m.get('server', ''))}:{_ESC(m.get('tool', ''))} "
            f'<span class="badge {_badge_class(str(m.get("status", "")))}">{_ESC(m.get("status", ""))}</span> '
            f"{_ESC(m.get('error', ''))}</li>"
            for m in brief.mcp_enrichments
        )
        mcp_html = f'<section class="card"><h2>Optional MCP Hook Audit</h2><ul>{m_items}</ul></section>'

    pkg_rows = "".join(
        "<tr>"
        f"<td><strong>{_ESC(cs.name)}</strong></td>"
        f"<td>{_ESC(cs.change_type)}</td>"
        f'<td><span class="badge {_badge_class(cs.final_outcome)}">{_ESC(cs.final_outcome.replace("_", " "))}</span></td>'
        f"<td>{cs.failed_count}</td><td>{cs.succeeded_count}</td>"
        f"<td><code>{_ESC(cs.last_seen[:16])}</code></td>"
        "</tr>"
        for cs in brief.change_summaries[:20]
    )
    pkg_html = (
        '<section class="card"><h2>Package &amp; Update 5-State Lifecycle (Top 20 Unique Packages)</h2>'
        "<table><thead><tr><th>Package</th><th>Type</th><th>Lifecycle State</th><th>Failed</th><th>Succeeded</th><th>Last Seen</th></tr></thead>"
        f"<tbody>{pkg_rows}</tbody></table></section>"
        if pkg_rows
        else ""
    )

    # Validation Manifest summary for Escalate tab (every PASS shows executed assertions & artifact path!)
    val_manifest = (escalation_export or {}).get("validation_manifest") or {}
    val_execs = val_manifest.get("check_executions") or []
    val_checks = val_manifest.get("checks") or {}
    val_manifest_html = ""
    if val_execs:
        vm_rows = "".join(
            "<tr>"
            f"<td><code>{_ESC(ex.get('check', ''))}</code></td>"
            f'<td><span class="badge {_badge_class("passed" if ex.get("status") == "PASS" else ("action_required" if ex.get("status") == "FAIL" else "monitor"))}">{_ESC(ex.get("status", "NOT_TESTED"))}</span></td>'
            f"<td>{int(ex.get('assertions_executed', 0)) - int(ex.get('assertions_failed', 0))} / {int(ex.get('assertions_executed', 0))} passed</td>"
            f"<td><code>{_ESC(ex.get('results_file', ''))}</code></td>"
            "</tr>"
            for ex in val_execs
        )
        val_manifest_html = (
            '<div class="conf-box" style="margin:0 0 12px;">'
            f'<strong>Export Validation Manifest (schema v{_ESC(val_manifest.get("validation_schema_version", "1.0"))}, suite v{_ESC(val_manifest.get("test_suite_version", "7.0.0"))})</strong>'
            '<p class="meta-line" style="margin:4px 0 6px;">Every <code>PASS</code> reflects executed assertions with a SHA-256-verified artifact under <code>escalation/validation/</code>. '
            "Zero per-run PII scrubs does not verify redaction independently of seeded privacy fixture tests.</p>"
            f'<table><thead><tr><th>Validation Check</th><th>Status</th><th>Assertions</th><th>Evidence Artifact</th></tr></thead><tbody>{vm_rows}</tbody></table>'
            "</div>"
        )
    elif val_checks:
        vm_rows = "".join(
            "<tr>"
            f"<td><code>{_ESC(k)}</code></td>"
            f'<td><span class="badge {_badge_class("passed" if v == "PASS" else ("action_required" if v == "FAIL" else "monitor"))}">{_ESC(v)}</span></td>'
            "</tr>"
            for k, v in val_checks.items()
        )
        val_manifest_html = (
            '<div class="conf-box" style="margin:0 0 12px;">'
            f'<strong>Export Validation Manifest (schema v{_ESC(val_manifest.get("validation_schema_version", "1.0"))})</strong>'
            f'<table><thead><tr><th>Validation Check</th><th>Status</th></tr></thead><tbody>{vm_rows}</tbody></table>'
            "</div>"
        )

    # Separate Per-Run Redaction Scan vs Seeded Privacy Fixtures vs External-Sharing Readiness badge!
    readiness = str((escalation_export or {}).get("external_sharing_readiness") or "")
    if not readiness:
        readiness = "READY_VERIFIED" if (escalation_export or {}).get("export_eligible", False) and (val_checks.get("privacy_redaction_fixtures") == "PASS") else (
            "BLOCKED" if not (escalation_export or {}).get("export_eligible", True) else "UNVALIDATED_PRIVACY_TESTS"
        )
    readiness_meta = {
        "READY_VERIFIED": ("badge-ok", "READY FOR EXTERNAL SHARING (Per-Run Scan PASS + Seeded Privacy Fixtures PASS)"),
        "UNVALIDATED_PRIVACY_TESTS": ("badge-warn", "PER-RUN SCAN CLEAN — SEEDED PRIVACY FIXTURES NOT TESTED (Unvalidated for External Sharing)"),
        "BLOCKED": ("badge-crit", "BLOCKED — PRIVACY GATE FAILED"),
    }.get(readiness, ("badge-warn", readiness))
    readiness_cls, readiness_text = readiness_meta

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<title>OSDT Dossier — {_ESC(brief.run_id)}</title>
<style>
  :root {{
    --bg: #f1f5f9; --card: #ffffff; --ink: #0f172a; --muted: #475569; --border: #cbd5e1;
    --accent: #1d4ed8; --ok-bg: #dcfce7; --ok-ink: #166534;
    --warn-bg: #fef3c7; --warn-ink: #92400e; --crit-bg: #fee2e2; --crit-ink: #991b1b;
    --info-bg: #dbeafe; --info-ink: #1e40af;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.5; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; padding: 20px 18px 48px; }}
  header {{ background: #0f172a; color: #f8fafc; padding: 20px 24px; border-radius: 12px; margin-bottom: 14px; }}
  header h1 {{ margin: 0 0 6px; font-size: 21px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  header .sub {{ color: #cbd5e1; font-size: 13px; }}
  header code {{ background: rgba(255,255,255,0.16); color: #f8fafc; border: 1px solid rgba(255,255,255,0.22); padding: 2px 6px; border-radius: 4px; }}
  .verdict-box {{ background: rgba(255,255,255,0.08); border: 1px solid rgba(255,255,255,0.16); padding: 11px 14px; border-radius: 8px; margin-top: 12px; font-size: 13.5px; color: #f1f5f9; }}
  .tabs {{ display: flex; gap: 6px; flex-wrap: wrap; border-bottom: 2px solid var(--border); margin-bottom: 16px; }}
  .tab-btn {{ background: transparent; border: 1px solid transparent; border-bottom: none; padding: 9px 15px; border-radius: 8px 8px 0 0; cursor: pointer; font-size: 13.5px; font-weight: 600; color: var(--muted); }}
  .tab-btn:hover {{ background: #e2e8f0; color: var(--ink); }}
  .tab-btn.active {{ background: var(--card); color: var(--accent); border-color: var(--border); position: relative; top: 2px; border-bottom: 2px solid var(--card); }}
  .tab-panel {{ display: none; }}
  .tab-panel.active {{ display: block; }}
  .badge {{ display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; white-space: nowrap; }}
  .badge-ok {{ background: var(--ok-bg); color: var(--ok-ink); }}
  .badge-warn {{ background: var(--warn-bg); color: var(--warn-ink); }}
  .badge-crit {{ background: var(--crit-bg); color: var(--crit-ink); }}
  .badge-info {{ background: var(--info-bg); color: var(--info-ink); }}
  .badge-muted {{ background: #e2e8f0; color: #334155; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 14px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 11px 13px; }}
  .kpi-label {{ font-size: 11px; text-transform: uppercase; color: var(--muted); font-weight: 600; }}
  .kpi-val {{ font-size: 19px; font-weight: 700; margin: 2px 0; }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 15px 18px; margin-bottom: 14px; }}
  .card h2 {{ margin: 0 0 10px; font-size: 16px; }}
  .card h4 {{ margin: 10px 0 6px; font-size: 13px; color: var(--muted); }}
  .card-head {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }}
  .meta-line {{ font-size: 12.5px; color: var(--muted); margin: 0 0 10px; }}
  .bundle-details {{ padding: 0; overflow: hidden; }}
  .bundle-summary {{ list-style: none; padding: 13px 16px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; gap: 10px; background: #f8fafc; font-size: 14.5px; }}
  .bundle-summary::-webkit-details-marker {{ display: none; }}
  .bundle-details[open] .bundle-summary {{ border-bottom: 1px solid var(--border); }}
  .summary-badges {{ display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }}
  .bundle-body {{ padding: 14px 16px; }}
  .nested-details {{ margin-top: 10px; }}
  .nested-details summary {{ cursor: pointer; font-size: 12.5px; font-weight: 600; color: var(--muted); }}
  .mod-warn {{ background: #fffbeb; border: 1px solid #f59e0b; border-radius: 6px; padding: 8px 12px; }}
  .mod-warn summary {{ color: #92400e; }}
  .plain-box {{ background: #f0fdf4; border-left: 4px solid #16a34a; padding: 9px 13px; border-radius: 6px; margin-bottom: 10px; font-size: 13.5px; color: #14532d; }}
  .conf-box {{ background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; margin-top: 12px; font-size: 13px; }}
  .conf-box ul {{ margin: 6px 0 0; padding-left: 18px; }}
  .explainer-note {{ font-size: 12.5px; color: var(--muted); background: #f8fafc; border-left: 3px solid #64748b; padding: 8px 12px; border-radius: 4px; margin-top: 10px; }}
  .ai-box {{ background: #eff6ff; border-left: 4px solid var(--accent); padding: 10px 14px; border-radius: 6px; margin: 10px 0 12px; font-size: 13px; }}
  .ai-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; flex-wrap: wrap; gap: 6px; }}
  .sources-row {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .source-pill {{ padding: 4px 10px; border-radius: 6px; font-size: 12px; }}
  .alert-warn {{ background: var(--warn-bg); color: var(--warn-ink); border: 1px solid #f59e0b; border-radius: 8px; padding: 10px 14px; margin-top: 12px; font-size: 13px; }}
  .alert-warn ul {{ margin: 6px 0 0; padding-left: 18px; }}
  .charts-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 14px; margin-bottom: 14px; }}
  .osdt-chart {{ width: 100%; height: auto; display: block; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 6px; }}
  th, td {{ text-align: left; padding: 7px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f8fafc; color: var(--muted); font-weight: 600; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; background: #f1f5f9; color: #0f172a; padding: 1px 5px; border-radius: 4px; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 10px 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; margin: 6px 0 0; }}
  .cmd-item {{ margin-bottom: 14px; padding-bottom: 12px; border-bottom: 1px solid #e2e8f0; }}
  .cmd-item:last-child {{ border-bottom: none; padding-bottom: 0; margin-bottom: 0; }}
  .cmd-head {{ display: flex; justify-content: space-between; align-items: center; font-size: 13px; gap: 8px; flex-wrap: wrap; }}
  .cmd-pre {{ white-space: pre-wrap; word-break: break-word; }}
  .cmd-guide-details {{ margin-top: 6px; }}
  .cmd-guide-details summary {{ cursor: pointer; font-size: 12.5px; font-weight: 600; color: var(--accent); user-select: none; }}
  .cmd-guide-details summary:hover {{ text-decoration: underline; }}
  .cmd-guide {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px 11px; margin-top: 6px; font-size: 12.5px; color: #334155; }}
  .cmd-guide-row {{ margin: 3px 0; }}
  .cmd-guide-row strong {{ color: #0f172a; }}
  .doc-link {{ text-decoration: none; color: var(--accent); }}
  .doc-link:hover {{ text-decoration: underline; }}
  .link-btn {{ background: none; border: none; padding: 0; color: var(--accent); font-weight: 700; cursor: pointer; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; text-decoration: underline; }}
  .sub-block ul {{ margin: 4px 0 0; padding-left: 18px; font-size: 13px; }}
  textarea.esc-box {{ width: 100%; min-height: 280px; font-family: ui-monospace, Consolas, monospace; font-size: 12px; padding: 10px; border: 1px solid var(--border); border-radius: 6px; background: #f8fafc; color: var(--ink); }}
  .btn {{ background: var(--accent); color: #fff; border: none; padding: 7px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 600; }}
  .btn:hover {{ background: #1e40af; }}
  .btn-sm {{ background: #e2e8f0; color: #0f172a; border: 1px solid #cbd5e1; padding: 3px 9px; border-radius: 5px; cursor: pointer; font-size: 11.5px; font-weight: 600; }}
  .btn-sm:hover {{ background: #cbd5e1; }}
  footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 20px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>OSDT Dossier <span class="badge {banner_cls}">{_ESC(overall_label)}</span></h1>
    <div class="sub">
      Run <code>{_ESC(brief.run_id)}</code> &bull; {_ESC(brief.os_family)} ({_ESC(brief.os_version)}) &bull;
      Collected {_ESC(brief.collected_at)} &bull; Lookback {brief.lookback_days}d &bull;
      Read-Only {'Elevated' if brief.elevated else 'Partial'} &bull; PII Redacted: {brief.redacted}
    </div>
    <div class="verdict-box">
      <strong>Verdict:</strong> {_ESC("; ".join(r.rstrip(".") for r in brief.gatekeeper.reasons) + ("." if brief.gatekeeper.reasons else ""))}<br>
      <span style="opacity:0.9;"><strong>Summary:</strong> {_ESC(active_triage.executive_summary)}</span>
      {f'<div style="margin-top:6px;"><strong>Escalation Recommended:</strong> {_ESC(active_triage.escalation_reason)}</div>' if active_triage.escalate_recommended else ''}
    </div>
  </header>

  <nav class="tabs" role="tablist">
    <button type="button" class="tab-btn active" data-tab="overview">Overview &amp; Action Plan</button>
    <button type="button" class="tab-btn" data-tab="bundles">Incident Bundles ({len(brief.bundles)})</button>
    <button type="button" class="tab-btn" data-tab="charts">Charts &amp; Patterns</button>
    <button type="button" class="tab-btn" data-tab="sources">Sources &amp; Hardware</button>
    <button type="button" class="tab-btn" data-tab="escalate">Escalate Packet</button>
  </nav>

  <div id="tab-overview" class="tab-panel active">
    {cq_banner}
    {audit_card_html}
    <div class="kpi-grid">{kpi_html}</div>
    {ew_html}
    {_section_table("Needs Attention", "Active, worsening, or high-priority findings backed by canonical deterministic evidence.", needs_attention, "No active or high-priority problems detected.")}
    {_section_table("Monitoring", "Unresolved, weakly supported, or unverified findings to watch before making system changes.", monitoring, "Nothing currently requires passive monitoring.")}
    {resolved_card}
    {cmd_cards_html}
  </div>

  <div id="tab-bundles" class="tab-panel">
    {"".join(bundle_cards)}
  </div>

  <div id="tab-charts" class="tab-panel">
    <div class="charts-grid">
      <section class="card">
        <h2>Stability Index Trend</h2>
        {stab_svg}
        <div class="explainer-note">{stab_explainer}</div>
      </section>
      <section class="card">
        <h2>Boot / Wake Duration vs. Baseline</h2>
        {perf_svg}
        <div class="explainer-note">
          <strong>Diagnostic Confidence:</strong> <span class="badge {_confidence_badge(conf_level)}">{_ESC(conf_level)}</span>
          &mdash; {_ESC("; ".join(conf_info.get("notes") or []))}
        </div>
      </section>
    </div>
    <section class="card"><h2>Top Deduplicated Fault Signatures</h2>{sig_svg}</section>
    {rules_html}
  </div>

  <div id="tab-sources" class="tab-panel">
    <section class="card">
      <h2>Collection Completeness &amp; Quality Gate</h2>
      <div class="sources-row">{"".join(source_pills)}</div>
      {conf_box_html}
      {completeness_html}
    </section>
    {snap_html}
    {pkg_html}
    {mcp_html}
  </div>

  <div id="tab-escalate" class="tab-panel">
    <section class="card">
      <div class="card-head">
        <h2>Portable Escalation Evidence Dossier (Privacy-Audited)</h2>
        <button class="btn" type="button" id="copyEscBtn">Copy Escalation Packet</button>
      </div>
      <p class="meta-line">
        External Sharing Readiness: <span class="badge {readiness_cls}">{_ESC(readiness_text)}</span><br>
        Per-Run Redaction Scan: <code>{_ESC((escalation_export or {}).get('per_run_redaction_scan', 'PASS'))}</code> &bull;
        Seeded Privacy Fixtures: <code>{_ESC((escalation_export or {}).get('privacy_fixture_regression', val_checks.get('privacy_redaction_fixtures', 'NOT_TESTED')))}</code> &bull;
        Portable ZIP: <code>runs/{_ESC(brief.run_id)}/escalation.zip</code> &bull;
        CLI: <code>osdt escalate runs/{_ESC(brief.run_id)}</code>
      </p>
      {priv_warn_html}
      {val_manifest_html}
      <textarea readonly id="escText" class="esc-box">{_ESC(escalation_md)}</textarea>
    </section>
  </div>

  <footer>Generated locally by OSDT (Open Source Diagnostic Triage) &bull; Read-Only &bull; Offline Single-File Report</footer>
</div>
<script>
  function activateTab(tabName) {{
    document.querySelectorAll('.tab-btn').forEach(function (b) {{
      b.classList.toggle('active', b.getAttribute('data-tab') === tabName);
    }});
    document.querySelectorAll('.tab-panel').forEach(function (p) {{
      p.classList.toggle('active', p.id === 'tab-' + tabName);
    }});
  }}
  document.querySelectorAll('.tab-btn').forEach(function (btn) {{
    btn.addEventListener('click', function () {{ activateTab(this.getAttribute('data-tab')); }});
  }});
  document.querySelectorAll('[data-jump-bundle]').forEach(function (btn) {{
    btn.addEventListener('click', function () {{
      var bid = this.getAttribute('data-jump-bundle');
      activateTab('bundles');
      var target = document.getElementById('bundle_' + bid);
      if (target) {{ target.open = true; target.scrollIntoView({{ behavior: 'smooth', block: 'start' }}); }}
    }});
  }});
  function setBtnFeedback(btn, msg, origLabel) {{
    btn.textContent = msg;
    setTimeout(function () {{ btn.textContent = origLabel; }}, 2200);
  }}
  function fallbackCopy(text, btn, origLabel) {{
    try {{
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      setBtnFeedback(btn, ok ? 'Copied!' : 'Copy failed — select & Ctrl+C', origLabel);
    }} catch (e) {{
      setBtnFeedback(btn, 'Copy failed — select & Ctrl+C', origLabel);
    }}
  }}
  function copyText(text, btn, origLabel) {{
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).then(
        function () {{ setBtnFeedback(btn, 'Copied!', origLabel); }},
        function () {{ fallbackCopy(text, btn, origLabel); }}
      );
    }} else {{
      fallbackCopy(text, btn, origLabel);
    }}
  }}
  document.getElementById('copyEscBtn').addEventListener('click', function () {{
    var el = document.getElementById('escText');
    el.select();
    copyText(el.value, this, 'Copy Escalation Packet');
  }});
  document.querySelectorAll('.copy-cmd-btn').forEach(function (btn) {{
    btn.addEventListener('click', function () {{
      var pre = document.getElementById(this.getAttribute('data-cmd-id'));
      if (pre) {{ copyText(pre.textContent || '', this, 'Copy'); }}
    }});
  }});
</script>
</body>
</html>
"""
