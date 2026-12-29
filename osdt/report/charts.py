"""Pure-Python inline SVG chart generators for OSDT HTML Evidence Dossiers.

Renders crisp, responsive, zero-dependency SVG charts with strict HTML escaping
so reports open offline on Windows and macOS with zero external CDN requests.
"""

from __future__ import annotations

import html
from typing import Any

from osdt.models import ChangeEvent, DeduplicatedSignature, PerfSample, StabilityPoint

_ESC = lambda s: html.escape(str(s), quote=True)


def _empty_svg(title: str, subtitle: str, width: int = 640, height: int = 150) -> str:
    return (
        f'<svg viewBox="0 0 {width} {height}" class="osdt-chart" role="img" aria-label="{_ESC(title)}">'
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="8" fill="#f8fafc" stroke="#e2e8f0"/>'
        f'<text x="{width // 2}" y="{height // 2 - 6}" text-anchor="middle" fill="#475569" '
        f'font-size="13" font-weight="600">{_ESC(title)}</text>'
        f'<text x="{width // 2}" y="{height // 2 + 16}" text-anchor="middle" fill="#94a3b8" '
        f'font-size="11">{_ESC(subtitle)}</text>'
        "</svg>"
    )


def render_stability_chart(
    points: list[StabilityPoint],
    changes: list[ChangeEvent],
    baseline_median: float | None = None,
) -> str:
    """Render a 0-10 Reliability Stability Index trend SVG with change markers."""
    pts = sorted(points, key=lambda p: p.timestamp)
    if len(pts) < 2:
        return _empty_svg("Stability Index Trend", "Not enough stability readings collected in this window.")

    w, h = 680, 220
    pad_l, pad_r, pad_t, pad_b = 46, 20, 22, 34
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    def sx(i: int) -> float:
        return pad_l + (i / max(1, len(pts) - 1)) * plot_w

    def sy(val: float) -> float:
        clamped = max(0.0, min(10.0, val))
        return pad_t + plot_h * (1.0 - clamped / 10.0)

    parts = [
        f'<svg viewBox="0 0 {w} {h}" class="osdt-chart" role="img" aria-label="Stability Index Trend">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#ffffff"/>',
    ]

    # Horizontal gridlines (0, 2.5, 5, 7.5, 10)
    for tick in (0, 2.5, 5.0, 7.5, 10.0):
        y = sy(tick)
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w - pad_r}" y2="{y:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
        parts.append(
            f'<text x="{pad_l - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#64748b" font-size="10">{tick:g}</text>'
        )

    # Baseline dashed line
    if baseline_median is not None:
        by = sy(baseline_median)
        parts.append(
            f'<line x1="{pad_l}" y1="{by:.1f}" x2="{w - pad_r}" y2="{by:.1f}" '
            'stroke="#0f766e" stroke-dasharray="4,4" stroke-width="1.2" opacity="0.75"/>'
        )
        parts.append(
            f'<text x="{w - pad_r - 4}" y="{by - 5:.1f}" text-anchor="end" fill="#0f766e" font-size="10">'
            f"Baseline {baseline_median:.1f}</text>"
        )

    # Vertical markers for system changes matching calendar day
    day_to_idx = {p.timestamp[:10]: i for i, p in enumerate(pts)}
    seen_days: set[str] = set()
    for ch in changes:
        day = ch.timestamp[:10]
        if day in day_to_idx and day not in seen_days:
            seen_days.add(day)
            cx = sx(day_to_idx[day])
            color = "#dc2626" if ch.outcome == "failed" else "#d97706"
            parts.append(
                f'<line x1="{cx:.1f}" y1="{pad_t}" x2="{cx:.1f}" y2="{pad_t + plot_h}" '
                f'stroke="{color}" stroke-dasharray="2,3" stroke-width="1.2" opacity="0.75">'
                f"<title>{_ESC(ch.change_type)}: {_ESC(ch.name)} ({_ESC(ch.outcome)})</title></line>"
            )

    # Area + Line path
    coords = [(sx(i), sy(p.index)) for i, p in enumerate(pts)]
    line_d = "M " + " L ".join(f"{x:.1f},{y:.1f}" for x, y in coords)
    area_d = f"{line_d} L {coords[-1][0]:.1f},{pad_t + plot_h:.1f} L {coords[0][0]:.1f},{pad_t + plot_h:.1f} Z"
    parts.append(f'<path d="{area_d}" fill="#2563eb" opacity="0.10"/>')
    parts.append(f'<path d="{line_d}" fill="none" stroke="#2563eb" stroke-width="2.2" stroke-linejoin="round"/>')

    # Points + X-axis labels
    step = max(1, len(pts) // 6)
    for i, (p, (x, y)) in enumerate(zip(pts, coords)):
        dot_color = "#dc2626" if p.index < 7.0 else ("#d97706" if p.index < 8.5 else "#2563eb")
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.4" fill="{dot_color}" stroke="#ffffff" stroke-width="1.2">'
            f"<title>{_ESC(p.timestamp[:10])}: {p.index:.2f} / 10</title></circle>"
        )
        if i == 0 or i == len(pts) - 1 or i % step == 0:
            parts.append(
                f'<text x="{x:.1f}" y="{h - 10}" text-anchor="middle" fill="#64748b" font-size="10">'
                f"{_ESC(p.timestamp[5:10])}</text>"
            )

    parts.append("</svg>")
    return "\n".join(parts)


def render_perf_chart(perf_samples: list[PerfSample], perf_summary: dict[str, Any]) -> str:
    """Render a boot/wake performance duration bar chart with median baseline and outlier markers."""
    phases = perf_summary.get("phases") or {}
    target_phase = "boot" if "boot" in phases else (next(iter(phases.keys())) if phases else "")
    samples = [s for s in perf_samples if s.phase_type == target_phase and s.total_ms > 0]
    samples.sort(key=lambda s: s.timestamp)
    samples = samples[-20:]
    if not samples:
        return _empty_svg("Boot / Wake Performance", "No boot, shutdown, or wake timing samples recorded.")

    w, h = 680, 220
    pad_l, pad_r, pad_t, pad_b = 52, 20, 24, 34
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    med_ms = float((phases.get(target_phase) or {}).get("median_ms", 0.0))
    max_s = max([s.total_ms for s in samples] + [med_ms * 1.1, 1000.0]) / 1000.0
    max_s = max(1.0, round(max_s * 1.15, 1))

    def sy(sec: float) -> float:
        return pad_t + plot_h * (1.0 - min(sec, max_s) / max_s)

    parts = [
        f'<svg viewBox="0 0 {w} {h}" class="osdt-chart" role="img" aria-label="Performance Phase Duration">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#ffffff"/>',
    ]

    for i in range(5):
        val = max_s * i / 4.0
        y = sy(val)
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w - pad_r}" y2="{y:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
        parts.append(
            f'<text x="{pad_l - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#64748b" font-size="10">{val:.1f}s</text>'
        )

    bar_slot = plot_w / max(1, len(samples))
    bar_w = max(8.0, min(28.0, bar_slot * 0.65))
    label_step = max(1, len(samples) // 6)

    for idx, s in enumerate(samples):
        cx = pad_l + idx * bar_slot + (bar_slot - bar_w) / 2.0
        total_s = s.total_ms / 1000.0
        top_y = sy(total_s)
        bar_h = max(2.0, (pad_t + plot_h) - top_y)
        fill = "#dc2626" if s.is_outlier else ("#f59e0b" if s.is_degraded else "#3b82f6")
        tip = f"{s.timestamp[:16]} | {s.phase_type}: {total_s:.1f}s"
        if s.culprit_component:
            tip += f" | culprit: {s.culprit_component} (+{s.culprit_delta_ms / 1000.0:.1f}s)"
        if s.outlier_method:
            tip += f" | outlier: {s.outlier_method}"

        parts.append(
            f'<rect x="{cx:.1f}" y="{top_y:.1f}" width="{bar_w:.1f}" height="{bar_h:.1f}" rx="3" fill="{fill}" opacity="0.88">'
            f"<title>{_ESC(tip)}</title></rect>"
        )
        if idx == 0 or idx == len(samples) - 1 or idx % label_step == 0:
            parts.append(
                f'<text x="{cx + bar_w / 2:.1f}" y="{h - 10}" text-anchor="middle" fill="#64748b" font-size="10">'
                f"{_ESC(s.timestamp[5:10])}</text>"
            )

    # Rolling median dashed reference line
    if med_ms > 0:
        my = sy(med_ms / 1000.0)
        parts.append(
            f'<line x1="{pad_l}" y1="{my:.1f}" x2="{w - pad_r}" y2="{my:.1f}" '
            'stroke="#0f766e" stroke-dasharray="4,4" stroke-width="1.4"/>'
        )
        parts.append(
            f'<text x="{w - pad_r - 4}" y="{my - 5:.1f}" text-anchor="end" fill="#0f766e" font-size="10">'
            f"Median {med_ms / 1000.0:.1f}s ({_ESC(target_phase)})</text>"
        )

    parts.append("</svg>")
    return "\n".join(parts)


def render_signature_chart(signatures: list[DeduplicatedSignature]) -> str:
    """Render horizontal bar chart of top deduplicated fault signatures."""
    items = signatures[:8]
    if not items:
        return _empty_svg("Top Fault Signatures", "Zero fault signatures detected in this lookback window.")

    row_h = 28
    pad_l, pad_r, pad_t, pad_b = 220, 56, 16, 16
    w = 680
    h = pad_t + pad_b + len(items) * row_h
    plot_w = w - pad_l - pad_r
    max_cnt = max(s.count for s in items)

    color_map = {"critical": "#dc2626", "error": "#ea580c", "warning": "#d97706", "info": "#3b82f6"}
    parts = [
        f'<svg viewBox="0 0 {w} {h}" class="osdt-chart" role="img" aria-label="Top Deduplicated Fault Signatures">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#ffffff"/>',
    ]

    for idx, sig in enumerate(items):
        y = pad_t + idx * row_h
        label = f"{sig.component}"
        if sig.error_code:
            label += f" ({sig.error_code})"
        if len(label) > 30:
            label = label[:28] + ".."
        bar_w = max(6.0, (sig.count / max(1, max_cnt)) * plot_w)
        fill = color_map.get(sig.severity, "#3b82f6")
        parts.append(
            f'<text x="{pad_l - 10}" y="{y + 17}" text-anchor="end" fill="#1e293b" font-size="11" font-weight="500">'
            f"{_ESC(label)}</text>"
        )
        parts.append(
            f'<rect x="{pad_l}" y="{y + 5}" width="{bar_w:.1f}" height="16" rx="3" fill="{fill}" opacity="0.88">'
            f"<title>{_ESC(sig.component)} | {_ESC(sig.category)} | count={sig.count} | {_ESC(sig.error_meaning or sig.template)}</title></rect>"
        )
        parts.append(
            f'<text x="{pad_l + bar_w + 8:.1f}" y="{y + 17}" fill="#334155" font-size="11" font-weight="600">'
            f"x{sig.count}</text>"
        )

    parts.append("</svg>")
    return "\n".join(parts)
