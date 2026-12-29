"""Built-in Drain-style log template miner with per-slot statistical profiling.

Compresses repetitive log lines into templates + occurrence counts + slot stats
(min/max/median for numeric slots, distinct value sets for categorical slots)
with zero third-party dependencies.
"""

from __future__ import annotations

import hashlib
import re
import statistics
from dataclasses import dataclass, field
from typing import Any

_HEX_TOKEN_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_NUM_TOKEN_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:ms|s|mb|kb|gb|%)?$", re.IGNORECASE)
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_KB_KEEP_RE = re.compile(r"^KB\d{6,8}$", re.IGNORECASE)


def _is_dynamic_token(tok: str) -> bool:
    if _KB_KEEP_RE.match(tok):
        return False
    if _HEX_TOKEN_RE.match(tok):
        # Preserve 8-digit Windows HRESULT/NTSTATUS codes (e.g. 0x800f0922) as anchors
        return len(tok) > 10
    if _UUID_RE.match(tok):
        return True
    if _NUM_TOKEN_RE.match(tok):
        return True
    return False


def _extract_numeric(tok: str) -> tuple[float | None, str]:
    m = re.fullmatch(r"(-?\d+(?:\.\d+)?)(ms|s|mb|kb|gb|%)?", tok, re.IGNORECASE)
    if not m:
        return None, ""
    try:
        return float(m.group(1)), (m.group(2) or "").lower()
    except ValueError:
        return None, ""


@dataclass
class TemplateCluster:
    cluster_id: str
    tokens: list[str]
    count: int = 0
    slot_values: dict[int, list[str]] = field(default_factory=dict)

    def render_template(self) -> str:
        return " ".join(self.tokens)

    def summarize_slots(self) -> dict[str, Any]:
        summary: dict[str, Any] = {}
        for idx, vals in sorted(self.slot_values.items()):
            if not vals:
                continue
            nums = []
            units = set()
            for v in vals:
                n, u = _extract_numeric(v)
                if n is not None:
                    nums.append(n)
                    if u:
                        units.add(u)
            key = f"slot_{idx}"
            if len(nums) == len(vals) and nums:
                unit = next(iter(units)) if len(units) == 1 else ""
                summary[key] = {
                    "min": round(min(nums), 2),
                    "p50": round(statistics.median(nums), 2),
                    "max": round(max(nums), 2),
                    "unit": unit,
                }
            else:
                distinct = sorted(set(vals))
                summary[key] = {
                    "distinct_count": len(distinct),
                    "samples": distinct[:5],
                }
        return summary


class DrainTemplateMiner:
    """Compact Drain-style fixed-depth token-similarity template miner."""

    def __init__(self, sim_threshold: float = 0.55) -> None:
        self.sim_threshold = sim_threshold
        self._buckets: dict[tuple[int, str], list[TemplateCluster]] = {}

    def add_message(self, text: str) -> TemplateCluster:
        raw_tokens = text.strip().split()
        if not raw_tokens:
            raw_tokens = ["<empty>"]
        norm_tokens = ["<*>" if _is_dynamic_token(t) else t for t in raw_tokens]
        key = (len(norm_tokens), norm_tokens[0].lower() if norm_tokens[0] != "<*>" else "*")
        candidates = self._buckets.setdefault(key, [])

        best_cluster: TemplateCluster | None = None
        best_sim = -1.0
        for cl in candidates:
            matches = sum(1 for a, b in zip(cl.tokens, norm_tokens) if a == b or a == "<*>")
            sim = matches / len(norm_tokens)
            if sim > best_sim:
                best_sim = sim
                best_cluster = cl

        if best_cluster is not None and best_sim >= self.sim_threshold:
            for i, (ct, nt, rt) in enumerate(zip(best_cluster.tokens, norm_tokens, raw_tokens)):
                if ct != nt or ct == "<*>":
                    best_cluster.tokens[i] = "<*>"
                    best_cluster.slot_values.setdefault(i, []).append(rt)
            best_cluster.count += 1
            return best_cluster

        cid = hashlib.sha256((" ".join(norm_tokens)).encode("utf-8")).hexdigest()[:10]
        cl = TemplateCluster(cluster_id=cid, tokens=list(norm_tokens), count=1)
        for i, (nt, rt) in enumerate(zip(norm_tokens, raw_tokens)):
            if nt == "<*>":
                cl.slot_values.setdefault(i, []).append(rt)
        candidates.append(cl)
        return cl
