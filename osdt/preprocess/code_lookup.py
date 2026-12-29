"""Trusted, cached lookup for unknown Windows and macOS error codes.

Never sends PII, log text, hostnames, or file paths over the network.
Only transmits strictly validated error-code tokens (e.g. `0x80240438`, `EXC_BAD_ACCESS`)
to either:
  1. A user-configured generic MCP `code_lookup` hook, or
  2. Official vendor documentation search APIs (strictly allowlisted to Microsoft Learn
     for Windows codes and Apple Developer for macOS codes), cached locally in SQLite.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from osdt.preprocess.error_codes import CodeInfo, lookup_code_info, normalize_hex_code
from osdt.preprocess.mcp_bridge import MCPHookManager
from osdt.storage import StateStore

_SAFE_CODE_RE = re.compile(r"^(?:0x[0-9a-fA-F]{3,8}|[0-9a-fA-F]{3,8}|EXC_[A-Z_]{3,30}|KB\d{6,8})$")
_ALLOWED_DOC_DOMAINS = (
    "learn.microsoft.com",
    "support.microsoft.com",
    "developer.apple.com",
    "support.apple.com",
)


def _is_trusted_doc_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        return parsed.scheme == "https" and any(host == d or host.endswith("." + d) for d in _ALLOWED_DOC_DOMAINS)
    except Exception:
        return False


def _query_microsoft_learn(code: str, timeout: int = 8) -> CodeInfo | None:
    """Query Microsoft Learn's public official search API strictly for a validated hex/KB code."""
    qs = urllib.parse.urlencode({"search": code, "locale": "en-us", "$top": "3"})
    url = f"https://learn.microsoft.com/api/search?{qs}"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "OSDT/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError):
        return None

    results = data.get("results") or []
    for item in results:
        if not isinstance(item, dict):
            continue
        doc_url = str(item.get("url") or "")
        title = str(item.get("title") or "").strip()
        desc = str(item.get("description") or "").strip()
        if doc_url and _is_trusted_doc_url(doc_url) and (title or desc):
            summary = f"{title}: {desc}" if desc and desc not in title else title
            return CodeInfo(
                code=code,
                meaning=summary[:220],
                plain_english=f"Official Microsoft Learn reference: {summary[:220]}",
                doc_url=doc_url,
                source="microsoft_learn",
            )
    return None


_LOOKUP_ALLOWED_TYPES = {
    "hresult",
    "ntstatus",
    "live_kernel_code",
    "bugcheck",
    "macos_exception",
    "macos_term_code",
}


def classify_error_code_type(raw_code: str, source: str = "", event_id: str = "") -> str:
    """Strictly validate what namespace a diagnostic code belongs to before any lookup.

    Prevents arbitrary app/module identifiers (like `0x3f` from crashpad_log or
    `0x2710` from a registry key) from being misclassified as Windows HRESULTs.
    """
    c = (raw_code or "").strip()
    if not c:
        return ""
    up = c.upper()
    if up.startswith("EXC_"):
        return "macos_exception"
    if c.lower() in ("0x8badf00d", "0xdead10cc", "0xbaadca11", "0xc00010ff", "0x2bad45ec"):
        return "macos_term_code"

    et_low = (event_id or "").lower()
    if et_low == "livekernelevent":
        return "live_kernel_code" if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{2,8}", c) else "app_specific"
    if et_low in ("bluescreen", "1001") or source.lower() == "bugcheck":
        return "bugcheck" if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{1,8}", c) else "app_specific"

    # Strict 8-hex-digit Windows HRESULT (0x8...) or NTSTATUS / CLR (0xC... / 0xE...)
    norm = normalize_hex_code(c) if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{8}", c) else ""
    if norm.startswith("0x8"):
        return "hresult"
    if norm.startswith(("0xc", "0xe")):
        return "ntstatus"
    return "app_specific"


def resolve_error_code(
    raw_code: str,
    os_family: str,
    source: str = "",
    event_id: str = "",
    code_type: str = "",
    store: StateStore | None = None,
    mcp_hooks: MCPHookManager | None = None,
    allow_online_lookup: bool = False,
) -> CodeInfo | None:
    """Resolve an error code ONLY when its type is a verified OS error namespace."""
    inferred_type = code_type or classify_error_code_type(raw_code, source, event_id)
    if raw_code and inferred_type not in _LOOKUP_ALLOWED_TYPES:
        # Never perform error-code lookups on unvalidated/app-specific diagnostic values (e.g. crashpad `0x3f`)
        return lookup_code_info("", source, event_id)

    # 1. Built-in offline table (instant, zero network)
    builtin = lookup_code_info(raw_code, source, event_id)
    if builtin is not None:
        return builtin

    cleaned = (raw_code or "").strip()
    if not cleaned or not _SAFE_CODE_RE.fullmatch(cleaned):
        return None
    norm = normalize_hex_code(cleaned) if not cleaned.upper().startswith(("EXC_", "KB")) else cleaned.upper()

    # 2. Local SQLite cache (avoid repeating lookups across runs)
    if store is not None:
        cached = store.get_cached_error_code(norm)
        if cached:
            return CodeInfo(
                code=norm,
                meaning=str(cached["meaning"]),
                plain_english=str(cached["plain_english"]),
                doc_url=str(cached["doc_url"]),
                source=f"cache:{cached['source']}",
            )

    found: CodeInfo | None = None

    # 3. Optional user-configured MCP `code_lookup` hook (strictly sanitized code-only query)
    if mcp_hooks is not None and mcp_hooks.has_hook("code_lookup"):
        domain_hint = "site:learn.microsoft.com" if os_family == "windows" else "site:developer.apple.com"
        mcp_res: Any = mcp_hooks.call_hook(
            "code_lookup",
            {"query": f'"{norm}" {domain_hint}', "code": norm, "os_family": os_family},
        )
        if isinstance(mcp_res, dict):
            meaning = str(mcp_res.get("meaning") or mcp_res.get("summary") or mcp_res.get("text") or "").strip()
            doc_url = str(mcp_res.get("url") or mcp_res.get("doc_url") or "").strip()
            if doc_url and not _is_trusted_doc_url(doc_url):
                doc_url = ""
            if meaning:
                found = CodeInfo(
                    code=norm,
                    meaning=meaning[:220],
                    plain_english=meaning[:220],
                    doc_url=doc_url,
                    source="mcp_lookup",
                )

    # 4. Opt-in direct official vendor lookup (Microsoft Learn public search API for Windows codes)
    if found is None and allow_online_lookup and os_family == "windows":
        found = _query_microsoft_learn(norm)

    if found is not None and store is not None:
        store.cache_error_code(
            code=norm,
            meaning=found.meaning,
            plain_english=found.plain_english,
            doc_url=found.doc_url,
            source=found.source,
        )
    return found
