"""Deterministic PII and credential redactor with auditable privacy verification gate.

Tracks exact redaction counts per sensitive class and provides a post-redaction
residual-leak scanner (`audit_text_for_residual_pii`) that blocks external escalation
exports if unredacted secrets, tokens, emails, SIDs, or user paths remain.
"""

from __future__ import annotations

import getpass
import re
import socket
from collections import Counter
from typing import Any, Iterable

_NAMED_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("windows_user_path", re.compile(r"(?i)([A-Z]:\\Users\\)([^\\/\s\"'<>]+)"), r"\1<USER>"),
    ("windows_user_path_fwd", re.compile(r"(?i)([A-Z]:/Users/)([^\\/\s\"'<>]+)"), r"\1<USER>"),
    ("unix_user_path", re.compile(r"(/(?:Users|home)/)([^/\s\"'<>]+)"), r"\1<USER>"),
    ("windows_sid", re.compile(r"\bS-1-5-21-\d+-\d+-\d+(?:-\d+)?\b"), "<SID>"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<EMAIL>"),
    ("auth_bearer_token", re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 <REDACTED_TOKEN>"),
    ("api_secret_token", re.compile(r"\b(?:sk|pk|ghp|gho|github_pat|AIza|AKIA)[A-Za-z0-9_\-]{12,}\b"), "<REDACTED_SECRET>"),
    ("inline_credential", re.compile(r"(?i)(api[_-]?key|access[_-]?token|password|passwd|secret)\s*[:=]\s*['\"]?[^\s'\",;}{]{6,}"), r"\1=<REDACTED>"),
    (
        "ipv4_non_loopback",
        re.compile(
            r"(?<!\.(?:dll|exe|sys) )(?<!_unloaded )(?<!version )(?<!version=)\b"
            r"(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)"
            r"(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        ),
        "<IP>",
    ),
    ("mac_address", re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), "<MAC>"),
]

# Residual leak verification patterns (must NOT match placeholders like <USER>, <REDACTED_TOKEN>)
_RESIDUAL_CHECK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("windows_sid", re.compile(r"\bS-1-5-21-\d+-\d+-\d+(?:-\d+)?\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("api_secret_token", re.compile(r"\b(?:sk|pk|ghp|gho|github_pat|AIza|AKIA)[A-Za-z0-9_\-]{12,}\b")),
    ("auth_bearer_token", re.compile(r"(?i)\b(?:Bearer|Basic)\s+(?!<REDACTED_TOKEN>)[A-Za-z0-9\-._~+/]{10,}=*")),
    ("inline_credential", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|password|passwd|secret)\s*[:=]\s*['\"]?(?!<REDACTED>)[^\s'\",;}{]{6,}")),
    ("private_key_block", re.compile("-----" + r"BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY" + "-----")),
    ("windows_user_path", re.compile(r"(?i)[A-Z]:\\Users\\(?!<USER>\b)[^\\/\s\"'<>]+")),
    ("windows_user_path_fwd", re.compile(r"(?i)[A-Z]:/Users/(?!<USER>\b)[^\\/\s\"'<>]+")),
    ("unix_user_path", re.compile(r"/(?:Users|home)/(?!<USER>\b)[^/\s\"'<>]+")),
    ("ipv4_rfc1918", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")),
]


class Redactor:
    """Deterministic text redactor with runtime username/hostname awareness and audit counters."""

    def __init__(self, extra_literals: Iterable[str] = (), enabled: bool = True) -> None:
        self.enabled = enabled
        self.counts: Counter[str] = Counter()
        literals: set[str] = set()
        if enabled:
            try:
                user = getpass.getuser()
                if user and len(user) >= 3:
                    literals.add(user)
            except Exception:
                pass
            try:
                host = socket.gethostname()
                if host and len(host) >= 3:
                    literals.add(host)
                    short = host.split(".")[0]
                    if len(short) >= 3:
                        literals.add(short)
            except Exception:
                pass
            for lit in extra_literals:
                if lit and len(lit) >= 3:
                    literals.add(lit)

        self._literal_patterns: list[tuple[re.Pattern[str], str]] = [
            (re.compile(rf"(?i)(?<![A-Za-z0-9]){re.escape(lit)}(?![A-Za-z0-9])"), "<HOST_OR_USER>")
            for lit in sorted(literals, key=len, reverse=True)
        ]

    def scrub(self, text: str) -> str:
        if not self.enabled or not text:
            return text
        out = text
        for cls_name, pattern, repl in _NAMED_PATTERNS:
            out, n = pattern.subn(repl, out)
            if n:
                self.counts[cls_name] += n
        for pattern, repl in self._literal_patterns:
            out, n = pattern.subn(repl, out)
            if n:
                self.counts["host_or_user_literal"] += n
        return out

    def build_audit(self) -> dict[str, Any]:
        classes_checked = [name for name, _, _ in _NAMED_PATTERNS] + ["host_or_user_literal"]
        return {
            "redaction_enabled": self.enabled,
            "classes_checked": classes_checked,
            "residual_patterns_verified": [name for name, _ in _RESIDUAL_CHECK_PATTERNS],
            "unverified_limitations": [
                "Arbitrary free-text personal names not matching OS username, path, email, SID, or token patterns.",
                "Proprietary application-specific secret formats without standard key prefixes.",
                "External binary files or screenshots outside OSDT's text dossier.",
            ],
            "redactions_by_class": {k: int(self.counts.get(k, 0)) for k in classes_checked},
            "total_redactions": int(sum(self.counts.values())),
        }


def audit_text_for_residual_pii(text: str) -> dict[str, Any]:
    """Verify a serialized export payload contains zero unredacted sensitive tokens/PII."""
    residual: dict[str, int] = {}
    for cls_name, pat in _RESIDUAL_CHECK_PATTERNS:
        matches = pat.findall(text or "")
        if matches:
            residual[cls_name] = len(matches)
    return {
        "residual_findings_by_class": residual,
        "residual_count": sum(residual.values()),
        "export_eligible": len(residual) == 0,
    }
