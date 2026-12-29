"""Adversarially hardened deterministic command safety classifier & read-only enforcement gate.

Never trusts an LLM's claim that a command is read-only. Every suggested command is
parsed and classified deterministically into:
  - READ_ONLY       : Inspects system state without intentional modification
  - LOW_IMPACT      : Clears caches or temporary state (e.g. wsreset, ipconfig /flushdns)
  - MODIFIES_SYSTEM : Alters packages, services, config, or performs image repairs
  - HIGH_IMPACT     : Destructive, security-weakening, obfuscated, or chained writes
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_HIGH_IMPACT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:Remove-Item|Remove-AppxPackage|Format-Volume|Clear-EventLog|Stop-Computer|Restart-Computer)\b|"
    r"\b(?:Disable-MpPreference|Set-MpPreference\s+.*DisableRealtimeMonitoring|Add-MpPreference)\b|"
    r"\b(?:reg\s+delete|bcdedit|diskpart|cipher\s+/w|rm\s+-rf|dd\s+if=|nvram\s+-c)\b|"
    r"\b(?:netsh\s+advfirewall\s+set\s+.*state\s+off|sc\s+delete)\b|"
    r"\b(?:Invoke-Expression|iex|Invoke-WebRequest|curl\b.*\|\s*(?:sh|bash|iex)|-enc(?:odedcommand)?\b)\b"
    r")"
)

_MODIFIES_SYSTEM_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:Add-AppxPackage|Register-App|Set-|New-|Remove-|Stop-|Start-|Restart-|Enable-|Disable-|Install-|Uninstall-|Reset-|Clear-|Rename-|Move-|Copy-Item|Start-Process|Invoke-)\b|"
    r"\b(?:DISM\b[^\n]*(?:/RestoreHealth|/StartComponentCleanup|/Remove-Package|/Add-Package))\b|"
    r"\b(?:sfc\s+/scannow|chkdsk\s+/[frx]|net\s+(?:stop|start)|sc\s+config|reg\s+add|msiexec|winget\s+(?:install|uninstall|upgrade)|brew\s+(?:install|uninstall|upgrade)|softwareupdate\s+-i|sudo\s+kill|killall)\b"
    r")"
)

_LOW_IMPACT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:wsreset(?:\.exe)?|ipconfig\s+/flushdns|dscacheutil\s+-flushcache|gpupdate)\b"
    r")"
)

# Shell chaining, subexpressions, obfuscation, or redirections that can hide arbitrary writes
_SHELL_BYPASS_RE = re.compile(
    r"(?:&&|\|\||;|\$\(|`|>>?|\bOut-File\b|\bSet-Content\b|\bAdd-Content\b|\bTee-Object\b|"
    r"\bcmd(?:\.exe)?\s+/c\b|\b(?:bash|sh|zsh)\s+-c\b|\bForEach(?:-Object)?\b|\b%\s*\{)",
    re.IGNORECASE,
)

_READ_ONLY_START_RE = re.compile(
    r"(?i)^\s*(?:powershell(?:\.exe)?\s+(?:-\w+\s+)*['\"]?\s*)?"
    r"(?:"
    r"Get-(?:Service|WinEvent|EventLog|CimInstance|WmiObject|MpComputerStatus|MpPreference|MpThreatDetection|DnsClientServerAddress|AppXPackage|HotFix|Process|Volume|Disk|PhysicalDisk|NetAdapter|ItemProperty|Content|ChildItem)\b|"
    r"netsh\s+(?:winhttp\s+show|wlan\s+show|interface\s+.*show|advfirewall\s+show)\b|"
    r"DISM(?:\.exe)?\s+/Online\s+/Cleanup-Image\s+/CheckHealth\b|"
    r"ipconfig(?:\s+/all)?\s*$|"
    r"systeminfo\b|whoami\b|hostname\b|ver\b|wevtutil\s+(?:qe|gli|el)\b|driverquery\b|tasklist\b|"
    r"ls\b|cat\b|head\b|tail\b|grep\b|sw_vers\b|vm_stat\b|memory_pressure\b|spctl\s+--status\b|"
    r"pmset\s+-g\b|softwareupdate\s+--history\b|log\s+show\b|diskutil\s+(?:list|info)\b|df\s+-[hk]\b"
    r")"
)


@dataclass(frozen=True)
class ClassifiedCommand:
    command: str
    classification: str  # "READ_ONLY" | "LOW_IMPACT" | "MODIFIES_SYSTEM" | "HIGH_IMPACT"
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "classification": self.classification,
            "reason": self.reason,
        }


def classify_command(cmd: str) -> ClassifiedCommand:
    """Deterministically classify a diagnostic command by system-modification risk."""
    text = (cmd or "").strip()
    if not text or "\n" in text or "\r" in text:
        return ClassifiedCommand(text, "MODIFIES_SYSTEM", "Empty or multi-line command rejected from READ_ONLY.")

    if _HIGH_IMPACT_RE.search(text):
        return ClassifiedCommand(
            text,
            "HIGH_IMPACT",
            "Contains destructive, obfuscated, security-weakening, or privileged system-altering operations.",
        )

    if _MODIFIES_SYSTEM_RE.search(text):
        return ClassifiedCommand(
            text,
            "MODIFIES_SYSTEM",
            "Modifies application registrations, services, system files, or configuration.",
        )

    if _LOW_IMPACT_RE.search(text):
        return ClassifiedCommand(
            text,
            "LOW_IMPACT",
            "Clears or resets local caches or temporary state.",
        )

    # Allow PowerShell hash-table `@{...}` and `Where-Object { ... }` ONLY if no shell bypass/chaining
    # Strip benign `@{key=val; key2=val2}` filter hashtables before checking semicolon chaining
    sanitized_for_chain = re.sub(r"@\{[^{}]*\}", "", text)
    if _SHELL_BYPASS_RE.search(sanitized_for_chain):
        return ClassifiedCommand(
            text,
            "MODIFIES_SYSTEM",
            "Contains command chaining, subexpression, loop, backtick obfuscation, or file redirection.",
        )

    if _READ_ONLY_START_RE.search(text):
        return ClassifiedCommand(
            text,
            "READ_ONLY",
            "Inspects OS state or logs without modifying configuration.",
        )

    return ClassifiedCommand(
        text,
        "MODIFIES_SYSTEM",
        "Unrecognized command shape; conservatively excluded from strict READ_ONLY list.",
    )


def enforce_read_only_triage(incidents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sanitize LLM-produced incident checks so non-read-only commands never appear under Read-Only Checks."""
    cleaned: list[dict[str, Any]] = []
    for inc in incidents:
        if not isinstance(inc, dict):
            continue
        item = dict(inc)
        raw_checks = list(item.get("read_only_checks") or [])
        safe_read_only: list[str] = []
        flagged_actions: list[dict[str, Any]] = []

        for cmd in raw_checks:
            cmd_str = str(cmd).strip()
            if not cmd_str:
                continue
            cls = classify_command(cmd_str)
            if cls.classification == "READ_ONLY":
                safe_read_only.append(cmd_str)
            else:
                flagged_actions.append(cls.to_dict())

        raw_steps = list(item.get("safe_next_steps") or [])
        annotated_steps: list[dict[str, Any]] = []
        for step in raw_steps:
            step_str = str(step).strip()
            if not step_str:
                continue
            if _HIGH_IMPACT_RE.search(step_str):
                risk = "HIGH_IMPACT"
            elif _MODIFIES_SYSTEM_RE.search(step_str):
                risk = "MODIFIES_SYSTEM"
            elif _LOW_IMPACT_RE.search(step_str):
                risk = "LOW_IMPACT"
            else:
                risk = "ADVISORY"
            annotated_steps.append({"text": step_str, "classification": risk})

        item["read_only_checks"] = safe_read_only
        item["flagged_modifying_commands"] = flagged_actions
        item["classified_next_steps"] = annotated_steps
        cleaned.append(item)
    return cleaned
