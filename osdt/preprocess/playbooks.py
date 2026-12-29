"""Evidence-grounded canonical summaries, separate unconfirmed interpretations, and gap-driven READ_ONLY checks.

Design rules:
  - `plain_english` contains ONLY verified observations grounded directly in collected records
    (counts, sources, error codes, explicit lifecycle states) with proper singular/plural wording.
  - Any unconfirmed diagnostic possibilities live strictly in `unconfirmed_interpretations`
    (never mixed into canonical facts).
  - Diagnostic commands are selected strictly from observed **evidence gaps** (what is missing
    from collected telemetry or snapshots), never blindly from category templates.
  - Every suggested read-only diagnostic command carries:
      * Evidence gap & diagnostic objective
      * What it checks
      * Why the check is relevant
      * What an abnormal result means
      * What the command cannot establish
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from osdt.models import IncidentBundle, SourceStatus

_UNSUPPORTED_CANONICAL_CLAIM_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:commonly reflects|usually caused by|likely caused by|could be due to|may be due to|"
    r"points to|pointing to|suggests a|indicates a|rather than windows corruption|"
    r"network drops|dns filtering|router/firewall|firewall rules|vpn/proxy|proxy settings|"
    r"reaching microsoft'?s update servers|download interruptions|"
    r"application or installer conflict|software bug|plugin|incomplete update inside|"
    r"confirmed root cause|proves hardware failure|infected with malware)\b"
    r")"
)


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    word = singular if count == 1 else (plural or f"{singular}s")
    return f"{count} {word}"


def validate_canonical_summary(text: str) -> list[str]:
    """Return a list of grounding violations if a canonical summary asserts unsupported causes or awkward `(s)`."""
    violations: list[str] = []
    for m in _UNSUPPORTED_CANONICAL_CLAIM_RE.finditer(text or ""):
        violations.append(f"Unsupported causal/ungrounded phrase in canonical summary: '{m.group(0)}'")
    if "(s)" in (text or ""):
        violations.append("Awkward '(s)' pluralization placeholder in canonical summary.")
    return violations


@dataclass(frozen=True)
class DiagnosticCheck:
    """Strictly READ_ONLY diagnostic command tied to an explicit evidence gap and 4-part guide."""

    command: str
    evidence_gap: str
    diagnostic_objective: str
    what_it_checks: str
    why_relevant: str
    abnormal_result: str
    cannot_establish: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


# Reusable evidence-gap-driven command guide registry (single source of truth across Overview, Bundles, and Escalation)
_CMD_DEFENDER_STATUS = DiagnosticCheck(
    command="Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureLastUpdated",
    evidence_gap="Unknown live Defender protection state (not captured in this run's system snapshot)",
    diagnostic_objective="Inspect live Defender service, Real-Time Protection, Tamper Protection, and signature freshness",
    what_it_checks="Current live state of Microsoft Defender's service, antivirus engine, Real-Time Protection, Tamper Protection, and last signature update timestamp.",
    why_relevant="Event 5007 configuration-change logs or Defender alerts do not tell you whether protection is actually active right now.",
    abnormal_result="Any of AMServiceEnabled, AntivirusEnabled, or RealTimeProtectionEnabled returning False (or a signature date many days out of date) indicates degraded or disabled protection.",
    cannot_establish="Who or what modified Defender settings earlier, or whether malware is present on the machine.",
)
_CMD_DEFENDER_PREFS = DiagnosticCheck(
    command="Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension",
    evidence_gap="Unknown Microsoft Defender exclusion list (Event 5007 logs do not list all active exclusions)",
    diagnostic_objective="Inspect configured Defender path, process, and extension exclusions",
    what_it_checks="Configured folder, process, and file-extension exclusions in Microsoft Defender.",
    why_relevant="Config-change events (such as Event 5007) can occur when exclusions are added or altered; reviewing exclusions shows whether any unexpected paths are bypassed.",
    abnormal_result="Unfamiliar folders (such as C:\\, Temp, or Downloads), unknown executables, or broad extensions (.exe, .dll) listed without your knowledge warrant closer inspection.",
    cannot_establish="When an exclusion was added, which user/app added it, or whether any excluded file is malicious.",
)
_CMD_DEFENDER_THREATS = DiagnosticCheck(
    command="Get-MpThreatDetection | Select-Object -First 10 InitialDetectionTime, ThreatID, Resources",
    evidence_gap="Unknown per-file threat detection history behind the security alert",
    diagnostic_objective="Inspect recent Defender threat detection records and affected file paths",
    what_it_checks="The 10 most recent threat detections recorded by Microsoft Defender, including timestamp, threat ID, and affected file paths.",
    why_relevant="Confirms which specific files or locations triggered a Defender security alert.",
    abnormal_result="Repeated detections of the same path or active threats with recent timestamps indicate an unresolved detection that needs review.",
    cannot_establish="How a detected file arrived on the PC or whether a file is a false positive without independent verification.",
)
_CMD_PHYSICAL_DISK = DiagnosticCheck(
    command="Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus",
    evidence_gap="Unknown current physical drive SMART/health status",
    diagnostic_objective="Inspect physical disk HealthStatus and OperationalStatus",
    what_it_checks="Windows storage-layer SMART/health status and operational state of each physical drive.",
    why_relevant="Hardware or storage warnings require checking whether a drive is already reporting Warning or Unhealthy status.",
    abnormal_result="HealthStatus other than 'Healthy' (such as 'Warning' or 'Unhealthy') or OperationalStatus other than 'OK' indicates drive or storage-controller trouble.",
    cannot_establish="Low-level SMART wear counters, intermittent SATA/NVMe cable dropouts, or early drive failure before Windows flags it.",
)
_CMD_VOLUME_SPACE = DiagnosticCheck(
    command="Get-Volume | Where-Object { $_.DriveLetter } | Select-Object DriveLetter, FileSystemLabel, HealthStatus, SizeRemaining, Size",
    evidence_gap="Unknown current volume free space and filesystem health",
    diagnostic_objective="Inspect free space and filesystem HealthStatus across mounted volumes",
    what_it_checks="Free space, total size, and filesystem health status for every drive letter.",
    why_relevant="Critically low free space or volume corruption can cause update failures, app crashes, and storage warnings.",
    abnormal_result="HealthStatus other than 'Healthy' or under ~10% / 10 GB free on the OS drive (C:) can interfere with updates and temp files.",
    cannot_establish="Which specific folders are consuming disk space or whether underlying SSD/HDD hardware is healthy.",
)
_CMD_SCM_EVENTS = DiagnosticCheck(
    command="Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue | Where-Object { $_.Id -in 7000,7023,7031,7034 } | Select-Object -First 15 TimeCreated, Id, Message | Format-List",
    evidence_gap="Unknown historical Service Control Manager failure details",
    diagnostic_objective="Inspect Service Control Manager events (7000/7023/7031/7034) over the past 7 days",
    what_it_checks="The 15 most recent Windows Service Control Manager startup failures (7000/7023) and unexpected service terminations (7031/7034) from the last 7 days.",
    why_relevant="Shows the exact service name, exit reason, and whether failures are still happening or stopped days ago.",
    abnormal_result="The same service terminating repeatedly up through today with a non-zero error code points to an ongoing service fault.",
    cannot_establish="Why the service crashed internally (you would need the app's own crash dump or WER report for module-level detail).",
)
_CMD_APPX_ERRORS = DiagnosticCheck(
    command="Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppXDeploymentServer/Operational'; Level=2; StartTime=(Get-Date).AddDays(-14)} -MaxEvents 15 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, Message | Format-List",
    evidence_gap="Unknown installation error details (WER StoreAgent reports omit per-package HRESULT error codes)",
    diagnostic_objective="Inspect AppXDeploymentServer deployment logs to identify exact failing packages and HRESULTs",
    what_it_checks="Recent error-level (Level 2) Microsoft Store / MSIX package deployment log entries from the last 14 days.",
    why_relevant="Unlike WER's generic StoreAgentInstallFailure1 summaries, AppXDeploymentServer records the exact package name and HRESULT error code for failed Store installs.",
    abnormal_result="Repeated errors naming a specific package with a non-zero HRESULT (such as 0x80073CF3, 0x80073D02, or 0x80070005) identify which exact app failed and at which deployment stage.",
    cannot_establish="Whether a failed package later succeeded on retry (cross-check against OSDT's Package Lifecycle tab or Store update history).",
)
_CMD_STORE_PACKAGE_STATUS = DiagnosticCheck(
    command="Get-AppXPackage Microsoft.WindowsStore | Select-Object Name, Version, Status",
    evidence_gap="Unknown Microsoft Store package registration status (Store scan failures observed)",
    diagnostic_objective="Inspect installed Microsoft Store package version and registration status",
    what_it_checks="Installed version and Windows package-manager Status of the Microsoft.WindowsStore app package.",
    why_relevant="When StoreAgentScanForUpdatesFailure events occur, checking Store package status confirms whether the Store package itself is registered cleanly.",
    abnormal_result="Status other than 'Ok' (such as 'NeedsRemediation', 'Modified', or missing output) indicates a broken Store package registration.",
    cannot_establish="Why individual third-party or inbox Store apps failed to update if Microsoft.WindowsStore itself reports Status = 'Ok'.",
)
_CMD_STORE_SERVICES = DiagnosticCheck(
    command="Get-Service InstallService, wuauserv, bits | Select-Object Name, Status, StartType",
    evidence_gap="Unknown current Store and update service configuration (StartType not captured in event logs)",
    diagnostic_objective="Inspect InstallService, wuauserv, and bits to rule out disabled services",
    what_it_checks="Current Status and StartType of Microsoft Store Install Service (InstallService), Windows Update (wuauserv), and Background Intelligent Transfer Service (bits).",
    why_relevant="Store app updates rely on these three services to download and stage packages; checking them rules out a disabled service right away.",
    abnormal_result="Any service showing StartType = 'Disabled' is abnormal. Note: 'Stopped' with StartType = 'Manual' is completely normal on Windows 11 because Windows starts wuauserv and bits on demand and stops them when idle.",
    cannot_establish="Why a specific Store app install failed when all three services are enabled (it does not show per-app error codes, locked files, or network/cache issues).",
)
_CMD_WU_SERVICES = DiagnosticCheck(
    command="Get-Service wuauserv, bits, cryptsvc, InstallService | Select-Object Name, Status, StartType",
    evidence_gap="Unknown current Windows Update service configuration (StartType not captured in event logs)",
    diagnostic_objective="Inspect core Windows Update services to confirm none are disabled",
    what_it_checks="Current Status and StartType of Windows Update (wuauserv), BITS (bits), Cryptographic Services (cryptsvc), and Store Install Service (InstallService).",
    why_relevant="Windows Update checks and installs require these core services to be available when triggered.",
    abnormal_result="Any of these services showing StartType = 'Disabled' (or cryptsvc stopped unexpectedly) is abnormal. 'Stopped' + 'Manual' for wuauserv/bits/InstallService is normal when Windows is idle.",
    cannot_establish="Whether DNS, firewall/router rules, proxy settings, or Microsoft's update endpoints interrupted update checks.",
)
_CMD_WINHTTP_PROXY = DiagnosticCheck(
    command="netsh winhttp show proxy",
    evidence_gap="Unknown WinHTTP background proxy configuration (transport error codes 0x80240438 / 0x8024402f observed)",
    diagnostic_objective="Inspect system-level WinHTTP proxy settings used by Windows Update",
    what_it_checks="System-level WinHTTP proxy configuration used by Windows Update and background Windows services.",
    why_relevant="Windows Update transport error codes (0x80240438, 0x8024402F) can occur if background services are routed through a stale or unreachable WinHTTP proxy.",
    abnormal_result="An unexpected proxy server address or bypass list when you do not intentionally use a corporate/VPN proxy. 'Direct access (no proxy server)' is the normal home default.",
    cannot_establish="Per-user browser proxies, VPN routing tables, router/Pi-hole/DNS filtering, or upstream ISP outages.",
)
_CMD_DNS_SERVERS = DiagnosticCheck(
    command="Get-DnsClientServerAddress | Where-Object AddressFamily -eq 2 | Select-Object InterfaceAlias, ServerAddresses",
    evidence_gap="Unknown active IPv4 DNS resolver configuration (DNS resolution error 0x8024402c / 0x80072ee7 observed)",
    diagnostic_objective="Inspect configured IPv4 DNS resolvers on active network adapters",
    what_it_checks="Configured IPv4 DNS resolver addresses on each active network adapter.",
    why_relevant="Error 0x8024402C (WINHTTP_NAME_NOT_RESOLVED) happens when hostname lookup fails; checking DNS resolvers shows whether a custom DNS filter, VPN DNS, or misconfigured server is active.",
    abnormal_result="Unreachable or unexpected DNS IP addresses on your active Wi-Fi/Ethernet adapter (or stale VPN DNS left behind after disconnecting).",
    cannot_establish="Whether the DNS server itself is blocking Microsoft update domains (that requires testing resolution directly) or whether local Windows Update servicing is healthy.",
)
_CMD_DISM_CHECKHEALTH = DiagnosticCheck(
    command="DISM /Online /Cleanup-Image /CheckHealth",
    evidence_gap="Unverified Windows component-store health state (CBS excerpt contained no confirmed servicing error line)",
    diagnostic_objective="Check Windows' internal component-store health flag without modifying files",
    what_it_checks="The internal component-store health flag Windows already tracks (strictly read-only; makes zero changes and finishes in seconds).",
    why_relevant="Unverified CBS log references do not prove Windows servicing corruption; CheckHealth checks whether Windows itself has flagged the component store as repairable or corrupted.",
    abnormal_result="Output reporting 'The component store is repairable' or corruption flags indicates confirmed servicing-store trouble worth further investigation. 'No component store corruption detected' is normal.",
    cannot_establish="Deep file-hash verification across all WinSxS payloads (that requires a deeper scan) or why a specific KB update failed.",
)
_CMD_ASUS_SERVICES = DiagnosticCheck(
    command="Get-Service *ASUS*, *Armoury*, *ROG* -ErrorAction SilentlyContinue | Select-Object Name, DisplayName, Status, StartType",
    evidence_gap="Unknown current ASUS / Armoury Crate / ROG service status following crashes and unresolved installs",
    diagnostic_objective="Inspect installed ASUS/Armoury/ROG services to identify stopped Automatic services or duplicates",
    what_it_checks="Installed ASUS, Armoury Crate, and ROG background services along with their current Status and StartType.",
    why_relevant="Correlates recent ASUS utility crashes and unresolved ASUS package installs against which ASUS services are currently running, stopped, or disabled.",
    abnormal_result="Services set to 'Automatic' that are currently 'Stopped' (or unexpected duplicate/legacy ASUS services) indicate services that failed to start or crashed.",
    cannot_establish="Why a specific ASUS DLL (such as ucrtbase.dll or HttpUtilityV2.dll) faulted—only a crash dump or vendor update changelog can establish the exact software bug.",
)
_CMD_WHEA_DISPLAY = DiagnosticCheck(
    command="Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddDays(-30)} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'WHEA|Display' -or $_.Id -in 41,4101 } | Select-Object -First 15 TimeCreated, ProviderName, Id, Message | Format-List",
    evidence_gap="Unknown 30-day Display driver reset (4101) and WHEA hardware error context",
    diagnostic_objective="Inspect System-log Display 4101, WHEA, and Kernel-Power 41 events over 30 days",
    what_it_checks="Last 30 days of System-log hardware error alerts (WHEA), display driver resets (Event 4101), and unexpected kernel power losses (Event 41).",
    why_relevant="Helps distinguish isolated non-fatal graphics live dumps from recurring GPU driver resets or hardware errors.",
    abnormal_result="Frequent Display 4101 driver resets, WHEA hardware errors (IDs 18/19), or repeated Kernel-Power 41 unexpected reboots indicate active graphics/hardware instability.",
    cannot_establish="Whether a fault is caused by a GPU driver bug versus physical GPU, RAM, PSU, or monitor-cable hardware.",
)
_CMD_RELIABILITY_RECORDS = DiagnosticCheck(
    command="Get-CimInstance Win32_ReliabilityRecords | Where-Object { $_.TimeGenerated -ge (Get-Date).AddDays(-7) } | Select-Object -First 15 TimeGenerated, SourceName, ProductName, Message | Format-Table -AutoSize",
    evidence_gap="Unknown recent 7-day crash recurrence and adjacent app/driver install timing",
    diagnostic_objective="Inspect recent Reliability Monitor crash and installation records",
    what_it_checks="The 15 most recent Windows Reliability Monitor fault and installation records from the past 7 days.",
    why_relevant="Shows whether an application crash is still recurring recently or happened right after an app/driver update.",
    abnormal_result="Repeated crash entries for the same product across multiple days show an ongoing problem rather than a one-off glitch.",
    cannot_establish="The internal code bug or memory fault inside the crashing application.",
)
_CMD_STARTUP_ITEMS = DiagnosticCheck(
    command="Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location | Format-Table -AutoSize",
    evidence_gap="Unknown user sign-in startup items contributing to startup timing regression",
    diagnostic_objective="Inspect configured Windows sign-in startup commands",
    what_it_checks="Programs configured to launch automatically at Windows sign-in.",
    why_relevant="Boot/login timing regressions often coincide with newly added or heavy startup applications.",
    abnormal_result="Unfamiliar or newly installed heavy utilities launching at startup that align with the date boot times increased.",
    cannot_establish="How many milliseconds each startup item actually added to boot (only Diagnostics-Performance degradation events measure per-app delay).",
)
# macOS read-only command guides
_CMD_MAC_SPCTL = DiagnosticCheck(
    command="spctl --status",
    evidence_gap="Unknown current macOS Gatekeeper policy enforcement status",
    diagnostic_objective="Inspect Gatekeeper assessment state",
    what_it_checks="Whether macOS Gatekeeper app-signing enforcement is currently enabled.",
    why_relevant="Verifies system policy status after a Gatekeeper or XProtect security event.",
    abnormal_result="'assessments disabled' indicates Gatekeeper enforcement is turned off.",
    cannot_establish="Which specific app triggered a policy event or whether malware is present.",
)
_CMD_MAC_SWUPDATE = DiagnosticCheck(
    command="softwareupdate --history | tail -n 20",
    evidence_gap="Unknown recent macOS system and security update completion history",
    diagnostic_objective="Inspect the 20 most recent completed macOS software updates",
    what_it_checks="The 20 most recent macOS software and security updates installed on this Mac.",
    why_relevant="Confirms whether recent macOS updates and XProtect/MRT data updates completed cleanly.",
    abnormal_result="Missing recent security updates or stalled versions despite repeated update attempts.",
    cannot_establish="Why a pending update failed to download or verify.",
)
_CMD_MAC_DISKUTIL = DiagnosticCheck(
    command="diskutil info /",
    evidence_gap="Unknown macOS root volume SMART verification status",
    diagnostic_objective="Inspect APFS root disk SMART status and read-only volume flags",
    what_it_checks="Root APFS volume metadata, container state, and SMART verification status.",
    why_relevant="Checks for hardware SMART warnings or volume errors after a storage/hardware alert.",
    abnormal_result="SMART Status other than 'Verified' (such as 'Failing') or Read-Only volume flags indicate serious disk trouble.",
    cannot_establish="Detailed NVMe wear percentage or intermittent external enclosure disconnects.",
)
_CMD_MAC_DF = DiagnosticCheck(
    command="df -h /",
    evidence_gap="Unknown current macOS root volume free disk space",
    diagnostic_objective="Inspect used and available space on the macOS root volume",
    what_it_checks="Human-readable used and available free disk space on the macOS root volume.",
    why_relevant="Critically low free space breaks macOS updates, swap allocation, and app stability.",
    abnormal_result="Less than ~10% or 15 GB available free space on the boot volume.",
    cannot_establish="Which apps, local Time Machine snapshots, or caches are using the space.",
)
_CMD_MAC_DIAG_SYS = DiagnosticCheck(
    command="ls -lt /Library/Logs/DiagnosticReports | head -n 15",
    evidence_gap="Unknown whether system-level crash or panic reports are still actively being generated",
    diagnostic_objective="Inspect timestamps of the 15 most recent system DiagnosticReports",
    what_it_checks="The 15 most recently written system-level crash and kernel panic reports on macOS.",
    why_relevant="Shows whether kernel panics or daemon crashes are still happening right now.",
    abnormal_result="Multiple recent `.panic` or `.ips` files with timestamps from the last few days.",
    cannot_establish="The faulting kext or hardware subsystem without reading inside the `.panic`/`.ips` report.",
)
_CMD_MAC_DIAG_USER = DiagnosticCheck(
    command="ls -lt ~/Library/Logs/DiagnosticReports | head -n 15",
    evidence_gap="Unknown whether user-space application crashes are actively recurring",
    diagnostic_objective="Inspect timestamps of the 15 most recent user DiagnosticReports",
    what_it_checks="The 15 most recently written user-space application crash reports on macOS.",
    why_relevant="Shows whether a specific app crash is actively repeating or was an isolated event.",
    abnormal_result="Repeated `.ips` crash files for the same app across recent timestamps.",
    cannot_establish="The internal exception or plugin causing the app crash without inspecting the `.ips` file.",
)
_CMD_MAC_PMSET = DiagnosticCheck(
    command="pmset -g log | tail -n 30",
    evidence_gap="Unknown recent sleep/wake transition delays and power assertions",
    diagnostic_objective="Inspect the last 30 lines of macOS power-management transition logs",
    what_it_checks="The last 30 lines of macOS sleep, wake, and power-management transition logs.",
    why_relevant="Helps verify whether slow wake or sleep failures are still occurring and which assertion or driver delayed wake.",
    abnormal_result="Repeated DarkWake/Sleep failure entries, assertion timeouts, or long wake-driver delays.",
    cannot_establish="Battery chemical health or logic-board hardware faults.",
)


@dataclass(frozen=True)
class PlaybookAdvice:
    urgency: str  # "ignore_normal" | "monitor" | "check_soon" | "fix_now"
    plain_english: str  # Strictly verified observations ONLY (no root-cause speculation)
    read_only_checks: list[str]
    check_details: list[DiagnosticCheck] = field(default_factory=list)
    unconfirmed_interpretations: list[str] = field(default_factory=list)


def _make_advice(
    urgency: str,
    plain_english: str,
    checks: list[DiagnosticCheck],
    unconfirmed_interpretations: list[str] | None = None,
) -> PlaybookAdvice:
    # Deduplicate checks while preserving priority order (most directly missing gap first)
    seen: set[str] = set()
    deduped: list[DiagnosticCheck] = []
    for c in checks:
        if c.command not in seen:
            seen.add(c.command)
            deduped.append(c)
    return PlaybookAdvice(
        urgency=urgency,
        plain_english=plain_english,
        read_only_checks=[c.command for c in deduped],
        check_details=deduped,
        unconfirmed_interpretations=list(unconfirmed_interpretations or []),
    )


def _format_code_breakdown(bundle: IncidentBundle) -> str:
    """Format exact discrete error-code counts from bundle signatures (e.g. '5 with 0x80240438, 1 with 0x8024402f')."""
    parts = [
        f"{s.count} with {s.error_code}"
        for s in sorted(
            (sig for sig in bundle.signatures if not sig.is_aggregated_finding and sig.error_code),
            key=lambda x: (-x.count, x.error_code),
        )
    ]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return f"{parts[0]} and {parts[1]}"
    return ", ".join(parts[:-1]) + f", and {parts[-1]}"


def advise_bundle(
    bundle: IncidentBundle,
    os_family: str,
    system_snapshot: dict[str, Any] | None = None,
    sources: list[SourceStatus] | None = None,
) -> PlaybookAdvice:
    """Return strictly evidence-grounded observations, separate unconfirmed possibilities, and evidence-gap-driven checks."""
    snap = system_snapshot or {}
    src_map = {s.source: s for s in (sources or [])}
    has_live_defender = isinstance(snap.get("defender_status"), dict) and bool(snap["defender_status"])
    has_live_storage = isinstance(snap.get("storage_health"), dict) and bool(snap["storage_health"])
    scm_missing_or_failed = (
        "system_critical" not in src_map
        or src_map["system_critical"].status not in ("SUCCESS_WITH_EVENTS", "SUCCESS_NO_EVENTS")
    )

    cats = {s.category for s in bundle.signatures}
    comps_low = " ".join(s.component.lower() for s in bundle.signatures)
    templates_low = " ".join(s.template.lower() for s in bundle.signatures)
    codes = {s.error_code.lower() for s in bundle.signatures if s.error_code}
    discrete_sigs = [s for s in bundle.signatures if not s.is_aggregated_finding]
    missing_error_codes = bool(discrete_sigs) and all(not s.error_code for s in discrete_sigs)
    discrete_count = sum(s.count for s in discrete_sigs)
    agg_count = sum(s.count for s in bundle.signatures if s.is_aggregated_finding)
    total_count = discrete_count if discrete_count > 0 else agg_count
    agg_note = (
        f" and {_plural(agg_count, 'aggregated log finding')}"
        if (discrete_count > 0 and agg_count > 0)
        else ""
    )
    distinct_sigs = len(bundle.signatures)
    active_failing = [c for c in bundle.change_summaries if c.final_outcome == "ACTIVE_FAILURE"]
    unresolved_pkgs = [c for c in bundle.change_summaries if c.final_outcome == "UNRESOLVED"]
    recovered_changes = [c for c in bundle.change_summaries if c.final_outcome == "RECOVERED"]

    # 1. Tier 1 Defender: ROUTINE_MAINTENANCE classification (only check Defender status if snapshot missing)
    if cats == {"defender_maintenance"}:
        checks = [] if has_live_defender else [_CMD_DEFENDER_STATUS]
        return _make_advice(
            urgency="ignore_normal",
            plain_english=(
                f"Activity classification: Microsoft Defender logged {_plural(total_count, 'event')} "
                "matching recognized routine maintenance keys (such as WdConfigHash or signature timestamps). "
                "Classification evidence only; not a confirmed causal diagnosis. Root cause: Unknown."
            ),
            checks=checks,
        )

    # 2. Tier 2 Defender: CONFIGURATION_CHANGE_REQUIRES_VERIFICATION (evidence-gap driven!)
    if cats == {"defender_config_change"}:
        checks = []
        if not has_live_defender:
            checks.append(_CMD_DEFENDER_STATUS)
        # Event 5007 never lists the full active exclusion list -> genuine gap
        checks.append(_CMD_DEFENDER_PREFS)
        return _make_advice(
            urgency="monitor",
            plain_english=(
                f"Verified observation: Microsoft Defender logged {_plural(total_count, 'configuration-change event')}. "
                "Security impact not established from configuration-change logs alone. "
                "Root cause: Unknown."
            ),
            checks=checks,
            unconfirmed_interpretations=[
                "Unconfirmed: configuration changes may reflect normal policy/platform updates or user/administrator changes; verify live protection status and exclusions."
            ],
        )

    # 3. Tier 3 Defender: CONFIRMED_PROTECTION_DEGRADATION / Security Alert
    if "security" in cats:
        if os_family == "windows":
            checks = [_CMD_DEFENDER_THREATS]
            if not has_live_defender:
                checks.insert(0, _CMD_DEFENDER_STATUS)
            return _make_advice(
                urgency="fix_now" if bundle.severity_label == "critical" else "check_soon",
                plain_english=(
                    f"Verified security alert: Microsoft Defender recorded {_plural(total_count, 'event')} "
                    "reporting disabled protection, a threat detection, or a failed remediation. "
                    "Inspect live Defender status and threat history."
                ),
                checks=checks,
            )
        return _make_advice(
            urgency="check_soon",
            plain_english=(
                f"Verified observation: macOS XProtect or Gatekeeper logged {_plural(total_count, 'security policy event')}. "
                "Root cause: Unknown."
            ),
            checks=[_CMD_MAC_SPCTL, _CMD_MAC_SWUPDATE],
        )

    # 3b. Hardware / Storage health warnings
    if "hardware" in cats:
        if os_family == "windows":
            checks = [_CMD_PHYSICAL_DISK, _CMD_VOLUME_SPACE] if not has_live_storage else [_CMD_PHYSICAL_DISK]
            return _make_advice(
                urgency="fix_now" if bundle.severity_label in ("critical", "high") else "check_soon",
                plain_english=(
                    f"Verified hardware/storage observation: Windows logged {_plural(total_count, 'hardware or storage health event')}. "
                    "Inspect physical disk SMART status, volume free space, and WHEA logs."
                ),
                checks=checks,
            )
        return _make_advice(
            urgency="check_soon",
            plain_english=(
                f"Verified observation: macOS logged {_plural(total_count, 'storage or hardware warning event')}. "
                "Inspect disk health and available free space."
            ),
            checks=[_CMD_MAC_DISKUTIL, _CMD_MAC_DF],
        )

    # 3c. Repeated Windows Service startup/termination failures (SCM 7000/7023/7031/7034)
    if cats == {"service_failure"}:
        return _make_advice(
            urgency="check_soon" if total_count >= 2 else "monitor",
            plain_english=(
                f"Verified observation: Windows Service Control Manager logged {_plural(total_count, 'service startup or unexpected termination event')}. "
                "Root cause: Unknown."
            ),
            checks=[_CMD_SCM_EVENTS],
        )

    # 4. Microsoft Store update failures — strictly evidence-gap driven!
    if "store_update" in cats:
        rec_note = (
            f" {_plural(len(recovered_changes), 'package')} later succeeded on retry."
            if recovered_changes
            else ""
        )
        checks: list[DiagnosticCheck] = []
        # Gap 1 (highest value): WER StoreAgent logs omit per-app HRESULTs -> inspect AppXDeploymentServer
        if missing_error_codes:
            checks.append(_CMD_APPX_ERRORS)
        # Gap 2: StoreAgentScanForUpdatesFailure observed -> verify Store package registration status
        if "scanforupdates" in templates_low:
            checks.append(_CMD_STORE_PACKAGE_STATUS)
        # Gap 3: Service StartType isn't captured in event logs -> verify InstallService/wuauserv/bits not disabled
        checks.append(_CMD_STORE_SERVICES)
        # Gap 4: Only ask for historical SCM failures if OSDT did not already collect System SCM cleanly
        if scm_missing_or_failed:
            checks.append(_CMD_SCM_EVENTS)
        return _make_advice(
            urgency="check_soon" if (active_failing or total_count >= 5) else "monitor",
            plain_english=(
                f"Verified observation: Microsoft Store Agent recorded {_plural(total_count, 'app-update failure event')} "
                "in Windows Error Reporting (logged under svchost.exe; not an OS kernel crash)."
                f"{rec_note} Root cause: Unknown."
            ),
            checks=checks,
            unconfirmed_interpretations=[
                "Unconfirmed: Store update failures may involve Store service state, package metadata, or transient connectivity; independent verification is required."
            ],
        )

    # 5a. Windows Component-Based Servicing (CBS) — scoped strictly to unverified servicing gap
    if "cbs_servicing" in cats:
        if bundle.verification_status == "unverified":
            return _make_advice(
                urgency="monitor",
                plain_english=(
                    f"Unverified CBS reference: {_plural(total_count, 'aggregated CBS log reference')} captured "
                    "without a confirmed `, Error` line in the excerpt (informational/applicability lines only). "
                    "Not classified as a confirmed servicing failure. Root cause: Unknown."
                ),
                checks=[_CMD_DISM_CHECKHEALTH],
                unconfirmed_interpretations=[
                    "Unconfirmed: run non-repairing DISM /CheckHealth and inspect CBS.log directly before treating this as component-store corruption."
                ],
            )
        return _make_advice(
            urgency="check_soon",
            plain_english=(
                f"Verified observation: Windows Component-Based Servicing (CBS) logged {_plural(total_count, 'servicing error finding')} "
                "containing confirmed `, Error` lines. Root cause: Unknown."
            ),
            checks=[_CMD_DISM_CHECKHEALTH],
            unconfirmed_interpretations=[
                "Unconfirmed: servicing errors may reflect missing payloads, package applicability issues, or component-store corruption; verify with DISM /CheckHealth."
            ],
        )

    # 5b. Windows Update / OS update failures — select checks strictly by observed error-code gaps!
    if "update_failure" in cats:
        if os_family == "windows":
            code_breakdown = _format_code_breakdown(bundle)
            code_clause = f" Breakdown by error code: {code_breakdown}." if code_breakdown else ""
            dns_codes = {"0x8024402c", "0x80072ee7"}
            transport_codes = {"0x80240438", "0x8024402f", "0x80072efd"}
            servicing_codes = {"0x800f081f", "0x800f0831", "0x800f0922", "0x800f0988", "0x80073701", "0x80073712"}

            checks = []
            if codes & dns_codes:
                checks.append(_CMD_DNS_SERVERS)
            if codes & transport_codes:
                checks.append(_CMD_WINHTTP_PROXY)
            if codes & servicing_codes:
                checks.append(_CMD_DISM_CHECKHEALTH)
            # Always include WU service config gap if not already verified in snapshot
            checks.append(_CMD_WU_SERVICES)

            interps = (
                [
                    "Unconfirmed: network connectivity, DNS resolution, proxy/VPN configuration, local servicing state, or other factors require independent verification."
                ]
                if (codes & (dns_codes | transport_codes))
                else [
                    "Unconfirmed: local Windows Update service state, package state, or external connectivity require independent verification."
                ]
            )
            return _make_advice(
                urgency=(
                    "monitor"
                    if bundle.verification_status == "unverified"
                    else ("check_soon" if (total_count >= 2 or active_failing or unresolved_pkgs) else "monitor")
                ),
                plain_english=(
                    f"Verified observation: Windows Update recorded {_plural(discrete_count, 'discrete update-check failure event')}"
                    f"{agg_note}.{code_clause} Root cause: Unknown."
                ),
                checks=checks,
                unconfirmed_interpretations=interps,
            )
        return _make_advice(
            urgency="check_soon",
            plain_english=(
                f"Verified observation: macOS Software Update recorded {_plural(total_count, 'failure event')}. "
                "Root cause: Unknown."
            ),
            checks=[_CMD_MAC_SWUPDATE],
        )

    # 6. Timeouts (e.g., CameraStartupFailureEvent) — explicitly NOT labeled a crash
    if cats == {"timeout"}:
        comp = bundle.signatures[0].component if bundle.signatures else "Windows component"
        return _make_advice(
            urgency="monitor",
            plain_english=(
                f"Verified observation: {comp} recorded {_plural(total_count, 'timeout occurrence')} "
                "(a timeout event, not classified as a process crash). Root cause: Unknown."
            ),
            checks=[],
        )

    # 7. Explorer UI reentrancy / shell warnings — NOT an application crash
    if cats == {"shell_warning"}:
        return _make_advice(
            urgency="ignore_normal" if total_count <= 2 else "monitor",
            plain_english=(
                f"Verified observation: Windows Explorer logged {_plural(total_count, 'shell view reentrancy notice')} "
                "(classified as a shell UI warning, not a crash). Root cause: Unknown."
            ),
            checks=[],
        )

    # 8. Background installer diagnostic logs (e.g., Edge crashpad_log)
    if cats == {"installer_diagnostic"}:
        comp = bundle.signatures[0].component if bundle.signatures else "Background updater"
        return _make_advice(
            urgency="monitor",
            plain_english=(
                f"Verified observation: {comp} generated {_plural(total_count, 'diagnostic log report')}. "
                "Root cause: Unknown."
            ),
            checks=[],
        )

    # 9. Kernel / LiveKernelEvent / GPU / Hardware
    if "kernel" in cats:
        if os_family == "windows":
            non_fatal_only = bool(codes) and codes.issubset({"0x000001a8", "0x00000193", "0x000001b8", "0x00000144"})
            if non_fatal_only:
                return _make_advice(
                    urgency="monitor",
                    plain_english=(
                        f"Verified observation: Windows recorded {_plural(total_count, 'non-fatal LiveKernelEvent capture')} "
                        "(no bugcheck/reboot recorded for these events). Root cause: Unknown."
                    ),
                    checks=[_CMD_WHEA_DISPLAY],
                    unconfirmed_interpretations=[
                        "Unconfirmed: display driver, monitor/dock state, or hardware factors require independent verification via Display/WHEA logs."
                    ],
                )
            return _make_advice(
                urgency="fix_now" if bundle.severity_label == "critical" else "check_soon",
                plain_english=(
                    f"Verified observation: Windows recorded {_plural(total_count, 'kernel or driver fault event')}. "
                    "Root cause: Unknown."
                ),
                checks=[_CMD_WHEA_DISPLAY],
            )
        return _make_advice(
            urgency="fix_now" if bundle.severity_label == "critical" else "check_soon",
            plain_english=(
                f"Verified observation: macOS recorded {_plural(total_count, 'kernel panic or watchdog report')}. "
                "Root cause: Unknown."
            ),
            checks=[_CMD_MAC_DIAG_SYS],
        )

    # 10. Single or recurring hang
    if cats == {"hang"}:
        comp = bundle.signatures[0].component if bundle.signatures else "An application"
        return _make_advice(
            urgency="ignore_normal" if total_count <= 2 else "monitor",
            plain_english=(
                f"Verified observation: {comp} recorded {_plural(total_count, 'unresponsive-hang occurrence')}. "
                "Root cause: Unknown."
            ),
            checks=[],
        )

    # 11. ASUS / vendor utility crashes & install failures
    if "asus" in comps_low or "armoury" in comps_low:
        if active_failing and unresolved_pkgs:
            fail_pkg_note = (
                f" alongside {_plural(len(active_failing), 'active')} and "
                f"{_plural(len(unresolved_pkgs), 'unresolved package installation failure')}"
            )
        elif active_failing:
            fail_pkg_note = f" alongside {_plural(len(active_failing), 'active package installation failure')}"
        elif unresolved_pkgs:
            fail_pkg_note = f" alongside {_plural(len(unresolved_pkgs), 'unresolved package installation failure')}"
        else:
            fail_pkg_note = ""
        rec_pkg_note = (
            f" ({_plural(len(recovered_changes), 'package')} later recovered)"
            if recovered_changes
            else ""
        )
        comp_names = sorted({s.component for s in bundle.signatures if s.component})
        comp_clause = f" ({', '.join(comp_names)})" if comp_names else ""
        code_breakdown = _format_code_breakdown(bundle)
        code_clause = f" Fault codes recorded: {code_breakdown}." if code_breakdown else ""
        checks = [_CMD_ASUS_SERVICES]
        if scm_missing_or_failed:
            checks.append(_CMD_SCM_EVENTS)
        return _make_advice(
            urgency="check_soon",
            plain_english=(
                f"Verified observation: ASUS utilities recorded {_plural(total_count, 'distinct application crash event')} "
                f"across {_plural(distinct_sigs, 'ASUS component')}{comp_clause}{fail_pkg_note}{rec_pkg_note}."
                f"{code_clause} Root cause: Unknown."
            ),
            checks=checks,
            unconfirmed_interpretations=[
                "Unconfirmed: an application/installer conflict, OS dependency issue, or underlying hardware factor has not been established or excluded."
            ],
        )

    if "crash" in cats:
        comp = bundle.signatures[0].component if bundle.signatures else "An application"
        return _make_advice(
            urgency="check_soon" if (total_count >= 3 or active_failing) else "monitor",
            plain_english=(
                f"Verified observation: {comp} recorded {_plural(total_count, 'application crash event')}. "
                "Root cause: Unknown."
            ),
            checks=[_CMD_RELIABILITY_RECORDS] if os_family == "windows" else [_CMD_MAC_DIAG_USER],
        )

    # 12. Performance regression / boot slowdown
    if bundle.related_perf_anomalies:
        return _make_advice(
            urgency="check_soon" if len(bundle.related_perf_anomalies) >= 2 else "monitor",
            plain_english=(
                f"Verified observation: {_plural(len(bundle.related_perf_anomalies), 'startup or wake timing sample')} "
                "exceeded the median baseline. Root cause: Unknown."
            ),
            checks=[_CMD_STARTUP_ITEMS] if os_family == "windows" else [_CMD_MAC_PMSET],
        )

    return _make_advice(
        urgency="monitor",
        plain_english=(
            f"Verified observation: {_plural(total_count, 'diagnostic event')} recorded across "
            f"{_plural(distinct_sigs, 'signature')}. Root cause: Unknown."
        ),
        checks=[],
    )
