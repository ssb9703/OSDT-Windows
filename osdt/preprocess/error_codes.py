"""Deterministic OS error-code lookup tables with plain-English meanings and official doc links.

Covers Windows HRESULT / NTSTATUS / Windows Update / CBS / LiveKernelEvent / BugCheck / Event IDs
and macOS Mach / BSD / Apple crash exception codes, plus official Microsoft Learn / Apple doc URLs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class CodeInfo:
    code: str
    meaning: str
    plain_english: str
    doc_url: str
    source: str = "builtin"


_MS_WU_URL = "https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference"
_MS_NTSTATUS_URL = "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55"
_MS_BUGCHECK_URL = "https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-code-reference2"
_MS_LKD_URL = "https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/live-kernel-event-codes"
_APPLE_CRASH_URL = "https://developer.apple.com/documentation/xcode/understanding-the-exception-types-in-a-crash-report"

WINDOWS_CODE_TABLE: dict[str, CodeInfo] = {
    # Crash / Win32 / NTSTATUS
    "0xc0000005": CodeInfo(
        "0xc0000005",
        "STATUS_ACCESS_VIOLATION (invalid memory read/write)",
        "An app tried to read or write memory it does not own—usually a software bug or conflicting DLL/driver, not malware.",
        _MS_NTSTATUS_URL,
    ),
    "0xc0000409": CodeInfo(
        "0xc0000409",
        "STATUS_STACK_BUFFER_OVERRUN (fast-fail / security check failure)",
        "The app triggered Windows' built-in self-termination safety check (fast-fail). Usually caused by a buggy app or runtime conflict, not proof of an attack.",
        _MS_NTSTATUS_URL,
    ),
    "0xc00000fd": CodeInfo(
        "0xc00000fd",
        "STATUS_STACK_OVERFLOW",
        "An app entered an infinite loop or deep recursion and ran out of stack memory.",
        _MS_NTSTATUS_URL,
    ),
    "0xc000001d": CodeInfo(
        "0xc000001d",
        "STATUS_ILLEGAL_INSTRUCTION",
        "An app tried to run a CPU instruction unsupported by the processor or jumped to corrupt code.",
        _MS_NTSTATUS_URL,
    ),
    "0xc0000094": CodeInfo("0xc0000094", "STATUS_INTEGER_DIVIDE_BY_ZERO", "An app bug divided by zero.", _MS_NTSTATUS_URL),
    "0xc0000135": CodeInfo("0xc0000135", "STATUS_DLL_NOT_FOUND", "A required DLL file is missing or uninstalled.", _MS_NTSTATUS_URL),
    "0xc0000142": CodeInfo("0xc0000142", "STATUS_DLL_INIT_FAILED", "An application DLL failed to initialize during startup.", _MS_NTSTATUS_URL),
    "0xc0000374": CodeInfo("0xc0000374", "STATUS_HEAP_CORRUPTION", "An app corrupted its own memory heap (software/plugin bug).", _MS_NTSTATUS_URL),
    "0xe0434352": CodeInfo("0xe0434352", "CLR / .NET unhandled managed exception", "A .NET application crashed due to an unhandled software error.", _MS_NTSTATUS_URL),
    "0x80000003": CodeInfo("0x80000003", "STATUS_BREAKPOINT", "An app hit a debug breakpoint / intentional crash trap.", _MS_NTSTATUS_URL),
    "0x80070005": CodeInfo("0x80070005", "E_ACCESSDENIED (permission or ACL denied)", "A task or update lacked permission to read or write a file or registry key.", _MS_WU_URL),
    "0x80070002": CodeInfo("0x80070002", "ERROR_FILE_NOT_FOUND", "Windows Update or an installer could not find a required file.", _MS_WU_URL),
    "0x80070003": CodeInfo("0x80070003", "ERROR_PATH_NOT_FOUND", "A referenced folder path no longer exists.", _MS_WU_URL),
    "0x8007000e": CodeInfo("0x8007000e", "E_OUTOFMEMORY", "A process ran out of available memory.", _MS_WU_URL),
    "0x80070020": CodeInfo("0x80070020", "ERROR_SHARING_VIOLATION", "A file needed by an update was locked by another running app or antivirus.", _MS_WU_URL),
    "0x80070070": CodeInfo("0x80070070", "ERROR_DISK_FULL", "Not enough free disk space to complete the operation.", _MS_WU_URL),
    "0x80070422": CodeInfo("0x80070422", "ERROR_SERVICE_DISABLED", "A required Windows service is currently disabled.", _MS_WU_URL),
    "0x80070490": CodeInfo("0x80070490", "ERROR_NOT_FOUND (CBS element not found)", "Windows servicing could not locate a component manifest entry.", _MS_WU_URL),
    "0x800705b4": CodeInfo("0x800705b4", "ERROR_TIMEOUT (operation timed out)", "A background service, device, or update check took too long and timed out.", _MS_WU_URL),
    "0x80070643": CodeInfo("0x80070643", "ERROR_INSTALL_FAILURE", "An MSI, WinRE, or patch installer exited with a fatal error.", _MS_WU_URL),
    "0x80072ee7": CodeInfo("0x80072ee7", "WININET_E_NAME_NOT_RESOLVED", "DNS lookup failed when contacting Microsoft update servers.", _MS_WU_URL),
    "0x80072efd": CodeInfo("0x80072efd", "WININET_E_CANNOT_CONNECT", "Connection to Microsoft update servers was blocked or refused (check router/firewall/VPN).", _MS_WU_URL),
    "0x80073701": CodeInfo("0x80073701", "ERROR_SXS_ASSEMBLY_MISSING", "A required Windows component file is missing from WinSxS.", _MS_WU_URL),
    "0x80073712": CodeInfo("0x80073712", "ERROR_SXS_COMPONENT_STORE_CORRUPT", "Part of the Windows component store is damaged (check with DISM /CheckHealth).", _MS_WU_URL),
    # Windows Update / CBS
    "0x800f0805": CodeInfo(
        "0x800f0805",
        "CBS_E_INVALID_PACKAGE (update package not applicable or invalid for current OS state)",
        "Windows servicing rejected an update package as invalid or not applicable—often harmless applicability probing unless accompanied by failed installs.",
        _MS_WU_URL,
    ),
    "0x800f081f": CodeInfo("0x800f081f", "CBS_E_SOURCE_MISSING", "Windows could not find the source files needed to install a feature or update.", _MS_WU_URL),
    "0x800f0831": CodeInfo("0x800f0831", "CBS_E_STORE_CORRUPTION", "A prerequisite update manifest is missing or corrupt in the servicing store.", _MS_WU_URL),
    "0x800f0922": CodeInfo("0x800f0922", "CBS_E_INSTALLERS_FAILED", "An update installer failed—commonly caused by a full System Reserved partition, VPN/firewall, or .NET servicing.", _MS_WU_URL),
    "0x800f0988": CodeInfo("0x800f0988", "PSFX_E_INVALID_DELTA_COMBINATION", "Windows Update delta servicing mismatch; usually fixed with an in-place repair or DISM.", _MS_WU_URL),
    "0x800f0991": CodeInfo("0x800f0991", "CBS_E_MISSING_PAYLOAD", "Update download was incomplete or missing a required payload.", _MS_WU_URL),
    "0x80240017": CodeInfo("0x80240017", "WU_E_NOT_APPLICABLE", "An update did not apply to this Windows edition or build.", _MS_WU_URL),
    "0x8024001e": CodeInfo("0x8024001e", "WU_E_SERVICE_STOP", "Windows Update stopped mid-operation (often due to reboot or shutdown).", _MS_WU_URL),
    "0x80240022": CodeInfo("0x80240022", "WU_E_ALL_UPDATES_FAILED", "Windows Update failed to process the batch of updates.", _MS_WU_URL),
    "0x80240034": CodeInfo("0x80240034", "WU_E_DOWNLOAD_FAILED", "Windows Update failed to download update files.", _MS_WU_URL),
    "0x80240438": CodeInfo(
        "0x80240438",
        "WU_E_PT_SOAPCLIENT_CONNECT (Windows Update client connection/search error)",
        "Microsoft Windows Update error code indicating the update client failed to complete a service connection during an update check.",
        _MS_WU_URL,
    ),
    "0x8024200d": CodeInfo("0x8024200d", "WU_E_UH_NEEDANOTHERDOWNLOAD", "An update installer requested a fresh re-download.", _MS_WU_URL),
    "0x8024402c": CodeInfo(
        "0x8024402c",
        "WU_E_PT_WINHTTP_NAME_NOT_RESOLVED (WinHTTP server name could not be resolved)",
        "Microsoft Windows Update error code indicating WinHTTP could not resolve the configured update server name.",
        _MS_WU_URL,
    ),
    "0x8024402f": CodeInfo(
        "0x8024402f",
        "WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS (external cab file processing completed with errors)",
        "Microsoft Windows Update error code indicating an update check or transfer completed with protocol/transport errors.",
        _MS_WU_URL,
    ),
    "0x80248007": CodeInfo("0x80248007", "WU_E_DS_NODATA", "Windows Update local database had a missing record.", _MS_WU_URL),
    # LiveKernelEvent / GPU / BugCheck codes
    "0x00000116": CodeInfo("0x00000116", "VIDEO_TDR_FAILURE (GPU driver failed to reset)", "Your graphics driver froze and Windows could not recover it.", _MS_BUGCHECK_URL),
    "0x00000117": CodeInfo("0x00000117", "VIDEO_TDR_TIMEOUT_DETECTED (GPU driver timed out)", "Your graphics driver stopped responding briefly and Windows recovered it.", _MS_LKD_URL),
    "0x00000119": CodeInfo("0x00000119", "VIDEO_SCHEDULER_INTERNAL_ERROR", "The Windows GPU scheduler detected a graphics driver error.", _MS_BUGCHECK_URL),
    "0x00000141": CodeInfo("0x00000141", "VIDEO_ENGINE_TIMEOUT_DETECTED (LiveKernelEvent GPU recovery)", "Your GPU driver hung briefly and recovered without a full blue screen.", _MS_LKD_URL),
    "0x00000144": CodeInfo("0x00000144", "BUGCODE_USB3_DRIVER (USB 3.0 controller/device live dump)", "A USB device or hub briefly failed to respond; Windows captured a non-fatal diagnostic dump.", _MS_LKD_URL),
    "0x00000193": CodeInfo(
        "0x00000193",
        "VIDEO_DXGKRNL_LIVEDUMP (DirectX graphics kernel non-fatal live dump)",
        "Windows' graphics subsystem noticed a glitch (such as a brief display/driver hiccup) and saved a diagnostic snapshot without crashing your PC.",
        _MS_LKD_URL,
    ),
    "0x000001a8": CodeInfo(
        "0x000001a8",
        "VIDEO_DXGKRNL_BLACK_SCREEN_LIVEDUMP (display black-screen diagnostic capture)",
        "Windows detected a brief black screen or display-mode switch issue (e.g., monitor wake, dock, or GPU driver) and recorded a non-fatal diagnostic report.",
        _MS_LKD_URL,
    ),
    "0x000001b8": CodeInfo("0x000001b8", "VIDEO_MINIPORT_BLACK_SCREEN_LIVEDUMP", "Display driver reported a non-fatal black-screen recovery event.", _MS_LKD_URL),
    "0x0000009f": CodeInfo("0x0000009f", "DRIVER_POWER_STATE_FAILURE", "A driver failed to enter or wake from sleep/hibernation cleanly.", _MS_BUGCHECK_URL),
    "0x00000133": CodeInfo("0x00000133", "DPC_WATCHDOG_VIOLATION", "A driver stayed busy too long and stalled Windows.", _MS_BUGCHECK_URL),
    "0x00000124": CodeInfo("0x00000124", "WHEA_UNCORRECTABLE_ERROR", "Hardware error reported by CPU, memory, or PCIe bus.", _MS_BUGCHECK_URL),
    "0x0000001a": CodeInfo("0x0000001a", "MEMORY_MANAGEMENT", "Windows detected a critical memory or page-table error.", _MS_BUGCHECK_URL),
    "0x0000003b": CodeInfo("0x0000003b", "SYSTEM_SERVICE_EXCEPTION", "A kernel-mode driver or graphics driver crashed.", _MS_BUGCHECK_URL),
    "0x00000050": CodeInfo("0x00000050", "PAGE_FAULT_IN_NONPAGED_AREA", "A driver referenced invalid system memory.", _MS_BUGCHECK_URL),
    "0x0000007e": CodeInfo("0x0000007e", "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "A system thread threw an unhandled kernel error.", _MS_BUGCHECK_URL),
    "0x000000d1": CodeInfo("0x000000d1", "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "A buggy driver accessed invalid memory at high priority.", _MS_BUGCHECK_URL),
    "0x000000ef": CodeInfo("0x000000ef", "CRITICAL_PROCESS_DIED", "A core Windows system process terminated unexpectedly.", _MS_BUGCHECK_URL),
}

MACOS_CODE_TABLE: dict[str, CodeInfo] = {
    "EXC_BAD_ACCESS": CodeInfo(
        "EXC_BAD_ACCESS",
        "Invalid memory dereference (SIGSEGV / SIGBUS)",
        "A macOS app tried to access invalid or freed memory—almost always an app bug.",
        _APPLE_CRASH_URL,
    ),
    "EXC_CRASH": CodeInfo(
        "EXC_CRASH",
        "Process aborted or killed by watchdog (SIGABRT / SIGKILL)",
        "The app quit itself after detecting an internal error, or macOS terminated it because it froze.",
        _APPLE_CRASH_URL,
    ),
    "EXC_RESOURCE": CodeInfo(
        "EXC_RESOURCE",
        "macOS resource limit exceeded (CPU, wakeups, or disk writes)",
        "A background process exceeded macOS's CPU, wake, or disk-write budget and was flagged/throttled.",
        _APPLE_CRASH_URL,
    ),
    "EXC_GUARD": CodeInfo("EXC_GUARD", "Guarded file descriptor or Mach port violation", "An app misused a protected OS handle.", _APPLE_CRASH_URL),
    "EXC_BREAKPOINT": CodeInfo("EXC_BREAKPOINT", "Swift fatalError / trap / unexpected nil unwrap", "An app hit a programmer assertion (Swift crash).", _APPLE_CRASH_URL),
    "EXC_BAD_INSTRUCTION": CodeInfo("EXC_BAD_INSTRUCTION", "Illegal CPU instruction or Swift precondition failure", "An app failed an internal safety check.", _APPLE_CRASH_URL),
    "0x8badf00d": CodeInfo(
        "0x8badf00d",
        "Watchdog termination ('ate bad food')",
        "The app failed to launch, resume, or respond in time so macOS force-closed it.",
        _APPLE_CRASH_URL,
    ),
    "0xdead10cc": CodeInfo(
        "0xdead10cc",
        "Background file lock held while suspended ('dead lock')",
        "An app held onto a shared file/database lock while backgrounded, so macOS terminated it.",
        _APPLE_CRASH_URL,
    ),
    "0xc00010ff": CodeInfo("0xc00010ff", "Thermal event termination ('cool off')", "macOS terminated or throttled a process to protect against overheating.", _APPLE_CRASH_URL),
    "0x2bad45ec": CodeInfo("0x2bad45ec", "Security / code-signing termination", "macOS blocked a process due to a code-signature or security policy violation.", _APPLE_CRASH_URL),
}

WINDOWS_EVENT_IDS: dict[tuple[str, str], str] = {
    ("diagnostics_performance", "100"): "Windows Boot Performance summary (total boot duration)",
    ("diagnostics_performance", "101"): "Application delayed Windows startup",
    ("diagnostics_performance", "102"): "Driver delayed Windows startup",
    ("diagnostics_performance", "103"): "Service delayed Windows startup",
    ("diagnostics_performance", "200"): "Windows Shutdown Performance summary",
    ("diagnostics_performance", "300"): "Windows Standby/Resume Performance summary",
    ("windows_update", "20"): "Windows Update installation failed",
    ("windows_update", "25"): "Windows Update search/sync failed",
    ("windows_update", "31"): "Windows Update download failed",
    ("defender", "1005"): "Microsoft Defender scan failed before completion",
    ("defender", "1008"): "Microsoft Defender failed to take action on malware",
    ("defender", "1116"): "Microsoft Defender detected malware or unwanted software",
    ("defender", "1117"): "Microsoft Defender took action on detected threat",
    ("defender", "1118"): "Microsoft Defender action failed (non-critical)",
    ("defender", "1119"): "Microsoft Defender critical error taking action on threat",
    ("defender", "2001"): "Microsoft Defender security intelligence update failed",
    ("defender", "2003"): "Microsoft Defender engine update failed",
    ("defender", "5001"): "Microsoft Defender real-time protection was disabled",
    ("defender", "5007"): "Microsoft Defender configuration changed",
    ("system", "41"): "Kernel-Power: unexpected reboot/power loss without clean shutdown",
    ("system", "1001"): "BugCheck / WER: system rebooted from a bugcheck",
    ("system", "18"): "WHEA-Logger: fatal hardware error reported by processor core",
    ("system", "19"): "WHEA-Logger: corrected hardware error (CPU/memory/PCIe)",
    ("system", "7"): "Disk: device has a bad block",
    ("system", "51"): "Disk: paging operation error",
    ("system", "55"): "NTFS: file system structure corruption detected",
}

_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]{4,8}\b")
_KB_RE = re.compile(r"\bKB\d{6,8}\b", re.IGNORECASE)


def normalize_hex_code(code: str) -> str:
    c = (code or "").strip().lower()
    if not c:
        return ""
    if re.fullmatch(r"[0-9a-f]{2,8}", c):
        try:
            return f"0x{int(c, 16):08x}"
        except ValueError:
            return c
    if c.startswith("0x") and len(c) <= 10:
        try:
            return f"0x{int(c, 16):08x}"
        except ValueError:
            return c
    return c


def lookup_code_info(error_code: str, source: str = "", event_id: str = "") -> CodeInfo | None:
    """Resolve an OS error code to rich deterministic metadata + official documentation URL."""
    if error_code:
        raw = error_code.strip()
        if raw.upper() in MACOS_CODE_TABLE:
            return MACOS_CODE_TABLE[raw.upper()]
        norm = normalize_hex_code(raw)
        if norm in WINDOWS_CODE_TABLE:
            return WINDOWS_CODE_TABLE[norm]
        if norm in MACOS_CODE_TABLE:
            return MACOS_CODE_TABLE[norm]
    if source and event_id:
        key = (source.lower(), str(event_id).strip())
        if key in WINDOWS_EVENT_IDS:
            return CodeInfo(
                code=f"Event {event_id}",
                meaning=WINDOWS_EVENT_IDS[key],
                plain_english=WINDOWS_EVENT_IDS[key],
                doc_url=_MS_WU_URL if source.lower() == "windows_update" else "",
            )
    return None


def lookup_error_meaning(error_code: str, source: str = "", event_id: str = "") -> str:
    """Resolve an OS error code or Event ID deterministically (returns '' if unknown)."""
    info = lookup_code_info(error_code, source, event_id)
    return info.meaning if info else ""


def extract_first_hex_code(text: str) -> str:
    m = _HEX_RE.search(text or "")
    return normalize_hex_code(m.group(0)) if m else ""


def extract_kb_id(text: str) -> str:
    m = _KB_RE.search(text or "")
    return m.group(0).upper() if m else ""
