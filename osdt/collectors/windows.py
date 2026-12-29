"""Read-only Windows diagnostic collector (Event Logs, WER, Reliability Monitor, Defender, conditional WU+CBS)."""

from __future__ import annotations

import base64
import ctypes
import json
import os
import platform
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from osdt.collectors.base import BaseCollector
from osdt.config import OSDTConfig
from osdt.models import (
    ChangeEvent,
    CollectionResult,
    IncidentEvent,
    PerfSample,
    SourceStatus,
    StabilityPoint,
)
from osdt.preprocess.error_codes import extract_first_hex_code, extract_kb_id

_KB_VALID_RE = re.compile(r"^KB\d{6,8}$")
_CBS_ERROR_RE = re.compile(r",\s*Error\b|HRESULT\s*=\s*0x8[0-9a-fA-F]{7}|STATUS_[A-Z0-9_]+", re.IGNORECASE)
_MODULE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.(?:dll|exe|sys|ocx|cpl|drv)(?:_unloaded)?$", re.IGNORECASE)
_NON_FATAL_LKD_CODES = {"0x000001a8", "0x00000193", "0x000001b8", "0x00000144"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso_dt(value: str) -> datetime | None:
    if not value:
        return None
    s = value.strip()
    # Handle PowerShell /Date(1700000000000)/ JSON dates
    m = re.search(r"/Date\((\d+)\)/", s)
    if m:
        return datetime.fromtimestamp(int(m.group(1)) / 1000.0, tz=timezone.utc)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _filetime_to_iso(raw_val: str) -> str:
    """Convert Windows FILETIME (100-ns intervals since 1601-01-01) to ISO-8601 UTC."""
    try:
        ft = int(raw_val.strip())
        if ft <= 0:
            return ""
        epoch_diff = 116444736000000000
        secs = (ft - epoch_diff) / 10_000_000.0
        if secs < 946684800 or secs > 4102444800:  # 2000..2100 sanity guard
            return ""
        return datetime.fromtimestamp(secs, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except (ValueError, OSError, OverflowError):
        return ""


def _run_powershell_json(script: str, timeout_seconds: int = 45) -> tuple[Any, str]:
    """Execute a static read-only PowerShell script via -EncodedCommand (shell=False)."""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            shell=False,
        )
    except FileNotFoundError:
        return None, "powershell.exe not found"
    except subprocess.TimeoutExpired:
        return None, f"PowerShell command timed out after {timeout_seconds}s"
    except OSError as exc:
        return None, f"Failed to execute PowerShell: {exc}"

    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    if proc.returncode != 0 and not stdout:
        return None, stderr[:400] or f"Exit code {proc.returncode}"
    if not stdout:
        return [], stderr[:300]
    try:
        return json.loads(stdout), stderr[:300]
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON from PowerShell: {exc}; stderr={stderr[:200]}"


def parse_wer_report_text(text: str, fallback_mtime: datetime, source_tag: str = "wer") -> IncidentEvent | None:
    """Parse a plain-text Report.wer (Key=Value) payload deterministically."""
    kv: dict[str, str] = {}
    sigs: dict[str, str] = {}
    sig_names: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        m_val = re.fullmatch(r"Sig\[(\d+)\]\.Value", k)
        m_name = re.fullmatch(r"Sig\[(\d+)\]\.Name", k)
        if m_val:
            sigs[m_val.group(1)] = v
        elif m_name:
            sig_names[m_name.group(1)] = v
        else:
            kv[k] = v

    event_type = kv.get("EventType", "")
    app_name = kv.get("AppName") or sigs.get("0") or kv.get("FriendlyEventName") or ""
    if not event_type and not app_name:
        return None

    ts = _filetime_to_iso(kv.get("EventTime", "")) or fallback_mtime.astimezone(timezone.utc).replace(
        microsecond=0
    ).isoformat().replace("+00:00", "Z")

    # Map common WER signature slots accurately by EventType
    fault_module = ""
    fault_version = ""
    error_code = ""
    et_low = event_type.lower()

    if et_low in ("livekernelevent", "bluescreen"):
        raw_code = sigs.get("0") or kv.get("Ns[0].Value", "")
        error_code = raw_code
        cand_mod = sigs.get("1") or ""
        fault_module = cand_mod if _MODULE_NAME_RE.match(cand_mod) else ""
        category = "kernel"
        norm_lkd = f"0x{int(raw_code, 16):08x}" if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{2,8}", raw_code) else ""
        if et_low == "bluescreen":
            severity = "critical"
        elif norm_lkd in _NON_FATAL_LKD_CODES:
            severity = "warning"
        else:
            severity = "error"
        component = fault_module or f"LiveKernelEvent ({raw_code})" if raw_code else "Windows Kernel"
    elif et_low.startswith("storeagent"):
        category = "store_update"
        severity = "warning" if "scan" in et_low else "error"
        component = "Microsoft Store Agent"
        error_code = extract_first_hex_code(" ".join(sigs.values()))
        fault_module = ""
    elif et_low == "crashpad_log":
        category = "installer_diagnostic"
        severity = "warning"
        component = app_name or "Application Installer"
        fault_module = ""
        # Crashpad Sig values (e.g. 0x3f, 0x21f) are app-specific diagnostics, not Windows HRESULTs
        error_code = ""
    elif et_low == "camerastartupfailureevent":
        category = "timeout"
        severity = "warning"
        component = "Windows Camera Service"
        fault_module = ""
        error_code = extract_first_hex_code(" ".join(sigs.values()))
    elif et_low == "shellviewreentered":
        category = "shell_warning"
        severity = "warning"
        component = "Windows Explorer"
        fault_module = ""
        error_code = ""
    else:
        for idx, name in sig_names.items():
            nl = name.lower()
            val = sigs.get(idx, "")
            if "fault module name" in nl or "module name" in nl:
                fault_module = val
            elif "fault module version" in nl:
                fault_version = val
            elif "exception code" in nl or "problem signature 07" in nl or "error code" in nl:
                error_code = val
        if not fault_module:
            cand = sigs.get("3", "")
            if _MODULE_NAME_RE.match(cand):
                fault_module = cand
        if not error_code:
            cand_err = sigs.get("6", "")
            if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{8}", cand_err):
                error_code = cand_err
            else:
                error_code = extract_first_hex_code(" ".join(sigs.values()))
        category = "hang" if "hang" in et_low else "crash"
        severity = "warning" if category == "hang" else "error"
        component = app_name or fault_module or event_type

    bucket = kv.get("ReportIdentifier") or kv.get("Bucket") or kv.get("CabId") or ""
    friendly = kv.get("FriendlyEventName") or event_type
    msg = f"{friendly}: {component}"
    if fault_module and fault_module.lower() != component.lower():
        msg += f" in module {fault_module}"
    if error_code:
        msg += f" (code {error_code})"

    excerpt_lines = [
        f"EventType={event_type}",
        f"Component={component}",
        f"AppPath={kv.get('AppPath', '')}",
        f"FaultModule={fault_module} {fault_version}".strip(),
        f"Code={error_code}",
        f"Bucket={bucket}",
    ]
    return IncidentEvent(
        timestamp=ts,
        source=source_tag,
        category=category,
        severity=severity,
        component=component,
        message=msg,
        event_id=event_type,
        error_code=error_code,
        fault_module=fault_module,
        fault_version=fault_version,
        bucket_id=bucket,
        raw_excerpt="; ".join(x for x in excerpt_lines if not x.endswith("=")),
        metadata={"app_path": kv.get("AppPath", ""), "event_type": event_type},
    )


def slice_cbs_log_lines(
    lines: list[str],
    kb_ids: list[str],
    context_lines: int = 1,
    max_matches: int = 30,
) -> list[str]:
    """Deterministically slice CBS.log prioritizing real `, Error` / `HRESULT = 0x8...` lines."""
    valid_kbs = [kb.upper() for kb in kb_ids if _KB_VALID_RE.fullmatch(kb.upper())]
    error_indices: list[int] = []

    for idx, line in enumerate(lines):
        has_err = bool(_CBS_ERROR_RE.search(line))
        if not has_err:
            continue
        if valid_kbs:
            if any(kb in line.upper() for kb in valid_kbs):
                error_indices.append(idx)
        else:
            error_indices.append(idx)

    # If KB+Error yielded nothing, fall back to any actual `, Error` line in CBS.log tail
    if not error_indices:
        for idx, line in enumerate(lines):
            if ", Error" in line or re.search(r"HRESULT\s*=\s*0x8[0-9a-fA-F]{7}", line, re.I):
                error_indices.append(idx)

    # Take the MOST RECENT matching errors so excerpts reflect current failures, not stale applicability info
    recent_errors = error_indices[-max_matches:]
    keep_indices: set[int] = set()
    for idx in recent_errors:
        for c in range(max(0, idx - context_lines), min(len(lines), idx + context_lines + 1)):
            keep_indices.add(c)

    return [lines[i].strip() for i in sorted(keep_indices) if lines[i].strip()]


class WindowsCollector(BaseCollector):
    """Read-only Windows collector covering Event Logs, WER, Reliability Monitor, Defender, and conditional WU+CBS."""

    def __init__(self, cfg: OSDTConfig) -> None:
        self.cfg = cfg

    def is_elevated(self) -> bool:
        if os.name != "nt":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def collect(self, lookback_days: int, run_dir: Path, allow_partial: bool = False) -> CollectionResult:
        elevated = self.is_elevated()
        if self.cfg.collectors.require_elevation_windows and not elevated and not allow_partial:
            raise PermissionError(
                "Windows diagnostic collection requires an elevated (Administrator) read-only prompt "
                "to read WER ReportArchive, CBS.log, and protected Event Log channels. "
                "Re-run from an Administrator terminal or pass `--allow-partial` to collect accessible sources only."
            )

        lookback = max(1, min(365, int(lookback_days)))
        max_events = int(self.cfg.collectors.max_events_per_source)
        cutoff = datetime.now(timezone.utc) - timedelta(days=lookback)

        result = CollectionResult(
            os_family="windows",
            os_version=platform.platform(),
            collected_at=_utc_now_iso(),
            lookback_days=lookback,
            elevated=elevated,
            system_snapshot={
                "os_release": platform.release(),
                "os_version": platform.version(),
                "machine": platform.machine(),
            },
        )
        if not elevated:
            result.completeness_notes.append(
                "Running without Administrator privileges (--allow-partial): protected WER ReportArchive, "
                "CBS.log, and restricted Event Log channels may be skipped or incomplete."
            )

        self._collect_wer(result, cutoff)
        self._collect_diagnostics_performance(result, lookback, max_events)
        self._collect_reliability_monitor(result, lookback)
        self._collect_defender(result, lookback, max_events)
        self._collect_defender_status_snapshot(result)
        self._collect_system_critical(result, lookback, max_events)
        self._collect_storage_health_snapshot(result)
        wu_failed_kbs = self._collect_windows_update(result, lookback, max_events)
        if wu_failed_kbs is not None:
            self._collect_conditional_wu_and_cbs(result, wu_failed_kbs, run_dir)

        return result

    def _collect_wer(self, result: CollectionResult, cutoff: datetime) -> None:
        roots = [
            ("wer_archive", Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft/Windows/WER/ReportArchive"),
            ("wer_queue", Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft/Windows/WER/ReportQueue"),
            ("wer_user", Path(os.environ.get("LocalAppData", "")) / "Microsoft/Windows/WER/ReportArchive"),
        ]
        total = 0
        perm_errors = 0
        stale_skipped = 0
        scanned_any = False

        for tag, root in roots:
            if not str(root) or not root.exists():
                continue
            scanned_any = True
            try:
                subdirs = list(root.iterdir())
            except PermissionError:
                perm_errors += 1
                continue
            except OSError:
                continue

            for entry in subdirs:
                report_file = entry / "Report.wer" if entry.is_dir() else (entry if entry.name.lower() == "report.wer" else None)
                if not report_file or not report_file.is_file():
                    continue
                try:
                    stat = report_file.stat()
                    mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
                    if mtime < cutoff:
                        continue
                    raw_bytes = report_file.read_bytes()
                    # Report.wer is typically UTF-16LE with or without BOM
                    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw_bytes[:128]:
                        text = raw_bytes.decode("utf-16", errors="replace")
                    else:
                        text = raw_bytes.decode("utf-8", errors="replace")
                    ev = parse_wer_report_text(text, mtime, source_tag=tag)
                    if ev is not None:
                        ev_dt = _parse_iso_dt(ev.timestamp)
                        if ev_dt is not None and ev_dt < cutoff:
                            stale_skipped += 1
                            continue
                        result.events.append(ev)
                        total += 1
                except PermissionError:
                    perm_errors += 1
                except OSError:
                    continue

        if stale_skipped > 0:
            result.completeness_notes.append(
                f"Excluded {stale_skipped} archived WER report(s) whose actual EventTime predated the {result.lookback_days}-day window."
            )

        if perm_errors and total == 0:
            status = "ACCESS_DENIED"
            warn = "WER ReportArchive could not be read due to permissions."
            result.completeness_notes.append(warn)
        elif perm_errors:
            status = "ACCESS_DENIED"
            warn = f"Skipped {perm_errors} WER directories/files due to permissions."
            result.completeness_notes.append(warn)
        elif not scanned_any:
            status = "SOURCE_UNAVAILABLE"
            warn = ""
        else:
            status = "SUCCESS_WITH_EVENTS" if total > 0 else "SUCCESS_NO_EVENTS"
            warn = ""

        result.sources.append(
            SourceStatus(
                source="wer",
                status=status,
                record_count=total,
                detail="WER ReportArchive + ReportQueue",
                completeness_warning=warn,
                required=True,
            )
        )

    def _collect_diagnostics_performance(self, result: CollectionResult, lookback_days: int, max_events: int) -> None:
        ms_window = lookback_days * 86_400_000
        ps = f"""
$ErrorActionPreference = 'Stop'
$xpath = "*[System[(EventID>=100 and EventID<=110 or EventID>=200 and EventID<=210 or EventID>=300 and EventID<=310) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
$events = Get-WinEvent -LogName 'Microsoft-Windows-Diagnostics-Performance/Operational' -FilterXPath $xpath -MaxEvents {max_events} -ErrorAction SilentlyContinue
$out = @()
foreach ($e in $events) {{
    $xml = [xml]$e.ToXml()
    $data = @{{}}
    foreach ($n in $xml.Event.EventData.Data) {{
        if ($n.Name) {{ $data[$n.Name] = [string]$n.'#text' }}
    }}
    $out += [PSCustomObject]@{{
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o')
        Id          = $e.Id
        RecordId    = $e.RecordId
        Level       = $e.LevelDisplayName
        Data        = $data
    }}
}}
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"""
        payload, err = _run_powershell_json(ps, timeout_seconds=45)
        if payload is None:
            low_err = err.lower()
            status = (
                "COLLECTION_TIMEOUT"
                if "timed out" in low_err
                else ("ACCESS_DENIED" if "access" in low_err or "denied" in low_err else "COLLECTION_FAILED")
            )
            result.sources.append(
                SourceStatus(
                    source="diagnostics_performance",
                    status=status,
                    detail=err,
                    completeness_warning=f"Diagnostics-Performance unavailable: {err}",
                    required=False,
                )
            )
            result.completeness_notes.append(f"Diagnostics-Performance unavailable: {err}")
            return

        rows = payload if isinstance(payload, list) else [payload]
        count = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            ev_id = int(row.get("Id", 0))
            data = row.get("Data") or {}
            ts = str(row.get("TimeCreated", ""))
            rec_id = row.get("RecordId")

            if 100 <= ev_id <= 110:
                phase = "boot"
                total_ms = float(data.get("BootTime") or data.get("TotalTime") or 0)
                main_ms = float(data.get("MainPathBootTime") or 0)
                post_ms = float(data.get("BootPostBootTime") or 0)
            elif 200 <= ev_id <= 210:
                phase = "shutdown"
                total_ms = float(data.get("ShutdownTime") or data.get("TotalTime") or 0)
                main_ms = 0.0
                post_ms = 0.0
            else:
                phase = "resume" if ev_id == 302 else "standby"
                total_ms = float(data.get("StandbyTime") or data.get("ResumeTime") or data.get("TotalTime") or 0)
                main_ms = 0.0
                post_ms = 0.0

            culprit = str(data.get("Name") or data.get("FileName") or data.get("FriendlyName") or "").strip()
            degrad_ms = float(data.get("DegradationTime") or 0)
            is_degraded = (ev_id % 100 != 0) or (str(data.get("IsDegradation", "")).lower() == "true") or (degrad_ms > 0)

            result.perf_samples.append(
                PerfSample(
                    timestamp=ts,
                    phase_type=phase,
                    total_ms=total_ms,
                    main_path_ms=main_ms,
                    post_boot_ms=post_ms,
                    culprit_component=culprit,
                    culprit_delta_ms=degrad_ms,
                    event_id=str(ev_id),
                    is_degraded=is_degraded,
                    record_id=int(rec_id) if rec_id is not None else None,
                )
            )
            count += 1

        if count == 0:
            result.completeness_notes.append(
                "Diagnostics-Performance/Operational returned 0 events in this window (normal on Windows 11 when Fast Startup / hybrid sleep is used instead of full cold restarts)."
            )
        result.sources.append(
            SourceStatus(
                source="diagnostics_performance",
                status="SUCCESS_WITH_EVENTS" if count > 0 else "SUCCESS_NO_EVENTS",
                record_count=count,
                detail="Microsoft-Windows-Diagnostics-Performance/Operational",
                required=False,
            )
        )

    def _collect_reliability_monitor(self, result: CollectionResult, lookback_days: int) -> None:
        # Collect up to max(30, lookback_days) for stability trend curve
        trend_days = max(30, lookback_days)
        ps = f"""
$ErrorActionPreference = 'SilentlyContinue'
$cutoffMetrics = (Get-Date).AddDays(-{trend_days})
$cutoffRecords = (Get-Date).AddDays(-{lookback_days})
$metrics = Get-CimInstance -ClassName Win32_ReliabilityStabilityMetrics |
    Where-Object {{ $_.TimeGenerated -ge $cutoffMetrics }} |
    Sort-Object TimeGenerated |
    ForEach-Object {{
        [PSCustomObject]@{{
            TimeGenerated = $_.TimeGenerated.ToUniversalTime().ToString('o')
            Index = [double]$_.SystemStabilityIndex
        }}
    }}
$records = Get-CimInstance -ClassName Win32_ReliabilityRecords |
    Where-Object {{ $_.TimeGenerated -ge $cutoffRecords }} |
    Select-Object -First 300 |
    ForEach-Object {{
        [PSCustomObject]@{{
            TimeGenerated = $_.TimeGenerated.ToUniversalTime().ToString('o')
            SourceName = [string]$_.SourceName
            ProductName = [string]$_.ProductName
            EventIdentifier = [string]$_.EventIdentifier
            Message = [string]$_.Message
        }}
    }}
[PSCustomObject]@{{ Metrics = @($metrics); Records = @($records) }} | ConvertTo-Json -Depth 4 -Compress
"""
        payload, err = _run_powershell_json(ps, timeout_seconds=45)
        if not isinstance(payload, dict):
            result.sources.append(
                SourceStatus(
                    source="reliability_monitor",
                    status="COLLECTION_TIMEOUT" if "timed out" in err.lower() else "COLLECTION_FAILED",
                    detail=err,
                    completeness_warning=f"Reliability Monitor WMI query failed: {err}",
                    required=True,
                )
            )
            return

        metrics = payload.get("Metrics") or []
        records = payload.get("Records") or []
        if isinstance(metrics, dict):
            metrics = [metrics]
        if isinstance(records, dict):
            records = [records]

        # Collapse stability metrics to latest reading per calendar day
        daily: dict[str, StabilityPoint] = {}
        for m in metrics:
            ts = str(m.get("TimeGenerated", ""))
            day = ts[:10]
            if not day:
                continue
            try:
                idx = float(m.get("Index", 0.0))
            except (TypeError, ValueError):
                continue
            daily[day] = StabilityPoint(timestamp=ts, index=round(idx, 2), source="reliability_monitor")
        for day in sorted(daily):
            result.stability_points.append(daily[day])

        change_count = 0
        for rec in records:
            src = str(rec.get("SourceName", ""))
            msg = str(rec.get("Message", ""))
            prod = str(rec.get("ProductName", "")) or src
            ts = str(rec.get("TimeGenerated", ""))
            low = (src + " " + msg).lower()

            if any(tok in low for tok in ("windowsupdateclient", "msiinstaller", "driver", "installation", "uninstall", "reconfiguration")):
                outcome = "failed" if any(f in low for f in ("fail", "error", "unsuccessful")) else "succeeded"
                ctype = (
                    "os_update"
                    if "windowsupdate" in low or extract_kb_id(msg)
                    else ("driver_install" if "driver" in low else ("app_uninstall" if "uninstall" in low else "app_install"))
                )
                result.changes.append(
                    ChangeEvent(
                        timestamp=ts,
                        change_type=ctype,
                        name=prod[:140],
                        kb_id=extract_kb_id(msg),
                        outcome=outcome,
                        source="reliability_monitor",
                    )
                )
                change_count += 1

        total = len(result.stability_points) + change_count
        result.sources.append(
            SourceStatus(
                source="reliability_monitor",
                status="SUCCESS_WITH_EVENTS" if total > 0 else "SUCCESS_NO_EVENTS",
                record_count=total,
                detail=f"{len(result.stability_points)} stability days, {change_count} change records",
                required=True,
            )
        )

    def _collect_defender(self, result: CollectionResult, lookback_days: int, max_events: int) -> None:
        ms_window = lookback_days * 86_400_000
        ids = "(EventID=1005 or EventID=1008 or EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=2001 or EventID=2003 or EventID=5001 or EventID=5007)"
        ps = f"""
$xpath = "*[System[{ids} and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
$events = Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -FilterXPath $xpath -MaxEvents {max_events} -ErrorAction SilentlyContinue
$out = foreach ($e in $events) {{
    [PSCustomObject]@{{
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o')
        Id = $e.Id
        RecordId = $e.RecordId
        Level = [string]$e.LevelDisplayName
        Message = [string]$e.Message
    }}
}}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""
        payload, err = _run_powershell_json(ps, timeout_seconds=35)
        if payload is None:
            status = "COLLECTION_TIMEOUT" if "timed out" in err.lower() else ("ACCESS_DENIED" if "denied" in err.lower() else "COLLECTION_FAILED")
            result.sources.append(SourceStatus(source="defender", status=status, detail=err, required=True))
            return

        rows = payload if isinstance(payload, list) else [payload]
        count = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            ev_id = str(row.get("Id", ""))
            msg = str(row.get("Message", "")).strip()
            low_msg = msg.lower()
            # Three-tier Defender classification:
            # 1) Verified/likely routine maintenance (WdConfigHash / signature timestamps)
            # 2) Configuration change requiring verification (other 5007, 2001/2003 update hiccups)
            # 3) Confirmed security protection alert or degradation (1116, 1118, 1119, 5001)
            is_routine_5007 = ev_id == "5007" and any(
                tok in low_msg for tok in ("wdconfighash", "signatureupdates", "lastquickscantime", "lastfullscantime")
            )
            if is_routine_5007:
                sev = "info"
                cat = "defender_maintenance"
                code = ""
            elif ev_id in ("1116", "1118", "1119", "5001"):
                sev = "critical"
                cat = "security"
                code = extract_first_hex_code(msg)
            elif ev_id == "5007":
                sev = "warning"
                cat = "defender_config_change"
                # Avoid treating registry numeric values (e.g. 0x2710) in 5007 as Windows HRESULTs
                cand_code = extract_first_hex_code(msg)
                code = cand_code if cand_code.startswith(("0x8", "0xc")) else ""
            else:
                sev = "warning" if ev_id in ("2001", "2003") else "error"
                cat = "defender_config_change" if ev_id in ("2001", "2003") else "security"
                cand_code = extract_first_hex_code(msg)
                code = cand_code if cand_code.startswith(("0x8", "0xc")) else ""
            result.events.append(
                IncidentEvent(
                    timestamp=str(row.get("TimeCreated", "")),
                    source="defender",
                    category=cat,
                    severity=sev,
                    component="Microsoft Defender",
                    message=msg.splitlines()[0][:240] if msg else f"Defender Event {ev_id}",
                    event_id=ev_id,
                    error_code=code,
                    record_id=int(row["RecordId"]) if row.get("RecordId") is not None else None,
                    raw_excerpt=msg[:400],
                )
            )
            count += 1

        result.sources.append(
            SourceStatus(
                source="defender",
                status="SUCCESS_WITH_EVENTS" if count > 0 else "SUCCESS_NO_EVENTS",
                record_count=count,
                detail="Microsoft-Windows-Windows Defender/Operational",
                required=True,
            )
        )

    def _collect_defender_status_snapshot(self, result: CollectionResult) -> None:
        """Read-only snapshot of live Defender protection state (corroborates Event 5007 changes)."""
        ps = """
$ErrorActionPreference = 'Stop'
$s = Get-MpComputerStatus
[PSCustomObject]@{
    AMServiceEnabled = [bool]$s.AMServiceEnabled
    AntivirusEnabled = [bool]$s.AntivirusEnabled
    RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
    IsTamperProtected = [bool]$s.IsTamperProtected
    SignatureUpdated = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { '' }
} | ConvertTo-Json -Compress
"""
        payload, err = _run_powershell_json(ps, timeout_seconds=20)
        if not isinstance(payload, dict):
            result.sources.append(
                SourceStatus(
                    source="defender_status",
                    status="COLLECTION_TIMEOUT" if "timed out" in err.lower() else "SOURCE_UNAVAILABLE",
                    detail=err or "Get-MpComputerStatus unavailable",
                    required=True,
                )
            )
            return

        result.system_snapshot["defender_status"] = payload
        degraded_flags = [
            k
            for k in ("AMServiceEnabled", "AntivirusEnabled", "RealTimeProtectionEnabled")
            if payload.get(k) is False
        ]
        if degraded_flags:
            result.events.append(
                IncidentEvent(
                    timestamp=result.collected_at,
                    source="defender_status",
                    category="security",
                    severity="critical",
                    component="Microsoft Defender",
                    message=f"Confirmed Defender protection disabled: {', '.join(degraded_flags)}",
                    event_id="MpComputerStatus",
                    raw_excerpt=json.dumps(payload),
                )
            )
        result.sources.append(
            SourceStatus(
                source="defender_status",
                status="SUCCESS_WITH_EVENTS" if degraded_flags else "SUCCESS_NO_EVENTS",
                record_count=len(degraded_flags),
                detail=f"Live Get-MpComputerStatus (RTP={payload.get('RealTimeProtectionEnabled')}, Tamper={payload.get('IsTamperProtected')})",
                required=True,
            )
        )

    def _collect_storage_health_snapshot(self, result: CollectionResult) -> None:
        """Read-only physical disk SMART/health and low-volume free-space check."""
        ps = """
$ErrorActionPreference = 'SilentlyContinue'
$disks = Get-PhysicalDisk | ForEach-Object {
    [PSCustomObject]@{
        FriendlyName = [string]$_.FriendlyName
        MediaType = [string]$_.MediaType
        HealthStatus = [string]$_.HealthStatus
        OperationalStatus = [string]$_.OperationalStatus
    }
}
$vols = Get-Volume | Where-Object { $_.DriveLetter -and $_.Size -gt 0 } | ForEach-Object {
    [PSCustomObject]@{
        DriveLetter = [string]$_.DriveLetter
        SizeGB = [math]::Round($_.Size / 1GB, 1)
        FreeGB = [math]::Round($_.SizeRemaining / 1GB, 1)
        FreePct = [math]::Round(($_.SizeRemaining / $_.Size) * 100, 1)
    }
}
[PSCustomObject]@{ Disks = @($disks); Volumes = @($vols) } | ConvertTo-Json -Depth 3 -Compress
"""
        payload, err = _run_powershell_json(ps, timeout_seconds=25)
        if not isinstance(payload, dict):
            result.sources.append(
                SourceStatus(
                    source="storage_health",
                    status="COLLECTION_TIMEOUT" if "timed out" in err.lower() else "SOURCE_UNAVAILABLE",
                    detail=err or "Get-PhysicalDisk / Get-Volume unavailable",
                    required=True,
                )
            )
            return

        disks = payload.get("Disks") or []
        vols = payload.get("Volumes") or []
        if isinstance(disks, dict):
            disks = [disks]
        if isinstance(vols, dict):
            vols = [vols]
        result.system_snapshot["storage_health"] = {"disks": disks, "volumes": vols}

        issues = 0
        for d in disks:
            hstat = str(d.get("HealthStatus", "")).strip()
            if hstat and hstat.lower() != "healthy":
                result.events.append(
                    IncidentEvent(
                        timestamp=result.collected_at,
                        source="storage_health",
                        category="hardware",
                        severity="critical" if hstat.lower() == "unhealthy" else "warning",
                        component=str(d.get("FriendlyName", "PhysicalDisk")),
                        message=f"Storage disk health warning: {d.get('FriendlyName')} status={hstat} ({d.get('OperationalStatus')})",
                        raw_excerpt=json.dumps(d),
                    )
                )
                issues += 1
        for v in vols:
            try:
                pct = float(v.get("FreePct", 100.0))
                free_gb = float(v.get("FreeGB", 100.0))
            except (TypeError, ValueError):
                continue
            if pct < 10.0 or free_gb < 10.0:
                result.events.append(
                    IncidentEvent(
                        timestamp=result.collected_at,
                        source="storage_health",
                        category="hardware",
                        severity="error" if (pct < 5.0 or free_gb < 5.0) else "warning",
                        component=f"Drive {v.get('DriveLetter')}:",
                        message=f"Low disk space on {v.get('DriveLetter')}: {free_gb} GB free ({pct}% of {v.get('SizeGB')} GB)",
                        raw_excerpt=json.dumps(v),
                    )
                )
                issues += 1

        result.sources.append(
            SourceStatus(
                source="storage_health",
                status="SUCCESS_WITH_EVENTS" if issues else "SUCCESS_NO_EVENTS",
                record_count=issues,
                detail=f"Checked {len(disks)} physical disk(s) and {len(vols)} volume(s)",
                required=True,
            )
        )

    def _collect_system_critical(self, result: CollectionResult, lookback_days: int, max_events: int) -> None:
        ms_window = lookback_days * 86_400_000
        xpath = (
            "*[System[("
            "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or "
            "(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) or "
            "(Provider[@Name='BugCheck'] and EventID=1001) or "
            "(Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (EventID=18 or EventID=19)) or "
            "(Provider[@Name='Disk'] and (EventID=7 or EventID=51)) or "
            "(Provider[@Name='Ntfs'] and EventID=55) or "
            "(Provider[@Name='Service Control Manager'] and (EventID=7000 or EventID=7023 or EventID=7031 or EventID=7034))"
            f") and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
        )
        ps = f"""
$xpath = "{xpath}"
$events = Get-WinEvent -LogName 'System' -FilterXPath $xpath -MaxEvents {max_events} -ErrorAction SilentlyContinue
$out = foreach ($e in $events) {{
    [PSCustomObject]@{{
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o')
        Id = $e.Id
        Provider = [string]$e.ProviderName
        RecordId = $e.RecordId
        Message = [string]$e.Message
    }}
}}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""
        payload, err = _run_powershell_json(ps, timeout_seconds=35)
        if payload is None:
            status = "COLLECTION_TIMEOUT" if "timed out" in err.lower() else ("ACCESS_DENIED" if "denied" in err.lower() else "COLLECTION_FAILED")
            result.sources.append(SourceStatus(source="system_critical", status=status, detail=err, required=True))
            return

        rows = payload if isinstance(payload, list) else [payload]
        count = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            ev_id = str(row.get("Id", ""))
            prov = str(row.get("Provider", "System"))
            msg = str(row.get("Message", "")).strip()
            is_scm = "service control manager" in prov.lower() or ev_id in ("7000", "7023", "7031", "7034")
            cat = "service_failure" if is_scm else ("hardware" if ev_id in ("18", "19", "7", "51", "55") else "kernel")
            sev = "critical" if ev_id in ("41", "1001", "18", "55") else ("warning" if is_scm else "error")
            result.events.append(
                IncidentEvent(
                    timestamp=str(row.get("TimeCreated", "")),
                    source="system",
                    category=cat,
                    severity=sev,
                    component=prov,
                    message=msg.splitlines()[0][:240] if msg else f"{prov} Event {ev_id}",
                    event_id=ev_id,
                    error_code=extract_first_hex_code(msg),
                    record_id=int(row["RecordId"]) if row.get("RecordId") is not None else None,
                    raw_excerpt=msg[:400],
                )
            )
            count += 1

        result.sources.append(
            SourceStatus(
                source="system_critical",
                status="SUCCESS_WITH_EVENTS" if count > 0 else "SUCCESS_NO_EVENTS",
                record_count=count,
                detail="System critical events (Kernel-Power 41, BugCheck 1001, WHEA, Disk/NTFS, SCM service failures)",
                required=True,
            )
        )

    def _collect_windows_update(self, result: CollectionResult, lookback_days: int, max_events: int) -> list[str] | None:
        ms_window = lookback_days * 86_400_000
        ps = f"""
$xpath = "*[System[(EventID=20 or EventID=25 or EventID=31) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
$events = Get-WinEvent -LogName 'Microsoft-Windows-WindowsUpdateClient/Operational' -FilterXPath $xpath -MaxEvents {max_events} -ErrorAction SilentlyContinue
$out = foreach ($e in $events) {{
    [PSCustomObject]@{{
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o')
        Id = $e.Id
        RecordId = $e.RecordId
        Message = [string]$e.Message
    }}
}}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""
        payload, err = _run_powershell_json(ps, timeout_seconds=35)
        if payload is None:
            status = "COLLECTION_TIMEOUT" if "timed out" in err.lower() else "COLLECTION_FAILED"
            result.sources.append(SourceStatus(source="windows_update", status=status, detail=err, required=True))
            return None

        rows = payload if isinstance(payload, list) else [payload]
        failed_kbs: list[str] = []
        count = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            ev_id = str(row.get("Id", ""))
            msg = str(row.get("Message", "")).strip()
            kb = extract_kb_id(msg)
            if kb and kb not in failed_kbs:
                failed_kbs.append(kb)
            code = extract_first_hex_code(msg)
            result.events.append(
                IncidentEvent(
                    timestamp=str(row.get("TimeCreated", "")),
                    source="windows_update",
                    category="update_failure",
                    severity="error",
                    component=kb or "WindowsUpdateClient",
                    message=msg.splitlines()[0][:240] if msg else f"Windows Update Event {ev_id}",
                    event_id=ev_id,
                    error_code=code,
                    kb_id=kb,
                    record_id=int(row["RecordId"]) if row.get("RecordId") is not None else None,
                    raw_excerpt=msg[:400],
                )
            )
            count += 1

        result.sources.append(
            SourceStatus(
                source="windows_update",
                status="SUCCESS_WITH_EVENTS" if count > 0 else "SUCCESS_NO_EVENTS",
                record_count=count,
                detail="Microsoft-Windows-WindowsUpdateClient/Operational (failure IDs 20/25/31)",
                required=True,
            )
        )
        return failed_kbs if count > 0 else None

    def _collect_conditional_wu_and_cbs(
        self, result: CollectionResult, failed_kbs: list[str], run_dir: Path
    ) -> None:
        """Only invoked when WindowsUpdateClient logged an error: cross-reference CBS.log and Get-WindowsUpdateLog."""
        cbs_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Logs" / "CBS"
        cbs_files = [cbs_dir / "CBS.log", cbs_dir / "CBS.persist.log"]
        sliced_total = 0
        cbs_err_msg = ""

        for cbs_path in cbs_files:
            if not cbs_path.is_file():
                continue
            try:
                # Read only the tail (last ~6 MB) to keep execution fast on large CBS logs
                size = cbs_path.stat().st_size
                with cbs_path.open("rb") as f:
                    if size > 6 * 1024 * 1024:
                        f.seek(size - 6 * 1024 * 1024)
                    chunk = f.read().decode("utf-8", errors="replace")
                lines = chunk.splitlines()
                matched = slice_cbs_log_lines(lines, failed_kbs, context_lines=2, max_matches=30)
                if matched:
                    kb_tag = failed_kbs[0] if failed_kbs else ""
                    excerpt = "\n".join(matched[:20])
                    code = extract_first_hex_code(excerpt)
                    has_confirmed_cbs_err = bool(re.search(r",\s*Error\b", excerpt, re.I))
                    cbs_ts = [
                        f"{m.group(1)}T{m.group(2)}Z"
                        for m in re.finditer(r"\b(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\b", excerpt)
                    ]
                    wu_ts = sorted(e.timestamp for e in result.events if e.source == "windows_update" and e.timestamp)
                    win_start = min(cbs_ts) if cbs_ts else (wu_ts[0] if wu_ts else result.collected_at)
                    win_end = max(cbs_ts) if cbs_ts else (wu_ts[-1] if wu_ts else result.collected_at)
                    if win_end > result.collected_at:
                        win_end = result.collected_at
                    if win_start > win_end:
                        win_start = win_end
                    cbs_msg = (
                        f"CBS servicing errors matching {', '.join(failed_kbs) or 'recent update failure'} ({len(matched)} lines)"
                        if has_confirmed_cbs_err
                        else f"CBS log references collected during Windows Update investigation ({len(matched)} lines examined; servicing failure unverified)"
                    )
                    result.events.append(
                        IncidentEvent(
                            timestamp=win_end,
                            source="cbs",
                            category="cbs_servicing",
                            severity="error" if has_confirmed_cbs_err else "info",
                            component=kb_tag or "CBS",
                            message=cbs_msg,
                            error_code=code,
                            kb_id=kb_tag,
                            raw_excerpt=excerpt[:1200],
                            is_aggregated_finding=True,
                            finding_generated_at=_utc_now_iso(),
                            event_window_start=win_start,
                            event_window_end=win_end,
                        )
                    )
                    sliced_total += len(matched)
                    break
            except PermissionError:
                cbs_err_msg = f"Permission denied reading {cbs_path}"
            except OSError as exc:
                cbs_err_msg = str(exc)

        result.sources.append(
            SourceStatus(
                source="cbs_log",
                status="ACCESS_DENIED" if cbs_err_msg and not sliced_total else ("SUCCESS_WITH_EVENTS" if sliced_total else "SUCCESS_NO_EVENTS"),
                record_count=sliced_total,
                detail=cbs_err_msg or f"Conditional CBS.log cross-reference for {', '.join(failed_kbs) or 'WU errors'}",
                completeness_warning=cbs_err_msg,
                required=False,
            )
        )

        # Conditional Get-WindowsUpdateLog strictly into the run directory (never polluting Desktop)
        wu_log_out = (run_dir / "WindowsUpdate.log").resolve()
        if str(wu_log_out).startswith(str(run_dir.resolve())):
            escaped_path = str(wu_log_out).replace("'", "''")
            ps = f"Get-WindowsUpdateLog -LogPath '{escaped_path}' -ErrorAction SilentlyContinue | Out-Null; if (Test-Path '{escaped_path}') {{ 'OK' }}"
            encoded = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
            try:
                subprocess.run(
                    ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    shell=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
            if wu_log_out.is_file():
                try:
                    all_wu_lines = wu_log_out.read_text(encoding="utf-8", errors="replace").splitlines()
                    start_idx = max(0, len(all_wu_lines) - 400)
                    tail = all_wu_lines[start_idx:]
                    # Match genuinely error-bearing non-zero lines (never benign `error 0` or `Call progress`)
                    non_zero_err_re = re.compile(
                        r"(?i)(?:0x[8c][0-9a-f]{7}|\*FAILED\*|\bfailed\b(?!\s*=\s*0\b)|\berror\s+(?:0x)?[1-9a-f][0-9a-f]*\b)"
                    )
                    benign_zero_re = re.compile(
                        r"(?i)(?:\berror\s+0\b|\bhr\s*=\s*0x?0+\b|\bcall\s+progress\b|\bupdate\s+success\b|\bfailed\s*=\s*0\b)"
                    )
                    err_lines: list[str] = []
                    for offset, line in enumerate(tail):
                        stripped = line.strip()
                        if not stripped or benign_zero_re.search(stripped):
                            continue
                        if non_zero_err_re.search(stripped):
                            line_no = start_idx + offset + 1
                            err_lines.append(f"WindowsUpdate.log:L{line_no}: {stripped}")
                            if len(err_lines) >= 20:
                                break
                    if err_lines:
                        excerpt = "\n".join(err_lines)
                        wul_ts = [
                            f"{m.group(1).replace('/', '-')}T{m.group(2)}Z"
                            for m in re.finditer(r"\b(\d{4}[/-]\d{2}[/-]\d{2})\s+(\d{2}:\d{2}:\d{2})\b", excerpt)
                        ]
                        wu_ts = sorted(e.timestamp for e in result.events if e.source == "windows_update" and e.timestamp)
                        win_start = min(wul_ts) if wul_ts else (wu_ts[0] if wu_ts else result.collected_at)
                        win_end = max(wul_ts) if wul_ts else (wu_ts[-1] if wu_ts else result.collected_at)
                        if win_end > result.collected_at:
                            win_end = result.collected_at
                        if win_start > win_end:
                            win_start = win_end
                        result.events.append(
                            IncidentEvent(
                                timestamp=win_end,
                                source="windows_update_log",
                                category="update_failure",
                                severity="error",
                                component=failed_kbs[0] if failed_kbs else "WindowsUpdateLog",
                                message=f"Get-WindowsUpdateLog extracted {len(err_lines)} error-bearing lines",
                                error_code=extract_first_hex_code(excerpt),
                                kb_id=failed_kbs[0] if failed_kbs else "",
                                raw_excerpt=excerpt[:1200],
                                is_aggregated_finding=True,
                                finding_generated_at=_utc_now_iso(),
                                event_window_start=win_start,
                                event_window_end=win_end,
                            )
                        )
                except OSError:
                    pass
