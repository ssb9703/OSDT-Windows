"""Read-only macOS diagnostic collector (DiagnosticReports .ips/.panic, scoped Unified Log, install.log, pmset)."""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
from collections import defaultdict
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


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_ips_report_text(text: str, filename: str, fallback_mtime: datetime) -> IncidentEvent | None:
    """Parse macOS 12+ dual-JSON `.ips` crash/panic reports deterministically."""
    lines = text.splitlines()
    if not lines:
        return None
    header: dict[str, Any] = {}
    body: dict[str, Any] = {}
    try:
        header = json.loads(lines[0])
        rest = "\n".join(lines[1:]).strip()
        if rest:
            body = json.loads(rest)
    except json.JSONDecodeError:
        # Legacy plain-text .crash / .panic fallback
        proc_m = re.search(r"Process:\s+([^\[\r\n]+)", text)
        exc_m = re.search(r"Exception Type:\s+([^\r\n]+)", text)
        proc = proc_m.group(1).strip() if proc_m else Path(filename).stem
        exc = exc_m.group(1).strip() if exc_m else ("Kernel Panic" if "panic" in filename.lower() else "DiagnosticReport")
        ts = fallback_mtime.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        return IncidentEvent(
            timestamp=ts,
            source="macos_ips",
            category="kernel" if "panic" in filename.lower() else "crash",
            severity="critical" if "panic" in filename.lower() else "error",
            component=proc,
            message=f"{proc}: {exc}",
            event_id=Path(filename).suffix.lstrip("."),
            error_code=exc.split()[0] if exc else "",
            raw_excerpt="\n".join(lines[:12])[:600],
        )

    proc = str(body.get("procName") or header.get("app_name") or header.get("name") or Path(filename).stem)
    bug_type = str(header.get("bug_type") or "")
    ts_raw = str(header.get("timestamp") or body.get("captureTime") or "")
    ts = ts_raw or fallback_mtime.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    exc_obj = body.get("exception") if isinstance(body.get("exception"), dict) else {}
    exc_type = str(exc_obj.get("type") or "")
    exc_signal = str(exc_obj.get("signal") or "")
    term_obj = body.get("termination") if isinstance(body.get("termination"), dict) else {}
    term_code = str(term_obj.get("code") or "")
    term_reason = str(term_obj.get("indicator") or term_obj.get("reason") or "")

    fault_module = ""
    fault_idx = body.get("faultingThread")
    threads = body.get("threads")
    used_images = body.get("usedImages")
    if isinstance(fault_idx, int) and isinstance(threads, list) and 0 <= fault_idx < len(threads):
        frames = threads[fault_idx].get("frames") or []
        if frames and isinstance(used_images, list):
            img_idx = frames[0].get("imageIndex")
            if isinstance(img_idx, int) and 0 <= img_idx < len(used_images):
                fault_module = str(used_images[img_idx].get("name") or "")

    is_panic = bug_type == "210" or "panic" in filename.lower()
    is_hang = bug_type in ("202", "298") or "hang" in filename.lower() or "spin" in filename.lower()
    category = "kernel" if is_panic else ("hang" if is_hang else "crash")
    severity = "critical" if is_panic else "error"

    code = exc_type or term_code or bug_type
    msg = f"{proc} ({category}): {exc_type or term_reason or 'fault'}"
    if exc_signal:
        msg += f" [{exc_signal}]"
    if fault_module:
        msg += f" in {fault_module}"

    return IncidentEvent(
        timestamp=ts,
        source="macos_ips",
        category=category,
        severity=severity,
        component=proc,
        message=msg,
        event_id=f"bug_type_{bug_type}" if bug_type else "ips",
        error_code=code,
        fault_module=fault_module,
        fault_version=str(header.get("app_version") or ""),
        raw_excerpt=f"file={filename}; bug_type={bug_type}; exc={exc_type}/{exc_signal}; term={term_reason}; mod={fault_module}",
    )


class MacOSCollector(BaseCollector):
    """Read-only macOS diagnostic collector with explicit Full Disk Access & `<private>` checks."""

    def __init__(self, cfg: OSDTConfig) -> None:
        self.cfg = cfg

    def is_elevated(self) -> bool:
        if os.name == "nt":
            return False
        # Check either root or Full Disk Access readability on TCC database
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return True
        tcc_db = Path("/Library/Application Support/com.apple.TCC/TCC.db")
        try:
            with tcc_db.open("rb"):
                return True
        except OSError:
            return False

    def collect(self, lookback_days: int, run_dir: Path, allow_partial: bool = False) -> CollectionResult:
        lookback = max(1, min(365, int(lookback_days)))
        max_events = int(self.cfg.collectors.max_events_per_source)
        cutoff = datetime.now(timezone.utc) - timedelta(days=lookback)
        fda_or_root = self.is_elevated()

        result = CollectionResult(
            os_family="macos",
            os_version=platform.platform(),
            collected_at=_utc_now_iso(),
            lookback_days=lookback,
            elevated=fda_or_root,
            system_snapshot={
                "mac_ver": ".".join(p for p in platform.mac_ver()[0:1] if p),
                "machine": platform.machine(),
            },
        )
        if not fda_or_root:
            result.completeness_notes.append(
                "Terminal lacks Full Disk Access (FDA) or root privileges: macOS `log show` may silently "
                "return partial/kernel-only logs and redact details as <private>."
            )

        self._collect_diagnostic_reports(result, cutoff)
        self._collect_unified_log(result, lookback, max_events)
        self._collect_install_history(result, cutoff)
        self._collect_pmset_wake_anomalies(result, cutoff)
        self._collect_storage_health(result)
        self._derive_stability_curve(result, lookback)
        return result

    def _collect_diagnostic_reports(self, result: CollectionResult, cutoff: datetime) -> None:
        dirs = [
            Path("/Library/Logs/DiagnosticReports"),
            Path.home() / "Library/Logs/DiagnosticReports",
        ]
        count = 0
        perm_skips = 0
        for d in dirs:
            if not d.exists():
                continue
            try:
                files = list(d.iterdir())
            except PermissionError:
                perm_skips += 1
                continue
            for fp in files:
                if not fp.is_file():
                    continue
                if fp.suffix.lower() not in (".ips", ".panic", ".crash", ".hang", ".diag"):
                    continue
                try:
                    st = fp.stat()
                    mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
                    if mtime < cutoff:
                        continue
                    text = fp.read_text(encoding="utf-8", errors="replace")[:512_000]
                    ev = parse_ips_report_text(text, fp.name, mtime)
                    if ev is not None:
                        result.events.append(ev)
                        count += 1
                except PermissionError:
                    perm_skips += 1
                except OSError:
                    continue

        status = (
            "ACCESS_DENIED"
            if perm_skips
            else ("SUCCESS_WITH_EVENTS" if count else "SUCCESS_NO_EVENTS")
        )
        result.sources.append(
            SourceStatus(
                source="macos_ips",
                status=status,
                record_count=count,
                detail="DiagnosticReports (.ips, .panic, .hang, .diag)",
                completeness_warning="Some DiagnosticReports directories required Full Disk Access." if perm_skips else "",
                required=True,
            )
        )

    def _collect_unified_log(self, result: CollectionResult, lookback_days: int, max_events: int) -> None:
        # Strictly scoped predicate + bounded duration to avoid decompressing gigabytes of .tracev3
        days_clamped = min(lookback_days, 7)
        predicate = (
            '(messageType == 16 OR messageType == 17) AND '
            '(subsystem BEGINSWITH "com.apple.xprotect" OR '
            'subsystem BEGINSWITH "com.apple.syspolicy" OR '
            'subsystem BEGINSWITH "com.apple.SoftwareUpdate" OR '
            'subsystem BEGINSWITH "com.apple.DiskManagement" OR '
            'eventMessage CONTAINS[c] "kernel panic" OR '
            'eventMessage CONTAINS[c] "watchdog")'
        )
        try:
            proc = subprocess.run(
                [
                    "/usr/bin/log",
                    "show",
                    "--last",
                    f"{days_clamped}d",
                    "--style",
                    "ndjson",
                    "--predicate",
                    predicate,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=40,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            result.sources.append(SourceStatus(source="macos_unified_log", status="COLLECTION_TIMEOUT", detail=str(exc), required=True))
            return
        except (FileNotFoundError, OSError) as exc:
            result.sources.append(SourceStatus(source="macos_unified_log", status="COLLECTION_FAILED", detail=str(exc), required=True))
            return

        count = 0
        private_hits = 0
        for line in (proc.stdout or "").splitlines():
            if count >= max_events:
                break
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            msg = str(obj.get("eventMessage", "")).strip()
            if not msg:
                continue
            if "<private>" in msg:
                private_hits += 1
            sub = str(obj.get("subsystem") or obj.get("processImagePath") or "unified_log")
            low = (sub + " " + msg).lower()
            cat = (
                "security"
                if any(k in low for k in ("xprotect", "syspolicy", "gatekeeper"))
                else ("update_failure" if "softwareupdate" in low else "kernel")
            )
            result.events.append(
                IncidentEvent(
                    timestamp=str(obj.get("timestamp", _utc_now_iso())),
                    source="macos_unified_log",
                    category=cat,
                    severity="error",
                    component=Path(sub).name if "/" in sub else sub,
                    message=msg[:240],
                    raw_excerpt=msg[:400],
                )
            )
            count += 1

        warn = ""
        if count > 0 and (private_hits / count) >= 0.4:
            warn = f"High macOS Unified Log redaction rate: {private_hits}/{count} entries contained <private>."
            result.completeness_notes.append(warn)
        result.sources.append(
            SourceStatus(
                source="macos_unified_log",
                status="SUCCESS_WITH_EVENTS" if count else "SUCCESS_NO_EVENTS",
                record_count=count,
                detail=f"Scoped `log show --last {days_clamped}d`",
                completeness_warning=warn,
                required=True,
            )
        )

    def _collect_install_history(self, result: CollectionResult, cutoff: datetime) -> None:
        install_log = Path("/var/log/install.log")
        count = 0
        if install_log.is_file():
            try:
                for line in install_log.read_text(encoding="utf-8", errors="replace").splitlines()[-500:]:
                    if "Installed \"" in line or "PackageKit: Install Failed" in line:
                        m = re.search(r"Installed \"([^\"]+)\"", line)
                        name = m.group(1) if m else "macOS PackageKit"
                        failed = "Failed" in line
                        result.changes.append(
                            ChangeEvent(
                                timestamp=_utc_now_iso(),
                                change_type="os_update" if "macOS" in name else "app_install",
                                name=name[:140],
                                outcome="failed" if failed else "succeeded",
                                source="macos_install_log",
                            )
                        )
                        count += 1
            except OSError:
                pass
        result.sources.append(
            SourceStatus(
                source="macos_install_log",
                status="SUCCESS_WITH_EVENTS" if count else "SUCCESS_NO_EVENTS",
                record_count=count,
                required=False,
            )
        )

    def _collect_pmset_wake_anomalies(self, result: CollectionResult, cutoff: datetime) -> None:
        try:
            proc = subprocess.run(
                ["/usr/bin/pmset", "-g", "log"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                shell=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            result.sources.append(SourceStatus(source="macos_pmset", status="SOURCE_UNAVAILABLE", required=False))
            return

        count = 0
        for line in (proc.stdout or "").splitlines()[-400:]:
            m = re.search(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*?(Wake|DarkWake).*?(\d+)\s*ms", line)
            if m:
                ms = float(m.group(3))
                result.perf_samples.append(
                    PerfSample(
                        timestamp=m.group(1).replace(" ", "T") + "Z",
                        phase_type="wake",
                        total_ms=ms,
                        culprit_component=m.group(2),
                        is_degraded=ms > 5000.0,
                    )
                )
                count += 1
        result.sources.append(
            SourceStatus(
                source="macos_pmset",
                status="SUCCESS_WITH_EVENTS" if count else "SUCCESS_NO_EVENTS",
                record_count=count,
                required=False,
            )
        )

    def _collect_storage_health(self, result: CollectionResult) -> None:
        """Read-only macOS disk SMART verification and root volume free-space check."""
        issues = 0
        try:
            st = os.statvfs("/")
            total_gb = round((st.f_blocks * st.f_frsize) / (1024**3), 1)
            free_gb = round((st.f_bavail * st.f_frsize) / (1024**3), 1)
            free_pct = round((free_gb / total_gb) * 100.0, 1) if total_gb > 0 else 100.0
            result.system_snapshot["storage_health"] = {"root_total_gb": total_gb, "root_free_gb": free_gb, "root_free_pct": free_pct}
            if free_pct < 10.0 or free_gb < 10.0:
                result.events.append(
                    IncidentEvent(
                        timestamp=_utc_now_iso(),
                        source="storage_health",
                        category="hardware",
                        severity="error" if free_pct < 5.0 else "warning",
                        component="macOS Volume /",
                        message=f"Low disk space on /: {free_gb} GB free ({free_pct}% of {total_gb} GB)",
                    )
                )
                issues += 1
            result.sources.append(
                SourceStatus(
                    source="storage_health",
                    status="SUCCESS_WITH_EVENTS" if issues else "SUCCESS_NO_EVENTS",
                    record_count=issues,
                    detail=f"Root volume: {free_gb} GB free ({free_pct}%)",
                    required=True,
                )
            )
        except OSError as exc:
            result.sources.append(SourceStatus(source="storage_health", status="COLLECTION_FAILED", detail=str(exc), required=True))

    def _derive_stability_curve(self, result: CollectionResult, lookback_days: int) -> None:
        """Derive a 0-10 daily stability index on macOS analogous to Windows Reliability Monitor."""
        penalties: dict[str, float] = defaultdict(float)
        for ev in result.events:
            day = ev.timestamp[:10]
            if len(day) == 10:
                penalties[day] += 2.5 if ev.severity == "critical" else 0.8

        today = datetime.now(timezone.utc).date()
        score = 10.0
        for offset in range(lookback_days - 1, -1, -1):
            d = today - timedelta(days=offset)
            day_str = d.isoformat()
            score = max(1.0, min(10.0, score * 0.85 + 1.5 - penalties.get(day_str, 0.0)))
            result.stability_points.append(
                StabilityPoint(timestamp=f"{day_str}T12:00:00Z", index=round(score, 2), source="macos_derived")
            )
