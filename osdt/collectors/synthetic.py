"""Synthetic realistic cross-platform diagnostic fixtures for `osdt demo` and automated tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from osdt.models import (
    ChangeEvent,
    CollectionResult,
    IncidentEvent,
    PerfSample,
    SourceStatus,
    StabilityPoint,
)


def build_synthetic_collection(os_family: str = "windows", scenario: str = "incident") -> CollectionResult:
    """Build deterministic Windows or macOS synthetic telemetry (healthy or multi-fault incident)."""
    now = datetime(2026, 12, 28, 15, 0, 0, tzinfo=timezone.utc)

    def ts(days_ago: float = 0.0, mins_ago: float = 0.0) -> str:
        dt = now - timedelta(days=days_ago, minutes=mins_ago)
        return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    if os_family == "macos":
        return _build_macos_synthetic(ts, scenario)
    return _build_windows_synthetic(ts, scenario)


def _build_windows_synthetic(ts, scenario: str) -> CollectionResult:
    # 14 days of baseline boots (~20s)
    perf_samples = [
        PerfSample(
            timestamp=ts(days_ago=d),
            phase_type="boot",
            total_ms=19800.0 + (d % 3) * 450.0,
            main_path_ms=11200.0,
            post_boot_ms=8600.0,
            event_id="100",
        )
        for d in range(13, 1, -1)
    ]
    stability = [
        StabilityPoint(timestamp=ts(days_ago=d), index=9.4 - (0.1 if d % 4 == 0 else 0.0))
        for d in range(13, 1, -1)
    ]

    if scenario == "healthy":
        stability.extend([StabilityPoint(timestamp=ts(days_ago=1), index=9.5), StabilityPoint(timestamp=ts(days_ago=0), index=9.6)])
        perf_samples.append(PerfSample(timestamp=ts(days_ago=0), phase_type="boot", total_ms=20100.0, main_path_ms=11400.0, post_boot_ms=8700.0, event_id="100"))
        return CollectionResult(
            os_family="windows",
            os_version="Windows-11-10.0.26100-SP0 (Synthetic Healthy)",
            collected_at=ts(0),
            lookback_days=14,
            elevated=True,
            sources=[
                SourceStatus("wer", "SUCCESS_NO_EVENTS", 0, "WER ReportArchive + ReportQueue"),
                SourceStatus("diagnostics_performance", "SUCCESS_WITH_EVENTS", len(perf_samples), "Diagnostics-Performance/Operational", required=False),
                SourceStatus("reliability_monitor", "SUCCESS_WITH_EVENTS", len(stability), "Reliability Monitor WMI"),
                SourceStatus("defender", "SUCCESS_NO_EVENTS", 0, "Defender/Operational"),
                SourceStatus("defender_status", "SUCCESS_NO_EVENTS", 0, "Live Get-MpComputerStatus"),
                SourceStatus("storage_health", "SUCCESS_NO_EVENTS", 0, "PhysicalDisk & Volume health"),
                SourceStatus("windows_update", "SUCCESS_NO_EVENTS", 0, "WindowsUpdateClient/Operational"),
                SourceStatus("system_critical", "SUCCESS_NO_EVENTS", 0, "System critical events"),
            ],
            perf_samples=perf_samples,
            stability_points=stability,
        )

    # Multi-fault realistic Windows incident scenario:
    # 1. GPU driver update -> boot regression + 4 LiveKernelEvent 141 timeouts in nvlddmkm.sys
    # 2. KB5046633 download succeeded but failed install (0x800f0922) + CBS.log cross-reference
    # 3. Defender definition update hiccup (2001) + PII embedded in WER path to test redaction
    perf_samples.extend(
        [
            PerfSample(
                timestamp=ts(days_ago=1, mins_ago=12),
                phase_type="boot",
                total_ms=36400.0,
                main_path_ms=23900.0,
                post_boot_ms=12500.0,
                culprit_component="nvlddmkm.sys",
                culprit_delta_ms=11800.0,
                event_id="102",
                is_degraded=True,
            ),
            PerfSample(
                timestamp=ts(days_ago=0, mins_ago=40),
                phase_type="boot",
                total_ms=39100.0,
                main_path_ms=25600.0,
                post_boot_ms=13500.0,
                culprit_component="nvlddmkm.sys",
                culprit_delta_ms=13400.0,
                event_id="102",
                is_degraded=True,
            ),
        ]
    )
    stability.extend(
        [
            StabilityPoint(timestamp=ts(days_ago=1), index=7.4),
            StabilityPoint(timestamp=ts(days_ago=0), index=6.2),
        ]
    )

    events = [
        IncidentEvent(
            timestamp=ts(days_ago=1, mins_ago=9),
            source="wer_archive",
            category="kernel",
            severity="error",
            component="nvlddmkm.sys",
            message="LiveKernelEvent: GPU TDR recovery in nvlddmkm.sys (code 141) PID 4812",
            event_id="LiveKernelEvent",
            error_code="141",
            fault_module="nvlddmkm.sys",
            fault_version="32.0.15.6603",
            raw_excerpt=r"EventType=LiveKernelEvent; AppPath=C:\Users\alice\AppData\Local\Game\app.exe; Code=141; Host=WORKSTATION-01; SID=S-1-5-21-111-222-333-1001",
        ),
        IncidentEvent(
            timestamp=ts(days_ago=1, mins_ago=4),
            source="wer_archive",
            category="kernel",
            severity="error",
            component="nvlddmkm.sys",
            message="LiveKernelEvent: GPU TDR recovery in nvlddmkm.sys (code 141) PID 5920",
            event_id="LiveKernelEvent",
            error_code="141",
            fault_module="nvlddmkm.sys",
            fault_version="32.0.15.6603",
            raw_excerpt=r"EventType=LiveKernelEvent; AppPath=C:\Users\alice\AppData\Local\Game\app.exe; Code=141",
        ),
        IncidentEvent(
            timestamp=ts(days_ago=0, mins_ago=37),
            source="wer_archive",
            category="kernel",
            severity="error",
            component="nvlddmkm.sys",
            message="LiveKernelEvent: GPU TDR recovery in nvlddmkm.sys (code 141) PID 6104",
            event_id="LiveKernelEvent",
            error_code="141",
            fault_module="nvlddmkm.sys",
            fault_version="32.0.15.6603",
            raw_excerpt="EventType=LiveKernelEvent; FaultModule=nvlddmkm.sys; Code=141",
        ),
        IncidentEvent(
            timestamp=ts(days_ago=0, mins_ago=35),
            source="wer_queue",
            category="kernel",
            severity="error",
            component="nvlddmkm.sys",
            message="LiveKernelEvent: GPU TDR recovery in nvlddmkm.sys (code 141) PID 7221",
            event_id="LiveKernelEvent",
            error_code="141",
            fault_module="nvlddmkm.sys",
            fault_version="32.0.15.6603",
            raw_excerpt="EventType=LiveKernelEvent; FaultModule=nvlddmkm.sys; Code=141",
        ),
        IncidentEvent(
            timestamp=ts(days_ago=0, mins_ago=22),
            source="windows_update",
            category="update_failure",
            severity="error",
            component="KB5046633",
            message="Installation Failure: Windows failed to install update KB5046633 with error 0x800f0922",
            event_id="20",
            error_code="0x800f0922",
            kb_id="KB5046633",
            raw_excerpt="Installation Failure: KB5046633 error 0x800f0922 on host 192.168.1.44",
        ),
        IncidentEvent(
            timestamp=ts(days_ago=0, mins_ago=21),
            source="cbs",
            category="update_failure",
            severity="error",
            component="KB5046633",
            message="CBS servicing error for KB5046633: Failed to execute installer [HRESULT = 0x800f0922]",
            error_code="0x800f0922",
            kb_id="KB5046633",
            raw_excerpt="2026-12-28 14:39:01, Error CBS Failed to process single phase execution for KB5046633 [HRESULT = 0x800f0922 - CBS_E_INSTALLERS_FAILED]",
        ),
        IncidentEvent(
            timestamp=ts(days_ago=0, mins_ago=18),
            source="defender",
            category="security",
            severity="warning",
            component="Microsoft Defender",
            message="Microsoft Defender Antivirus encountered an error trying to update security intelligence (0x800705b4)",
            event_id="2001",
            error_code="0x800705b4",
            raw_excerpt="Event 2001: Error code 0x800705b4 contact admin@example.com",
        ),
    ]

    changes = [
        ChangeEvent(
            timestamp=ts(days_ago=1, mins_ago=30),
            change_type="driver_install",
            name="NVIDIA Display Driver 32.0.15.6603 (nvlddmkm.sys)",
            version="32.0.15.6603",
            outcome="succeeded",
            source="reliability_monitor",
        ),
        ChangeEvent(
            timestamp=ts(days_ago=0, mins_ago=22),
            change_type="os_update",
            name="2026-12 Cumulative Update for Windows 11 (KB5046633)",
            kb_id="KB5046633",
            outcome="failed",
            source="reliability_monitor",
        ),
    ]

    return CollectionResult(
        os_family="windows",
        os_version="Windows-11-10.0.26100-SP0 (Synthetic Incident)",
        collected_at=ts(0),
        lookback_days=14,
        elevated=True,
        sources=[
            SourceStatus("wer", "SUCCESS_WITH_EVENTS", 4, "WER ReportArchive + ReportQueue"),
            SourceStatus("diagnostics_performance", "SUCCESS_WITH_EVENTS", len(perf_samples), "Diagnostics-Performance/Operational", required=False),
            SourceStatus("reliability_monitor", "SUCCESS_WITH_EVENTS", len(stability) + len(changes), "Reliability Monitor WMI"),
            SourceStatus("defender", "SUCCESS_WITH_EVENTS", 1, "Defender/Operational"),
            SourceStatus("defender_status", "SUCCESS_NO_EVENTS", 0, "Live Get-MpComputerStatus"),
            SourceStatus("storage_health", "SUCCESS_NO_EVENTS", 0, "PhysicalDisk & Volume health"),
            SourceStatus("windows_update", "SUCCESS_WITH_EVENTS", 1, "WindowsUpdateClient/Operational"),
            SourceStatus("cbs_log", "SUCCESS_WITH_EVENTS", 1, "Conditional CBS.log slice for KB5046633", required=False),
        ],
        events=events,
        perf_samples=perf_samples,
        stability_points=stability,
        changes=changes,
    )


def _build_macos_synthetic(ts, scenario: str) -> CollectionResult:
    perf = [
        PerfSample(timestamp=ts(days_ago=d), phase_type="wake", total_ms=1100.0 + (d % 3) * 120.0, culprit_component="Wake")
        for d in range(10, 1, -1)
    ]
    stability = [StabilityPoint(timestamp=ts(days_ago=d), index=9.6, source="macos_derived") for d in range(10, 1, -1)]
    if scenario == "healthy":
        return CollectionResult(
            os_family="macos",
            os_version="macOS-15.2-arm64 (Synthetic Healthy)",
            collected_at=ts(0),
            lookback_days=14,
            elevated=True,
            sources=[
                SourceStatus("macos_ips", "SUCCESS_NO_EVENTS", 0),
                SourceStatus("macos_unified_log", "SUCCESS_NO_EVENTS", 0),
                SourceStatus("storage_health", "SUCCESS_NO_EVENTS", 0),
                SourceStatus("macos_pmset", "SUCCESS_WITH_EVENTS", len(perf), required=False),
            ],
            perf_samples=perf,
            stability_points=stability,
        )

    perf.append(
        PerfSample(
            timestamp=ts(days_ago=0, mins_ago=25),
            phase_type="wake",
            total_ms=8900.0,
            culprit_component="DarkWake",
            culprit_delta_ms=7600.0,
            is_degraded=True,
        )
    )
    stability.extend(
        [
            StabilityPoint(timestamp=ts(days_ago=1), index=7.8, source="macos_derived"),
            StabilityPoint(timestamp=ts(days_ago=0), index=6.5, source="macos_derived"),
        ]
    )
    events = [
        IncidentEvent(
            timestamp=ts(days_ago=0, mins_ago=24),
            source="macos_ips",
            category="crash",
            severity="error",
            component="WindowServer",
            message="WindowServer (crash): EXC_CRASH [SIGABRT] watchdog timeout 0x8badf00d",
            event_id="bug_type_309",
            error_code="0x8badf00d",
            fault_module="SkyLight",
            raw_excerpt="file=WindowServer-2026-12-28.ips; path=/Users/bob/Library/Logs/DiagnosticReports/WindowServer.ips",
        ),
        IncidentEvent(
            timestamp=ts(days_ago=0, mins_ago=20),
            source="macos_ips",
            category="crash",
            severity="error",
            component="WindowServer",
            message="WindowServer (crash): EXC_CRASH [SIGABRT] watchdog timeout 0x8badf00d",
            event_id="bug_type_309",
            error_code="0x8badf00d",
            fault_module="SkyLight",
            raw_excerpt="file=WindowServer-2026-12-28-2.ips; exc=EXC_CRASH/SIGABRT",
        ),
    ]
    return CollectionResult(
        os_family="macos",
        os_version="macOS-15.2-arm64 (Synthetic Incident)",
        collected_at=ts(0),
        lookback_days=14,
        elevated=True,
        sources=[
            SourceStatus("macos_ips", "SUCCESS_WITH_EVENTS", 2, "DiagnosticReports (.ips)"),
            SourceStatus("macos_unified_log", "SUCCESS_NO_EVENTS", 0, "Scoped Unified Log"),
            SourceStatus("storage_health", "SUCCESS_NO_EVENTS", 0, "Root volume health"),
            SourceStatus("macos_pmset", "SUCCESS_WITH_EVENTS", len(perf), "pmset -g log", required=False),
        ],
        events=events,
        perf_samples=perf,
        stability_points=stability,
        changes=[
            ChangeEvent(
                timestamp=ts(days_ago=1),
                change_type="os_update",
                name="macOS Sequoia 15.2",
                outcome="succeeded",
                source="macos_install_log",
            )
        ],
    )
