"""Unified cross-platform diagnostic data models for OSDT."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class SourceStatus:
    """Explicit collection completeness & permission status for a single OS source.

    Standard states:
      SUCCESS_WITH_EVENTS | SUCCESS_NO_EVENTS | SOURCE_UNAVAILABLE |
      ACCESS_DENIED | COLLECTION_FAILED | COLLECTION_TIMEOUT | UNSUPPORTED
    """

    source: str
    status: str
    record_count: int = 0
    detail: str = ""
    completeness_warning: str = ""
    required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentEvent:
    """Normalized fault, crash, security, or update failure event across Windows and macOS."""

    timestamp: str  # ISO-8601 UTC string
    source: str  # e.g., "wer", "windows_update", "cbs", "defender", "system", "macos_ips", "macos_log"
    category: str  # "crash" | "update_failure" | "security" | "kernel" | "hang" | "service" | "other"
    severity: str  # "critical" | "error" | "warning" | "info"
    component: str  # App, driver (.sys/.kext), subsystem, or KB identifier
    message: str
    event_id: str = ""
    error_code: str = ""  # Hex HRESULT, NTSTATUS, BugCheck, Mach/BSD errno
    error_code_type: str = ""  # "hresult" | "ntstatus" | "live_kernel_code" | "bugcheck" | "macos_exception" | "macos_term_code" | "app_specific" | ""
    error_meaning: str = ""  # Deterministic lookup meaning
    kb_id: str = ""
    fault_module: str = ""
    fault_version: str = ""
    bucket_id: str = ""
    record_id: int | None = None
    raw_excerpt: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    # Stable canonical occurrence identity & provenance
    evidence_id: str = ""
    is_aggregated_finding: bool = False
    first_observed_at: str = ""
    finding_generated_at: str = ""
    event_window_start: str = ""
    event_window_end: str = ""
    raw_snapshot: dict[str, Any] = field(default_factory=dict)
    transformations: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PerfSample:
    """Normalized boot, shutdown, or sleep/resume performance measurement."""

    timestamp: str
    phase_type: str  # "boot" | "shutdown" | "standby" | "resume" | "wake"
    total_ms: float
    main_path_ms: float = 0.0
    post_boot_ms: float = 0.0
    culprit_component: str = ""
    culprit_delta_ms: float = 0.0
    event_id: str = ""
    is_degraded: bool = False
    is_outlier: bool = False
    outlier_method: str = ""
    record_id: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class StabilityPoint:
    """Daily or timestamped system stability metric (Reliability Monitor on Windows, derived on macOS)."""

    timestamp: str
    index: float  # 0.0 - 10.0 scale
    source: str = "reliability_monitor"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ChangeEvent:
    """System change context (OS update, KB install, driver/app install or uninstall)."""

    timestamp: str
    change_type: str  # "os_update" | "driver_install" | "app_install" | "app_uninstall" | "config_change"
    name: str
    version: str = ""
    kb_id: str = ""
    outcome: str = "succeeded"  # "succeeded" | "failed" | "unknown"
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CollectionResult:
    """Raw normalized output of an OS collector before deterministic reduction."""

    os_family: str  # "windows" | "macos" | "synthetic"
    os_version: str
    collected_at: str
    lookback_days: int
    elevated: bool
    completeness_notes: list[str] = field(default_factory=list)
    sources: list[SourceStatus] = field(default_factory=list)
    events: list[IncidentEvent] = field(default_factory=list)
    perf_samples: list[PerfSample] = field(default_factory=list)
    stability_points: list[StabilityPoint] = field(default_factory=list)
    changes: list[ChangeEvent] = field(default_factory=list)
    system_snapshot: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "os_family": self.os_family,
            "os_version": self.os_version,
            "collected_at": self.collected_at,
            "lookback_days": self.lookback_days,
            "elevated": self.elevated,
            "completeness_notes": list(self.completeness_notes),
            "sources": [s.to_dict() for s in self.sources],
            "events": [e.to_dict() for e in self.events],
            "perf_samples": [p.to_dict() for p in self.perf_samples],
            "stability_points": [s.to_dict() for s in self.stability_points],
            "changes": [c.to_dict() for c in self.changes],
            "system_snapshot": dict(self.system_snapshot),
        }


@dataclass
class DeduplicatedSignature:
    """Collapsed recurring fault signature with verified deterministic counts."""

    signature_id: str
    category: str
    severity: str
    component: str
    fault_module: str
    error_code: str
    error_meaning: str
    kb_id: str
    template: str
    count: int
    first_seen: str
    last_seen: str
    sources: list[str] = field(default_factory=list)
    slot_stats: dict[str, Any] = field(default_factory=dict)
    exemplar_excerpt: str = ""
    is_new_since_last_run: bool = True
    plain_english: str = ""
    doc_url: str = ""
    error_code_type: str = ""
    # Longitudinal early-warning tracking across scans (4 distinct timestamps)
    lifecycle: str = "NEW"  # "NEW" | "HISTORICAL_DISCOVERY" | "WORSENING" | "PERSISTENT" | "RECURRING" | "RECOVERING"
    previous_count: int = 0
    delta_count: int = 0
    delta_pct: float | None = None
    runs_unresolved: int = 1
    first_observed_at: str = ""
    last_observed_at: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    is_aggregated_finding: bool = False
    signature_algo_version: str = "2.0.0"
    canonical_anchor_key: str = ""
    legacy_signature_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ChangeSummary:
    """Deduplicated package/driver change summary tracking full 5-state lifecycle."""

    name: str
    change_type: str
    kb_id: str
    total_events: int
    failed_count: int
    succeeded_count: int
    final_outcome: str  # "ACTIVE_FAILURE" | "RECOVERED" | "UNRESOLVED" | "STALE" | "SUCCEEDED" | "UNKNOWN"
    first_seen: str
    last_seen: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AssociationRule:
    """Temporal co-occurrence rule discovered deterministically (built-in or via MCP)."""

    antecedent: list[str]
    consequent: str
    support_count: int
    support: float
    confidence: float
    interest: float
    engine: str = "builtin"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentBundle:
    """Correlated cross-source incident ready for compact LLM reasoning."""

    bundle_id: str
    title: str
    severity_score: float
    severity_label: str  # "critical" | "high" | "medium" | "low"
    window_start: str
    window_end: str
    shared_keys: list[str]
    signatures: list[DeduplicatedSignature] = field(default_factory=list)
    related_perf_anomalies: list[PerfSample] = field(default_factory=list)
    related_changes: list[ChangeEvent] = field(default_factory=list)
    change_summaries: list[ChangeSummary] = field(default_factory=list)
    evidence_excerpts: list[str] = field(default_factory=list)
    plain_english_summary: str = ""
    unconfirmed_interpretations: list[str] = field(default_factory=list)
    recommended_checks: list[str] = field(default_factory=list)
    recommended_check_details: list[dict[str, str]] = field(default_factory=list)
    urgency: str = "monitor"  # "ignore_normal" | "monitor" | "check_soon" | "fix_now"
    source_level: str = "info"  # Original source-reported level: "critical" | "error" | "warning" | "info"
    activity_classification: str = "FAULT_OBSERVATION"  # "FAULT_OBSERVATION" | "ROUTINE_MAINTENANCE" | "CONFIG_CHANGE" | "UNVERIFIED_REFERENCE"
    verification_status: str = "verified"  # "verified" | "unverified"
    verification_note: str = ""
    # Single-source-of-truth canonical diagnostic fields (prevents cross-section contradictions)
    incident_id: str = ""  # Durable cross-scan incident ID (stable regardless of rank order)
    evidence_strength: str = "Moderate"  # "Strong" | "Moderate" | "Weak"
    root_cause_status: str = "Possible"  # "Confirmed" | "Probable" | "Possible" | "Unknown"
    lifecycle: str = "NEW"  # "NEW" | "HISTORICAL_DISCOVERY" | "WORSENING" | "PERSISTENT" | "RECURRING" | "RECOVERING"
    first_observed_at: str = ""
    last_observed_at: str = ""
    finding_generated_at: str = ""
    event_count: int = 0
    aggregated_log_finding_count: int = 0
    evidence_ids: list[str] = field(default_factory=list)
    limiting_observations: list[str] = field(default_factory=list)
    limiting_observation_details: list[dict[str, Any]] = field(default_factory=list)
    open_questions: list[str] = field(default_factory=list)
    user_feedback: dict[str, Any] = field(default_factory=dict)
    canonical_facts: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "incident_id": self.incident_id,
            "title": self.title,
            "severity_score": round(self.severity_score, 2),
            "severity_label": self.severity_label,
            "source_level": self.source_level,
            "activity_classification": self.activity_classification,
            "urgency": self.urgency,
            "incident_priority": self.urgency,
            "lifecycle": self.lifecycle,
            "evidence_strength": self.evidence_strength,
            "root_cause_status": self.root_cause_status,
            "verification_status": self.verification_status,
            "finding_verification": self.verification_status,
            "verification_note": self.verification_note,
            "event_count": self.event_count,
            "aggregated_log_finding_count": self.aggregated_log_finding_count,
            "evidence_ids": list(self.evidence_ids),
            "limiting_observations": list(self.limiting_observations),
            "limiting_observation_details": list(self.limiting_observation_details),
            "open_questions": list(self.open_questions),
            "user_feedback": dict(self.user_feedback),
            "canonical_facts": dict(self.canonical_facts),
            "window_start": self.window_start,
            "window_end": self.window_end,
            "first_observed_at": self.first_observed_at,
            "last_observed_at": self.last_observed_at,
            "finding_generated_at": self.finding_generated_at,
            "shared_keys": list(self.shared_keys),
            "plain_english_summary": self.plain_english_summary,
            "unconfirmed_interpretations": list(self.unconfirmed_interpretations),
            "recommended_checks": list(self.recommended_checks),
            "recommended_check_details": list(self.recommended_check_details),
            "signatures": [s.to_dict() for s in self.signatures],
            "related_perf_anomalies": [p.to_dict() for p in self.related_perf_anomalies],
            "change_summaries": [c.to_dict() for c in self.change_summaries],
            "related_changes": [c.to_dict() for c in self.related_changes],
            "evidence_excerpts": list(self.evidence_excerpts),
        }


@dataclass
class GatekeeperDecision:
    """Zero-token gatekeeper verdict deciding whether to wake the local LLM."""

    should_invoke_llm: bool
    overall_status: str  # legacy machine code: "healthy" | "watch" | "action_required" | "incomplete"
    reasons: list[str] = field(default_factory=list)
    display_status: str = ""  # "IMMEDIATE_ACTION_REQUIRED" | "INVESTIGATION_RECOMMENDED" | "MONITORING_RECOMMENDED" | "INCOMPLETE_COVERAGE" | "NO_SIGNIFICANT_FINDINGS"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiagnosticBrief:
    """Compact deterministic Evidence Dossier sent to the edge LLM (and rendered to HTML)."""

    run_id: str
    os_family: str
    os_version: str
    collected_at: str
    lookback_days: int
    elevated: bool
    redacted: bool
    verified_stats: dict[str, Any]
    completeness_notes: list[str]
    sources: list[SourceStatus]
    gatekeeper: GatekeeperDecision
    bundles: list[IncidentBundle]
    top_signatures: list[DeduplicatedSignature]
    perf_summary: dict[str, Any]
    stability_summary: dict[str, Any]
    association_rules: list[AssociationRule]
    mcp_enrichments: list[dict[str, Any]] = field(default_factory=list)
    recent_changes: list[ChangeEvent] = field(default_factory=list)
    change_summaries: list[ChangeSummary] = field(default_factory=list)
    diagnostic_confidence: dict[str, Any] = field(default_factory=dict)
    early_warning: dict[str, Any] = field(default_factory=dict)
    collection_quality: dict[str, Any] = field(default_factory=dict)
    system_snapshot: dict[str, Any] = field(default_factory=dict)
    redaction_audit: dict[str, Any] = field(default_factory=dict)
    canonical_events: list[IncidentEvent] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "os_family": self.os_family,
            "os_version": self.os_version,
            "collected_at": self.collected_at,
            "lookback_days": self.lookback_days,
            "elevated": self.elevated,
            "redacted": self.redacted,
            "verified_stats": dict(self.verified_stats),
            "completeness_notes": list(self.completeness_notes),
            "diagnostic_confidence": dict(self.diagnostic_confidence),
            "collection_quality": dict(self.collection_quality),
            "early_warning": dict(self.early_warning),
            "redaction_audit": dict(self.redaction_audit),
            "system_snapshot": dict(self.system_snapshot),
            "sources": [s.to_dict() for s in self.sources],
            "gatekeeper": self.gatekeeper.to_dict(),
            "bundles": [b.to_dict() for b in self.bundles],
            "top_signatures": [s.to_dict() for s in self.top_signatures],
            "perf_summary": dict(self.perf_summary),
            "stability_summary": dict(self.stability_summary),
            "association_rules": [r.to_dict() for r in self.association_rules],
            "mcp_enrichments": list(self.mcp_enrichments),
            "change_summaries": [c.to_dict() for c in self.change_summaries],
            "recent_changes": [c.to_dict() for c in self.recent_changes],
        }

    def to_compact_llm_payload(self, max_bundles: int = 6) -> dict[str, Any]:
        """Minimal token-efficient representation for a compact edge LLM (e.g. Gemma 4 E4B)."""
        actionable = [b for b in self.bundles if b.urgency != "ignore_normal"]
        ignored_summary = [
            {"bundle_id": b.bundle_id, "title": b.title, "urgency": b.urgency}
            for b in self.bundles
            if b.urgency == "ignore_normal"
        ]
        compact_bundles = []
        for b in actionable[:max_bundles]:
            compact_bundles.append(
                {
                    "bundle_id": b.bundle_id,
                    "incident_id": b.incident_id,
                    "title": b.title,
                    "severity": b.severity_label,
                    "urgency": b.urgency,
                    "lifecycle": b.lifecycle,
                    "root_cause_status": b.root_cause_status,
                    "distinct_components": sorted({s.component for s in b.signatures if s.component}),
                    "canonical_summary": b.plain_english_summary,
                    "evidence_ids": b.evidence_ids[:6],
                    "window": f"{b.window_start[:16]}..{b.window_end[:16]}",
                    "faults": [
                        {
                            "sig_id": s.signature_id,
                            "category": s.category,
                            "component": s.component,
                            "fault_module": s.fault_module,
                            "error_code": s.error_code,
                            "error_meaning": s.error_meaning,
                            "kb_id": s.kb_id,
                            "count": s.count,
                            "template": s.template[:150],
                        }
                        for s in b.signatures[:4]
                    ],
                    "perf_anomalies": [
                        {
                            "phase": p.phase_type,
                            "total_ms": round(p.total_ms, 1),
                            "culprit": p.culprit_component,
                            "culprit_delta_ms": round(p.culprit_delta_ms, 1),
                        }
                        for p in b.related_perf_anomalies[:2]
                    ],
                    "recent_changes": [
                        {
                            "name": c.name[:80],
                            "final_outcome": c.final_outcome,
                            "failed": c.failed_count,
                            "succeeded": c.succeeded_count,
                        }
                        for c in b.change_summaries[:3]
                    ],
                    "excerpt": b.evidence_excerpts[0][:200] if b.evidence_excerpts else "",
                }
            )

        return {
            "os": f"{self.os_family} ({self.os_version})",
            "lookback_days": self.lookback_days,
            "elevated": self.elevated,
            "completeness_warnings": self.completeness_notes[:4],
            "verified_stats": self.verified_stats,
            "perf_summary": self.perf_summary,
            "stability_summary": self.stability_summary,
            "co_occurrence_rules": [
                {
                    "if": r.antecedent,
                    "then": r.consequent,
                    "count": r.support_count,
                    "conf": round(r.confidence, 2),
                }
                for r in self.association_rules[:5]
            ],
            "ignored_routine_bundles": ignored_summary,
            "incident_bundles": compact_bundles,
        }


@dataclass
class TriageResult:
    """Structured LLM triage output (or deterministic All-Clear when LLM skipped)."""

    invoked: bool
    provider: str
    model: str
    status: str  # "healthy" | "watch" | "action_required" | "skipped" | "error"
    executive_summary: str
    escalate_recommended: bool = False
    escalation_reason: str = ""
    incidents: list[dict[str, Any]] = field(default_factory=list)
    latency_seconds: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    raw_error: str = ""
    utility_report: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
