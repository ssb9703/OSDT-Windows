"""TOML configuration loader with strict validation and env-only secret handling."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class GeneralConfig:
    runs_dir: str = "runs"
    state_db: str = "osdt_state.db"
    lookback_days: int = 14
    redact_pii: bool = True
    open_report: bool = False
    allow_online_code_lookup: bool = False


@dataclass
class CollectorsConfig:
    require_elevation_windows: bool = True
    max_events_per_source: int = 500
    correlation_window_minutes: int = 10
    max_bundles_for_llm: int = 8


@dataclass
class GatekeeperConfig:
    boot_regression_ratio: float = 1.4
    boot_regression_min_delta_ms: float = 5000.0
    stability_drop_threshold: float = 1.0
    min_new_crash_count: int = 1


@dataclass
class EdgeLLMConfig:
    enabled: bool = True
    mode: str = "llama_server"  # "llama_server" | "openai_compatible" | "disabled"
    llama_server_bin: str = "llama-server"
    model_path: str = ""
    model_alias: str = "gemma-4-e4b"
    base_url: str = ""
    host: str = "127.0.0.1"
    port: int = 8095
    context_size: int = 16384
    gpu_layers: int = 99
    max_tokens: int = 4096
    temperature: float = 0.1
    reasoning: str = "off"
    sleep_idle_seconds: int = 300
    ephemeral: bool = True
    startup_timeout_seconds: int = 90
    request_timeout_seconds: int = 180


@dataclass
class EscalationLLMConfig:
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4.1"
    api_key_env: str = "OSDT_ESCALATION_API_KEY"
    max_tokens: int = 2500
    temperature: float = 0.1
    request_timeout_seconds: int = 180

    def resolve_api_key(self) -> str:
        """Read API key strictly from environment variable; never store secrets in config."""
        if not self.api_key_env:
            return ""
        return os.environ.get(self.api_key_env, "").strip()


@dataclass
class MCPServerConfig:
    name: str
    transport: str = "stdio"  # "stdio" | "http"
    command: str = ""
    args: list[str] = field(default_factory=list)
    url: str = ""
    timeout_seconds: int = 30


@dataclass
class MCPConfig:
    servers: dict[str, MCPServerConfig] = field(default_factory=dict)
    hooks: dict[str, str] = field(default_factory=dict)


@dataclass
class OSDTConfig:
    general: GeneralConfig = field(default_factory=GeneralConfig)
    collectors: CollectorsConfig = field(default_factory=CollectorsConfig)
    gatekeeper: GatekeeperConfig = field(default_factory=GatekeeperConfig)
    edge_llm: EdgeLLMConfig = field(default_factory=EdgeLLMConfig)
    escalation_llm: EscalationLLMConfig = field(default_factory=EscalationLLMConfig)
    mcp: MCPConfig = field(default_factory=MCPConfig)
    config_source: str = "defaults"


def _apply_section(target: Any, data: dict[str, Any]) -> None:
    for key, val in data.items():
        if hasattr(target, key):
            setattr(target, key, val)


def _validate_config(cfg: OSDTConfig) -> OSDTConfig:
    cfg.general.lookback_days = max(1, min(365, int(cfg.general.lookback_days)))
    cfg.collectors.max_events_per_source = max(10, min(5000, int(cfg.collectors.max_events_per_source)))
    cfg.collectors.correlation_window_minutes = max(1, min(120, int(cfg.collectors.correlation_window_minutes)))
    cfg.collectors.max_bundles_for_llm = max(1, min(20, int(cfg.collectors.max_bundles_for_llm)))

    if cfg.edge_llm.host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(
            f"Refusing non-loopback host '{cfg.edge_llm.host}' for local llama-server. "
            "Bind edge llama-server strictly to 127.0.0.1 or localhost."
        )
    if not (1024 <= int(cfg.edge_llm.port) <= 65535):
        raise ValueError(f"Invalid edge_llm.port: {cfg.edge_llm.port} (must be 1024-65535).")
    if cfg.edge_llm.mode not in ("llama_server", "openai_compatible", "disabled"):
        raise ValueError(f"Unsupported edge_llm.mode: {cfg.edge_llm.mode}")
    return cfg


def load_config(config_path: str | Path | None = None, base_dir: Path | None = None) -> OSDTConfig:
    """Load OSDT config from explicit path, `osdt.local.toml`, or defaults."""
    cfg = OSDTConfig()
    root = (base_dir or Path.cwd()).resolve()

    chosen: Path | None = None
    if config_path is not None:
        p = Path(config_path).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Config file not found: {p}")
        chosen = p
    else:
        for candidate in (root / "osdt.local.toml", root / "osdt.toml"):
            if candidate.is_file():
                chosen = candidate
                break

    if chosen is None:
        return _validate_config(cfg)

    raw = tomllib.loads(chosen.read_text(encoding="utf-8"))
    cfg.config_source = str(chosen)

    if isinstance(raw.get("general"), dict):
        _apply_section(cfg.general, raw["general"])
    if isinstance(raw.get("collectors"), dict):
        _apply_section(cfg.collectors, raw["collectors"])
    if isinstance(raw.get("gatekeeper"), dict):
        _apply_section(cfg.gatekeeper, raw["gatekeeper"])
    if isinstance(raw.get("edge_llm"), dict):
        _apply_section(cfg.edge_llm, raw["edge_llm"])
    if isinstance(raw.get("escalation_llm"), dict):
        esc_raw = dict(raw["escalation_llm"])
        if "api_key" in esc_raw:
            raise ValueError(
                "Plaintext 'api_key' is forbidden in TOML config. "
                "Set 'api_key_env' and provide the key via environment variable."
            )
        _apply_section(cfg.escalation_llm, esc_raw)

    mcp_raw = raw.get("mcp")
    if isinstance(mcp_raw, dict):
        servers_raw = mcp_raw.get("servers") or {}
        if isinstance(servers_raw, dict):
            for name, sdata in servers_raw.items():
                if not isinstance(sdata, dict):
                    continue
                cfg.mcp.servers[str(name)] = MCPServerConfig(
                    name=str(name),
                    transport=str(sdata.get("transport", "stdio")).lower(),
                    command=str(sdata.get("command", "")),
                    args=[str(a) for a in (sdata.get("args") or [])],
                    url=str(sdata.get("url", "")),
                    timeout_seconds=max(5, min(180, int(sdata.get("timeout_seconds", 30)))),
                )
        hooks_raw = mcp_raw.get("hooks") or {}
        if isinstance(hooks_raw, dict):
            cfg.mcp.hooks = {str(k): str(v) for k, v in hooks_raw.items() if v}

    return _validate_config(cfg)
