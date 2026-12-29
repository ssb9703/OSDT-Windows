"""Base collector interface and platform auto-detection."""

from __future__ import annotations

import platform
from abc import ABC, abstractmethod
from pathlib import Path

from osdt.config import OSDTConfig
from osdt.models import CollectionResult


class BaseCollector(ABC):
    """Strictly read-only diagnostic collector interface."""

    @abstractmethod
    def is_elevated(self) -> bool:
        """Return whether the process has recommended diagnostic privileges."""

    @abstractmethod
    def collect(self, lookback_days: int, run_dir: Path, allow_partial: bool = False) -> CollectionResult:
        """Collect read-only diagnostic telemetry into normalized models."""


def get_collector(cfg: OSDTConfig, os_override: str | None = None) -> BaseCollector:
    target = (os_override or platform.system()).strip().lower()
    if target in ("windows", "win32"):
        from osdt.collectors.windows import WindowsCollector

        return WindowsCollector(cfg)
    if target in ("darwin", "macos", "osx"):
        from osdt.collectors.macos import MacOSCollector

        return MacOSCollector(cfg)
    raise NotImplementedError(f"Unsupported OS for live collection: {target}. Try `osdt demo` on this platform.")
