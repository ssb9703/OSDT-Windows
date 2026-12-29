"""Cross-platform on-demand `llama-server` manager (Windows + macOS).

Modeled on loopback-only `llama-server` lifecycle: starts on demand only when the
gatekeeper flags anomalies, polls `/health`, and stops cleanly on exit when ephemeral
so zero GPU VRAM or system RAM stays occupied between manual runs.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import TextIO

from osdt.config import EdgeLLMConfig


class LlamaServerError(RuntimeError):
    """Raised when on-demand `llama-server` cannot start or become healthy."""


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _check_health(host: str, port: int, timeout: float = 2.0) -> bool:
    url = f"http://{host}:{port}/health"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return str(data.get("status", "")).lower() == "ok"
    except Exception:
        return False


class OnDemandLlamaServer:
    """Context manager that ensures a local loopback `llama-server` is ready for one triage run."""

    def __init__(self, cfg: EdgeLLMConfig, log_dir: Path) -> None:
        self.cfg = cfg
        self.log_dir = log_dir.resolve()
        self._proc: subprocess.Popen[bytes] | None = None
        self._stdout_file: TextIO | None = None
        self._stderr_file: TextIO | None = None
        self._started_by_us = False
        self.active_port = int(cfg.port)
        self.base_url = f"http://{cfg.host}:{self.active_port}/v1"

    def __enter__(self) -> "OnDemandLlamaServer":
        if self.cfg.host not in ("127.0.0.1", "localhost", "::1"):
            raise LlamaServerError(f"Refusing non-loopback host: {self.cfg.host}")

        # Reuse an already-running healthy local llama-server if not strictly ephemeral
        if not self.cfg.ephemeral and _check_health(self.cfg.host, self.active_port):
            self.base_url = f"http://{self.cfg.host}:{self.active_port}/v1"
            return self

        exe = shutil.which(self.cfg.llama_server_bin)
        if not exe and Path(self.cfg.llama_server_bin).is_file():
            exe = str(Path(self.cfg.llama_server_bin).resolve())
        if not exe:
            raise LlamaServerError(
                f"`{self.cfg.llama_server_bin}` was not found on PATH. "
                "Install llama.cpp or set `edge_llm.llama_server_bin` in osdt.local.toml."
            )

        model_path = Path(self.cfg.model_path).expanduser()
        if not self.cfg.model_path or not model_path.is_file():
            raise LlamaServerError(
                f"GGUF model file not found: '{self.cfg.model_path}'. "
                "Set `edge_llm.model_path` in osdt.local.toml."
            )

        # If configured port is occupied in ephemeral mode, grab an ephemeral loopback port
        if self.cfg.ephemeral:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                if s.connect_ex((self.cfg.host, self.active_port)) == 0:
                    self.active_port = _find_free_loopback_port()

        self.base_url = f"http://{self.cfg.host}:{self.active_port}/v1"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        out_log = self.log_dir / "llama_server.stdout.log"
        err_log = self.log_dir / "llama_server.stderr.log"

        args = self._build_args(exe, str(model_path.resolve()), include_reasoning=True)
        try:
            self._start_and_wait(args, out_log, err_log)
        except LlamaServerError as first_err:
            # Older llama.cpp builds may not recognize `--reasoning`; retry once without it
            err_text = err_log.read_text(encoding="utf-8", errors="replace") if err_log.is_file() else ""
            if self.cfg.reasoning and ("--reasoning" in err_text or "unknown argument" in err_text.lower()):
                self._cleanup()
                args_fallback = self._build_args(exe, str(model_path.resolve()), include_reasoning=False)
                self._start_and_wait(args_fallback, out_log, err_log)
            else:
                self._cleanup()
                raise first_err

        return self

    def _build_args(self, exe: str, model_path: str, include_reasoning: bool) -> list[str]:
        args = [
            exe,
            "-m",
            model_path,
            "--alias",
            self.cfg.model_alias or "local-edge-model",
            "--host",
            self.cfg.host,
            "--port",
            str(self.active_port),
            "-c",
            str(int(self.cfg.context_size)),
            "-ngl",
            str(int(self.cfg.gpu_layers)),
            "--parallel",
            "1",
            "--jinja",
            "--repeat-penalty",
            "1.08",
            "--presence-penalty",
            "0.2",
            "-n",
            str(max(4096, int(self.cfg.max_tokens))),
            "--sleep-idle-seconds",
            str(int(self.cfg.sleep_idle_seconds)),
        ]
        if include_reasoning and self.cfg.reasoning:
            args.extend(["--reasoning", str(self.cfg.reasoning)])
        return args

    def _start_and_wait(self, args: list[str], out_log: Path, err_log: Path) -> None:
        self._stdout_file = out_log.open("w", encoding="utf-8", errors="replace")
        self._stderr_file = err_log.open("w", encoding="utf-8", errors="replace")
        creationflags = 0
        if hasattr(subprocess, "CREATE_NO_WINDOW"):
            creationflags = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]

        self._proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=self._stdout_file,
            stderr=self._stderr_file,
            creationflags=creationflags,
            shell=False,
        )
        self._started_by_us = True

        deadline = time.monotonic() + max(10, int(self.cfg.startup_timeout_seconds))
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                tail = err_log.read_text(encoding="utf-8", errors="replace")[-500:] if err_log.is_file() else ""
                raise LlamaServerError(f"llama-server exited prematurely (code {self._proc.returncode}): {tail}")
            if _check_health(self.cfg.host, self.active_port, timeout=2.0):
                return
            time.sleep(0.75)

        raise LlamaServerError(
            f"llama-server did not pass /health within {self.cfg.startup_timeout_seconds}s. See {err_log}."
        )

    def _cleanup(self) -> None:
        if self._proc is not None and self._started_by_us and self.cfg.ephemeral:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=5)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
        self._proc = None
        for fh in (self._stdout_file, self._stderr_file):
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        self._stdout_file = None
        self._stderr_file = None

    def __exit__(self, exc_type, exc, tb) -> None:
        self._cleanup()
