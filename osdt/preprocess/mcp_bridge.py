"""Generic, optional MCP client (JSON-RPC 2.0 over stdio or HTTP) for pluggable preprocessing hooks.

OSDT works 100% standalone with zero MCP servers configured. Users who have local or remote
MCP servers (e.g., data-mining, clustering, or documentation search) can wire them in their
gitignored `osdt.local.toml` without coupling OSDT's public codebase to any specific MCP server.
"""

from __future__ import annotations

import json
import subprocess
import threading
import urllib.error
import urllib.request
from typing import Any

from osdt.config import MCPConfig, MCPServerConfig


class MCPClientError(RuntimeError):
    """Raised when an optional MCP tool invocation fails or times out."""


def _parse_mcp_tool_result(result: dict[str, Any]) -> Any:
    """Extract structured JSON from a standard MCP `tools/call` response."""
    if not isinstance(result, dict):
        return result
    if result.get("isError"):
        raise MCPClientError(f"MCP tool returned error: {result}")
    if "structuredContent" in result and result["structuredContent"] is not None:
        return result["structuredContent"]
    content = result.get("content")
    if isinstance(content, list):
        texts = [item.get("text", "") for item in content if isinstance(item, dict) and item.get("type") == "text"]
        joined = "\n".join(t for t in texts if t).strip()
        if joined:
            try:
                return json.loads(joined)
            except json.JSONDecodeError:
                return {"text": joined}
    return result


class StdioMCPClient:
    """Minimal zero-dependency JSON-RPC 2.0 client for a stdio MCP server."""

    def __init__(self, server: MCPServerConfig) -> None:
        self.server = server
        self._proc: subprocess.Popen[str] | None = None
        self._req_id = 0

    def __enter__(self) -> "StdioMCPClient":
        if not self.server.command:
            raise MCPClientError(f"MCP server '{self.server.name}' has no command configured.")
        self._proc = subprocess.Popen(
            [self.server.command, *self.server.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )
        self._request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "osdt", "version": "0.1.0"},
            },
        )
        self._notify("notifications/initialized", {})
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
            except OSError:
                pass
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

    def _readline_timeout(self, timeout: float) -> str:
        assert self._proc is not None and self._proc.stdout is not None
        out: list[str] = []

        def _reader() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            line = self._proc.stdout.readline()
            out.append(line)

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            raise MCPClientError(f"MCP server '{self.server.name}' timed out after {timeout}s")
        return out[0] if out else ""

    def _request(self, method: str, params: dict[str, Any]) -> Any:
        assert self._proc is not None and self._proc.stdin is not None
        self._req_id += 1
        req_id = self._req_id
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

        # Skip any interleaved server notifications until matching JSON-RPC id arrives
        for _ in range(50):
            raw_line = self._readline_timeout(float(self.server.timeout_seconds))
            if not raw_line:
                stderr = ""
                if self._proc.stderr:
                    try:
                        stderr = self._proc.stderr.read()[:300]
                    except Exception:
                        pass
                raise MCPClientError(f"MCP server '{self.server.name}' closed stdout unexpectedly: {stderr}")
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                msg = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise MCPClientError(f"MCP JSON-RPC error from '{self.server.name}': {msg['error']}")
                return msg.get("result")
        raise MCPClientError(f"MCP server '{self.server.name}' did not respond to request {req_id}")

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        res = self._request("tools/call", {"name": tool_name, "arguments": arguments})
        return _parse_mcp_tool_result(res)


class HTTPMCPClient:
    """Minimal JSON-RPC 2.0 over HTTP client for remote/local HTTP MCP endpoints."""

    def __init__(self, server: MCPServerConfig) -> None:
        self.server = server
        self._req_id = 0

    def __enter__(self) -> "HTTPMCPClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        if not self.server.url:
            raise MCPClientError(f"HTTP MCP server '{self.server.name}' missing url")
        self._req_id += 1
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": self._req_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.server.url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.server.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            raise MCPClientError(f"HTTP MCP request to '{self.server.name}' failed: {exc}") from exc
        if "error" in data:
            raise MCPClientError(f"HTTP MCP error: {data['error']}")
        return _parse_mcp_tool_result(data.get("result", {}))


class MCPHookManager:
    """Executes optional user-configured MCP hooks, falling back silently when not configured."""

    def __init__(self, cfg: MCPConfig, enabled: bool = True) -> None:
        self.cfg = cfg
        self.enabled = enabled and bool(cfg.hooks)
        self._clients: dict[str, StdioMCPClient | HTTPMCPClient] = {}
        self.audit_log: list[dict[str, Any]] = []

    def __enter__(self) -> "MCPHookManager":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        for client in self._clients.values():
            try:
                client.__exit__(None, None, None)
            except Exception:
                pass
        self._clients.clear()

    def has_hook(self, hook_name: str) -> bool:
        return self.enabled and hook_name in self.cfg.hooks

    def call_hook(self, hook_name: str, arguments: dict[str, Any]) -> Any | None:
        if not self.has_hook(hook_name):
            return None
        spec = self.cfg.hooks[hook_name]
        if ":" not in spec:
            self.audit_log.append({"hook": hook_name, "status": "invalid_spec", "spec": spec})
            return None
        server_name, tool_name = spec.split(":", 1)
        server_cfg = self.cfg.servers.get(server_name)
        if server_cfg is None:
            self.audit_log.append({"hook": hook_name, "status": "missing_server", "server": server_name})
            return None

        try:
            client = self._clients.get(server_name)
            if client is None:
                client = (
                    HTTPMCPClient(server_cfg)
                    if server_cfg.transport == "http"
                    else StdioMCPClient(server_cfg)
                )
                client.__enter__()
                self._clients[server_name] = client
            result = client.call_tool(tool_name, arguments)
            self.audit_log.append({"hook": hook_name, "server": server_name, "tool": tool_name, "status": "ok"})
            return result
        except Exception as exc:
            self.audit_log.append(
                {"hook": hook_name, "server": server_name, "tool": tool_name, "status": "fallback", "error": str(exc)[:200]}
            )
            return None
