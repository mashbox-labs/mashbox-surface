#!/usr/bin/env python3
"""Compact 6-tool stdio MCP server for mashbox-surface (Python 3 stdlib only).

Manages a resident `mashbox-surface serve --project <path>` subprocess with
auto-restart and supports MCP protocol revisions 2024-11-05 through 2026-07-28.
"""

from __future__ import annotations

import atexit
import ctypes
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

SERVER_NAME = "mashbox-surface-mcp"
SERVER_VERSION = "0.1.0"
MODERN_PROTOCOL = "2026-07-28"
LEGACY_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
ALL_PROTOCOLS = (MODERN_PROTOCOL, *LEGACY_PROTOCOLS)
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"

PR_SET_PDEATHSIG = 1
DEFAULT_PROJECT_REL = ".local/share/mashbox-surface/default.mbxsurface.db"

INSTRUCTIONS = (
    "mashbox-surface: 6-tool JS/TS bundle AST surface discovery, 3-way reconciliation, "
    "and policy-locked multi-role auth-matrix prober MCP. "
    "Workflow: ms_analyze(paths, base_url?, profiles?) -> "
    "ms_reconcile(bundle_report, looper_db?, har?, openapi?) -> "
    "ms_policy(action='validate'|'verify_receipt', path) -> "
    "ms_probe(plan, policy, allow_post?, baseline_profile?) -> "
    "ms_diff(old_surface+new_surface OR run_id) -> "
    "ms_project(action='stats'|'search'|'runs'|'export_markdown', query?, limit?)."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "ms_analyze",
        "description": "AST-parse JS/TS bundles, resolve source maps, and optionally emit a draft probe plan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "JS/TS bundle files, directories, or globs.",
                },
                "base_url": {"type": "string", "description": "Optional base URL for draft plan."},
                "profiles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Role profile names for draft plan.",
                },
            },
            "required": ["paths"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "ms_reconcile",
        "description": "Three-way diff across bundle surface, mashbox-looper DB or HAR, and OpenAPI spec.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_report": {"type": "string", "description": "Bundle surface JSON path, analyze run_id, or 'latest'."},
                "looper_db": {"type": "string", "description": "mashbox-looper SQLite DB path or 'default' (auto-detected if omitted)."},
                "hosts": {"type": "array", "items": {"type": "string"}, "description": "Filter looper DB traffic to these hosts."},
                "unexercised": {"type": "boolean", "description": "Return only bundle routes with zero live traffic."},
                "har": {"type": "string", "description": "Path to HAR 1.2 capture file."},
                "openapi": {"type": "string", "description": "Path to OpenAPI 3.x spec (JSON/YAML)."},
            },
            "required": ["bundle_report"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "ms_probe",
        "description": "Execute a policy-locked multi-role auth-matrix probe plan and emit a signed RunReceipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan": {"type": "string", "description": "Probe plan path, analyze run_id, or 'latest'."},
                "policy": {"type": "string", "description": "Path to policy.json (scope, headers, rate caps)."},
                "allow_post": {"type": "boolean", "description": "Permit POST probes (default false)."},
                "dry_run": {"type": "boolean", "description": "Print exact request bytes without sending."},
                "repeat": {"type": "integer", "description": "Repeat N times for timing jitter stats."},
                "variants": {"type": "boolean", "description": "Run JSON input variation matrix."},
                "wordlist": {"type": "string", "description": "Optional wordlist path for enum mode (with base_url)."},
                "base_url": {"type": "string", "description": "Base URL for wordlist enum mode."},
                "baseline_profile": {"type": "string", "description": "Reference role profile for verdicts."},
            },
            "required": ["policy"],
        },
        "annotations": {"readOnlyHint": False},
    },
    {
        "name": "ms_diff",
        "description": "Diff two bundle surfaces (old_surface + new_surface) or inspect auth-matrix verdicts (run_id).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "old_surface": {"type": "string", "description": "Baseline bundle surface JSON path."},
                "new_surface": {"type": "string", "description": "Target bundle surface JSON path."},
                "run_id": {"type": "string", "description": "Probe run ID to inspect auth-matrix verdicts."},
            },
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "ms_policy",
        "description": "Validate a policy.json or cryptographically verify a RunReceipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["validate", "verify_receipt"],
                },
                "path": {"type": "string", "description": "Path to policy.json or RunReceipt JSON."},
            },
            "required": ["action", "path"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "ms_project",
        "description": "Query the .mbxsurface.db store: stats, search, runs, or export_markdown.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["stats", "search", "runs", "export_markdown", "export_har", "export_curl"],
                },
                "query": {"type": "string", "description": "Search query or run ID for export."},
                "limit": {"type": "integer", "description": "Max rows to return."},
            },
            "required": ["action"],
        },
        "annotations": {"readOnlyHint": True},
    },
]


class DaemonOpError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _set_pdeathsig() -> None:
    if sys.platform != "linux":
        return
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM)
    except Exception:
        pass


def _find_binary() -> str:
    env_bin = os.environ.get("MASHBOX_SURFACE_BIN")
    if env_bin:
        return env_bin
    found = shutil.which("mashbox-surface")
    if found:
        return found
    home_bin = Path.home() / ".local" / "bin" / "mashbox-surface"
    if home_bin.is_file() and os.access(home_bin, os.X_OK):
        return str(home_bin)
    repo_bin = Path(__file__).resolve().parents[2] / "target" / "release" / "mashbox-surface"
    if repo_bin.is_file() and os.access(repo_bin, os.X_OK):
        return str(repo_bin)
    return "mashbox-surface"


def _default_project() -> str:
    env_proj = os.environ.get("MASHBOX_SURFACE_PROJECT")
    if env_proj:
        return env_proj
    path = Path.home() / DEFAULT_PROJECT_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


class SurfaceDaemon:
    def __init__(self) -> None:
        self.project_path = _default_project()
        self.proc: subprocess.Popen[str] | None = None
        self.req_id = 0
        self._bin_path: str | None = None
        self._bin_sig: tuple[int, int, int] | None = None

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    @staticmethod
    def _stat_sig(path: str | None) -> tuple[int, int, int] | None:
        if not path:
            return None
        try:
            st = os.stat(path)
            return (st.st_ino, st.st_size, st.st_mtime_ns)
        except OSError:
            return None

    def _binary_changed_on_disk(self) -> bool:
        if self._bin_sig is None or not self._bin_path:
            return False
        cur = self._stat_sig(self._bin_path)
        return cur is not None and cur != self._bin_sig

    def _start(self) -> None:
        self.close()
        bin_path = _find_binary()
        self._bin_path = bin_path
        self._bin_sig = self._stat_sig(bin_path)
        cmd = [bin_path, "serve", "--project", self.project_path]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            preexec_fn=_set_pdeathsig,
        )

    def _ensure_started(self) -> None:
        if not self.alive() or self._binary_changed_on_disk():
            self._start()

    def close(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        except Exception:
            pass
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream and not stream.closed:
                    stream.close()
            except Exception:
                pass

    def _drain_stderr(self) -> str:
        if self.proc is None or self.proc.stderr is None:
            return ""
        try:
            self.proc.wait(timeout=0.5)
        except Exception:
            pass
        try:
            return self.proc.stderr.read(4096).strip()
        except Exception:
            return ""

    def call(self, op: str, params: dict[str, Any] | None = None) -> Any:
        last_err: Exception | None = None
        for attempt in range(2):
            self._ensure_started()
            assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None
            self.req_id += 1
            req: dict[str, Any] = {"id": self.req_id, "op": op, "params": params or {}}
            try:
                self.proc.stdin.write(json.dumps(req, separators=(",", ":")) + "\n")
                self.proc.stdin.flush()
                line = self.proc.stdout.readline()
            except BrokenPipeError as exc:
                tail = self._drain_stderr()
                self.close()
                last_err = RuntimeError(f"daemon exited unexpectedly: {tail or exc}")
                if attempt == 0:
                    continue
                raise last_err from exc
            if not line:
                tail = self._drain_stderr()
                rc = self.proc.poll() if self.proc else None
                self.close()
                last_err = RuntimeError(f"daemon closed (exit={rc}): {tail or 'no output'}")
                if attempt == 0:
                    continue
                raise last_err
            resp = json.loads(line)
            if not resp.get("ok"):
                err = resp.get("error")
                if isinstance(err, dict):
                    code = str(err.get("code") or "error")
                    msg = str(err.get("message") or json.dumps(err))
                else:
                    code = "error"
                    msg = str(err or "unknown daemon error")
                raise DaemonOpError(code, msg)
            return resp.get("result")
        raise last_err or RuntimeError("daemon call failed")


def _handle_tool(daemon: SurfaceDaemon, name: str, args: dict[str, Any]) -> str:
    params = {k: v for k, v in args.items() if v is not None}

    if name == "ms_analyze":
        paths = params.get("paths")
        if not isinstance(paths, list) or not paths:
            raise ValueError("ms_analyze requires non-empty array `paths`")
        return json.dumps(daemon.call("analyze", params), indent=2)

    if name == "ms_reconcile":
        if not isinstance(params.get("bundle_report"), str) or not params["bundle_report"].strip():
            raise ValueError("ms_reconcile requires string `bundle_report`")
        return json.dumps(daemon.call("reconcile", params), indent=2)

    if name == "ms_probe":
        if not isinstance(params.get("policy"), str):
            raise ValueError("ms_probe requires string `policy`")
        if not (isinstance(params.get("plan"), str) or (isinstance(params.get("wordlist"), str) and isinstance(params.get("base_url"), str))):
            raise ValueError("ms_probe requires `plan` or (`wordlist` and `base_url`)")
        return json.dumps(daemon.call("probe", params), indent=2)

    if name == "ms_diff":
        has_pair = isinstance(params.get("old_surface"), str) and isinstance(params.get("new_surface"), str)
        has_run = isinstance(params.get("run_id"), str) and bool(params["run_id"].strip())
        if not (has_pair or has_run):
            raise ValueError("ms_diff requires either (`old_surface` and `new_surface`) or `run_id`")
        return json.dumps(daemon.call("diff", params), indent=2)

    if name == "ms_policy":
        action = params.get("action")
        if action not in ("validate", "verify_receipt"):
            raise ValueError("ms_policy requires `action` in ('validate', 'verify_receipt')")
        if not isinstance(params.get("path"), str) or not params["path"].strip():
            raise ValueError("ms_policy requires string `path`")
        return json.dumps(daemon.call("policy", params), indent=2)

    if name == "ms_project":
        action = params.get("action")
        if action not in ("stats", "search", "runs", "export_markdown", "export_har", "export_curl"):
            raise ValueError("ms_project requires `action` in ('stats', 'search', 'runs', 'export_markdown', 'export_har', 'export_curl')")
        return json.dumps(daemon.call("project", params), indent=2)

    raise KeyError(
        f"unknown tool `{name}`; available tools: " + ", ".join(t["name"] for t in TOOLS)
    )


def _write_msg(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _rpc_error(msg_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def _wrap_modern(result: dict[str, Any], modern: bool) -> dict[str, Any]:
    if not modern:
        return result
    wrapped = {
        "resultType": "complete",
        "_meta": {SERVER_INFO_KEY: {"name": SERVER_NAME, "version": SERVER_VERSION}},
    }
    wrapped.update(result)
    return wrapped


def main() -> int:
    daemon = SurfaceDaemon()
    atexit.register(daemon.close)

    def _on_signal(_signum: int, _frame: Any) -> None:
        daemon.close()
        raise SystemExit(0)

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, _on_signal)
        except Exception:
            pass

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                _write_msg(_rpc_error(None, -32700, f"parse error: {exc}"))
                continue
            if not isinstance(req, dict):
                _write_msg(_rpc_error(None, -32600, "request must be a JSON object"))
                continue

            msg_id = req.get("id")
            method = req.get("method")
            params = req.get("params") if isinstance(req.get("params"), dict) else {}

            if msg_id is None:
                continue

            if not isinstance(method, str):
                _write_msg(_rpc_error(msg_id, -32600, "invalid request: missing method"))
                continue

            meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else None
            modern = False
            if meta is not None and VERSION_KEY in meta:
                requested = meta.get(VERSION_KEY)
                if requested not in ALL_PROTOCOLS:
                    _write_msg(
                        _rpc_error(
                            msg_id,
                            -32022,
                            "Unsupported protocol version",
                            {"supported": list(ALL_PROTOCOLS), "requested": requested},
                        )
                    )
                    continue
                if requested == MODERN_PROTOCOL and CAPABILITIES_KEY not in meta:
                    _write_msg(_rpc_error(msg_id, -32602, f"Invalid params: _meta needs {CAPABILITIES_KEY}"))
                    continue
                modern = requested == MODERN_PROTOCOL

            if method == "initialize":
                req_ver = params.get("protocolVersion")
                proto = req_ver if req_ver in ALL_PROTOCOLS else LEGACY_PROTOCOLS[0]
                _write_msg({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": _wrap_modern(
                        {
                            "protocolVersion": proto,
                            "capabilities": {"tools": {"listChanged": False}},
                            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                            "instructions": INSTRUCTIONS,
                        },
                        modern,
                    ),
                })
                continue

            if method == "server/discover":
                res: dict[str, Any] = {
                    "resultType": "complete",
                    "supportedVersions": list(ALL_PROTOCOLS),
                    "capabilities": {"tools": {"listChanged": False}},
                    "instructions": INSTRUCTIONS,
                    "ttlMs": 3600000,
                    "cacheScope": "public",
                }
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": res})
                continue

            if method == "ping":
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": _wrap_modern({}, modern)})
                continue

            if method == "tools/list":
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": _wrap_modern({"tools": TOOLS}, modern)})
                continue

            if method == "resources/list":
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": _wrap_modern({"resources": []}, modern)})
                continue

            if method == "prompts/list":
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": _wrap_modern({"prompts": []}, modern)})
                continue

            if method == "tools/call":
                tname = params.get("name")
                if not isinstance(tname, str):
                    _write_msg(_rpc_error(msg_id, -32602, "tools/call requires params.name"))
                    continue
                targs = params.get("arguments")
                if targs is None:
                    targs = {}
                if not isinstance(targs, dict):
                    _write_msg(_rpc_error(msg_id, -32602, "tools/call arguments must be an object"))
                    continue
                try:
                    text = _handle_tool(daemon, tname, targs)
                    _write_msg({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": _wrap_modern(
                            {"content": [{"type": "text", "text": text}], "isError": False},
                            modern,
                        ),
                    })
                except KeyError as exc:
                    _write_msg(_rpc_error(msg_id, -32602, str(exc)))
                except Exception as exc:
                    _write_msg({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": _wrap_modern(
                            {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True},
                            modern,
                        ),
                    })
                continue

            _write_msg(_rpc_error(msg_id, -32601, f"method not found: {method}"))
    finally:
        daemon.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
