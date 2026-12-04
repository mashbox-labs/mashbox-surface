# mashbox-surface

A fast, clean-room, pure-Rust JavaScript/TypeScript bundle AST surface discovery, three-way API reconciliation, and policy-locked multi-role auth-matrix prober built for both humans and AI agents. Powered by `oxc_parser` for sub-second JS/TS AST extraction, source-map resolution, `mashbox-looper`/HAR + OpenAPI three-way diffing, SSRF-guarded policy-locked probing with cryptographic `RunReceipt`s, SQLite WAL project storage, and a compact 6-tool MCP server.

## Quick start

Requires Rust (stable toolchain).

```sh
git clone https://github.com/mashbox-labs/mashbox-surface.git
cd mashbox-surface
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

Discover API routes from JS/TS bundles, reconcile against live traffic and OpenAPI, validate a policy, and run a policy-locked auth-matrix probe:

```sh
mashbox-surface analyze ./dist/assets/*.js --base-url https://api.example.com --out ./surface.json
mashbox-surface reconcile --bundle ./surface.json --looper-db ./session.mbxlooper.db --openapi ./openapi.yaml
mashbox-surface policy validate ./policy.json
mashbox-surface probe --plan ./plan.json --policy ./policy.json --baseline-profile admin
mashbox-surface diff --old ./surface-main.json --new ./surface-pr.json
mashbox-surface policy verify-receipt ./receipt.json
```

## Capabilities

- **JS/TS AST surface discovery (`surface-ast`):** Parses minified and unminified JavaScript/TypeScript bundles with `oxc_parser`, resolves source maps, extracts REST/RPC/GraphQL endpoints, HTTP methods, and parameter templates, and emits draft probe plans.
- **Three-way reconciliation & build-to-build diffing (`surface-diff`):** Reconciles static bundle surfaces against live traffic (`mashbox-looper` SQLite DB or HAR 1.2) and OpenAPI 3.x specs to highlight shadow, undocumented, and unexercised routes; diffs two bundle builds for PR surface reviews and evaluates multi-role auth-matrix verdicts.
- **Policy-locked multi-role prober (`surface-probe`):** Executes scoped, rate-limited multi-role auth-matrix probes over `reqwest` (`rustls-tls`, HTTP/2) with read-only defaults (`allow_post: false`), SSRF protection, immutable mandatory headers, and cryptographic `RunReceipt`s.
- **Core types & policy engine (`surface-core`):** Strict schema definitions for surfaces, probe plans, policies, auth-matrix verdicts, and verifiable `RunReceipt` hashes.
- **SQLite WAL project store (`surface-store`):** Indexes discovered surfaces, probe runs, and auth-matrix verdicts in `.mbxsurface.db` with search and Markdown report export.
- **CLI & resident JSON daemon (`surface-cli`):** Drives every capability from the command line or via the newline-delimited JSON `serve --project <path>` daemon.

## Security posture

- `#![forbid(unsafe_code)]` across all workspace crates.
- Built-in SSRF guard blocking private, loopback, link-local, and metadata IP ranges unless explicitly permitted by policy.
- Immutable mandatory headers enforced by `policy.json` on every outbound probe.
- Zero-secret reports: auth tokens and cookies are never serialized into surface reports, diffs, or `RunReceipt`s.
- Zero external Python/Node dependencies for the MCP server (Python 3 stdlib only).
- Zero telemetry, analytics, or phone-home.

## 6-tool MCP server for agents

`extras/mashbox-surface-mcp/server.py` is a zero-dependency Python 3 stdio MCP server (protocol revisions `2024-11-05` through `2026-07-28`) that manages a resident `mashbox-surface serve --project <path>` subprocess with automatic restart. The complete `tools/list` schema is 2,938 bytes (about 734 tokens) across 6 tools:

| Tool | Role |
| --- | --- |
| `ms_analyze` | AST-parse JS/TS bundles, resolve source maps, and optionally emit a draft probe plan (`paths`, `base_url`, `profiles`). |
| `ms_reconcile` | Three-way diff across bundle surface, `mashbox-looper` DB / HAR, and OpenAPI spec (`bundle_report`, `looper_db`, `har`, `openapi`). |
| `ms_probe` | Run a policy-locked multi-role auth-matrix probe plan (`plan`, `policy`, `allow_post`, `baseline_profile`). |
| `ms_diff` | Diff two bundle surfaces (`old_surface`, `new_surface`) or inspect auth-matrix verdicts (`run_id`). |
| `ms_policy` | Validate a `policy.json` or cryptographically verify a `RunReceipt` (`action`: `validate` \| `verify_receipt`, `path`). |
| `ms_project` | Query `.mbxsurface.db` (`action`: `stats` \| `search` \| `runs` \| `export_markdown`, `query`, `limit`). |

### Install the MCP server

Run one of the commands below from the cloned `mashbox-surface` directory after `cargo build --release` (optional: set `MASHBOX_SURFACE_PROJECT` to override the default `~/.local/share/mashbox-surface/default.mbxsurface.db`):

**Claude Code**

```sh
claude mcp add --scope user mashbox-surface \
  -e MASHBOX_SURFACE_BIN="$PWD/target/release/mashbox-surface" \
  -- "$PWD/extras/mashbox-surface-mcp/run.sh"
```

**OpenAI Codex**

```sh
codex mcp add mashbox-surface \
  --env MASHBOX_SURFACE_BIN="$PWD/target/release/mashbox-surface" \
  -- "$PWD/extras/mashbox-surface-mcp/run.sh"
```

**Antigravity** (adds `mashbox-surface` to `~/.gemini/config/mcp_config.json` without overwriting existing servers)

```sh
python3 -c '
import json, os, pathlib
p = pathlib.Path.home() / ".gemini/config/mcp_config.json"
p.parent.mkdir(parents=True, exist_ok=True)
cfg = json.loads(p.read_text()) if p.exists() else {}
cfg.setdefault("mcpServers", {})["mashbox-surface"] = {
    "command": os.path.abspath("extras/mashbox-surface-mcp/run.sh"),
    "env": {"MASHBOX_SURFACE_BIN": os.path.abspath("target/release/mashbox-surface")},
}
p.write_text(json.dumps(cfg, indent=2) + "\n")
'
```

**Other stdio MCP clients** (Cursor, Windsurf, etc.):

```json
{
  "mcpServers": {
    "mashbox-surface": {
      "command": "/path/to/mashbox-surface/extras/mashbox-surface-mcp/run.sh",
      "env": {
        "MASHBOX_SURFACE_BIN": "/path/to/mashbox-surface/target/release/mashbox-surface"
      }
    }
  }
}
```

An agent skill with workflow recipes for bundle AST discovery, three-way reconciliation, policy-locked multi-role probing, PR surface diffing, and `RunReceipt` verification is included in [`extras/skill/SKILL.md`](extras/skill/SKILL.md).

## License

Licensed under the [MIT License](LICENSE).
