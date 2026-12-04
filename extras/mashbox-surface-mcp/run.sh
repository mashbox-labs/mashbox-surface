#!/usr/bin/env bash
# MCP stdio entry: compact 6-tool facade over `mashbox-surface serve`.
set -euo pipefail
B="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONIOENCODING=utf-8
if [[ -z "${MASHBOX_SURFACE_BIN:-}" ]]; then
    if [[ -x "$HOME/.local/bin/mashbox-surface" ]]; then
        export MASHBOX_SURFACE_BIN="$HOME/.local/bin/mashbox-surface"
    fi
fi
exec python3 -uI "$B/server.py" "$@"
