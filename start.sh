#!/usr/bin/env bash
# Convenience wrapper: run the idempotent auto-start/ensure entry point.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$ROOT/.devcontainer/bootstrap.sh" "$@"
