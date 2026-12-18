#!/usr/bin/env bash
# =============================================================================
# verify.sh -- end-to-end verification of the direct node and every slot.
#
# Starts temporary local Xray clients that reach each public srv.us endpoint
# over real VLESS+WS+TLS, checks the exit IP/country and UDP DNS, and measures
# a download. Exit code 0 means every active node passed.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="$(cd "$SCRIPT_DIR/.." && pwd)"
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"

COUNTRIES="${VPN_SLOT_COUNTRIES-JP,KR,AU}"
STATE_ROOT="${VPN_SLOT_STATE_ROOT:-/var/lib/vpn-slots}"

# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
validate_country_config "$SCRIPT_DIR" "$COUNTRIES" || exit 2

exec python3 -m vpnslots \
  --countries "$COUNTRIES" \
  --state-root "$STATE_ROOT" \
  --workspace "$WORKSPACE" \
  verify-live "$@"
