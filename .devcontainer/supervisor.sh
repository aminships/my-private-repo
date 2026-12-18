#!/usr/bin/env bash
# Supervisor loop for the direct node, slot ingress/tunnels and slot engines.
# The Python daemon self-heals missing processes and refreshes ALL-LINKS.txt;
# this loop restarts the daemon itself if it ever exits. The daemon inherits
# the lock fd so a killed shell cannot let a second supervisor start.
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="$(cd "$SCRIPT_DIR/.." && pwd)"
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"

COUNTRIES="${VPN_SLOT_COUNTRIES-JP,KR,AU}"
STATE_ROOT="${VPN_SLOT_STATE_ROOT:-/var/lib/vpn-slots}"
TCP443_POLICY="${VPN_SLOT_TCP443_POLICY:-prefer}"
LOCK="${VPN_SLOT_LOCK:-/run/srvus-vless-node.lock}"

# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
validate_country_config "$SCRIPT_DIR" "$COUNTRIES" || exit 2
validate_tcp443_policy "$SCRIPT_DIR" "$TCP443_POLICY" || exit 2

mkdir -p "$STATE_ROOT"
chmod 700 "$STATE_ROOT"

exec 9>>"$LOCK"
if ! flock -n 9; then
  exit 0
fi
chmod 600 "$LOCK" || true
printf '%s\n' "$$" > "$STATE_ROOT/supervisor.pid"
chmod 600 "$STATE_ROOT/supervisor.pid" || true

log() { printf '[supervisor %s] %s\n' "$(date -u +%FT%TZ)" "$*"; }

log "supervisor started for $COUNTRIES"
while :; do
  # Do not close fd 9: if this shell is killed while the daemon is alive, the
  # daemon keeps the supervisor lock held and no duplicate can start.
  python3 -u -m vpnslots \
    --countries "$COUNTRIES" \
    --state-root "$STATE_ROOT" \
    --workspace "$WORKSPACE" daemon
  code=$?
  log "daemon exited with status $code; restarting"
  sleep 2
done
