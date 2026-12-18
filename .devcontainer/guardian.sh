#!/usr/bin/env bash
# Guardian loop: keeps exactly one supervisor available.
# Runs independently of supervisor.sh so killing the supervisor shell cannot
# leave the stack unsupervised. The supervisor lock is observed here so a
# still-running daemon is never duplicated.
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"

COUNTRIES="${VPN_SLOT_COUNTRIES-JP,KR,AU}"
STATE_ROOT="${VPN_SLOT_STATE_ROOT:-/var/lib/vpn-slots}"
TCP443_POLICY="${VPN_SLOT_TCP443_POLICY:-prefer}"
LOCK="${VPN_SLOT_LOCK:-/run/srvus-vless-node.lock}"
GUARDIAN_LOCK="${VPN_SLOT_GUARDIAN_LOCK:-/run/srvus-vless-node.guardian.lock}"

# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
validate_country_config "$SCRIPT_DIR" "$COUNTRIES" || exit 2
validate_tcp443_policy "$SCRIPT_DIR" "$TCP443_POLICY" || exit 2

mkdir -p "$STATE_ROOT"
chmod 700 "$STATE_ROOT"

exec 8>>"$GUARDIAN_LOCK"
if ! flock -n 8; then
  exit 0
fi
chmod 600 "$GUARDIAN_LOCK" || true
printf '%s\n' "$$" > "$STATE_ROOT/guardian.pid"
chmod 600 "$STATE_ROOT/guardian.pid" || true

log() { printf '[guardian %s] %s\n' "$(date -u +%FT%TZ)" "$*"; }

log "guardian started"
while :; do
  # Wait while a supervisor or daemon already holds the supervisor lock.
  while ! flock -n "$LOCK" true 2>/dev/null; do
    sleep 2
  done
  # Do not leak the guardian lock fd into the supervisor or daemon: if this
  # guardian is killed, a replacement guardian must be able to take over.
  bash "$SCRIPT_DIR/supervisor.sh" 8>&-
  sleep 2
done
