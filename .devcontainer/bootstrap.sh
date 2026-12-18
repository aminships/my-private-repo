#!/usr/bin/env bash
# =============================================================================
# bootstrap.sh -- automatic, idempotent entry point for the whole node stack.
#
# Runs from devcontainer postStartCommand and postAttachCommand (plus a cron
# guard installed below). It performs one synchronous ensure of the direct
# node, slot ingress/tunnels and ALL-LINKS.txt, then starts exactly one
# persistent guardian. Re-running while the guardian is alive is a no-op.
# =============================================================================
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="$(cd "$SCRIPT_DIR/.." && pwd)"
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"

COUNTRIES="${VPN_SLOT_COUNTRIES-JP,KR,AU}"
STATE_ROOT="${VPN_SLOT_STATE_ROOT:-/var/lib/vpn-slots}"
TCP443_POLICY="${VPN_SLOT_TCP443_POLICY:-prefer}"
LOCK="${VPN_SLOT_LOCK:-/run/srvus-vless-node.lock}"
GUARDIAN_LOCK="${VPN_SLOT_GUARDIAN_LOCK:-/run/srvus-vless-node.guardian.lock}"
BOOTSTRAP_LOCK="${VPN_SLOT_BOOTSTRAP_LOCK:-/run/srvus-vless-node.bootstrap.lock}"

# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

log() { printf '[bootstrap] %s\n' "$*"; }

if ! validate_country_config "$SCRIPT_DIR" "$COUNTRIES"; then
  log "invalid VPN_SLOT_COUNTRIES=$COUNTRIES; refusing to start"
  exit 2
fi
if ! validate_tcp443_policy "$SCRIPT_DIR" "$TCP443_POLICY"; then
  log "invalid VPN_SLOT_TCP443_POLICY=$TCP443_POLICY; refusing to start"
  exit 2
fi

# Serialize bootstrap calls from postStart, postAttach and cron. The descriptor
# is closed before launching the long-lived guardian so it cannot hold this
# lock after bootstrap exits.
exec 7>"$BOOTSTRAP_LOCK"
chmod 600 "$BOOTSTRAP_LOCK" || true
if ! flock -n 7; then
  if [ "${VPN_SLOT_QUIET:-0}" != "1" ]; then
    log 'bootstrap already running'
  fi
  exit 0
fi

mkdir -p "$STATE_ROOT" "$WORKSPACE/.node-state"
chmod 700 "$STATE_ROOT" "$WORKSPACE/.node-state"
# Cron opens the redirection target with its own umask before this script
# runs; normalize the log mode and keep it private for subsequent runs.
touch "$STATE_ROOT/bootstrap.log"
chmod 600 "$STATE_ROOT/bootstrap.log" || true
touch "$STATE_ROOT/supervisor.log"
chmod 600 "$STATE_ROOT/supervisor.log" || true

install_cron_guard() {
  if ! command -v cron >/dev/null 2>&1 && [ ! -x /usr/sbin/cron ]; then
    return 0
  fi
  [ -d /etc/cron.d ] || return 0
  local cron_file="/etc/cron.d/srvus-vless-node"
  local script_quoted state_quoted countries_env tcp443_env state_env lock_env guardian_lock_env bootstrap_lock_env desired
  printf -v script_quoted '%q' "$SCRIPT_DIR/bootstrap.sh"
  printf -v state_quoted '%q' "$STATE_ROOT"
  printf -v countries_env '%q' "$COUNTRIES"
  printf -v tcp443_env '%q' "$TCP443_POLICY"
  printf -v state_env '%q' "$STATE_ROOT"
  printf -v lock_env '%q' "$LOCK"
  printf -v guardian_lock_env '%q' "$GUARDIAN_LOCK"
  printf -v bootstrap_lock_env '%q' "$BOOTSTRAP_LOCK"
  desired="# Managed by bootstrap.sh: restart the guardian if it ever stops.
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
* * * * * root umask 077; VPN_SLOT_QUIET=1 /usr/bin/env VPN_SLOT_COUNTRIES=${countries_env} VPN_SLOT_TCP443_POLICY=${tcp443_env} VPN_SLOT_STATE_ROOT=${state_env} VPN_SLOT_LOCK=${lock_env} VPN_SLOT_GUARDIAN_LOCK=${guardian_lock_env} VPN_SLOT_BOOTSTRAP_LOCK=${bootstrap_lock_env} /bin/bash ${script_quoted} >>${state_quoted}/bootstrap.log 2>&1
"
  if [ ! -f "$cron_file" ] || [ "$(cat "$cron_file" 2>/dev/null || true)" != "${desired%$'\n'}" ]; then
    printf '%s' "$desired" >"$cron_file"
    chmod 644 "$cron_file"
  fi
  if ! pgrep -x cron >/dev/null 2>&1; then
    # Close the bootstrap lock descriptor before spawning cron. Otherwise the
    # long-lived cron daemon inherits fd 7, holds the lock forever, and every
    # later cron bootstrap exits as "already running" without recovering a
    # stopped guardian.
    if command -v service >/dev/null 2>&1; then
      service cron start >/dev/null 2>&1 7>&- || true
    fi
    if ! pgrep -x cron >/dev/null 2>&1 && [ -x /usr/sbin/cron ]; then
      /usr/sbin/cron >/dev/null 2>&1 7>&- || true
    fi
  fi
}

install_cron_guard

touch "$LOCK" "$GUARDIAN_LOCK"
chmod 600 "$LOCK" "$GUARDIAN_LOCK"
if ! flock -n "$GUARDIAN_LOCK" true 2>/dev/null; then
  if [ "${VPN_SLOT_QUIET:-0}" != "1" ]; then
    log 'guardian already running'
  fi
  exit 0
fi

# Establish the direct node, ingress, tunnels and initial links immediately.
# Failures are logged and retried by the supervision chain.
if ! timeout 60 python3 -m vpnslots \
  --countries "$COUNTRIES" \
  --state-root "$STATE_ROOT" \
  --workspace "$WORKSPACE" ensure 7>&-; then
  log 'initial ensure reported errors; supervision chain will retry'
fi

setsid nohup env \
  PYTHONPATH="$PYTHONPATH" \
  VPN_SLOT_COUNTRIES="$COUNTRIES" \
  VPN_SLOT_STATE_ROOT="$STATE_ROOT" \
  VPN_SLOT_LOCK="$LOCK" \
  VPN_SLOT_GUARDIAN_LOCK="$GUARDIAN_LOCK" \
  bash "$SCRIPT_DIR/guardian.sh" \
  >>"$STATE_ROOT/supervisor.log" 2>&1 </dev/null 7>&- &

for _ in $(seq 1 50); do
  if ! flock -n "$GUARDIAN_LOCK" true 2>/dev/null; then
    log "guardian started for $COUNTRIES"
    exit 0
  fi
  sleep 0.2
done

log 'guardian did not acquire its lock within 10s'
exit 0
