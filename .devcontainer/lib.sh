#!/usr/bin/env bash
# Shared configuration validation for the supervision entry points.

validate_country_config() {
  local script_dir="$1"
  local countries="$2"
  local err
  if ! err="$(PYTHONPATH="$script_dir${PYTHONPATH:+:$PYTHONPATH}" \
    python3 - "$countries" <<'PY' 2>&1
import sys
from vpnslots.config import make_slots
try:
    make_slots(sys.argv[1])
except ValueError as exc:
    print(exc)
    raise SystemExit(2)
PY
)"; then
    printf 'invalid VPN_SLOT_COUNTRIES=%s: %s\n' \
      "$countries" "${err:-validation failed}" >&2
    return 1
  fi
}

validate_tcp443_policy() {
  local script_dir="$1"
  local policy="$2"
  local err
  if ! err="$(PYTHONPATH="$script_dir${PYTHONPATH:+:$PYTHONPATH}" \
    python3 - "$policy" <<'PY'
import sys
from vpnslots.config import normalize_tcp443_policy
try:
    normalize_tcp443_policy(sys.argv[1])
except ValueError as exc:
    print(exc)
    raise SystemExit(2)
PY
)"; then
    printf 'invalid VPN_SLOT_TCP443_POLICY=%s: %s\n' \
      "$policy" "${err:-validation failed}" >&2
    return 1
  fi
}
