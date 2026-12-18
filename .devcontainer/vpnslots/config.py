"""Slot configuration and path derivation.

The engine is configuration-driven: a slot is a country, an isolated namespace,
and a private set of ports and state files. Nothing is shared between slots
except the host control plane. The default country set is the three measured
stable slots and never exceeds the three-country-slot limit used here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_COUNTRIES = ("JP", "KR", "AU")
SUPPORTED_COUNTRIES = ("JP", "KR", "AU")
# Stable numeric indices preserve live per-slot ports, subnets and state paths.
COUNTRY_INDEX = {"JP": 1, "AU": 2, "KR": 3}
MAX_SLOTS = 3
DEFAULT_STATE_ROOT = Path("/var/lib/vpn-slots")
# .devcontainer/vpnslots/config.py -> repository root.
DEFAULT_WORKSPACE = Path(__file__).resolve().parents[2]
DEFAULT_NETNS_PREFIX = "netns"
DEFAULT_SUBNET_BASE = "10.210.0.0/16"
DEFAULT_BASE_PORTS = {
    "xray": 10100,
    "socks": 10800,
    "probe": 10900,
}
DEFAULT_CHECK_EVERY = 20
DEFAULT_FAIL_THRESHOLD = 2
DEFAULT_START_TIMEOUT = 10
DEFAULT_BAN_TTL = 3600
DEFAULT_MAX_BANS = 8
TCP443_POLICIES = ("off", "prefer", "require")
DEFAULT_TCP443_POLICY = "prefer"
TCP443_POLICY_ENV = "VPN_SLOT_TCP443_POLICY"


def normalize_tcp443_policy(value: str | None) -> str:
    """Validate the OpenVPN TCP/443 candidate preference policy."""
    if value is None or not str(value).strip():
        return DEFAULT_TCP443_POLICY
    policy = str(value).strip().lower()
    if policy not in TCP443_POLICIES:
        raise ValueError(
            f"unsupported TCP/443 policy: {value!r} "
            f"(supported: {', '.join(TCP443_POLICIES)})"
        )
    return policy


def tcp443_policy_from_env(env: dict[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    return normalize_tcp443_policy(source.get(TCP443_POLICY_ENV))


def _parse_country_list(value: str) -> tuple[str, ...]:
    countries = tuple(c.strip().upper() for c in value.split(",") if c.strip())
    if not countries:
        raise ValueError("at least one country is required")
    if len(set(countries)) != len(countries):
        raise ValueError("duplicate country in slot list")
    if len(countries) > MAX_SLOTS:
        raise ValueError(f"at most {MAX_SLOTS} country slots are supported")
    for country in countries:
        if country not in SUPPORTED_COUNTRIES:
            raise ValueError(
                f"unsupported country code: {country} "
                f"(supported: {', '.join(SUPPORTED_COUNTRIES)})"
            )
    return countries


@dataclass(frozen=True)
class SlotConfig:
    country: str
    index: int
    state_dir: Path
    netns: str
    host_veth: str
    ns_veth: str
    host_ip: str
    ns_ip: str
    subnet: str
    xray_port: int
    socks_port: int
    probe_ns: str
    probe_host_veth: str
    probe_ns_veth: str
    probe_host_ip: str
    probe_ns_ip: str
    probe_subnet: str
    check_every: int = DEFAULT_CHECK_EVERY
    fail_threshold: int = DEFAULT_FAIL_THRESHOLD
    start_timeout: int = DEFAULT_START_TIMEOUT
    ban_ttl: int = DEFAULT_BAN_TTL
    max_bans: int = DEFAULT_MAX_BANS
    tcp443_policy: str = DEFAULT_TCP443_POLICY
    workspace: Path = DEFAULT_WORKSPACE
    test_mode: bool = False

    @property
    def state_root(self) -> Path:
        return self.state_dir.parent

    @property
    def current_ovpn(self) -> Path:
        return self.state_dir / "current.ovpn"

    @property
    def current_json(self) -> Path:
        return self.state_dir / "current.json"

    @property
    def banned_json(self) -> Path:
        return self.state_dir / "banned.json"

    @property
    def status_json(self) -> Path:
        return self.state_dir / "status.json"

    @property
    def probe_json(self) -> Path:
        return self.state_dir / "probe.json"

    @property
    def openvpn_log(self) -> Path:
        return self.state_dir / "openvpn.log"

    @property
    def openvpn_pid(self) -> Path:
        return self.state_dir / "openvpn.pid"

    @property
    def lock_file(self) -> Path:
        return self.state_dir / "slot.lock"

    @property
    def socks_json(self) -> Path:
        return self.state_dir / "socks.json"

    @property
    def socks_log(self) -> Path:
        return self.state_dir / "socks.log"

    @property
    def socks_pid(self) -> Path:
        return self.state_dir / "socks.pid"

    @property
    def tunnel_log(self) -> Path:
        return self.state_dir / "srvus.log"

    @property
    def hostname_file(self) -> Path:
        return self.state_dir / "hostname"

    @property
    def key_file(self) -> Path:
        return self.state_dir / "id_ed25519_srvus"

    @property
    def ws_path(self) -> str:
        return f"/vless-{self.country.lower()}"

    def ensure(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        os.chmod(self.state_dir.parent, 0o700)


def _subnet_for(base: str, index: int) -> tuple[str, str, str]:
    # base is a /16; allocate one /30 per slot. 10.210.0.0/16 -> 10.210.<i>.0/30.
    network = base.split("/")[0]
    octets = network.split(".")
    if len(octets) != 4:
        raise ValueError(f"invalid subnet base: {base}")
    third = int(octets[2]) + index
    if third > 255:
        raise ValueError("subnet base exhausted")
    prefix = f"{octets[0]}.{octets[1]}.{third}"
    return f"{prefix}.0/30", f"{prefix}.1", f"{prefix}.2"


def make_slot(
    country: str,
    index: int,
    *,
    state_root: Path | str = DEFAULT_STATE_ROOT,
    netns_prefix: str = DEFAULT_NETNS_PREFIX,
    subnet_base: str = DEFAULT_SUBNET_BASE,
    probe_subnet_base: str = "10.250.0.0/16",
    test_mode: bool = False,
    base_ports: dict[str, int] | None = None,
    workspace: Path | str | None = None,
    tcp443_policy: str | None = None,
) -> SlotConfig:
    country = country.upper()
    if country not in SUPPORTED_COUNTRIES:
        raise ValueError(f"unsupported country code: {country}")
    policy = normalize_tcp443_policy(
        tcp443_policy if tcp443_policy is not None else tcp443_policy_from_env()
    )
    root = Path(state_root)
    ports = dict(DEFAULT_BASE_PORTS)
    if base_ports:
        ports.update(base_ports)
    if test_mode:
        ports = {k: v + 1000 for k, v in ports.items()}
    subnet, host_ip, ns_ip = _subnet_for(subnet_base, index)
    p_subnet, p_host_ip, p_ns_ip = _subnet_for(probe_subnet_base, index)
    c = country.lower()
    ns = f"{netns_prefix}-{c}"
    return SlotConfig(
        country=country,
        index=index,
        state_dir=root / c,
        netns=ns,
        host_veth=f"{ns}-h",
        ns_veth=f"{ns}-n",
        host_ip=host_ip,
        ns_ip=ns_ip,
        subnet=subnet,
        xray_port=ports["xray"] + index,
        socks_port=ports["socks"] + index,
        probe_ns=f"{ns}-probe",
        probe_host_veth=f"{ns}-ph",
        probe_ns_veth=f"{ns}-pn",
        probe_host_ip=p_host_ip,
        probe_ns_ip=p_ns_ip,
        probe_subnet=p_subnet,
        test_mode=test_mode,
        workspace=Path(workspace) if workspace else DEFAULT_WORKSPACE,
        tcp443_policy=policy,
    )


def make_slots(
    countries: str | tuple[str, ...] = DEFAULT_COUNTRIES,
    **kwargs,
) -> list[SlotConfig]:
    if isinstance(countries, str):
        value = countries
    else:
        value = ",".join(countries)
    parsed = _parse_country_list(value)
    return [make_slot(c, COUNTRY_INDEX[c], **kwargs) for c in parsed]
