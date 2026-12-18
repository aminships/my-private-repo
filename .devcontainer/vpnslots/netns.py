"""Isolated namespace lifecycle for one country slot.

Each slot owns a /30 veth pair and a separate NAT rule. Tests use a distinct
prefix and subnet so they cannot collide with live slot namespaces.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .config import SlotConfig


def run(argv: list[str], *, check: bool = False, timeout: int = 20,
        input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        text=True,
        capture_output=True,
        check=check,
        timeout=timeout,
        input=input_text,
    )


def _iptables_backends() -> list[str]:
    # Containers can have both nftables-backed iptables and legacy iptables
    # tables active. Packets traverse both, so rules must exist in each.
    backends = ["iptables"]
    if shutil.which("iptables-legacy") and run(["iptables-legacy", "-S"]).returncode == 0:
        backends.append("iptables-legacy")
    return backends


def _iptables_ensure(table: str, chain: str, *spec: str) -> None:
    for binary in _iptables_backends():
        if run([binary, "-t", table, "-C", chain, *spec]).returncode != 0:
            run([binary, "-t", table, "-A", chain, *spec])


def _iptables_remove(table: str, chain: str, *spec: str) -> None:
    for binary in _iptables_backends():
        run([binary, "-t", table, "-D", chain, *spec])


def _has_ipv4_address(output: str, ip: str) -> bool:
    return any(
        "/" in token and token.split("/", 1)[0] == ip
        for token in output.split()
    )


def _root_ok() -> bool:
    return os.geteuid() == 0


def _ensure_tun() -> None:
    if os.path.exists("/dev/net/tun"):
        return
    os.makedirs("/dev/net", exist_ok=True)
    subprocess.run(["mknod", "/dev/net/tun", "c", "10", "200"], check=False)
    try:
        os.chmod("/dev/net/tun", 0o600)
    except OSError:
        pass


@dataclass
class Netns:
    name: str
    host_veth: str
    ns_veth: str
    host_ip: str
    ns_ip: str
    subnet: str
    # VPN Gate pushes 10.211.254.254 as the in-tunnel resolver; some relays
    # filter direct queries to public resolvers even while the tunnel is up.
    # Prefer the pushed resolver, then fall back to public DNS.
    dns: tuple[str, ...] = ("10.211.254.254", "1.1.1.1", "8.8.8.8")

    def exists(self) -> bool:
        return run(["ip", "netns", "exec", self.name, "true"]).returncode == 0

    def up(self) -> None:
        if not _root_ok():
            raise PermissionError("network namespace setup requires root")
        _ensure_tun()
        if not self.exists():
            run(["ip", "link", "del", self.host_veth])
            run(["ip", "netns", "del", self.name])
            stale = Path("/run/netns") / self.name
            if stale.exists():
                stale.unlink()
            res = run(["ip", "netns", "add", self.name])
            if res.returncode != 0:
                raise RuntimeError(f"cannot create netns {self.name}: {res.stderr.strip()}")
        if (run(["ip", "link", "show", self.host_veth]).returncode != 0
                or run(["ip", "netns", "exec", self.name, "ip", "link", "show", self.ns_veth]).returncode != 0):
            run(["ip", "link", "del", self.host_veth])
            # A stale device on only one side must not make the new peer move
            # fail with EEXIST inside the namespace.
            run(["ip", "netns", "exec", self.name, "ip", "link", "del", self.ns_veth])
            res = run(["ip", "link", "add", self.host_veth, "type", "veth", "peer", "name", self.ns_veth])
            if res.returncode != 0:
                raise RuntimeError(f"cannot create veth for {self.name}: {res.stderr.strip()}")
            res = run(["ip", "link", "set", self.ns_veth, "netns", self.name])
            if res.returncode != 0:
                raise RuntimeError(f"cannot move veth into {self.name}: {res.stderr.strip()}")

        # up() is called every health cycle. Flushing an address that is already
        # correct would break the established OpenVPN TCP control connection.
        host_addr = run(["ip", "-4", "-o", "addr", "show", "dev", self.host_veth])
        if not _has_ipv4_address(host_addr.stdout, self.host_ip):
            run(["ip", "addr", "flush", "dev", self.host_veth])
            run(["ip", "addr", "replace", f"{self.host_ip}/30", "dev", self.host_veth], check=True)
        run(["ip", "link", "set", self.host_veth, "up"], check=True)
        ns_addr = self.exec(["ip", "-4", "-o", "addr", "show", "dev", self.ns_veth])
        if not _has_ipv4_address(ns_addr.stdout, self.ns_ip):
            self.exec(["ip", "addr", "flush", "dev", self.ns_veth])
            run(["ip", "netns", "exec", self.name, "ip", "addr", "replace", f"{self.ns_ip}/30", "dev", self.ns_veth], check=True)
        run(["ip", "netns", "exec", self.name, "ip", "link", "set", self.ns_veth, "up"], check=True)
        run(["ip", "netns", "exec", self.name, "ip", "link", "set", "lo", "up"], check=True)

        resolver = Path("/etc/netns") / self.name / "resolv.conf"
        resolver.parent.mkdir(parents=True, exist_ok=True)
        resolver.write_text(
            f"nameserver {self.dns[0]}\nnameserver {self.dns[1]}\n",
            encoding="utf-8",
        )
        self.ensure_nat()

    def ensure_nat(self) -> None:
        egress = default_egress()
        if not egress:
            raise RuntimeError("host has no IPv4 default route")
        run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        _iptables_ensure("filter", "FORWARD", "-s", self.subnet, "-j", "ACCEPT")
        _iptables_ensure("filter", "FORWARD", "-d", self.subnet, "-j", "ACCEPT")
        _iptables_ensure("nat", "POSTROUTING", "-s", self.subnet, "-o", egress, "-j", "MASQUERADE")

    def down(self) -> None:
        if not _root_ok():
            return
        egress = default_egress()
        if egress:
            _iptables_remove("nat", "POSTROUTING", "-s", self.subnet, "-o", egress, "-j", "MASQUERADE")
        _iptables_remove("filter", "FORWARD", "-s", self.subnet, "-j", "ACCEPT")
        _iptables_remove("filter", "FORWARD", "-d", self.subnet, "-j", "ACCEPT")
        run(["ip", "netns", "del", self.name])
        run(["ip", "link", "del", self.host_veth])
        resolver_dir = Path("/etc/netns") / self.name
        try:
            (resolver_dir / "resolv.conf").unlink()
            resolver_dir.rmdir()
        except OSError:
            pass

    def exec(self, argv: list[str], *, timeout: int = 20) -> subprocess.CompletedProcess:
        return run(["ip", "netns", "exec", self.name, *argv], timeout=timeout)

    def flush_default(self) -> None:
        # OpenVPN may install either a plain default route or the split
        # 0.0.0.0/1 + 128.0.0.0/1 pair. Remove both forms; keep the relay /32
        # route and the veth link so the next handshake can start.
        for spec in ("default", "0.0.0.0/1", "128.0.0.0/1"):
            run(["ip", "netns", "exec", self.name, "ip", "route", "del", spec])

    def relay_route(self, relay_ip: str) -> None:
        run([
            "ip", "netns", "exec", self.name, "ip", "route", "replace",
            f"{relay_ip}/32", "via", self.host_ip, "dev", self.ns_veth,
        ], check=True)

    def has_default(self) -> bool:
        res = self.exec(["ip", "route", "show"])
        if res.returncode != 0:
            return False
        for line in res.stdout.splitlines():
            parts = line.split()
            if parts and parts[0] in {"default", "0.0.0.0/1", "128.0.0.0/1"}:
                return True
        return False

    def socks_open(self, port: int, timeout: float = 1.0) -> bool:
        res = self.exec(["timeout", str(timeout), "bash", "-c", f"exec 3<>/dev/tcp/{self.ns_ip}/{port}"])
        return res.returncode == 0

    def dns_udp_ok(self, timeout: float = 2.0, attempts: int = 3) -> bool:
        code = r'''
import random, socket, struct, sys
tid = random.getrandbits(16)
q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
for label in "example.com".split("."):
    q += bytes([len(label)]) + label.encode()
q += b"\x00" + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(float(sys.argv[1]))
try:
    s.sendto(q, (sys.argv[2], 53))
    r, _ = s.recvfrom(2048)
except OSError:
    sys.exit(1)
sys.exit(0 if len(r) > 12 and r[:2] == q[:2] else 1)
'''
        # UDP is lossy and a single resolver can rate-limit repeated probes.
        # Rotate across the configured servers and retry before declaring the
        # DNS path down.
        servers = self.dns or ("1.1.1.1",)
        for index in range(max(1, attempts)):
            server = servers[index % len(servers)]
            res = self.exec(["python3", "-c", code, str(timeout), server])
            if res.returncode == 0:
                return True
        return False

    def tcp_ok(self, target: str, timeout: int = 6) -> bool:
        host, _, port = target.partition(":")
        port = port or "443"
        res = self.exec(["timeout", str(timeout), "bash", "-c", f"exec 3<>/dev/tcp/{host}/{port}"])
        return res.returncode == 0


def default_egress() -> str:
    res = run(["ip", "-4", "route", "show", "default"])
    for line in res.stdout.splitlines():
        parts = line.split()
        for i, part in enumerate(parts):
            if part == "dev" and i + 1 < len(parts):
                return parts[i + 1]
    return ""


def slot_netns(slot: SlotConfig) -> Netns:
    return Netns(slot.netns, slot.host_veth, slot.ns_veth, slot.host_ip, slot.ns_ip, slot.subnet)


def probe_netns(slot: SlotConfig) -> Netns:
    return Netns(
        slot.probe_ns,
        slot.probe_host_veth,
        slot.probe_ns_veth,
        slot.probe_host_ip,
        slot.probe_ns_ip,
        slot.probe_subnet,
    )


def wait_for(predicate, timeout: float, interval: float = 0.25) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False
