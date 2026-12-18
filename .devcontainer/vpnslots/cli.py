"""Command line interface for the direct node and multi-slot engine."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from pathlib import Path

from . import direct, enhanced, gateway, links, process, public_subscription
from .api import fetch_candidates, rank_candidates
from .bans import BanStore
from .config import (
    DEFAULT_COUNTRIES,
    DEFAULT_STATE_ROOT,
    DEFAULT_WORKSPACE,
    SlotConfig,
    make_slots,
)
from .daemon import run_daemon
from .engine import SlotEngine
from .prober import ProbeResult, probe_candidates
from .state import write_json


def build_slots(args) -> list[SlotConfig]:
    return make_slots(
        args.countries,
        state_root=args.state_root,
        netns_prefix=args.netns_prefix,
        subnet_base=args.subnet_base,
        test_mode=args.test_mode,
        workspace=args.workspace,
        tcp443_policy=getattr(args, "tcp443_policy", None),
    )


def cmd_render(args) -> int:
    slots = build_slots(args)
    path = gateway.render(slots, args.state_root)
    ok, output = gateway.validate(path)
    print(json.dumps({
        "config": str(path),
        "valid": ok,
        "slots": [s.country for s in slots],
        "ports": {s.country: s.xray_port for s in slots},
    }, indent=2))
    if not ok:
        print(output, file=sys.stderr)
        return 1
    return 0


def cmd_probe(args) -> int:
    slots = build_slots(args)
    all_results = {}
    for slot in slots:
        slot.ensure()
        bans = BanStore(slot.banned_json, slot.ban_ttl, slot.max_bans)
        try:
            candidates = rank_candidates(
                fetch_candidates(slot.country),
                banned=bans.active() | bans.active_ips(),
                tcp443_policy=slot.tcp443_policy,
            )
        except Exception as exc:  # noqa: BLE001
            all_results[slot.country] = {"error": str(exc), "results": []}
            continue
        if not candidates:
            all_results[slot.country] = {"error": "no candidates", "results": []}
            continue
        results = probe_candidates(
            slot, candidates,
            top_n=args.top_n,
            do_throughput=not args.no_throughput,
        )
        for result in results:
            result.candidate["config_text"] = next(
                (c.config_text for c in candidates
                 if c.fingerprint == result.candidate.get("fingerprint")), ""
            )
        write_json(slot.probe_json, {
            "country": slot.country,
            "updated": int(time.time()),
            "results": [r.as_dict() for r in results],
        })
        all_results[slot.country] = {
            "results": [_public_probe(r) for r in results],
        }
    print(json.dumps(all_results, indent=2))
    return 0 if any(v.get("results") for v in all_results.values()) else 1


def _public_probe(result: ProbeResult) -> dict:
    value = result.as_dict()
    candidate = value.get("candidate", {})
    candidate.pop("config_text", None)
    return value


def cmd_ensure(args) -> int:
    slots = build_slots(args)
    errors = []
    direct_info = {}
    try:
        direct_info = direct.ensure_direct(args.workspace)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"direct: {exc}")
        direct_info = direct.status(args.workspace)
    gateway_info = {}
    try:
        gateway_info = gateway.ensure_ready(slots, args.state_root)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"slots: {exc}")
    path, count = links.write_all_links(args.workspace, slots)
    enhanced_info = {}
    try:
        enhanced_info = enhanced.ensure_enhanced(
            args.workspace, slots, args.state_root, start=True, log=print,
        )
    except Exception as exc:  # noqa: BLE001 - enhanced failures are isolated
        enhanced_info = {
            "valid": False,
            "running": False,
            "error": str(exc)[:200],
        }
    print(json.dumps({
        "direct": direct_info,
        "gateway": gateway_info,
        "links": {"path": str(path), "count": count},
        "enhanced": enhanced_info,
        "errors": errors,
    }, indent=2))
    return 1 if errors else 0


def cmd_daemon(args) -> int:
    return run_daemon(build_slots(args), workspace=args.workspace)


def cmd_run(args) -> int:
    slots = build_slots(args)
    engines = [SlotEngine(slot) for slot in slots]
    stop = {"flag": False}

    def _stop(_signum=None, _frame=None):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    if args.once:
        for engine in engines:
            print(f"{engine.slot.country}: {engine.run_cycle()}")
        return 0
    import threading

    threads = []
    for engine in engines:
        thread = threading.Thread(
            target=engine.loop,
            args=(lambda: stop["flag"],),
            name=f"slot-{engine.slot.country}",
            daemon=True,
        )
        thread.start()
        threads.append(thread)
    while not stop["flag"]:
        time.sleep(1)
    return 0


def cmd_status(args) -> int:
    slots = build_slots(args)
    payload = {
        "direct": direct.status(args.workspace),
        "slots": gateway.status(slots),
        "links": {
            "path": str(links.link_path(args.workspace)),
            "count": len(links.read_links(args.workspace)),
        },
        "enhanced": enhanced.status_enhanced(slots, args.workspace, args.state_root),
    }
    print(json.dumps(payload, indent=2))
    return 0


def cmd_apply(args) -> int:
    slots = build_slots(args)
    info = gateway.ensure_ready(slots, args.state_root)
    hosts = gateway.wait_hostnames(slots, timeout=args.wait)
    path, count = links.write_all_links(args.workspace, slots)
    print(json.dumps({
        **info,
        "hostnames_ready": len(hosts),
        "countries": sorted(hosts),
        "links": {"path": str(path), "count": count},
    }, indent=2))
    return 0 if len(hosts) == len(slots) else 2


def cmd_stop(args) -> int:
    slots = build_slots(args)
    # Stop the supervision chain and daemon first so the supervisor cannot
    # recreate services while the operator is intentionally taking the stack down.
    guardian = Path(__file__).resolve().parents[1] / "guardian.sh"
    supervisor = Path(__file__).resolve().parents[1] / "supervisor.sh"
    process.terminate_pids(process.pids_for_script(guardian))
    process.terminate_pids(process.pids_for_script(supervisor))
    process.terminate_pids(process.pids_for_daemon())
    for name in ("guardian.pid", "supervisor.pid"):
        (args.state_root / name).unlink(missing_ok=True)

    gateway.stop_tunnels(slots)
    gateway.stop_xray(args.state_root / "xray.json")
    direct.stop_tunnel(args.workspace)
    direct.stop_xray(args.workspace)
    for slot in slots:
        engine = SlotEngine(slot)
        engine.stop_openvpn()
        engine.stop_socks()
        engine.set_state("STOPPED", reason="operator stop")
    links.link_path(args.workspace).unlink(missing_ok=True)
    try:
        enhanced.stop_enhanced(args.workspace, args.state_root)
    except Exception as exc:  # noqa: BLE001 - never block legacy stop
        print(f"enhanced stop warning: {exc}", file=sys.stderr)
    print("stopped direct node, slot tunnels/ingress, slot engines and supervision chain")
    return 0


def cmd_links(args) -> int:
    slots = build_slots(args)
    path, count = links.write_all_links(args.workspace, slots)
    print(f"wrote {path} ({count} links)")
    return 0


def cmd_enhanced_render(args) -> int:
    slots = build_slots(args)
    try:
        info = enhanced.render_enhanced(slots, args.workspace, args.state_root)
    except Exception as exc:  # noqa: BLE001
        print(f"vpnslots: enhanced render failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info, indent=2))
    return 0


def cmd_enhanced_apply(args) -> int:
    slots = build_slots(args)
    try:
        info = enhanced.ensure_enhanced(
            args.workspace, slots, args.state_root, start=True, log=print,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"vpnslots: enhanced apply failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info, indent=2))
    return 0


def cmd_enhanced_links(args) -> int:
    slots = build_slots(args)
    try:
        info = enhanced.render_enhanced(slots, args.workspace, args.state_root)
    except Exception as exc:  # noqa: BLE001
        print(f"vpnslots: enhanced links failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "links": info.get("links", {}),
        "transports": info.get("variants", []),
        "omitted": info.get("omitted", []),
        "public": info.get("public", {}),
    }, indent=2))
    return 0


def cmd_enhanced_status(args) -> int:
    slots = build_slots(args)
    print(json.dumps(
        enhanced.status_enhanced(slots, args.workspace, args.state_root),
        indent=2,
    ))
    return 0


def cmd_enhanced_verify(args) -> int:
    slots = build_slots(args)
    report = enhanced.verify_enhanced(
        slots, args.workspace, args.state_root, smoke=args.smoke,
    )
    print(json.dumps(report, indent=2))
    return 0 if report.get("ok") else 1


def cmd_enhanced_subscription_url(args) -> int:
    slots = build_slots(args)
    workspace = Path(args.workspace)
    state_root = Path(args.state_root)
    root = enhanced.enhanced_root(state_root)
    try:
        if getattr(args, "rotate", None):
            public_subscription.rotate_token(workspace, root, args.rotate)
        enhanced.refresh_enhanced_links(workspace, slots, state_root)
        urls = public_subscription.current_urls(workspace, root)
    except Exception as exc:  # noqa: BLE001 - explicit operator command
        reason = public_subscription._safe_reason(exc) or "unknown error"
        print(f"vpnslots: subscription unavailable: {reason}", file=sys.stderr)
        return 1
    print("\n".join(urls))
    return 0


def cmd_verify(args) -> int:
    from .verify import run_verification
    return run_verification(build_slots(args), args)


def cmd_verify_live(args) -> int:
    from .livecheck import verify_live
    _, ok = verify_live(build_slots(args), args.workspace, args.json)
    return 0 if ok else 1


def cmd_livecheck(args) -> int:
    from .livecheck import run_live
    payload = run_live(build_slots(args), args.json)
    ok = all(
        row["hostname_resolves"] and row["socks_exit"] and row["dns_udp"]
        and row.get("exit_matches_country")
        for row in payload["slots"]
    )
    return 0 if ok else 1


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--countries", default=",".join(DEFAULT_COUNTRIES))
    parser.add_argument("--state-root", type=Path, default=DEFAULT_STATE_ROOT)
    parser.add_argument("--netns-prefix", default="netns")
    parser.add_argument("--subnet-base", default="10.210.0.0/16")
    parser.add_argument("--test-mode", action="store_true")
    parser.add_argument("--workspace", type=Path, default=DEFAULT_WORKSPACE)
    parser.add_argument(
        "--tcp443-policy",
        default=None,
        help="OpenVPN TCP/443 preference: off, prefer (default) or require "
             "(default: VPN_SLOT_TCP443_POLICY or prefer)",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vpnslots", description=__doc__)
    _add_common(parser)
    subs = parser.add_subparsers(dest="command", required=True)
    for name, help_text, func in (
        ("ensure", "ensure direct + slots ingress/tunnels and refresh ALL-LINKS.txt", cmd_ensure),
        ("daemon", "run the unified long-lived supervisor", cmd_daemon),
    ):
        p = subs.add_parser(name, help=help_text)
        p.set_defaults(func=func)

    p = subs.add_parser("render", help="render and validate the slots Xray config")
    p.set_defaults(func=cmd_render)

    p = subs.add_parser("probe", help="run the active prober ladder")
    p.add_argument("--top-n", type=int, default=6)
    p.add_argument("--no-throughput", action="store_true")
    p.set_defaults(func=cmd_probe)

    p = subs.add_parser("run", help="run slot state machines in the foreground")
    p.add_argument("--once", action="store_true")
    p.set_defaults(func=cmd_run)

    p = subs.add_parser("status", help="show direct node, slot and link status")
    p.set_defaults(func=cmd_status)

    p = subs.add_parser("apply", help="start slot ingress and per-slot srv.us tunnels")
    p.add_argument("--wait", type=int, default=60)
    p.set_defaults(func=cmd_apply)

    p = subs.add_parser("stop", help="stop slot tunnels, ingress and slot processes")
    p.set_defaults(func=cmd_stop)

    p = subs.add_parser("links", help="refresh ALL-LINKS.txt (raw VLESS URIs)")
    p.set_defaults(func=cmd_links)

    p = subs.add_parser(
        "enhanced-render",
        help="render and validate the isolated enhanced Xray config and links",
    )
    p.set_defaults(func=cmd_enhanced_render)

    p = subs.add_parser(
        "enhanced-apply",
        help="apply/start the enhanced Xray stack and temporary public tunnels",
    )
    p.set_defaults(func=cmd_enhanced_apply)

    p = subs.add_parser(
        "enhanced-links",
        help="refresh ENHANCED-LINKS.txt/.json and ENHANCED-PUBLIC-LINKS.txt",
    )
    p.set_defaults(func=cmd_enhanced_links)

    p = subs.add_parser(
        "enhanced-status",
        help="show isolated enhanced stack config/process/link status",
    )
    p.set_defaults(func=cmd_enhanced_status)

    p = subs.add_parser(
        "enhanced-verify",
        help="verify enhanced isolation, config, public links and optional smoke",
    )
    p.add_argument("--smoke", action="store_true")
    p.set_defaults(func=cmd_enhanced_verify)

    p = subs.add_parser(
        "enhanced-subscription-url",
        help="print operator-only srv.us subscription URLs using persisted tokens",
    )
    p.add_argument(
        "--rotate",
        choices=public_subscription.VIEWS,
        help="rotate one view's persisted token before printing URLs",
    )
    p.set_defaults(func=cmd_enhanced_subscription_url)

    p = subs.add_parser("verify", help="run the slot isolation and state-machine checklist")
    p.add_argument("--live", action="store_true")
    p.add_argument("--json", type=Path)
    p.set_defaults(func=cmd_verify)

    p = subs.add_parser("verify-live", help="verify direct node and every slot over public endpoints")
    p.add_argument("--json", type=Path)
    p.set_defaults(func=cmd_verify_live)

    p = subs.add_parser("livecheck", help="end-to-end public VLESS/DNS check per slot")
    p.add_argument("--json", type=Path)
    p.set_defaults(func=cmd_livecheck)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        print(f"vpnslots: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
