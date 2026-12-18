# srvus-vless-node

[![CI](https://github.com/amin828763-ops/srvus-vless-node/actions/workflows/ci.yml/badge.svg)](https://github.com/amin828763-ops/srvus-vless-node/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A self-starting VLESS egress stack for GitHub Codespaces. One privileged
devcontainer runs a direct egress node and up to three isolated country slots,
publishes each through its own [srv.us](https://srv.us) HTTPS tunnel, and keeps
the entire stack supervised across starts and attaches.

## Nodes

| Node | Egress path | Public endpoint |
| --- | --- | --- |
| Direct | Codespace datacenter (`freedom` outbound) | Dedicated srv.us hostname |
| Slot `JP` | Isolated namespace → OpenVPN → Japan relay | Dedicated srv.us hostname |
| Slot `KR` | Isolated namespace → OpenVPN → Korea relay | Dedicated srv.us hostname |
| Slot `AU` | Isolated namespace → OpenVPN → Australia relay | Dedicated srv.us hostname |

`ALL-LINKS.txt` (mode `600`, gitignored) is the handoff artifact. It contains
only raw `vless://` lines, one per active node, with the direct node first and
fully healthy slots after it. Comments, headers, blank lines, and unhealthy,
fail-closed, or stale slots are never written. The legacy file, ports,
namespaces, firewall rules and srv.us tunnels remain unchanged.

An optional, fully isolated **enhanced stack** publishes additional transports
and links in separate `ENHANCED-LINKS.txt` and `ENHANCED-LINKS.json` artifacts:

- Loopback-only Xray inbounds for `ws-tls`, `grpc-tls`, `httpupgrade-tls`,
  `xhttp-tls`, `reality` (or graceful `vision-tls` fallback), plus `quic`
  only when `xray run -test` accepts it.
- Self-signed local TLS certificates and private REALITY keys under
  `/var/lib/vpn-slots/enhanced/` (mode `700`, private files mode `600`); no
  legacy state, `xray.json`, or `/usr/local/etc/xray/config.json` is touched.
- Optional `cloudflared` quick/named tunnel exposure; skipped cleanly with a
  recorded reason when the binary, token or domain is missing.
- Temporary phone-testing exposure through `srv.us`, `cloudflared` quick
  tunnels and `tunnl.gg` (no email/account registration): a private loopback
  nginx proxy multiplexes the compatible enhanced variants behind each
  provider (`srv.us`: WS/HTTPUpgrade/XHTTP and gRPC; `cloudflared`: WS and
  HTTPUpgrade; `tunnl.gg`: XHTTP), with all active public links in the pure
  `vless://` list `ENHANCED-PUBLIC-LINKS.txt` (mode `600`). Unsupported
  provider/variant pairs and REALITY/raw TLS/QUIC are recorded as omitted in
  `ENHANCED-LINKS.json` because these HTTP tunnel providers terminate TLS at
  their edge (or reject/buffer the transport).
- Per-provider public handoff files in the repo root (mode `600`, gitignored):
  `srvus-links.txt` (16 links), `cloudflared-links.txt` (8),
  `tunnlgg-links.txt` (4), `ALL-PUBLIC-LINKS.txt` (28) and `metadata.json`
  (counts, hosts, health and omission reasons; no UUIDs or URIs). A background
  health thread probes each provider's public path every 30 s and restarts only
  the affected tunnel after three consecutive failures, atomically rewriting
  that provider's file when an ephemeral hostname rotates.
- Slot enhanced inbounds route only to that slot's existing namespace SOCKS
  listener; enhanced direct inbounds route to `freedom`; unmatched traffic
  defaults to `blackhole`.

## Features

- **Automatic startup and recovery.** `postStartCommand` and
  `postAttachCommand` run `.devcontainer/bootstrap.sh`. A locked guardian keeps
  one supervisor available, the supervisor keeps the Python daemon alive, and a
  cron guard restarts a missing guardian while the Codespace is running.
- **Direct egress node.** A loopback-only VLESS WebSocket inbound on port
  `10000` routes to a `freedom` outbound. A persistent reverse SSH tunnel from
  srv.us forwards directly to Xray, with no nginx hop.
- **Isolated country slots.** Each slot owns a network namespace, veth pair,
  NAT rule, OpenVPN client, UDP-capable Xray SOCKS listener, state directory,
  ed25519 key, hostname, VLESS UUID, and WebSocket path.
- **Measured relay selection.** Candidates pass TCP reachability, a real
  OpenVPN handshake, timed transfer, and TTFB scoring. Relay bans expire after a
  TTL, and a challenger is promoted only after a five-minute stabilization
  window and a score lead of more than 20%.
- **Fail-closed isolation.** A missing namespace, route, OpenVPN process, or
  SOCKS listener takes only that slot offline and removes it from
  `ALL-LINKS.txt`; it never falls back to the host route.
- **Persistent credentials.** Keys, UUIDs, WebSocket paths, and hostnames live
  in private state directories, so normal stop/start cycles keep the same
  links. Fresh workspaces generate new credentials and srv.us hostnames
  automatically.
- **Isolated enhanced transports.** A separate enhanced Xray process and state
  directory add WS, gRPC, HTTPUpgrade, XHTTP, REALITY and optional QUIC
  variants without changing legacy srv.us endpoints or routing. Enhanced link
  handoff is private (`600`): pure `vless://` URIs in `ENHANCED-LINKS.txt`,
  with metadata in `ENHANCED-LINKS.json`, refreshed alongside `ALL-LINKS.txt`.
  Temporary phone exposure writes all active srv.us/cloudflared/tunnl.gg
  supported public links (no comments or headers) to
  `ENHANCED-PUBLIC-LINKS.txt` and records unsupported pairs as omitted in the
  manifest. Per-provider files (`srvus-links.txt`, `cloudflared-links.txt`,
  `tunnlgg-links.txt`), `ALL-PUBLIC-LINKS.txt` and secret-free
  `metadata.json` are rewritten atomically on every refresh; the daemon's
  health thread probes each provider every 30 s and self-heals only the failed
  provider.
- **Private V2Ray subscriptions.** The existing srv.us HTTP hostname serves
  `/sub/<token>` views (aggregate plus one per provider) as standard padded
  Base64 of the current links with `Cache-Control: no-store` and an advisory
  `Profile-Update-Interval: 1`. Each view has a separate persisted 256-bit
  token; payloads refresh atomically with the link artifacts, empty views
  return `404`, only `GET`/`HEAD` are accepted (`405`), excess requests are
  rate-limited (`429`), and `/sub/` access/error logging is suppressed so
  tokens are not logged. `SUBSCRIPTION-URL.txt` (mode `600`, gitignored) is
  operator-only; `make enhanced-subscription-url` prints the current URLs and
  `SUB_ROTATE=<view>` rotates one token. The endpoint requires the existing
  srv.us HTTP ingress; if it is disabled or unavailable, readiness reports the
  reason and no alternative tunnel is started.
- **OpenVPN TCP/443 preference.** `VPN_SLOT_TCP443_POLICY=off|prefer|require`
  (default `prefer`) orders or restricts relay selection when TCP/443 is
  available. If `require` has no matching candidate, selection gracefully
  falls back to the legacy candidate set; healthy champions are never force
  restarted.

## Quick start

1. Create a GitHub Codespace from this repository (fork it first if you need to
   push changes).
2. Wait for the devcontainer image build and automatic bootstrap. A brand-new
   workspace allocates srv.us hostnames and probes relays, so initial startup
   can take a few minutes.
3. Check that the direct node is running and every configured slot is
   `HEALTHY`:

   ```bash
   make status
   ```

   `ALL-LINKS.txt` is created and refreshed automatically as nodes become
   healthy; unhealthy or stale slots stay absent.
4. Inspect or copy the handoff links:

   ```bash
   make links
   # or: cat ALL-LINKS.txt
   ```

   Each line is a raw `vless://` URI and can be imported into v2rayNG, v2rayN,
   Nekoray, or another VLESS-capable client.
5. Verify public connectivity from inside the Codespace:

   ```bash
   make verify
   ```

## Public handoff files

Once the enhanced stack and public tunnels are active, the repository root
contains one pure `vless://` file per provider (no headers, comments or blank
lines), plus an aggregate list and a secret-free metadata manifest. All are
mode `600` and gitignored because they contain live UUIDs and paths.

| File | Links | Contents |
| --- | --- | --- |
| `srvus-links.txt` | 16 | srv.us: 4 nodes x (`ws-tls`, `grpc-tls`, `httpupgrade-tls`, `xhttp-tls`) |
| `cloudflared-links.txt` | 8 | cloudflared quick: 4 nodes x (`ws-tls`, `httpupgrade-tls`) |
| `tunnlgg-links.txt` | 4 | tunnl.gg: 4 nodes x `xhttp-tls` |
| `ALL-PUBLIC-LINKS.txt` | 28 | all three provider files in `srvus`, `cloudflared`, `tunnlgg` order |
| `metadata.json` | — | counts, hosts, required channels, health/backoff state and omission reasons |

Import the provider file your client needs (for example only
`tunnlgg-links.txt` on a network where srv.us or Cloudflare is blocked), or
import `ALL-PUBLIC-LINKS.txt` for the full 28-link set. Links are ordered
Direct, JP, AU, KR and then `ws-tls`, `grpc-tls`, `httpupgrade-tls`,
`xhttp-tls`. Public links use port `443`, the provider hostname as SNI and
Host, and never include `allowInsecure`. XHTTP links carry
`fp=hellogolang`, `alpn=http/1.1`, `mode=auto`, `extra.noGRPCHeader=true` and
headers `User-Agent: xray-public-xhttp` plus
`tunnl-skip-browser-warning: 1`.

The provider matrix is intentionally asymmetric:

- **srv.us** carries all four variants; its single SSH connection forwards both
  the HTTP (`-R 1`) and gRPC (`-R 2`) channels, which is why gRPC is exposed
  through srv.us.
- **cloudflared quick** carries `ws-tls` and `httpupgrade-tls`; its edge
  rejects `application/grpc` (HTTP 403) and buffers XHTTP streaming responses.
- **tunnl.gg** carries only `xhttp-tls`; its edge forces a browser-User-Agent
  warning on WS/HTTPUpgrade and forwards only HTTP/1.1, so gRPC cannot work.
  XHTTP is used because its headers and `noGRPCHeader` mode pass the edge.
- REALITY, raw `vision-tls` and QUIC are omitted for every provider because
  these HTTP/SSH tunnel providers terminate TLS at their edge.

The daemon runs a health thread alongside the 5-second ensure loop. Each
provider's public host is probed at most once every 30 s (`/healthz` for HTTP
channels, HTTP/2 for the srv.us gRPC channel). Process death is still repaired
on the next 5-second ensure tick; three consecutive probe failures restart only
the affected provider (with exponential backoff of 60 s, 120 s, ... up to
600 s), rotate its ephemeral hostname and atomically rewrite its link file.
Other providers are untouched.

## How it works

```text
client --VLESS/WS/TLS--> srv.us --SSH reverse tunnel--> direct Xray 127.0.0.1:10000
                                                       --> freedom outbound

client --VLESS/WS/TLS--> srv.us --SSH reverse tunnel--> slot Xray 127.0.0.1:1010x
                                                       --> namespace SOCKS 10.210.<index>.2:1080x
                                                       --> OpenVPN tun0 --> VPN Gate relay
```

- The Codespace exposes no inbound ports. Each node keeps an outbound SSH
  reverse tunnel to srv.us, which terminates TLS and forwards WebSocket traffic
  to a loopback-only Xray inbound.
- One Xray ingress process owns all slot inbounds and routes each inbound tag
  to that slot's namespace SOCKS listener. The direct Xray process runs
  separately in the host namespace.
- Slot namespaces use independent `/30` veth subnets (`10.210.1.0/30` for JP,
  `10.210.2.0/30` for AU, `10.210.3.0/30` for KR). A namespace has no default
  route until OpenVPN installs one, so traffic fails closed when its tunnel is
  down.
- The control plane (SSH, Xray ingress, and the direct node) stays in the host
  namespace and is independent of slot health.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the component and trust
model.

## Configuration

The country set is explicit and defaults to `JP,KR,AU`; supported values are
`JP`, `KR`, and `AU`. The slot count is hard-capped at three
(`MAX_SLOTS = 3`), and duplicate, unsupported, or extra country entries are
rejected at startup: `bootstrap.sh`, `guardian.sh`, `supervisor.sh`, and the
CLI refuse to start rather than silently dropping or substituting a slot. No
fallback country is ever substituted. Do not add a fourth country slot without
written confirmation of srv.us limits and policy.

| Variable | Default | Purpose |
| --- | --- | --- |
| `VPN_SLOT_COUNTRIES` | `JP,KR,AU` | Explicit comma-separated slot countries |
| `VPN_SLOT_STATE_ROOT` | `/var/lib/vpn-slots` | Per-slot state, logs, and ingress config |
| `VPN_SLOT_LOCK` | `/run/srvus-vless-node.lock` | Supervisor lock file |
| `VPN_SLOT_GUARDIAN_LOCK` | `/run/srvus-vless-node.guardian.lock` | Guardian lock file |
| `VPN_SLOT_TCP443_POLICY` | `prefer` | Slot relay TCP/443 policy: `off`, `prefer`, or `require` |
| `ENHANCED_REALITY_SNI` | `www.microsoft.com` | REALITY spoofed SNI (`serverNames`) |
| `ENHANCED_REALITY_DEST` | `<SNI>:443` | REALITY `dest` (`host:port`) |
| `ENHANCED_CLOUDFLARED_MODE` | `auto` | `off`, `auto`, `quick`, or `named` |
| `ENHANCED_CLOUDFLARED_TOKEN` | unset | Named tunnel token (env/secret only; never written to files) |
| `ENHANCED_CLOUDFLARED_DOMAIN` | unset | Named tunnel hostname for WS-TLS ingress |
| `ENHANCED_CLOUDFLARED_GRPC_DOMAIN` | unset | Optional named tunnel hostname for gRPC |
| `ENHANCED_CLOUDFLARED_HTTPUPGRADE_DOMAIN` | unset | Optional named tunnel hostname for HTTPUpgrade |
| `ENHANCED_CLOUDFLARED_TARGET` | `direct` | Enhanced node (`direct` or country) exposed by cloudflared |
| `ENHANCED_PUBLIC_PROVIDERS` | `srvus,cloudflared,tunnlgg` | Comma-separated public tunnel providers for phone testing, or `off` |

The CLI also accepts `--tcp443-policy off|prefer|require`, overriding the
environment for one invocation. `auto` cloudflared selects named mode only when
both token and domain are present; otherwise the enhanced stack still runs and
records a skip reason. See [docs/OPERATIONS.md](docs/OPERATIONS.md) for the
enhanced runbook.

Per-slot ports, subnets, and state paths derive from stable country indices
(`JP=1`, `AU=2`, `KR=3`) in `.devcontainer/vpnslots/config.py`, keeping those
values unchanged across upgrades. Credentials and hostnames persist in each
node's private state directory.

## Operations

| Command | Purpose |
| --- | --- |
| `make start` | Run the idempotent bootstrap and ensure supervision is active |
| `make run` | Alias for `make start` (`bootstrap.sh`; `./start.sh` also works) |
| `make stop` | Stop the guardian, supervisor, daemon, nodes, tunnels, and engines |
| `make status` | Show direct node, slot states, and link summary |
| `make links` | Print `ALL-LINKS.txt` (raw VLESS URIs only) |
| `make logs` | Show recent supervisor, ingress, and direct logs |
| `make verify` | Run public end-to-end checks for the direct node and every slot |
| `make slots-verify` | Run slot isolation and state-machine checks |
| `make slots-livecheck` | Live public VLESS/UDP DNS checks per slot |
| `make enhanced-render` | Render and validate the isolated enhanced Xray config/links |
| `make enhanced-apply` | Start the enhanced Xray stack and public srv.us/cloudflared/tunnl.gg exposure |
| `make enhanced-links` | Refresh `ENHANCED-LINKS.txt/.json`, `ENHANCED-PUBLIC-LINKS.txt` and per-provider artifacts |
| `make enhanced-status` | Show enhanced config, process, variant, public tunnel and link status |
| `make enhanced-verify` | Verify enhanced isolation/config, public link purity, subscription files and loopback smoke |
| `make enhanced-subscription-url` | Print operator-only srv.us subscription URLs (`SUB_ROTATE=<view>` rotates one token) |
| `make test` | Run unit and isolated integration tests |
| `make lint` | Run syntax, ShellCheck, Python compilation, and JSON checks |

`make stop` is intended for maintenance and restarts. The devcontainer
auto-start and cron guard are designed to restore the stack, so a stopped stack
restarts within one minute unless the Codespace is stopped or
`/etc/cron.d/srvus-vless-node` is temporarily removed. Additional slot controls,
state details, and troubleshooting are in
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## Verification

`make verify` (or `bash .devcontainer/verify.sh`) starts temporary local Xray
clients that connect through each public srv.us endpoint over VLESS/WS/TLS. It
exits non-zero unless:

- the direct exit matches the Codespace's own egress IP;
- every slot has a resolving unique hostname, a working exit in the expected
  country with a matching relay, UDP DNS, and a measured transfer;
- throughput and TTFB are reported for every slot.

`make slots-verify` runs the slot isolation and state-machine verification
harness. Enable its live hostname and DNS assertions through the CLI:

```bash
PYTHONPATH=.devcontainer python3 -m vpnslots verify --live
```

## Security and acceptable use

- **Trust model.** srv.us terminates TLS and can observe connection metadata
  and plaintext VLESS payloads. VPN Gate volunteers terminate each slot's
  OpenVPN tunnel and can observe traffic that is not otherwise encrypted.
  VLESS adds no inner encryption.
- **Direct node versus slots.** The direct node avoids the VPN Gate volunteer
  leg but still relies on srv.us. Use the direct node when the volunteer trust
  model is not acceptable, and use slots only for traffic you are comfortable
  exposing to a volunteer relay and the Codespace.
- **Service terms.** Running a VPN exit on Codespaces is outside GitHub's
  intended development use, and VPN Gate prohibits abusive traffic. The
  operator is responsible for complying with both.
- **Secrets.** Never commit `.node-state/`, `/var/lib/vpn-slots/`,
  `ALL-LINKS.txt`, `ENHANCED-LINKS.txt`, `ENHANCED-LINKS.json`,
  `ENHANCED-PUBLIC-LINKS.txt`, `srvus-links.txt`, `cloudflared-links.txt`,
  `tunnlgg-links.txt`, `ALL-PUBLIC-LINKS.txt`, `metadata.json`,
  `SUBSCRIPTION-URL.txt`, subscription tokens or URLs, private keys, UUIDs,
  Cloudflare tokens, or live links. State directories use mode `700` and
  secret or link files use mode `600`. Enhanced manifests and `metadata.json`
  omit private keys, UUIDs, full URIs, tunnel tokens and subscription tokens by
  construction. Subscription URLs are bearer secrets and Base64 is not
  encryption; rotate a view token if a URL is exposed. Report vulnerabilities
  privately as described in [SECURITY.md](SECURITY.md).

## Repository layout

```text
.devcontainer/
  Dockerfile             Image with Xray, OpenVPN, OpenSSH, networking, Python, and cron
  devcontainer.json      Privileged container; starts bootstrap on start and attach
  bootstrap.sh           Idempotent ensure, cron guard installation, and guardian launch
  guardian.sh            Locked guardian that keeps one supervisor available
  supervisor.sh          Locked supervisor that keeps one daemon available
  verify.sh              Wrapper for public end-to-end verification
  vpnslots/              Configuration, direct node, slots, ingress, relay prober,
                         engine, supervision daemon, and verification harness
docs/
  ARCHITECTURE.md        Data flow, isolation model, supervision, and trust model
  OPERATIONS.md          Lifecycle, runbook, maintenance, troubleshooting, and limits
tests/                   Unit and isolated integration tests
.github/                 CI workflow, dependency updates, and repository templates
Makefile                 Lint, test, operations, and verification targets
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Run `make lint` and `make test` before
opening a pull request, and run `make verify` in a live Codespace for behavior
changes.

## License

[MIT](LICENSE)
