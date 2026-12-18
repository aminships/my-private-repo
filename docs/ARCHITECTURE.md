# Architecture

This document describes the direct VLESS node and the isolated VPN Gate slots
that share one Codespace and one supervision plane.

## Goals

- Keep one stable direct VLESS node and up to three independent country nodes
  usable at the same time.
- Give every node its own public srv.us hostname, TLS endpoint, UUID and
  WebSocket path.
- Keep each slot's VPN traffic isolated in its own namespace and fail closed
  when that slot is unhealthy.
- Keep the whole data plane running automatically for as long as the Codespace
  is running.
- Never advertise a slot in `ALL-LINKS.txt` unless it is fully healthy and
  fresh.
- Keep the enhanced multi-transport Xray stack isolated in its own state tree,
  process, loopback ports and handoff files without altering the legacy stack.

## Components

| Component | Runs in | Responsibility |
| --- | --- | --- |
| `bootstrap.sh` | Host namespace | Idempotent entry point called on Codespace start/attach; runs initial `ensure`, installs cron guard and starts the locked guardian |
| `guardian.sh` | Host namespace | Holds `/run/srvus-vless-node.guardian.lock` and keeps one supervisor available |
| `supervisor.sh` | Host namespace | Holds `/run/srvus-vless-node.lock` and restarts the Python daemon if it exits |
| `vpnslots daemon` | Host namespace | Supervises the direct node, slot ingress/tunnels, slot engines and link file |
| Xray direct | Host namespace | One VLESS WebSocket inbound on `127.0.0.1:10000` routed to `freedom` |
| srv.us direct tunnel | Host namespace | Persistent `ssh -R 1:localhost:10000 srv.us`; no nginx |
| Xray slot ingress | Host namespace | One VLESS WebSocket inbound per slot (`10101`, `10102`, `10103`), routed to that slot's SOCKS listener |
| srv.us slot tunnels | Host namespace | One persistent SSH reverse tunnel per slot to its ingress port |
| Slot namespaces | Isolated netns | One `/30` veth pair, NAT rule, Xray SOCKS (TCP + UDP), OpenVPN client and default route per slot |
| `SlotEngine` | Host namespace | Probes, starts, health-checks, rotates and fails closed per slot |
| cron guard | Host namespace | Runs `bootstrap.sh` every minute; starts a replacement guardian whenever the guardian lock is free |

## Request flow

### Direct node

```text
client --VLESS+WS+TLS--> srv.us --> sshd/tunnel -R 1:localhost:10000
  --> Xray 127.0.0.1:10000 (vless-direct-in)
  --> freedom outbound --> Codespace datacenter network --> destination
```

### Country slot

```text
client --VLESS+WS+TLS--> srv.us --> sshd/tunnel -R 1:localhost:1010x
  --> Xray 127.0.0.1:1010x (slot-<country>-in)
  --> socks outbound 10.210.<index>.2:1080x
  --> slot namespace Xray SOCKS (TCP + UDP)
  --> OpenVPN tun0 --> VPN Gate relay --> destination
```

DNS-over-UDP takes the same slot path: the client's UDP payload traverses
VLESS, the SOCKS UDP association, the slot namespace and `tun0`.

## Public endpoints and credentials

- Each node owns a dedicated ed25519 key. srv.us derives a stable hostname from
  that key; the key is preserved across restarts so links stay stable.
- The direct node uses `.node-state/` (mode `700`) with
  `id_ed25519_srvus`, `uuid-direct`, `wspath-direct`, `hostname` and logs.
  Its tunnel forwards directly to loopback port `10000`.
- Each slot uses `/var/lib/vpn-slots/<country>/` (mode `700`) with
  `id_ed25519_srvus`, `uuid`, `wspath`, `hostname`, OpenVPN/SOCKS config and
  state, logs, status and bans.
- The Xray ingress config and generated artifacts are mode `600` and
  gitignored. `ALL-LINKS.txt` is mode `600`, gitignored and contains only raw
  `vless://` lines.
- The enhanced stack owns `/var/lib/vpn-slots/enhanced/` (mode `700`) with
  `credentials.json`, `reality.json`, `certs/cert.pem`, `certs/key.pem`,
  `server.json`, `meta.json`, Xray/cloudflared logs, optional
  `cloudflared.yml`/`cloudflared.pid` and a private `public/` tree for temporary
  phone exposure (all files mode `600`). It writes `ENHANCED-LINKS.txt`,
  `ENHANCED-LINKS.json`, temporary `ENHANCED-PUBLIC-LINKS.txt` and the
  per-provider public artifacts `srvus-links.txt`, `cloudflared-links.txt`,
  `tunnlgg-links.txt`, `ALL-PUBLIC-LINKS.txt` and `metadata.json` (all mode
  `600`, gitignored) beside `ALL-LINKS.txt`. Manifests and metadata contain
  public metadata and redacted omission reasons, never private keys, UUIDs,
  full URIs in metadata, or Cloudflare tokens.

## Enhanced stack

The enhanced stack is a second, independent Xray process plus optional
cloudflared and an isolated public-exposure layer. It shares only the
per-slot namespace SOCKS endpoints that the legacy stack already maintains;
it adds no netns, route, firewall or legacy srv.us changes.

```text
enhanced client --local loopback port 1140x/1141x/1142x/1143x--> enhanced Xray
  direct inbounds  -> freedom
  slot inbounds    -> socks outbound 10.210.<index>.2:1080x -> slot namespace
  unmatched        -> first outbound blackhole (fail closed)

optional cloudflared quick/named TLS ingress
  --hostname--> https://127.0.0.1:<enhanced ws/grpc/httpupgrade port>

optional temporary public exposure (phone testing)
  srv.us / cloudflared quick / tunnl.gg
  --public hostname--> TLS terminated by provider
  --> private loopback nginx proxy (11500 HTTP/1.1, 11501 h2c, 11502 TLS h2)
  --> enhanced Xray WS/gRPC/HTTPUpgrade/XHTTP inbounds on 127.0.0.1:114xx
```

- **Ports.** `11400 + slot_index*10 + variant_index` on `127.0.0.1` for
  direct (index 0) and configured slots (`JP=1`, `AU=2`, `KR=3`); test mode
  adds `2000`. Variant slots are `ws-tls` (0), `grpc-tls` (1),
  `httpupgrade-tls` (2), `reality` (3) or `vision-tls` fallback (4), `quic`
  (5, only when accepted by `xray run -test`), and `xhttp-tls` (6). Active
  local XHTTP endpoints are therefore direct `11406`, JP `11416`, AU `11426`
  and KR `11436` (test mode `13406`/`13416`/`13426`/`13436`). Legacy ports in
  `10000-12000` and livecheck ports in `22000-24000` are reserved and checked
  for collisions; enhanced state files must be separate from
  `/var/lib/vpn-slots/xray.json` and `/usr/local/etc/xray/config.json`.
- **TLS and REALITY.** A self-signed certificate (`localhost`) and private key
  are generated with `xray tls cert`, falling back to `openssl`. REALITY uses
  a X25519 key pair and ShortID from `xray x25519`, configurable spoofed SNI
  and DEST. If `xray x25519` or `xray run -test` fails for REALITY, rendering
  retries with `vision-tls` and records the REALITY omission reason. QUIC is
  enabled only if a candidate config containing it passes `xray run -test`;
  otherwise it is omitted with the validation reason (Xray 26.11.9 rejects
  QUIC in favour of XHTTP H3).
- **Link handoff.** `ENHANCED-LINKS.txt` contains only raw `vless://` URIs,
  one per line, with no headers, comments, blank lines or metadata comments.
  Only loops back to the enhanced direct inbounds and healthy, fresh,
  tunnel-backed slots with matching country/relay state are advertised. Local
  URIs use `127.0.0.1`; Cloudflare-routed CDN URIs are added only for active
  routes. `ENHANCED-LINKS.json` carries the schema, generated timestamp,
  variant/transport list, omitted reasons, labels, TLS certificate SHA-256,
  REALITY public parameters, public tunnel status/hosts/omissions and routes.
- **Temporary public exposure.** `ENHANCED_PUBLIC_PROVIDERS` defaults to
  `srvus,cloudflared,tunnlgg` (or `off`). A private nginx process multiplexes
  enhanced paths/services behind loopback-only ports `11500` (HTTP/1.1 for WS,
  HTTPUpgrade and XHTTP prefix paths), `11501` (h2c for gRPC) and `11502` (TLS
  HTTP/2 for the cloudflared quick gRPC origin). The provider capability
  matrix is explicit and only required channels are started or required for
  `complete`:
    - `srv.us`: `ws-tls`, `grpc-tls`, `httpupgrade-tls`, `xhttp-tls`; one SSH
      connection exposes the required HTTP reverse forward (`-R 1`, port
      `11500`) and/or gRPC reverse forward (`-R 2`, port `11501`).
    - `cloudflared` quick: `ws-tls`, `httpupgrade-tls` through one HTTP quick
      tunnel (`11500`); `grpc-tls` is omitted because Cloudflare rejects
      `application/grpc` with HTTP 403, and `xhttp-tls` is omitted because its
      edge buffers XHTTP streaming responses.
    - `tunnl.gg`: `xhttp-tls` through one SSH HTTP tunnel (`11500`);
      `ws-tls`/`httpupgrade-tls` are omitted because its edge intercepts
      browser-User-Agent clients with a warning/redirect that standard links
      cannot bypass, and `grpc-tls` is omitted because only HTTP/1.1 is
      forwarded.
  Every supported healthy node link is written as raw `vless://` lines (no
  comments/headers) to `ENHANCED-PUBLIC-LINKS.txt` (mode `600`, gitignored);
  metadata stays in `ENHANCED-LINKS.json`. The same set is split into atomic
  per-provider files in the repository root (mode `600`, gitignored):
  `srvus-links.txt` (16 links), `cloudflared-links.txt` (8),
  `tunnlgg-links.txt` (4) and `ALL-PUBLIC-LINKS.txt` (28). Within each provider
  file links are ordered Direct, JP, AU, KR and then `ws-tls`, `grpc-tls`,
  `httpupgrade-tls`, `xhttp-tls`. `metadata.json` records counts, hosts,
  required channels, health/backoff state and omission reasons without UUIDs,
  full URIs or private material. When a provider has no healthy hostname its
  file is rewritten empty so stale ephemeral hostnames disappear immediately.
  REALITY/raw TLS and QUIC cannot traverse these TLS-terminating HTTP tunnels
  and, along with unsupported provider/variant pairs, are recorded as omitted
  per provider. Keys, known_hosts, nginx config/cert, logs and `state.json`
  (including per-provider `health`) live under `<enhanced>/public/` (mode
  `700`/`600`).
- **Private V2Ray subscriptions.** The same srv.us HTTP hostname and loopback
  nginx listener (`127.0.0.1:11500`) serve exactly `/sub/<token>` from private
  per-view payloads under `<enhanced>/public/subscription/` (mode `700`/`600`).
  Four separate persisted 256-bit tokens (aggregate plus per-provider) live in
  private `tokens.json`; payloads are atomically replaced standard padded
  Base64 of LF-separated canonical `vless://` lines and are removed when a view
  is empty (`404`). Nginx adds `Content-Type: text/plain; charset=utf-8`,
  `Cache-Control: no-store` and advisory `Profile-Update-Interval: 1`, accepts
  only `GET`/`HEAD` (`405`), rate-limits by request path (`429`), and disables
  access/error logging on `/sub/` so tokens are not logged.
  `SUBSCRIPTION-URL.txt` (mode `600`, gitignored) holds the operator URLs and is
  removed when the required srv.us HTTP ingress is unavailable; no alternative
  tunnel is started. No additional srv.us connection, daemon, listener or
  refresh loop is added.
- **Public health self-healing.** The daemon starts a background health thread
  that probes each complete provider at most once every 30 s. HTTP channels
  request `https://<host>/healthz` and require HTTP 200; the srv.us gRPC
  channel sends an HTTP/2 request and accepts any valid HTTP response, proving
  the edge-to-nginx path. Three consecutive failures restart only the affected
  provider (`restart_provider`), rotate its ephemeral hostname and atomically
  rewrite its link file; repeated failures back off exponentially (60 s, 120 s,
  ... capped at 600 s) and a successful probe clears failures/backoff. Process
  death is still repaired on the next 5 s ensure tick. Other providers'
  processes and files are never touched by a provider failure.
- **Process isolation.** The enhanced Xray config is validated with
  `xray run -test` and installed before start; changed configs only restart
  the enhanced process. Supervisor/daemon enhanced calls are wrapped in
  isolated error handling so enhanced failures never stop legacy ensure,
  tunnels, engines or `ALL-LINKS.txt` refresh. `make stop` stops the enhanced
  process, cloudflared, the public nginx proxy and public tunnel processes and
  removes enhanced handoff files, leaving legacy state and `ALL-LINKS.txt`
  logic unchanged.
- **cloudflared.** Modes are `off`, `auto`, `quick` and `named`. `auto`
  chooses `named` only when both token and domain are set; `quick` uses only
  the direct WS-TLS loopback port and discovers its `*.trycloudflare.com`
  hostname from the log. Missing binary, token, domain or unsupported routes
  are skipped gracefully and recorded in metadata without failing the stack.
  The token is read from the environment and passed only via the child
  process environment, never written to files, logs or links.
- **TCP/443 policy.** `VPN_SLOT_TCP443_POLICY` (default `prefer`, override with
  `--tcp443-policy`) is applied to slot candidate ranking and engine retry
  ordering: `off` preserves legacy order, `prefer` stably places TCP/443
  candidates first, and `require` keeps only TCP/443 when present, falling
  back to the legacy set with a log line when none exists. Ongoing healthy
  champions are not restarted by a policy change; policy is recorded in
  slot state and applied on subsequent probing/rotation.

## Isolation and fail-closed behavior

| Slot | Namespace | Host IP | Namespace IP | Xray port | SOCKS port |
| --- | --- | --- | --- | --- | --- |
| JP | `netns-jp` | `10.210.1.1` | `10.210.1.2` | `10101` | `10801` |
| AU | `netns-au` | `10.210.2.1` | `10.210.2.2` | `10102` | `10802` |
| KR | `netns-kr` | `10.210.3.1` | `10.210.3.2` | `10103` | `10803` |

- A slot namespace has no default route until OpenVPN installs one. On any
  local failure the engine stops OpenVPN, stops the namespace SOCKS listener,
  flushes the namespace default route, writes `FAIL_CLOSED` and removes the
  slot from `ALL-LINKS.txt`.
- Slot state directories, keys, ports, veth subnets and locks are independent.
  A fault in one slot does not stop another slot or the direct node.
- The host namespace keeps its normal routing. The direct node stays in the
  host namespace and is independent of all slot namespaces.
- `/etc/netns/<namespace>/resolv.conf` pins each slot resolver inside the
  slot namespace; the host resolver is never inherited.

## Supervision and recovery

```text
Codespace start/attach
  -> bootstrap.sh (guardian lock guard)
     -> ensure direct + slot ingress + tunnels + initial ALL-LINKS.txt
     -> setsid guardian.sh (holds guardian lock)
        -> supervisor.sh (holds supervisor lock; daemon inherits lock fd)
           -> daemon
              -> ensure direct + ingress + tunnels every few seconds
              -> refresh ALL-LINKS.txt (healthy/fresh slots only)
              -> refresh enhanced/public artifacts (per-provider, atomic)
              -> public health thread (probe each provider every 30 s;
                 restart only the affected provider after 3 failures)
              -> one engine thread per slot
                 -> namespace/SOCKS/OpenVPN health, cached failover, probe/rotate
cron (every minute)
  -> bootstrap.sh: no-op when guardian lock is held; otherwise starts guardian
  -> covers a killed guardian if the container is still running
```

- Tunnels are lock-protected shell loops with `ServerAliveInterval` and
  reconnect backoff; the daemon starts them if missing and replaces process
  groups cleanly when scripts change.
- Xray ingress and direct configs are validated with `xray run -test` before
  atomic replacement; changed configs restart the owning Xray process.
- `ALL-LINKS.txt` is rewritten only from state files and live tunnel checks:
  the direct link plus slots whose state is `HEALTHY`, country matches, relay
  is present and status is fresh (120 s by default). `FAIL_CLOSED`, `PROBING`,
  `DEGRADED`, `STOPPED`, stale or tunnel-less slots are omitted.
- `make stop` terminates guardian, supervisor, daemon, tunnels, ingress and
  slots intentionally; `make start` or the cron guard resumes the stack.

## Slot engine

```text
STOPPED -> PROBING -> STARTING -> HEALTHY
                       \-> BANNED -> FAIL_CLOSED
HEALTHY -> DEGRADED -> (cached failover | PROBING)
```

- `PROBING` runs TCP, real OpenVPN handshake, timed transfer and score stages.
- `STARTING` launches OpenVPN and verifies the namespace default route, SOCKS
  listener, TCP health and UDP DNS before promoting.
- `HEALTHY` keeps the champion; a challenger must beat the champion by 20% for
  five minutes before promotion.
- `BANNED` records relay faults with a TTL; local netns/route/socks/dns/config
  faults are never banned.
- `FAIL_CLOSED` is explicit and is the only outcome when no relay passes.

## Trust model

```text
client --TLS--> srv.us (sees connection metadata, forwards plaintext VLESS)
       --VLESS--> Codespace (sees traffic in the clear after VLESS)
       --OpenVPN--> VPN Gate volunteer (terminates the slot tunnel)
       --> destination
```

- There is no inner VLESS encryption. Anything not encrypted by the application
  itself is visible to srv.us, the Codespace and, for slots, the VPN Gate
  volunteer.
- The direct node avoids the volunteer leg but still relies on srv.us for the
  public connection.
- Both relays are third parties; use the nodes accordingly.
