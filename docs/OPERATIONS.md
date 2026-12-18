# Operations

Runbook for a live Codespace. All commands run from the repository root unless
noted otherwise.

## Lifecycle

| Phase | What happens |
| --- | --- |
| Container start | `devcontainer.json` runs `bash .devcontainer/bootstrap.sh` on `postStartCommand` (and again on `postAttachCommand`) |
| Bootstrap | Installs/refreshes the cron guard, runs one synchronous `ensure` for the direct node, slot ingress, per-slot tunnels, initial `ALL-LINKS.txt` and enhanced public artifacts, then starts the locked guardian |
| Steady state | `guardian.sh` keeps one `supervisor.sh` alive; `supervisor.sh` restarts the Python daemon if it exits; the daemon re-ensures direct Xray/tunnel, slot ingress/tunnels and link files every 5 s while slot engines run their 20 s health cycles and a public health thread probes each provider every 30 s |
| Cron guard | `/etc/cron.d/srvus-vless-node` runs `bootstrap.sh` every minute with `VPN_SLOT_QUIET=1`; `bootstrap.sh` is a no-op while the guardian lock is held and starts a replacement guardian when it is free |
| Manual stop | `make stop` terminates guardian, supervisor, daemon, direct node, slot ingress, tunnels and slot engines |
| Restart | Same container: state, keys and links are reused. Recreated Codespace with preserved workspace/state: preserved; otherwise new state and links |

`postStartCommand` plus the cron guard are intended to make it impossible for a
running Codespace to sit with the node stack stopped. If you intentionally run
`make stop`, the cron guard will start the stack again within one minute unless
you are simply done with the Codespace; stop the Codespace or remove the cron
entry for longer maintenance.

## Common commands

```bash
make start         # idempotent ensure + guardian launch
make run           # alias for make start (or ./start.sh)
make stop          # stop guardian, supervisor, daemon and the entire node stack
make status        # direct node, slot states and link summary
make links         # print ALL-LINKS.txt (raw VLESS URIs only)
make logs          # recent supervisor, ingress and direct logs
make verify        # public end-to-end check of direct + all slots

make enhanced-render   # render/validate enhanced Xray config + links
make enhanced-apply    # start enhanced Xray + optional cloudflared + public tunnels
make enhanced-links    # refresh ENHANCED-LINKS.txt/.json, ENHANCED-PUBLIC-LINKS.txt + per-provider files
make enhanced-status   # enhanced config/process/variant/public/link status
make enhanced-verify   # enhanced isolation/config/public links + loopback smoke
make enhanced-subscription-url  # print private srv.us subscription URLs (operator only)
```

Useful direct log tails:

```bash
tail -f /var/lib/vpn-slots/supervisor.log   # guardian + supervisor + daemon log
tail -f /var/lib/vpn-slots/xray.log         # slot ingress Xray
tail -f .node-state/srvus.log               # direct tunnel logs
tail -f .node-state/xray.log                # direct node Xray
tail -f /var/lib/vpn-slots/jp/srvus.log     # per-slot tunnel (jp/kr/au)
tail -f /var/lib/vpn-slots/jp/openvpn.log   # per-slot OpenVPN (jp/kr/au)
```

## Slot state and `ALL-LINKS.txt`

Each slot has `/var/lib/vpn-slots/<country>/status.json`:

| Field | Meaning |
| --- | --- |
| `state` | `HEALTHY`, `DEGRADED`, `PROBING`, `STARTING`, `BANNED`, `FAIL_CLOSED`, `STOPPED` |
| `country` | Slot country code; must match the slot |
| `relay` | Active VPN Gate endpoint |
| `score` | Latest measured score |
| `updated` | Unix time of the last state update |
| `reason` | Last state detail (`ok`, health failure, API failure, etc.) |

`ALL-LINKS.txt` contains the direct link first and then only slots that are:

- `HEALTHY` (not `DEGRADED`, `PROBING`, `BANNED`, `FAIL_CLOSED` or `STOPPED`);
- matching their configured country;
- backed by an active relay record and a live tunnel script process;
- updated within the freshness window (120 s).

The file contains only raw `vless://` lines, one per line, with a trailing
newline, no comments, no headers and no blank lines. It is mode `600` and
gitignored.

## Enhanced stack and handoff files

The enhanced stack is isolated under `/var/lib/vpn-slots/enhanced/` (mode
`700`). It never changes `ALL-LINKS.txt`, `/var/lib/vpn-slots/xray.json`,
`/usr/local/etc/xray/config.json`, legacy ports, namespaces, firewall rules,
or srv.us tunnels.

| Artifact | Purpose |
| --- | --- |
| `credentials.json` (600) | Per-node UUID and WS/gRPC/HTTPUpgrade/XHTTP paths; never exposed in manifests |
| `certs/cert.pem`, `certs/key.pem` (600) | Self-signed local TLS cert/key (`localhost`) |
| `reality.json` (600) | X25519 private/public keys, ShortID, spoofed SNI and DEST |
| `server.json` (600) | Validated enhanced Xray config (loopback inbounds only) |
| `meta.json` (600) | Public metadata, ports, variants, omissions, TLS hash, cloudflared and public tunnel status |
| `xray.log`, `cloudflared.log`, `cloudflared.yml`, `cloudflared.pid` | Process logs/state (private) |
| `public/` tree (mode 700, files 600) | Private nginx config/cert/key, srv.us and tunnl.gg SSH keys/known_hosts, cloudflared/nginx logs, `state.json` (providers, nginx and per-provider `health`), and the private `subscription/` tree (`tokens.json` and `www/sub/<token>` payloads) |
| `ENHANCED-LINKS.txt` (repo root, 600) | Raw `vless://` URIs only, one per line (no headers/comments) |
| `ENHANCED-LINKS.json` (repo root, 600) | Structured manifest: transports, omitted reasons, public REALITY/TLS info, public tunnel hosts/omissions, nodes/links |
| `ENHANCED-PUBLIC-LINKS.txt` (repo root, 600) | Raw public `vless://` phone-testing URIs only (all active providers), no headers/comments |
| `srvus-links.txt` (repo root, 600) | srv.us public links only (16 links: 4 nodes x WS/gRPC/HTTPUpgrade/XHTTP) |
| `cloudflared-links.txt` (repo root, 600) | cloudflared quick public links only (8 links: 4 nodes x WS/HTTPUpgrade) |
| `tunnlgg-links.txt` (repo root, 600) | tunnl.gg public links only (4 links: 4 nodes x XHTTP) |
| `ALL-PUBLIC-LINKS.txt` (repo root, 600) | Aggregate of the three provider files (28 links), provider-major order |
| `metadata.json` (repo root, 600) | Counts, hosts, required channels, health/backoff state and omission reasons; no UUIDs or full URIs |
| `SUBSCRIPTION-URL.txt` (repo root, 600) | Operator-only srv.us subscription URLs for the aggregate and each provider view; gitignored and never logged or placed in manifests |

Per-provider files are ordered Direct, JP, AU, KR and then `ws-tls`,
`grpc-tls`, `httpupgrade-tls`, `xhttp-tls` within each provider. All five
generated files are gitignored and rewritten atomically; a provider with no
healthy hostname gets an empty file rather than stale links.

Ports are `11400 + index*10 + variant_index` on `127.0.0.1` (direct index 0,
`JP=1`, `AU=2`, `KR=3`; test mode adds `2000`). Variant slots are `ws-tls`
(0), `grpc-tls` (1), `httpupgrade-tls` (2), `reality` (3) or `vision-tls`
fallback (4), `quic` (5, only if the installed Xray accepts it via
`xray run -test`; rejections are recorded in `omitted`), and `xhttp-tls` (6).
The active local XHTTP endpoints are direct `11406`, JP `11416`, AU `11426`
and KR `11436` (test mode `13406`/`13416`/`13426`/`13436`). Local links use
`127.0.0.1` and `allowInsecure=1` for the self-signed cert; clients can
alternatively pin the certificate SHA-256 shown in `ENHANCED-LINKS.json`.

### REALITY configuration

```bash
ENHANCED_REALITY_SNI=www.microsoft.com \
ENHANCED_REALITY_DEST=www.microsoft.com:443 \
make enhanced-apply
```

If `xray x25519` or `xray run -test` rejects REALITY, rendering falls back to
`vision-tls` and records the reason; the enhanced stack still starts. The
private X25519 key stays in `reality.json`; only public REALITY parameters are
written to `ENHANCED-LINKS.json`.

### Optional Cloudflare tunnel

`ENHANCED_CLOUDFLARED_MODE` is `off`, `auto` (default), `quick` or `named`.
`auto` selects `named` only when a token and domain are present; otherwise the
enhanced stack runs normally and records a skip reason. `quick` exposes the
direct WS-TLS loopback port and discovers its `*.trycloudflare.com` hostname.

```bash
# Quick tunnel (cloudflared must be installed)
ENHANCED_CLOUDFLARED_MODE=quick make enhanced-apply
make enhanced-status
make enhanced-links

# Named tunnel: token is read from env and never written to disk/manifests
ENHANCED_CLOUDFLARED_MODE=named \
ENHANCED_CLOUDFLARED_TOKEN='<secret>' \
ENHANCED_CLOUDFLARED_DOMAIN=vpn.example.com \
ENHANCED_CLOUDFLARED_GRPC_DOMAIN=grpc.example.com \
ENHANCED_CLOUDFLARED_HTTPUPGRADE_DOMAIN=hu.example.com \
ENHANCED_CLOUDFLARED_TARGET=direct \
make enhanced-apply
```

If `cloudflared` is absent (common in this image) or token/domain/config is
invalid, the status records `available`/`configured`/`active` false and a
`reason`; the Xray stack is unaffected. CDN links are added only for active
named routes or a discovered quick hostname.

### Temporary public exposure for phone testing

`ENHANCED_PUBLIC_PROVIDERS` defaults to `srvus,cloudflared,tunnlgg` (use
`off` to disable, or a comma-separated subset such as `srvus,tunnlgg`). When
enabled, `make enhanced-apply` starts an isolated loopback nginx proxy and
only the provider channels required for the variants the provider can carry:

| Provider | Supported public variants | Required tunnel channels |
| --- | --- | --- |
| `srv.us` | `ws-tls`, `grpc-tls`, `httpupgrade-tls`, `xhttp-tls` | `http` (`-R 1` -> `11500`) and/or `grpc` (`-R 2` -> `11501`) |
| `cloudflared` quick | `ws-tls`, `httpupgrade-tls` | `http` (`*.trycloudflare.com` -> `11500`) |
| `tunnl.gg` | `xhttp-tls` | `http` (SSH reverse tunnel -> `11500`) |

- `srv.us`: one SSH connection carries reverse forwards for the required
  channels only (two forwards when both HTTP and gRPC are needed, one when
  only one is). Each forward publishes a `*.srv.us` hostname.
- `cloudflared` quick: one no-account `*.trycloudflare.com` process carries
  WS/HTTPUpgrade over the HTTP channel. gRPC is omitted because Cloudflare's
  edge rejects `application/grpc` with HTTP 403; XHTTP is omitted because the
  edge buffers XHTTP streaming GET responses and clients time out.
- `tunnl.gg`: one SSH reverse tunnel to `proxy.tunnl.gg` carries XHTTP.
  WS/HTTPUpgrade are omitted because tunnl.gg forces a browser-User-Agent
  warning/redirect that standard VLESS links cannot bypass; gRPC is omitted
  because the edge forwards only HTTP/1.1.

The proxy only listens on loopback:

- `127.0.0.1:11500` HTTP/1.1 for WS and HTTPUpgrade exact-path locations and
  XHTTP prefix locations (`location ^~`), forwarding to enhanced loopback
  inbounds with buffering disabled (XHTTP also allows 64m request bodies).
- `127.0.0.1:11501` cleartext HTTP/2 (h2c) for gRPC.
- `127.0.0.1:11502` TLS HTTP/2 for the cloudflared quick gRPC origin.

`ENHANCED-PUBLIC-LINKS.txt` (mode `600`) is written with one raw `vless://`
link per line for every healthy node's supported variants on every active
provider (no comments, headers or blank lines). Public links use port `443`,
the provider hostname as SNI and Host, and no `allowInsecure`. XHTTP public
links carry `type=xhttp`, `path`, `mode=auto`, `host`, `fp=hellogolang`,
`alpn=http/1.1`, and a URL-encoded JSON `extra` parameter with
`noGRPCHeader: true` and headers `User-Agent: xray-public-xhttp` and
`tunnl-skip-browser-warning: 1`. With all default variants and four healthy
nodes the expected handoff sizes are 20 local links (5 per node), 28 public
links (7 per node: 4 srv.us + 2 cloudflared + 1 tunnl.gg) and per-provider
files of 16 (`srvus-links.txt`), 8 (`cloudflared-links.txt`) and 4
(`tunnlgg-links.txt`), with `ALL-PUBLIC-LINKS.txt` containing all 28 in
provider order. `metadata.json` mirrors the counts/hosts/omissions and health
state without UUIDs or URIs.

REALITY/raw `vision-tls` and QUIC are omitted per provider because the three
HTTP tunnel providers terminate TLS at their edge and do not carry raw TCP or
UDP. Provider-specific omissions (cloudflared gRPC/XHTTP; tunnl.gg
WS/HTTPUpgrade/gRPC) are recorded with reasons in `ENHANCED-LINKS.json`
(`public.providers.<name>.omitted` and `public.omitted`), never in the link
file. Unsupported channels are neither spawned nor required for provider
`complete` status.

```bash
make enhanced-apply
make enhanced-status
make enhanced-links
```

If a provider binary or tool is missing or a tunnel exits before printing its
public hostname, that provider/channel is skipped and its `reason` is recorded;
healthy providers still produce links. `make enhanced-verify` checks the public
nginx config is loopback-only, the public link and per-provider files are mode
`600`, pure `vless://` and free of `allowInsecure`, XHTTP headers are intact,
`metadata.json` is secret-free, and the counts match the 16/8/4/28 matrix.
Public links and per-provider files are regenerated automatically when
hostnames rotate; `make enhanced-links` forces a refresh.

### V2Ray subscription endpoint (srv.us ingress)

The existing srv.us HTTP hostname also serves private V2Ray-compatible
subscriptions through the same loopback nginx proxy (`127.0.0.1:11500`). No
additional srv.us connection, daemon, listener, or refresh loop is created; the
existing daemon refresh writes subscription payloads atomically alongside the
provider artifacts.

- **Routes**: exactly `/sub/<token>`. There are four independent views with
  separate high-entropy 256-bit tokens (`secrets.token_urlsafe(32)`, 43 URL-safe
  characters): aggregate (`all`) plus one per provider (`srvus`, `cloudflared`,
  `tunnlgg`). Tokens are generated once and persisted in
  `/var/lib/vpn-slots/enhanced/public/subscription/tokens.json` (mode `600`)
  across restarts and srv.us outages.
- **Payloads**: each view is stored as a private file named after its token
  under `/var/lib/vpn-slots/enhanced/public/subscription/www/sub/` (mode `600`;
  directories mode `700`). It contains standard padded Base64 (no embedded
  newlines) of LF-separated `vless://` lines with a trailing LF, using the same
  canonical Direct, JP, AU, KR and transport ordering as the provider artifact
  files. The aggregate view is provider-major (`srvus`, `cloudflared`,
  `tunnlgg`). Payload files are replaced atomically on every refresh.
- **Empty views**: when a view has no links (for example a provider has no
  active hostname), its payload file is removed so the endpoint returns `404`
  instead of an empty `200` subscription.
- **Headers and status codes**: responses use
  `Content-Type: text/plain; charset=utf-8`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, and an advisory
  `Profile-Update-Interval: 1` (hours). No fabricated `Subscription-Userinfo` is
  emitted. Only `GET`/`HEAD` are accepted; other methods return `405`, unknown
  or empty paths return `404`, and excessive requests return `429`.
- **Rate limiting and log hygiene**: because tunnel traffic arrives from
  loopback, nginx rate-limits by the subscription request path (`$uri`:
  60 requests/minute with a burst of 10, per view token) rather than by client
  IP. Both valid and invalid `/sub/` locations disable access logging and send
  error logging to `/dev/null` at `crit`, so request lines, rate-limit notices,
  and error messages cannot leak tokens. The generated nginx config contains
  only the route pattern, never literal tokens.
- **Operator URL file**: when the srv.us HTTP ingress is ready, the repo-root
  `SUBSCRIPTION-URL.txt` (mode `600`, gitignored) is rewritten atomically with
  the current `https://<srvus-http-host>/sub/<token>` URLs, one per view. When
  srv.us HTTP ingress is unavailable or disabled, the file is removed.
- **Discovery and rotation**: use the explicit operator command below, which
  prints the current URLs using the live srv.us hostname and persisted tokens.
  `SUB_ROTATE=<view>` rotates one view's persisted token, removes its old
  payload/URL, and republishes the other views unchanged:

  ```bash
  make enhanced-subscription-url
  SUB_ROTATE=srvus make enhanced-subscription-url   # all|srvus|cloudflared|tunnlgg
  ```

  Normal status (`make enhanced-status`), logs, `metadata.json`,
  `ENHANCED-LINKS.json` and public state never contain subscription tokens or
  full subscription URLs. `SUBSCRIPTION-URL.txt` and the private state files
  are the only places tokens are stored.

**srv.us dependency and readiness.** The subscription endpoint requires the
srv.us HTTP ingress (`-R 1:localhost:11500`); cloudflared or tunnl.gg are not
substituted and no tunnel is started implicitly. If srv.us is disabled in
`ENHANCED_PUBLIC_PROVIDERS` or its HTTP channel is unavailable, readiness is
reported as unavailable with a reason (`make enhanced-status`, the manifest
`public.subscription` summary, and `enhanced-verify`), the URL file is removed,
and keys, tokens and state are preserved. Restarting srv.us reuses the existing
`srvus_ed25519` key and forward index, so the hostname normally recovers;
if srv.us returns a different hostname, the same persisted tokens are published
under the new hostname. Rotating cloudflared/tunnl.gg hostnames changes the
relevant provider and aggregate payload bodies while the subscription hostname
and tokens stay fixed.

**Limitations.** A subscription URL is a bearer secret: anyone with the URL can
fetch that view until its token is rotated. Base64 is not encryption, and
srv.us terminates TLS at its edge, so the tunnel operator can observe request
paths/tokens and plaintext VLESS payloads. External availability depends on
srv.us behavior and the Codespace lifecycle (idle timeout, retention, active
lifetime); there is no external failover or uptime guarantee. Stop the stack
or rotate tokens when the endpoint is no longer needed.

### Public health and self-healing

The daemon starts a health thread alongside the 5 s ensure loop. Each complete
provider is probed at most once every 30 s:

| Channel | Probe | Healthy when |
| --- | --- | --- |
| HTTP (`srvus`, `cloudflared`, `tunnlgg`) | `https://<host>/healthz` | HTTP 200 |
| `srvus` gRPC | HTTP/2 request via `curl --no-alpn --http2-prior-knowledge https://<host>/` | any valid HTTP response (404 from the loopback h2c proxy is valid) |

The srv.us edge advertises `http/1.1` in ALPN even for the gRPC host and then
forwards the raw stream to the loopback h2c origin, so the probe disables ALPN
and speaks HTTP/2 prior knowledge instead of letting curl fall back to HTTP/1.1
(which the h2c origin rejects).

- Process death is repaired on the next 5 s ensure tick: only the missing
  provider/channel is respawned and its new hostname is discovered.
- Three consecutive synthetic failures restart only the affected provider
  (`public_exposure.restart_provider`), clear its old hostname and atomically
  rewrite its link file. The other two providers are untouched.
- Repeated failures use exponential backoff (60 s, 120 s, 240 s, capped at
  600 s). A successful probe clears failures, restart count and backoff.
- Health is persisted under `health` in
  `/var/lib/vpn-slots/enhanced/public/state.json` with `healthy`, `failures`,
  `last_probe`, `next_probe`, `last_ok`, `last_restart`, `restarts`,
  `backoff_until` and per-channel probe results.

Recovery expectations: killing `cloudflared` or the tunnl.gg SSH process with
`kill -9 <pid>` produces a new PID and hostname, and rewrites the affected
provider file, within 45 seconds without changing the other provider files.
Restarting the Codespace re-runs `bootstrap.sh`, which restores the enhanced
stack, nginx, tunnels and all artifact files.

### TCP/443 policy

`VPN_SLOT_TCP443_POLICY=off|prefer|require` (default `prefer`; CLI
`--tcp443-policy`) controls slot relay selection. `off` preserves legacy
ordering, `prefer` places TCP/443 candidates first while preserving relative
order, and `require` keeps only TCP/443 when available. With no TCP/443
candidate, `require` logs a graceful fallback to the legacy set. A healthy
champion is never force-restarted because of a policy value; the policy is
recorded in slot status and applied on future probing/rotation.

## Restart behavior

- Keys, UUIDs, WebSocket paths and hostnames live in `.node-state/` (direct)
  and `/var/lib/vpn-slots/<country>/` (slots), so public links survive normal
  stop/start cycles.
- The direct Azure egress IP can change across restarts; the direct link does
  not.
- A slot's relay/exit IP changes when the engine rotates VPN Gate relays; the
  slot's public link does not.
- A public hostname changes only if that node's dedicated ed25519 key is lost.
- The guardian lock is `/run/srvus-vless-node.guardian.lock`, the supervisor
  lock is `/run/srvus-vless-node.lock`, and slot locks live in each slot state
  directory. The supervisor passes its lock fd to the daemon so a killed
  supervisor shell cannot let a duplicate supervisor start while the daemon is
  alive; the guardian observes the same lock before launching a replacement
  supervisor. The guardian closes its own lock fd before launching the
  supervisor so a replacement guardian can take over if the guardian dies.

## Troubleshooting

| Symptom | Check | Action |
| --- | --- | --- |
| `ALL-LINKS.txt` missing | `pgrep -af 'vpnslots|guardian|supervisor|bootstrap'`; `tail -n 80 /var/lib/vpn-slots/supervisor.log` | Run `make start`; inspect supervisor log for Python errors or invalid config |
| Direct link missing/failing | `cat .node-state/hostname`; `tail -n 80 .node-state/srvus.log .node-state/xray.log` | `make start` restarts Xray/tunnel; check `xray run -test -c /usr/local/etc/xray/config.json` |
| Slot missing from `ALL-LINKS.txt` | `make slots-status`; `cat /var/lib/vpn-slots/<country>/status.json` | Wait for probing/rotation; check that country's `srvus.log` and `openvpn.log` |
| Slot `FAIL_CLOSED` | `status.json` `reason` | Fix API/namespace/tunnel fault; the daemon retries automatically and cached relays can fail over |
| `ip netns add ... File exists` | `ip netns list`, `ls /run/netns` | Stale namespace entry; `ip netns del <name>` or remove stale `/run/netns/<name>`, then rerun `make start` |
| Tunnel reconnect loop | `tail /var/lib/vpn-slots/<country>/srvus.log` | Check outbound SSH to `srv.us` and srv.us availability; the tunnel loop retries every few seconds |
| Public URL returns 503 | `pgrep -af 'ssh|tunnel.sh|xray'` | Tunnel or Xray may be restarting; `make start` runs an immediate ensure |
| Xray config rejected | `xray run -test -c /var/lib/vpn-slots/xray.json` | Inspect output; state/config files are generated with mode `600` |
| Port already in use | `ss -lntp | grep -E '10000|1010[1-3]|1080[1-3]'` | Stop stale manual processes; `make stop` then `make start` |
| Enhanced stack invalid/missing | `make enhanced-status`; `make enhanced-render`; `tail -n 80 /var/lib/vpn-slots/enhanced/xray.log` | Validate with `xray run -test -c /var/lib/vpn-slots/enhanced/server.json`; check `omitted` in `ENHANCED-LINKS.json` |
| Enhanced link omitted | `make enhanced-status` / inspect `omitted` in `ENHANCED-LINKS.json` | Ensure slot is `HEALTHY`/fresh with live tunnel; check QUIC/REALITY omission reasons; run `make enhanced-verify` |
| cloudflared skipped/inactive | `enhanced-status` JSON `cloudflared.reason`; `tail -n 80 /var/lib/vpn-slots/enhanced/cloudflared.log` | Install cloudflared, set a valid mode, and for named tunnels provide both token and domain; quick mode needs a public hostname in the log |
| Public tunnel missing/skipped | `enhanced-status` JSON `public.providers.<name>.reason`; `tail -n 80 /var/lib/vpn-slots/enhanced/public/*.log` | Ensure `nginx`, `openssl`, `ssh`/`ssh-keygen` and `cloudflared` are installed; run `make enhanced-apply`; check provider hostnames/quotas |
| Public link count lower than expected | `ENHANCED-LINKS.json` `public.providers.<name>.required_channels`, `public.hosts` and `public.omitted` | Expected with four healthy nodes and all default local variants: 20 local and 28 public links. A provider/channel had no hostname or was disabled; healthy providers still emit links. Unsupported pairs (cloudflared gRPC/XHTTP; tunnl.gg WS/HTTPUpgrade/gRPC) and REALITY/QUIC are intentionally omitted with reasons |

## Maintenance and reset

Stop the automatic supervisor before editing state by hand:

```bash
make stop
```

### Rotate only direct credentials or path

```bash
make stop
rm -f .node-state/uuid-direct .node-state/wspath-direct
# Keep id_ed25519_srvus to keep the same direct hostname.
make start
```

### Remove a slot state (new hostname and link for that slot)

```bash
make stop
rm -rf /var/lib/vpn-slots/au   # use the actual lowercase country directory
make start
```

The slot will be recreated with a new key, hostname, UUID and path once a
healthy relay is found.

### Full reset

This rotates the direct key and all slot keys/links:

```bash
make stop
rm -rf .node-state /var/lib/vpn-slots
make start
```

Because `make stop` stops the supervision chain, run `make start` before
leaving the Codespace running; the cron guard also restores the stack within
a minute.

### Reset only the enhanced stack

```bash
make stop
rm -rf /var/lib/vpn-slots/enhanced ENHANCED-LINKS.txt ENHANCED-LINKS.json ENHANCED-PUBLIC-LINKS.txt
rm -f SUBSCRIPTION-URL.txt
make start
```

This rotates enhanced UUIDs/paths, the self-signed cert, REALITY keys, the
srv.us/tunnl.gg SSH keys and all subscription view tokens while leaving legacy
nodes, `ALL-LINKS.txt`, slot state and legacy srv.us hostnames untouched.
Temporary public tunnel hostnames change on restart and are regenerated by the
next `make enhanced-links` or stack ensure.

### Rotate only the path or UUID of a slot

```bash
make stop
rm -f /var/lib/vpn-slots/jp/uuid /var/lib/vpn-slots/jp/wspath
make start
```

Keep `id_ed25519_srvus` and `hostname` if you want to keep the same slot
hostname.

## Verification

Run `make verify` (or `bash .devcontainer/verify.sh`) after tunnel, namespace,
SOCKS, Xray or link changes. It uses temporary local clients and does not stop
live services. It exits `0` only when:

- the direct public endpoint exits via the Codespace egress IP;
- every configured slot has a resolving hostname, a working SOCKS exit in the
  expected country, UDP DNS and a measured transfer.

For the slot isolation and state-machine checks run `make slots-verify`; add
`--live` through the CLI for live hostname and DNS checks:

```bash
PYTHONPATH=.devcontainer python3 -m vpnslots verify --live
```

Enhanced checks:

```bash
make enhanced-verify   # isolation, xray run -test, private modes, public links, loopback smoke
make enhanced-status
```

`enhanced-verify --smoke` starts temporary local Xray clients for each enabled
direct variant (including XHTTP with its required headers/noGRPCHeader extra)
through the enhanced loopback inbounds and requires all to pass. Its static
checks also confirm the public nginx config listens only on
`127.0.0.1:11500-11502`, the `public/` tree is mode `700` with mode `600`
files, and `ENHANCED-PUBLIC-LINKS.txt` contains only raw `vless://` lines
matching `ENHANCED-LINKS.json` with no private-key/token markers. It also
checks the subscription endpoint: private modes, persisted unique tokens,
padded Base64 payloads decoding byte-for-byte to the provider/aggregate
artifacts, absent empty-view files, URL file readiness consistency, nginx route
headers/rate-limit/log-suppression directives, and absence of tokens or full
URLs in logs, state, metadata, manifest and status. Legacy `make verify`,
`make slots-verify` and `make slots-livecheck` remain the authoritative checks
for `ALL-LINKS.txt` and slot behavior.

## Security notes

- `.node-state/`, `/var/lib/vpn-slots/`, `/var/lib/vpn-slots/enhanced/` and its
  `public/` tree are mode `700`; state files, `ALL-LINKS.txt`,
  `ENHANCED-LINKS.txt`, `ENHANCED-LINKS.json`,
  `ENHANCED-PUBLIC-LINKS.txt` and `SUBSCRIPTION-URL.txt` are mode `600`. The
  public nginx config, cert, key, SSH keys, `known_hosts`, logs and
  `public/subscription/` tokens/payloads remain private under `public/`.
- Never commit or paste `ALL-LINKS.txt`/`ENHANCED-LINKS.*`/`ENHANCED-PUBLIC-LINKS.txt`,
  `SUBSCRIPTION-URL.txt`, subscription tokens/URLs, UUIDs, private keys,
  Cloudflare tokens or unredacted logs into issues.
- Public exposure depends on third-party relays (`srv.us`, Cloudflare quick
  tunnels, `tunnl.gg`) that terminate TLS at their edge; treat temporary
  hostnames and links as disposable and stop them with `make stop` when
  testing is complete.
- Verification uses `--noproxy '*'`/proxy-bypassing helpers deliberately: the
  host environment may define proxy variables that would otherwise hide the
  real egress behavior.

## srv.us limits and policy

- The public `srv.us` service is a third-party relay, not part of this
  repository. Its published maximum number of simultaneous reverse tunnels,
  idle timeout, bandwidth policy and acceptable-use terms must be confirmed by
  the operator before increasing the slot count.
- Observed in this project: four simultaneous `ssh -R` tunnels from one
  Codespace (the direct node plus three country slots) can coexist. That is an
  observation, not a contractual limit. The code enforces a hard maximum of
  three country slots (`MAX_SLOTS = 3`); do not raise it to four or more
  without written confirmation from srv.us about limits and policy.
- A slot is advertised only when the engine's state is `HEALTHY` and the slot's
  own tests confirm its exit country/relay. If a country has no usable relay,
  it stays out of `ALL-LINKS.txt`; no other country is substituted implicitly.
- Keys, UUIDs, WebSocket paths, state files and links stay in mode-600 state
  files and must not appear in status output, logs intended for reports or Git.
