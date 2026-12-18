# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Unified auto-starting stack: `bootstrap.sh` runs on `postStartCommand` and
  `postAttachCommand`, starts a locked guardian that keeps one supervisor
  alive, the supervisor restarts the Python daemon if it exits, and a cron
  guard restores the guardian if it ever stops.
- `jq` and `shellcheck` in the devcontainer image so lint runs consistently
  inside Codespaces and CI.
- Per-node persisted credentials and direct links for the direct node plus
  independent country slots.
- Pure raw-line `ALL-LINKS.txt` handoff file (mode `600`): direct link first,
  then only fresh `HEALTHY` slots; comments, headers and blank lines removed.
- Stable country slot set `JP,KR,AU` with per-slot isolated namespaces, veths,
  NAT, OpenVPN, UDP-capable SOCKS, keys, hostnames and VLESS paths.
- Process-group cleanup for tunnels and Xray, and atomic config validation for
  the direct node.
- Private per-view V2Ray subscription endpoints at `/sub/<token>` on the
  existing srv.us HTTP hostname (aggregate plus per-provider persisted tokens,
  padded Base64 payloads updated atomically, `no-store`/advisory update
  headers, per-path rate limiting, suppressed token logging, `404` for empty
  views, and a mode-600 gitignored `SUBSCRIPTION-URL.txt`). Added
  `make enhanced-subscription-url` (with optional `SUB_ROTATE=<view>`), status
  readiness reporting, verification checks, and operations documentation.

### Removed

- Legacy residential VPN Gate node, its nginx WebSocket demultiplexer,
  two-node verifier logic and legacy opt-in `bootstrap-multi.sh` entry point.
- Legacy `VLESS-LINK.txt` and `SLOT-LINKS.txt` generated file formats.

### Changed

- `make verify` now checks the direct node and every configured slot over the
  public srv.us endpoints; `make stop` halts the guardian/supervisor chain and
  the entire stack.
- `make lint` compiles the package and tests with warnings treated as errors.
- The cron guard inherits custom lock paths and is rewritten only when its
  managed content changes.
- Documentation, CI/issue templates and repository layout updated for the
  direct-node plus slot architecture.

## [0.2.0] - 2026-12-15

### Added

- Dual-egress design: one srv.us tunnel serves a direct node and a residential
  node on separate WebSocket paths.
- Xray routing that maps each inbound tag to `freedom` or the namespace SOCKS
  outbound.
- UDP-capable Xray SOCKS server inside the `vpngate` namespace.
- `verify.sh` end-to-end checks for both exits, UDP DNS and latency probes.
- Public-endpoint watchdog with automatic tunnel restart.
- Docs, CI, issue and pull-request templates, and repository metadata.

### Changed

- The devcontainer image installs nginx for path demultiplexing.
- Supervisors use flock files as the source of truth instead of process names.

### Fixed

- Stale `/run/netns/vpngate` entries after a container restart.
- Orphaned SOCKS processes from a previous namespace being treated as live.
- Supervisor locks surviving a killed supervisor through inherited file
  descriptors.

## [0.1.0] - 2026-12-14

### Added

- Initial one-click srv.us VLESS node for GitHub Codespaces.
- VPN Gate namespace, OpenVPN tunnel and server rotation.
