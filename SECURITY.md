# Security policy

## Supported versions

Security fixes are applied to the `main` branch. Older commits and forks are
not supported.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting:

<https://github.com/amin828763-ops/srvus-vless-node/security/advisories/new>

Do not open a public issue for a suspected vulnerability.

Include as much of the following as you can:

- affected commit or version;
- a description of the issue and its impact;
- reproduction steps or a proof of concept;
- relevant logs with UUIDs, keys, public hostnames and traffic redacted.

This is a small project maintained on a best-effort basis; there is no response
SLA. You will be credited in the advisory unless you ask otherwise.

## Scope and known design

The following are intentional parts of the design, not vulnerabilities:

- **Both relay layers are trusted for metadata.** srv.us terminates TLS for
  public VLESS connections, and VPN Gate volunteers terminate each slot's
  OpenVPN tunnel. They can observe connection metadata and traffic that is not
  encrypted by the application.
- **No inner VLESS encryption.** TLS ends at srv.us. The payload is not
  end-to-end encrypted by this project.
- **Privileged container.** The devcontainer runs privileged because it creates
  network namespaces, veth pairs, iptables rules and TUN devices.
- **VPN Gate churn and availability.** Volunteer relays fail, throttle and
  disconnect; the slot engine rotates them and fails closed when none is
  healthy.
- **Codespaces and VPN Gate terms.** Using Codespaces as a VPN exit is outside
  GitHub's intended development use, and VPN Gate prohibits abusive traffic.
  Complying with both is the operator's responsibility.

Please report behavior that breaks the isolation model instead, for example:

- slot traffic escaping its namespace or bypassing `tun0`;
- a failed slot falling back to the host route or direct outbound;
- the direct outbound being routed through a slot namespace or VPN;
- an unhealthy or fail-closed slot being written to `ALL-LINKS.txt`;
- the public endpoint exposing a path or service that should not be reachable;
- secrets or key material being logged, committed or exposed with weak file
  modes;
- command injection or unsafe handling of VPN Gate API data, profiles or
  environment variables.

## Secrets

`.node-state/` contains the direct srv.us private key, UUID and path, and
`/var/lib/vpn-slots/<country>/` contains each slot's key, UUID, path and
OpenVPN profile. Both directories are gitignored and mode `700`. State files
and `ALL-LINKS.txt` are mode `600`. If a key or link is exposed, treat that
node as compromised: stop the stack with `make stop`, remove the affected
state directory, and restart with `make start` to rotate credentials and the
public hostname.
