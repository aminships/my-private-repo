# Contributing

Thanks for improving the project. Bug reports, documentation fixes and focused
pull requests are all welcome.

## Before you start

- For anything larger than a typo or a small fix, open an issue first so the
  approach can be discussed.
- Report security problems privately as described in [SECURITY.md](SECURITY.md),
  not in a public issue.
- Never include real UUIDs, private keys, `vless://` links or unredacted
  `.node-state/` contents in issues, pull requests or logs.

## Development environment

The supported environment is the devcontainer in this repository:

1. Fork the repository and open your fork in a Codespace.
2. Wait for the build and first bootstrap.
3. Run the linters:

   ```bash
   make lint
   ```

4. For behavior changes, run the live verification:

   ```bash
   make verify
   ```

`make verify` checks the public direct and slot endpoints with temporary Xray
clients, including UDP DNS. It needs a running Codespace; it is not part of CI.
`make test` runs the unit and isolated integration tests and is part of CI.

## Conventions

- Shell scripts use `#!/usr/bin/env bash` and `set -euo pipefail` (or an
  explicitly justified subset). Keep them idempotent and safe to re-run.
- Keep ShellCheck clean at warning severity (`make lint`).
- Prefer explicit paths and quoted expansions. Do not reintroduce buffer
  overflows or unquoted globs.
- Node state belongs in `.node-state/` (direct) or `/var/lib/vpn-slots/`
  (slots); never commit it. Do not add new files to the repository root that
  contain credentials or generated links (other than gitignored
  `ALL-LINKS.txt`).
- Keep `.devcontainer/bootstrap.sh` the single idempotent auto-start entry
  point and keep `ALL-LINKS.txt` raw-link-only.
- Python code should stay dependency-free (standard library only) and pass
  `python3 -m py_compile`.
- Comments should explain intent, not narrate syntax.

## Pull requests

- Keep the diff focused; separate refactors from behavior changes.
- Write an imperative commit subject under 72 characters and explain the
  reason for the change in the body.
- Update `README.md`, `docs/` or `CHANGELOG.md` when behavior or operations
  change.
- Include the relevant verification output in the pull request description.
- CI runs `make lint` and builds the devcontainer image. A failing build or
  lint check blocks the pull request.

## License

By contributing, you agree that your contribution is licensed under the MIT
license in [LICENSE](LICENSE).
