## Summary

<!-- What changed and why? Link the issue if there is one. -->

## Testing

- [ ] `make lint`
- [ ] `make verify` in a live Codespace (for behavior changes)
- [ ] CI image build passes

## Checklist

- [ ] No credentials, UUIDs, keys or live links are included.
- [ ] Documentation is updated when behavior or operations change.
- [ ] The change keeps the control plane independent of slot health.
- [ ] Unhealthy or fail-closed slots remain absent from `ALL-LINKS.txt`.
- [ ] `ALL-LINKS.txt` remains raw `vless://` lines only with no comments or blank lines.

## Notes

<!-- Anything reviewers should know: trade-offs, follow-ups, screenshots. -->
