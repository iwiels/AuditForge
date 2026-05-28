## Summary

<!-- One paragraph: what does this PR change and why? -->

## Type of change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that would cause existing behavior to change)
- [ ] Documentation only
- [ ] Refactor / internal cleanup
- [ ] CI / build / tooling

## Security impact

<!-- Does this change affect: auth, scope, authorization checks, MITM behavior,
     evidence handling, prompt injection surface, or stored secrets? Be explicit. -->

- [ ] No security impact
- [ ] Reviewed: this change does not bypass `authorization-guard`
- [ ] Reviewed: this change does not introduce automatic exploitation
- [ ] Reviewed: prompt / MCP tool surface still respects least privilege

## Verification

- [ ] `go test ./...` (root module)
- [ ] `cd cmd/proxy-server && go test ./...` (proxy module)
- [ ] `golangci-lint run` clean
- [ ] Manual smoke test with target AI client (Claude / OpenCode / Cursor)
- [ ] Updated docs / CHANGELOG where user-visible

## Related issues

<!-- Closes #123 -->
