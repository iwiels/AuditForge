# Recommended GitHub repository settings

These settings live in the GitHub UI (not in a file), but they meaningfully affect
discoverability and trust. This page is the canonical checklist — keep it in sync
when you change something on github.com.

## Repository description

> The first Burp Suite designed for AI agents — a native HTTP/HTTPS MITM proxy your Claude, Cursor, or OpenCode can drive in plain English. Methodology-first. Evidence-first.

(Settings → top of repo → `⚙` next to "About")

## Repository topics

Add **all** of these:

- `mcp`
- `mcp-server`
- `claude-code`
- `opencode`
- `cursor`
- `ai-security`
- `ai-agents`
- `security-audit`
- `pentesting`
- `mitm-proxy`
- `burp-suite-alternative`
- `owasp`
- `web-security`
- `golang`
- `cli`

(Settings → top of repo → `⚙` next to "About" → Topics)

## Repository website

Point to the docs (or a future landing page):

> https://github.com/iwiels/AuditForge#-quick-start

## Branch protection (main)

Settings → Branches → Add rule for `main`:

- [x] Require a pull request before merging
- [x] Require status checks to pass before merging
  - Required checks: `Lint`, `Test (ubuntu-latest)`, `Test (macos-latest)`, `Test (windows-latest)`, `Build (ubuntu-latest)`
- [x] Require conversation resolution before merging
- [x] Require signed commits *(optional but a strong signal)*
- [x] Do not allow bypassing the above settings

## Security & analysis

Settings → Code security and analysis:

- [x] Dependency graph: **On**
- [x] Dependabot alerts: **On**
- [x] Dependabot security updates: **On**
- [x] Dependabot version updates: **On** (already configured via `.github/dependabot.yml`)
- [x] Secret scanning: **On**
- [x] Push protection for secrets: **On**
- [x] Code scanning (CodeQL): **On** (already configured via `.github/workflows/security.yml`)
- [x] Private vulnerability reporting: **On** (so the link in SECURITY.md works)

## Discussions

Settings → Features → Discussions: **On**

Recommended categories:
- 📣 Announcements
- 💡 Ideas
- ❓ Q&A
- 🛠 Show & tell (audit writeups, skills shared, plugins)
- 🐛 Bug triage

## Releases & packages

- Create a GitHub Release for `v2.0.0` so the README badge is non-empty.
- Future: publish a container image to `ghcr.io/iwiels/auditforge` so `docker run` works.

## Social preview image

Settings → Social preview → Upload a 1280×640 PNG.
Recommended: anvil + network nodes logo with the tagline
*"The first Burp Suite designed for AI agents."*

## Sponsorship (optional)

If you want, add `.github/FUNDING.yml` with GitHub Sponsors / Ko-Fi / OpenCollective.
Only do this once the project has consistent maintenance bandwidth.

## After every settings change

Re-read this file and update the checklist so the next maintainer (or future-you)
knows what state the repo is in.
