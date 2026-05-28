<div align="center">

# 🔨 AuditForge

### **The first Burp Suite designed for AI agents.**

A native HTTP/HTTPS MITM proxy your **Claude**, **Cursor**, or **OpenCode** can drive in plain English —
with methodology, evidence, and authorization baked in.

[![CI](https://github.com/iwiels/AuditForge/actions/workflows/ci.yml/badge.svg)](https://github.com/iwiels/AuditForge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/iwiels/AuditForge?include_prereleases&sort=semver)](https://github.com/iwiels/AuditForge/releases)
[![Go Report Card](https://goreportcard.com/badge/github.com/iwiels/AuditForge)](https://goreportcard.com/report/github.com/iwiels/AuditForge)
[![Go Reference](https://pkg.go.dev/badge/github.com/iwiels/AuditForge.svg)](https://pkg.go.dev/github.com/iwiels/AuditForge)
[![License: MIT](https://img.shields.io/github/license/iwiels/AuditForge)](LICENSE)
[![Stars](https://img.shields.io/github/stars/iwiels/AuditForge?style=social)](https://github.com/iwiels/AuditForge/stargazers)

[**Quick Start**](#-quick-start) · [**Why AuditForge?**](#-why-auditforge) · [**Architecture**](docs/architecture.md) · [**Skills**](#-capabilities-skills--tools) · [**Roadmap**](docs/ROADMAP-GENTLE-AI.md)

</div>

---

## 🎬 See it in action

> _Demo GIFs go here. Suggested clips:_
> 1. `auditforge` TUI dashboard with a live run.
> 2. The MCP proxy intercepting a request, then an AI agent calling `proxy.request.modify` from chat.
> 3. The final security report rendered.

```text
You: "Audit the auth endpoints of demo.target.com — passive recon only."
Claude: → memory.search("demo.target.com")
        → proxy.scope.include({ host: "demo.target.com", path: "/api/auth/*" })
        → proxy.intercept.enable({ ...scope })
        → /scout demo.target.com
        → security-scout writes 4 observations to shared memory
        → security-web picks up needs_followup_by signals
        → security-report synthesizes 2 findings (1 HIGH: IDOR, 1 MED: token leak)
        → SARIF report ready at ./reports/demo-2026-05-28.sarif
```

---

## 🚀 Why AuditForge?

| | **AuditForge** | Burp Suite Pro | OWASP ZAP | Caido |
|---|:---:|:---:|:---:|:---:|
| HTTP/HTTPS MITM proxy | ✅ | ✅ | ✅ | ✅ |
| HTTP/2 + WebSocket interception | ✅ | ✅ | ⚠️ | ✅ |
| Repeater / Intruder / Scope / Macros | ✅ | ✅ | ✅ | ⚠️ |
| **Driven by AI agents over MCP** | ✅ | ❌ | ❌ | ❌ |
| **Plain-language scope ("audit `/login`")** | ✅ | ❌ | ❌ | ❌ |
| **OWASP WSTG / PTES methodology engine** | ✅ | ❌ | ⚠️ | ❌ |
| **Cross-session memory (Engram)** | ✅ | ❌ | ❌ | ❌ |
| **6-agent specialized team** | ✅ | ❌ | ❌ | ❌ |
| Free & open source | ✅ MIT | ❌ | ✅ Apache-2 | ⚠️ (free tier) |
| Native binary, no JVM | ✅ Go | ❌ | ❌ | ✅ Rust |
| Works in your IDE (Claude / Cursor / OpenCode) | ✅ | ❌ | ❌ | ❌ |

AuditForge is **not yet another proxy**. It's the first one engineered as a **first-class tool for LLM agents** —
methodology-aware, evidence-driven, authorization-gated.

---

## 🧭 Philosophy: Methodology > Automation

We don't automate chaos; we orchestrate technical discipline under four unwavering pillars:

1. **Methodology-First** — Aligned with OWASP WSTG, PTES and OSSTMM. Nothing executes without a methodological "why."
2. **Authorization-First** — Engagement requires explicit scope and authorization before allowing active actions.
3. **Evidence-First** — Every finding is backed by observable, verifiable evidence — eliminating model hallucinations.
4. **Defensive-by-Default** — Prioritizes reconnaissance, design analysis and remediation over destructive exploitation.

---

## Security Agent Team

AuditForge injects into OpenCode a team of specialized agents operating via **shared memory** (MCP) and a structured findings protocol:

| Agent | Domain | Operational Focus |
|:---|:---|:---|
| **`security-scout`** | Recon & Reconnaissance | Passive OSINT, surface, TLS/vhosts and fingerprinting |
| **`security-web`** | Web & API Intel | Deep JS analysis, endpoints, authn/authz and web logic |
| **`security-code`** | Source & Supply Chain | SAST, secrets, dependencies and pipeline review |
| **`security-ops`** | Architecture & Compliance | Risk assessment, threat modeling and remediation |
| **`security-report`** | Synthesis & Reporting | Severity correlation, CWE/OWASP mapping and final report |
| **`security-memory`** | Contextual Continuity | Findings deduplication and inter-session handoff |

---

## Capabilities: Skills & Tools

### Security Skills

**Recon & Surface:**
- `surface-discovery` —robots.txt, security.txt, DNS, certificate transparency
- `network-recon` — Port discovery, service enumeration, TLS inspection
- `tls-vhost-enum` — TLS/SAN vhost enumeration
- `osint-passive` — Passive OSINT, Shodan/Censys integration
- `archive-intel` — Historical URLs and archived responses

**Web & Dynamic Analysis:**
- `web-triage` — OWASP-based authentication, access control, input validation
- `web-js-intel` — JavaScript endpoint extraction, deobfuscation
- `js-deobfuscation-intel` — Advanced JS deobfuscation techniques
- `browser-api-mapping` — Chrome DevTools API surface inventory
- `proxy-capture-replay` — mitmproxy capture, HAR export, replay verification

**Authentication & Tokens:**
- `advanced-auth-bypass` — OAuth/SAML, CSRF, session fixation

**API Security:**
- `api-schema-harvest` — OpenAPI normalization, endpoint discovery
- `api-parameter-mapping` — Parameter inference and mapping
- `param-discovery-fuzz` — Hidden parameter discovery

**Input Validation:**
- `file-upload-attacks` — Extension bypass, MIME/magic-byte spoofing, polyglots, SVG-XSS, Zip Slip
- `deserialization-attacks` — Java/PHP/Python/.NET gadget chains

**AI / LLM Security (NEW):**
- `llm-app-security` — OWASP LLM Top 10 (2025): prompt injection (direct/indirect), system-prompt leakage, excessive agency, insecure output handling, RAG/tenant isolation

**Proxy & Interception:**
- `auditforge-proxy` — **NEW** Native HTTP/HTTPS proxy with MCP interface for traffic interception
- `proxy-capture-replay` — mitmproxy capture, HAR export, replay verification

**Code & Supply Chain:**
- `code-review` — SAST patterns, secure coding anti-patterns
- `supply-chain-triage` — Dependency analysis, CVE correlation

**Analysis & Reporting:**
- `vulnerability-correlation` — CWE/OWASP mapping, severity scoring
- `evidence-reporting` — Structured finding format, reproducibility
- `threat-modeling` — Attack surface, trust boundaries
- `compliance-check` — Regulatory compliance verification
- `incident-response` — Breach analysis and containment

**Safety:**
- `authorization-guard` — Scope validation, policy enforcement
- `sqli-hypothesis-validation` — Bounded SQL injection confirmation

### AuditForge Proxy MCP (Native HTTP/HTTPS Interception)

AuditForge includes a **native proxy server** for comprehensive traffic interception. It's automatically installed and configured:

```javascript
// The proxy starts automatically with OpenCode (or manually)
// Configure your browser to use localhost:8080

// Start intercepting
proxy.intercept.enable({
  filters: {
    host_pattern: "api.target.com",
    path_pattern: "/api/v1"
  }
})

// Review captured requests
proxy.history.search({ limit: 20 })

// Modify and replay requests
proxy.request.modify({
  request_id: "abc-123",
  headers: { "Authorization": "Bearer ADMIN_TOKEN" },
  body: JSON.stringify({ role: "admin" })
})

// Review automated findings
proxy.findings.list({ severity: "CRITICAL" })
```

**Key Features:**
- ✅ **Auto-installed** with `./install-assets.sh` or `.\install-assets.ps1`
- ✅ Intercepts traffic from **any application** (browsers, mobile apps, CLI tools)
- ✅ **MITM HTTPS** with dynamic certificate generation
- ✅ **Burp-style interception**: pause, modify, forward, drop
- ✅ **Persistent storage** in SQLite with HAR export

**Manual Start (if needed):**
```bash
~/.auditforge/proxy/start-proxy.sh        # Linux/macOS
%USERPROFILE%\.auditforge\proxy\start-proxy.bat  # Windows
```

### Chrome DevTools MCP Integration

AuditForge uses the `chrome-devtools` MCP for dynamic web analysis:

```javascript
// Capture all XHR/fetch requests
chrome-devtools_list_network_requests({ resourceTypes: ["xhr", "fetch"] })

// Get full request/response details
chrome-devtools_get_network_request({ reqid: N })

// Intercept and modify requests before they leave the browser
chrome-devtools_evaluate_script({
  function: `() => {
    // Install fetch interceptor
    window.__origFetch = window.fetch;
    window.fetch = async (url, opts) => {
      console.log('Request:', url, opts);
      return window.__origFetch(url, opts);
    };
  }`
})

// DOM snapshot for evidence
chrome-devtools_take_snapshot({ verbose: true })
chrome-devtools_take_screenshot({ fullPage: true })
```

---

## Quick Start

### 1. Install the Binary

```bash
# Linux/macOS
curl -sL https://raw.githubusercontent.com/iwiels/AuditForge/main/install.sh | bash

# Or download from releases (replace VERSION with the tag, e.g. v2.0.0)
curl -fsSL https://github.com/iwiels/AuditForge/releases/latest/download/auditforge_VERSION_linux_amd64.tar.gz \
  | tar -xz -C ~/.local/bin auditforge
chmod +x ~/.local/bin/auditforge
```

### 2. Install Assets (Skills, Agents, MCP Config, Proxy Server)

**Option A: PowerShell (Windows - Recommended)**
```powershell
# One-line install (includes proxy server if Go is installed)
.\install-assets.ps1

# Or specific components only
.\install-assets.ps1 -Proxy    # Build proxy server only
.\install-assets.ps1 -Skills   # Skills only
.\install-assets.ps1 -All      # Everything (default)
```

**Option B: Bash (Linux/macOS/WSL)**
```bash
# One-line install (includes proxy server if Go is installed)
chmod +x install-assets.sh
./install-assets.sh --all

# Or specific components
./install-assets.sh --proxy    # Build proxy server only
./install-assets.sh --skills   # Skills only
```

**Option C: Batch (Windows Legacy)**
```cmd
install-assets.bat
```

This installs:
- **28 security skills** to `~/.auditforge/skills/`
- **6 agent definitions** to `~/.config/opencode/agents/`
- **10 command definitions** to `~/.config/opencode/commands/`
- **MCP configurations** (Chrome DevTools + AuditForge Proxy)
- **AuditForge Proxy Server** (if Go is installed) to `~/.auditforge/proxy/`

### 3. Restart OpenCode

```bash
# Verify installation
/opencode
/memory-search test
```

### 4. Start Your First Audit

```bash
# Full team audit
/team https://target.com

# Or phase by phase
/scout https://target.com
/deep-web https://target.com
/report
```

### 5. Advanced: Proxy-based Interception (Auto-Installed)

The AuditForge Proxy is automatically installed and configured. Just start it:

```bash
# The proxy was installed to ~/.auditforge/proxy/
# Start it with:
~/.auditforge/proxy/start-proxy.sh        # Linux/macOS
%USERPROFILE%\.auditforge\proxy\start-proxy.bat  # Windows

# Or manually:
cd ~/.auditforge/proxy
./auditforge-proxy
```

Then configure your browser to use `localhost:8080` as HTTP/HTTPS proxy.

In OpenCode, use MCP tools:
```javascript
proxy.intercept.enable({})
proxy.history.search({limit: 20})
proxy.findings.list({severity: "CRITICAL"})
```

---

## Project Structure

```
auditforge/
├── cmd/                    # CLI and MCP server entrypoints
│   └── proxy-server/       # Native HTTP/HTTPS proxy with MCP interface
│       ├── main.go
│       ├── proxy_core.go
│       ├── storage.go
│       ├── mcp_tools.go
│       ├── setup.sh
│       └── README.md
├── internal/
│   ├── assets/
│   │   ├── skills/         # Security skills
│   │   │   └── auditforge-proxy/      # Proxy integration skill
│   │   ├── opencode/       # OpenCode agents & commands
│   │   └── prompts/        # System prompts
│   ├── orchestrator/       # Injection engine
│   ├── mcp/                # MCP protocol server
│   ├── memory/             # Shared memory store (Engram-style)
│   ├── model/              # Domain types
│   └── runtime/            # Run manifests, policy and correlation
├── docs/                   # Architecture & operational docs
├── install.sh              # Binary installer
├── install-assets.sh       # Assets installer (Linux/macOS)
└── install-assets.bat      # Assets installer (Windows)
```

---

## Documentation

- [**Architecture Deep Dive**](docs/architecture.md)
- [**Tool Matrix**](docs/tool-matrix.md)
- [**Security Operations Policy**](docs/security-ops.md)
- [**Agent Team Protocol**](AGENTS.md)
- [**Chrome DevTools MCP Guide**](#chrome-devtools-mcp-integration)
- [**AuditForge Proxy Setup**](cmd/proxy-server/README.md) - HTTP/HTTPS proxy with MCP interface
- [**Proxy Integration Skill**](internal/assets/skills/auditforge-proxy/SKILL.md)

---

## Contributing

Want to improve AuditForge? Read our [**CONTRIBUTING.md**](CONTRIBUTING.md).

**Golden rule**: Methodology first, code second. We don't integrate tools that don't provide reproducible evidence.

Looking for ideas? Open issues labeled [`good first issue`](https://github.com/iwiels/AuditForge/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
or [`help wanted`](https://github.com/iwiels/AuditForge/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).

---

## ⭐ Star History

<a href="https://www.star-history.com/#iwiels/AuditForge&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=iwiels/AuditForge&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=iwiels/AuditForge&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=iwiels/AuditForge&type=Date" />
  </picture>
</a>

---

## 🙏 Acknowledgements

AuditForge stands on the shoulders of giants: the OWASP community, the MCP specification authors at Anthropic,
and every open-source security researcher who shares their methodology so others can learn.

If AuditForge saved you a few hours on your next audit, **please consider giving it a star** — it's the cheapest
way to support the project and helps other operators discover it.

---

<div align="center">

*AuditForge — Forging the standard of AI-assisted security auditing.*

**Topics:** `mcp` · `claude-code` · `opencode` · `cursor` · `security-audit` · `mitm-proxy` · `burp-suite-alternative` · `ai-security` · `pentesting` · `owasp` · `go`

</div>
