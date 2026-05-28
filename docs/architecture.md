# Architecture

AuditForge is an **OpenCode/Claude/Cursor-first, security-first orchestration platform** with a
native MCP proxy server at its core. This document explains how the pieces fit together.

---

## 1. High-level system

```mermaid
flowchart LR
    subgraph IDE["AI IDE / CLI"]
        direction TB
        Claude["Claude Code"]
        OpenCode["OpenCode"]
        Cursor["Cursor"]
        Gemini["Gemini CLI"]
    end

    subgraph Orchestrator["AuditForge Orchestrator (Go)"]
        direction TB
        TUI["Bubbletea TUI"]
        Injector["Injector\n(skills · agents · MCP · prompts)"]
        Engram["Engram\nMemory Store"]
        Runtime["Run Manifests\n+ Policy + Judgment"]
    end

    subgraph ProxyMCP["AuditForge Proxy MCP Server (Go)"]
        direction TB
        Core["Proxy Core\nMITM · HTTP/2 · WS"]
        Engines["Engines\nRepeater · Intruder · Scope\nSession · Macros · Search/Replace"]
        Storage[("SQLite\nrequests · findings\nreplays · rules")]
    end

    subgraph Target["Target Surface"]
        WebApp["Web app / API"]
        Browser["Browser / Mobile / CLI"]
    end

    IDE -- "MCP stdio" --> Orchestrator
    IDE -- "MCP stdio (30+ tools)" --> ProxyMCP
    Orchestrator -- "writes config" --> IDE
    Browser -- "HTTP(S) :8080" --> Core
    Core -- "HTTP(S)" --> WebApp
    Core --> Storage
    Engines --> Storage
    Engram <--> Storage

    classDef ide fill:#1f6feb,color:#fff,stroke:#0d419d
    classDef orch fill:#238636,color:#fff,stroke:#0d4429
    classDef proxy fill:#d29922,color:#000,stroke:#7d4e00
    classDef target fill:#6e7681,color:#fff,stroke:#30363d
    class Claude,OpenCode,Cursor,Gemini ide
    class TUI,Injector,Engram,Runtime orch
    class Core,Engines,Storage proxy
    class WebApp,Browser target
```

---

## 2. Architectural intent

The product is organized around five concerns:

1. **AI-client integration** — inject prompts, skills, commands, MCP config, and specialist agent overlays into OpenCode, Claude Code, Cursor and Gemini.
2. **Methodology delivery** — package security workflows, personas, specialist agents, and audit profiles as reusable assets.
3. **Memory and context** — persist observations so engagements accumulate context across sessions (the Engram Protocol).
4. **Safety and control** — backup user config before sync, verify post-sync state, and keep dangerous behavior explicit.
5. **MCP interoperability** — expose a local MCP server (orchestrator) AND a dedicated proxy MCP server (30+ tools) that any AI client can call.

---

## 3. Sync flow — how the orchestrator wires up an AI client

```mermaid
flowchart TD
    A[Detect platform & AI client] --> B[Resolve audit profile<br/>recon · web-triage · supply-chain · reporting · memory-only]
    B --> C{Profile maps to ...}
    C --> D[Assets to inject]
    C --> E[Agent overlay membership]
    C --> F[Tool permissions<br/>read · write · edit · bash]
    C --> G[Prompt guardrails<br/>+ MCP metadata]
    D & E & F & G --> H[Backup managed files]
    H --> I[Inject prompts · commands · skills · MCP · agents]
    I --> J[Prune assets no longer in profile]
    J --> K[Verify resulting state]
    K --> L[Preserve rollback options]

    style A fill:#1f6feb,color:#fff
    style L fill:#238636,color:#fff
```

### Design notes

- **OpenCode / Claude Code / Cursor / Gemini** are first-class targets, not afterthoughts.
- **Profiles are not cosmetic** — they govern asset distribution AND operational risk.
- Prefer **evidence-backed output** over model guesswork.
- Optimize for **safe orchestration**, not raw offensive automation.
- Default to **least privilege** (`recon`) instead of injecting every asset by default.

---

## 4. Proxy server internals

The proxy server (`cmd/proxy-server/`) is a self-contained binary that the AI client drives over
MCP stdio. Internally it is composed of independent engines:

```mermaid
flowchart TB
    subgraph MCP["MCP Layer (mcp-go)"]
        Tools["30+ Tools registered<br/>via stdio"]
    end

    subgraph Core["Proxy Core"]
        Listener["TCP Listener :8080"]
        CONNECT["CONNECT handler<br/>(HTTPS MITM)"]
        H1["HTTP/1.1 handler"]
        H2["HTTP/2 handler<br/>(h2 + h2c)"]
        WSEngine["WebSocket engine"]
        CertGen["Dynamic CA leaf<br/>certificate generator"]
        Interceptor["Interceptor<br/>(pause · modify · forward · drop)"]
    end

    subgraph Engines["Audit Engines"]
        Scope["Scope Engine<br/>(include/exclude rules)"]
        Repeater["Repeater"]
        Intruder["Intruder<br/>(sniper attack)"]
        SearchReplace["Search & Replace Rules"]
        Session["Session / Macros<br/>+ extracted vars"]
    end

    subgraph Persist["Persistence"]
        SQLite[("SQLite DB")]
        HAR["HAR exporter"]
    end

    Tools --> Interceptor
    Tools --> Engines
    Listener --> CONNECT --> H1
    Listener --> H2
    Listener --> WSEngine
    CONNECT --> CertGen
    H1 --> Interceptor
    H2 --> Interceptor
    Interceptor --> Scope
    Scope --> SQLite
    Engines --> SQLite
    SQLite --> HAR

    classDef mcp fill:#a371f7,color:#fff,stroke:#553c9a
    classDef core fill:#d29922,color:#000,stroke:#7d4e00
    classDef eng fill:#1f6feb,color:#fff,stroke:#0d419d
    classDef store fill:#238636,color:#fff,stroke:#0d4429
    class Tools mcp
    class Listener,CONNECT,H1,H2,WSEngine,CertGen,Interceptor core
    class Scope,Repeater,Intruder,SearchReplace,Session eng
    class SQLite,HAR store
```

---

## 5. Multi-agent engagement (the security team)

The 6-agent team communicates **via shared memory**, not direct calls. Each agent writes
structured findings that the next agent reads. The orchestrator coordinates start and synthesis.

```mermaid
sequenceDiagram
    autonumber
    participant User
    participant Lead as Lead Strategist<br/>(/team command)
    participant Mem as security-memory
    participant Scout as security-scout
    participant Web as security-web
    participant Code as security-code
    participant Ops as security-ops
    participant Report as security-report
    participant Store as Engram + SQLite

    User->>Lead: /team https://target.com
    Lead->>Store: verify authorization for target
    Store-->>Lead: OK + prior findings (Engram preamble)
    Lead->>Mem: load historical context
    Mem-->>Store: read past observations
    Lead->>Scout: TARGET + SESSION + PRIOR_FINDINGS
    Scout->>Store: write findings (recon, surface)
    Note over Scout,Store: needs_followup_by: [security-web]
    Lead->>Web: read scout findings
    Web->>Store: write findings (JS, API, authn/z)
    Note over Web,Store: needs_followup_by: [security-code]
    Lead->>Code: read scout + web findings
    Code->>Store: write findings (SAST, supply chain)
    Lead->>Ops: read all prior
    Ops->>Store: write findings (threat model, compliance)
    Lead->>Report: read full session
    Report->>Store: final correlation + CVSS + SARIF
    Store-->>User: structured audit report
```

---

## 6. Data model

The Engram Store and the Proxy SQLite share a simple, append-only schema. Each finding is a
self-describing JSON envelope so any agent can produce one and any other agent can consume it.

```mermaid
erDiagram
    OBSERVATION ||--o{ FINDING : "produces"
    OBSERVATION {
        string id PK
        string kind "finding|note|run|signal"
        string agent
        string target
        string session
        string campaign
        json tags
        string title
        text body
        timestamp created_at
    }
    REQUEST ||--o{ FINDING : "evidence_for"
    REQUEST {
        string id PK
        string method
        string url
        string host
        string path
        json request_headers
        blob request_body
        int response_status
        json response_headers
        blob response_body
        int duration_ms
        bool is_intercepted
    }
    FINDING {
        string id PK
        string request_id FK
        string agent
        string session
        string severity "CRITICAL|HIGH|MEDIUM|LOW|INFO"
        string status "observed|suspected|validated|blocked-by-policy"
        string cwe
        string owasp
        string vector
        text evidence
        text remediation
    }
    REPLAY }o--|| REQUEST : "derived_from"
    REPLAY {
        string id PK
        string original_request_id FK
        json overrides
        int response_status
        int response_length
        int duration_ms
    }
    SCOPE_RULE {
        string id PK
        string kind "include|exclude"
        string host_pattern
        string path_pattern
        string method
    }
```

---

## 7. Engagement lifecycle

```mermaid
stateDiagram-v2
    [*] --> Unauthorized
    Unauthorized --> Authorized: user provides scope + auth
    Authorized --> Recon: /scout
    Recon --> WebTriage: needs_followup_by web
    Recon --> SupplyChain: source repo provided
    WebTriage --> SupplyChain: code paths surfaced
    WebTriage --> Validation: vectors confirmed
    SupplyChain --> Validation: SAST findings ready
    Validation --> Correlation: judgment passed
    Validation --> WebTriage: re-test needed
    Correlation --> Report: ready_to_report=true
    Report --> [*]: SARIF + Markdown delivered

    note right of Validation
      Judgment Day:
      every CRITICAL/HIGH must
      have evidence + vector + CWE.
    end note
```

---

## 8. Where to read the code

| Concern | Path |
|---|---|
| CLI / TUI | [`internal/cli/`](../internal/cli/) |
| Profile catalog | [`internal/catalog/`](../internal/catalog/) |
| Injection engine | [`internal/orchestrator/`](../internal/orchestrator/) |
| Per-component injectors | [`internal/components/`](../internal/components/) |
| Memory + Engram | [`internal/memory/`](../internal/memory/) |
| Runtime store, policy, judgment | [`internal/runtime/`](../internal/runtime/) |
| AI-client adapters | [`internal/agents/`](../internal/agents/) |
| Proxy MCP server | [`cmd/proxy-server/`](../cmd/proxy-server/) |
| Skills / agents / commands (embedded) | [`internal/assets/`](../internal/assets/) |
