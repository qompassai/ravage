# Decepticon — upstream census

Census date: 2026-12-22 (PT). Method: read-only census of the upstream
tree; nothing upstream was executed. Seat: primo
`~/.local/share/pax/decepticon-census-20261222/upstream`. All claims
cite a path in that tree.

## 0. Identity and licence

- **Upstream**: `github.com/BitterSecurity/Decepticon` (the canonical
  repo named by the estate operating skill,
  `~/workspace/custom-skills/ai-mcp-mcp-skill-over-mcp-async-operate-decepticon/SKILL.md`).
- **Census commit**: `8288852eccf66c452fcf8a6d42bcc7d042b25ce4`
  (main, 2026-12-22). Latest release tag in the clone: **v2.2.2**.
  Tree: 3,271 files, ~387 MB including `.git`.
- **Licence: Apache License 2.0** (`LICENSE` at repo root — the
  standard Apache-2.0 text, "Version 2.0, January 2004"). The estate
  skill records the same. `THIRD_PARTY_LICENSES.md` covers vendored
  knowledge corpora only: PayloadsAllTheThings (MIT, git submodule
  under `skills/_corpus/payloads/`), h4cker (MIT, referenced),
  Awesome-Hacking (CC0, referenced). Third-party *tools* the stack
  drives (Sliver, BloodHound CE, Ghidra, Metasploit-class tools,
  ProjectDiscovery tools) keep their own licences — they are external
  programs invoked by the agents, not code in this repo; any estate
  build that *packages* them must re-check each tool's licence at
  packaging time (named in DESIGN.md as a gate).
- **Clean-room consequence**: Apache-2.0 permits study, adaptation,
  and even code reuse with attribution + NOTICE. The estate rule
  (D-456/D-457, parity-or-better clean-room) is stricter than the
  licence requires: the design therefore specifies behaviour,
  architecture, schemas, and contracts re-implemented in Rust, with
  upstream code used as the specification of record — not transplanted.
  Where a literal artefact is data rather than code (e.g. the ATT&CK
  catalog JSON, the RoE schema shape), the design says so explicitly.

## 1. Architecture

### 1.1 Codebase shape

- Python ≥3.13 monorepo, `uv` workspace (`pyproject.toml` at root,
  `uv.lock`), three published packages under `packages/`:
  - `packages/decepticon-core` (`decepticon_core`) — contracts,
    protocols, registry, and the shared types: engagement/RoE/KG/LLM
    schemas (`decepticon_core/types/{engagement,roe,kg,llm,host,event_store,ocsf_event,attack_catalog}.py`).
  - `packages/decepticon` (`decepticon`) — the framework: agents,
    ~40 middleware, tools, backends, CLI, MCP server, skillogy,
    telemetry; plus `decepticon_sandbox` (the in-sandbox runtime:
    `kernel/`, `server/`, `web/`, `browser/`).
  - `packages/decepticon-sdk` (`decepticon_sdk`) — third-party agent
    authors: scaffold + testing harness.
- Clients (`clients/`): a **Go launcher** (`clients/launcher`, the
  operator-facing `decepticon` binary: start/stop/status/doctor/logs/
  mcp/skill/update/serve/workflow subcommands), a **TypeScript/Ink
  TUI** (`clients/cli`, the interactive operator console), a **Tauri
  desktop app** (`clients/desktop` — unreleased per the estate skill).
- A **Rust port is already in progress upstream** (`runtime/`):
  `runtime/quantum-agent` (the "Quantum" runtime — a Rust graph
  server implementing the LangGraph SDK HTTP contract; registers the
  coordinator, both planners, and 18 specialists; explicitly *not*
  yet a replacement for the Python runtime, gated on v3.0.0),
  `runtime/sandbox-web` (Rust port of the public-web fetch/search
  engine), `runtime/sandbox-scanner` (Rust scanner binary baked into
  the sandbox image). All Apache-2.0, same repo.
- Agent runtime: **LangGraph** (`langgraph.json` declares 21 graphs;
  server = `langgraph dev` in the langgraph image). Agents are built
  on `langchain`/`deepagents` factories (`agents/build.py`) with a
  per-role middleware slot stack (`agents/middleware_slots.py`,
  `SLOTS_PER_ROLE`).

### 1.2 Components and boundaries

| Component | Where | Role |
|---|---|---|
| **Soundwave** (planner) | `agents/standard/soundwave.py` | Standalone conversational planner. Produces the seven planning documents in `plan/` (CONOPS, Deconfliction, Threat Profile, Contact, Data Handling, Abort, Cleanup) alongside the RoE. Document-only: **no bash tool, no OPPLAN**. Asks the operator questions (`ask_user_question`). |
| **Orchestrator** ("decepticon" graph) | `agents/standard/decepticon.py` | Owns the **OPPLAN** and dispatches specialists per objective. Fresh context per objective; state lives in files + KG, not agent memory. |
| **OPPLAN** | `tools/opplan.py`, `tools/opplan_graph.py`, `middleware/{opplan,opplan_dispatch,workflow_opplan}.py`; types in `decepticon_core/types/engagement.py` | `plan/opplan.json` (schema version "2"): objectives with a typed lifecycle (`pending → in-progress → completed/blocked/cancelled`, transitions table `OBJECTIVE_STATUS_TRANSITIONS`, invalidation transitions for reopening), dependencies (`blocked_by`, `any_of`), priorities, phases, and **PlanFacts** (`record_plan_fact`/`revoke_plan_fact`). Tools: `update_objective`, `get_objective`, `list_objectives`, `load_opplan`, `commit_opplan`, `record_plan_fact`, `revoke_plan_fact`. Middleware enforces strictly sequential OPPLAN calls. |
| **Specialists** (19 + coordinator) | `agents/standard/*.py`, registered in `langgraph.json` | recon, autohunt, exploit, postexploit, analyst, reverser, contract_auditor, cloud_hunter, ad_operator, phisher, mobile_operator, wireless_operator, osint_operator, iot_operator, ics_operator, forensicator, supply_chain_operator, finding_verifier, finding_reporter. |
| **Vuln-research pipeline** | `tools/research/*` (~35 modules) | scanner → detector → verifier → patcher → exploiter chain; state passed only via the knowledge graph; carries its own RoE gate (`tools/research/_roe_gate.py`). |
| **Middleware stack** | `decepticon/middleware/` (~40 modules) | policy_compiler, time_window, hitl, budget, step_budget, budget_pause, prompt_injection_shield, untrusted_output, context_engineering, operator_steering, run_controls, opplan_dispatch, parallel_dispatch, skills, skillogy, kg, filesystem, engagement, event_logging, notifications, search_* (search coordinator), scan_resume, … |
| **Sandbox runtime** | `packages/decepticon/decepticon_sandbox/` | In-sandbox daemon: FastAPI server (`server/app.py`, port 9999) over a kernel (`kernel/{core,daemon,jobs,tmux,protocol,base}.py`) providing bash execution, background jobs, and **persistent tmux sessions with PS1-marker prompt detection** for interactive tools; a web-acquisition engine (`web/`, curl_cffi + Playwright tiers) and browser provider (`browser/`). |
| **Backends** | `decepticon/backends/` | How the agent runtime reaches a sandbox: legacy docker-exec, HTTP daemon client (`http_transport.py`, `daemon_client.py`), and **OpenShell** backends (`openshell_local.py`, `openshell_sandbox.py`, `openshell_web.py`, `public_web_policy.py`) — the current strategic direction: sandboxes provisioned by the (NVIDIA) OpenShell gateway with compiled policies. |
| **Model gateway** | LiteLLM proxy + `config/litellm.yaml`, `model-catalog/catalog.json`, `decepticon/llm/{factory,router,models,model_contracts,preflight}.py` | All model traffic goes through the LiteLLM proxy. Catalog assigns models per role with tier tags; provider handlers cover API keys **and** OAuth subscription credentials (Claude Code, Codex, Gemini, Copilot, Grok, Perplexity handlers in `config/*_handler.py`), plus a local Ollama probe (`config/ollama_probe.py`). |
| **Knowledge graph** | Neo4j 5.26; schema in `decepticon_core/types/kg.py` | The attack-chain graph — the agents' persistent working memory across objectives (hosts, services, creds, findings, paths). |
| **Skillogy** | `decepticon/skillogy/`, `decepticon/skills/` | Skill catalog service (REST :9100, catalog stored in Neo4j, embeddings via the LiteLLM proxy). **329 SKILL.md** in-tree (`skills/standard` 276 + shared/plugins/benchmark): per-phase tradecraft knowledge the agents load on demand. The operator skill ships at `skills/decepticon/SKILL.md`. |
| **MCP server** | `decepticon/mcp_server/` (`decepticon-mcp`, `decepticon mcp serve`) | Exposes engagements, findings, interactive sessions, lifecycle, plugins, and Blue tools to Claude Code / Codex. Has its own auth module (`mcp_server/auth.py`). |
| **Blue mode** | `tools/defense/*` (blue_cell, elastic, splunk, sentinel, edr), `cli/blue_engagement.py`, `mcp_server/tools_blue.py` | `/mode blue`: local defensive investigation (sensor/log ingress, OCSF event-store contract in `decepticon_core/types/{ocsf_event,event_store}.py`). The Blue Cell *sensor stack itself has moved out* to a separate repo (BitterSecurity/AutoBot; see `containers/cli.Dockerfile` comment). |
| **Telemetry** | `decepticon/telemetry/`, `telemetry-gateway/`, `TELEMETRY.md` | Opt-in engagement telemetry with its own gateway component. |
| **Time-window resumer** | `runtime/time_window_resume.py`, `middleware/time_window.py`, compose service `time-window-resumer` | Pauses runs outside authorized windows (LangGraph interrupt) and resumes them when a window opens. |

### 1.3 Entry points

- Operator: Go launcher `decepticon` (stack lifecycle + `mcp`,
  `skill`, `serve`, `workflow`, `doctor`, …), TS TUI in the `cli`
  container (interactive console, `/mode`, `/scope import`,
  `/blue` slash commands), Python console scripts `decepticon-cli`
  (subcommands: scan, schedule, auth, blue-engagement, zip,
  export-transcript, telemetry, view, time-window-resume —
  `packages/decepticon/decepticon/cli/__main__.py`), `decepticon-mcp`.
- Services: LangGraph API (:2024, localhost), LiteLLM (:4000,
  localhost), Skillogy REST (:9100, localhost), Neo4j (:7474/:7687,
  localhost), Postgres (:5432, localhost), BloodHound CE (:8081,
  localhost, `ad` profile), sandbox daemon (:9999, sandbox-net only).

## 2. Container inventory (the replacement surface)

Compose files: `docker-compose.yml` (16 services), plus
`docker-compose.havoc.yml` (1), `docker-compose.quantum.yml`
(alternate runtime stack), `docker-compose.dev.yml` /
`docker-compose.watch.yml` (override-only). Dockerfiles:
`containers/*.Dockerfile` (11). Networks (main compose):
**`decepticon-net`** (management bridge) and **`sandbox-net`**
(sandbox bridge). No `privileged: true` anywhere in the main
compose. All published ports bind `127.0.0.1` only.

### 2.1 Always-on services (no compose profile)

| Service | Image / build | Plane | Role | Volumes / notes |
|---|---|---|---|---|
| `litellm` | `containers/litellm.Dockerfile` on `ghcr.io/berriai/litellm:v1.88.1` | mgmt | Model gateway: routing, virtual keys, spend/budget tracking | `config/litellm.yaml` ro; **operator's Claude/Codex credential files bind-mounted in** (`CLAUDE_CREDENTIALS_VOLUME`, `CODEX_AUTH_VOLUME`, default `/dev/null`) |
| `postgres` | `postgres:17-alpine` | mgmt | LiteLLM's store (keys, spend logs) only | `postgres_data`; mem 2g; init scripts from `containers/postgres-init/` |
| `neo4j` | `neo4j:5.26.28-community` | **both** | Attack-chain knowledge graph | `neo4j_data`, `neo4j_logs`; mem 2g. Dual-homed *by design*: "On sandbox-net so cypher-shell from inside sandbox reaches bolt://neo4j:7687" (compose comment) |
| `sandbox` | `containers/sandbox.Dockerfile` on `kalilinux/kali-rolling` (digest-pinned) | sandbox | The Kali execution sandbox; runs the `decepticon_sandbox` daemon (FastAPI :9999) or idles for docker-exec | Engagement workspace bind-mounted at `/workspace`; **cap_add: NET_RAW, NET_BIND_SERVICE, SYS_PTRACE, SETUID, SETGID, CHOWN, DAC_OVERRIDE, FOWNER, KILL**; mem 4g |
| `langgraph` | `containers/langgraph.Dockerfile` on `python:3.13-slim` (+ docker-ce-cli, uv) | **both** | Agent runtime: all 21 graphs, middleware, tools, skills | `langgraph_data` (checkpoints), workspace bind, telemetry bind, provider credential files **ro**; mem 2g. Dual-homed: it is the driver that reaches into the sandbox plane |
| `time-window-resumer` | same image as `langgraph` | mgmt | Resumes window-paused runs | — |
| `skillogy` | `containers/skillogy.Dockerfile` on `python:3.13-slim` (non-root user) | mgmt | Skill catalog REST service over Neo4j | Catalog baked as a cypher dump, reconciled into Neo4j at boot |

### 2.2 Profile-gated services

| Service | Profile | Image / build | Plane | Role | Notes |
|---|---|---|---|---|---|
| `cli` | `cli` | `containers/cli.Dockerfile` on `node:24-slim` (TS/Ink TUI + docker CLI) | mgmt | Operator console | **Mounts `/var/run/docker.sock`** (root-equivalent; shells out to compose, incl. starting the Blue sensor); `~/.decepticon` + workspace binds; runs as root by stated policy |
| `c2-sliver` | `c2-sliver` | `containers/c2-sliver.Dockerfile` on kali-rolling | sandbox | Sliver C2 team server (daemon/gRPC) | `sliver_data`; cap NET_BIND_SERVICE |
| `c2-havoc` | `c2-havoc` (own compose file) | `containers/c2-havoc.Dockerfile` (golang:1.22 builder) | sandbox | Havoc C2 team server (alternative C2) | Attaches to the main stack's `sandbox-net` as an external network |
| `rea-mcp` | `reversing` | `containers/rea.Dockerfile` on ubuntu:24.04 + Temurin 25 | sandbox | Reversing service: Ghidra 12.1.4 (SHA-256-pinned) + `rea-agents` npm pkg (integrity-checked) behind a FastMCP service (:8082) | Workspace bind; mem 4g |
| `bhce` + `bhce-neo4j` + `bhce-postgres-init` | `ad` | `specterops/bloodhound` (digest-pinned), `neo4j:4.4.48-community`, `postgres:17-alpine` | mgmt | BloodHound CE for AD collection analysis | Shares the main `postgres` via an init script; own Neo4j 4.4 instance |
| `openshell-gateway` + `openshell-gateway-init` + `openshell-public-web-image` | `openshell` | `quay.io/ai-openshell/gateway:0.1.12`; `containers/public-web.Dockerfile` (rust:1.100-slim) | **host networking** | OpenShell sandbox gateway (provisions policy-bound sandboxes); public-web image carries *only* the Rust web-fetch binary, no engagement tools | Gateway mounts the **container-runtime socket** (`/var/run/docker.sock`, or podman via `OPENSHELL_PODMAN_SOCKET`), runs as root (user `0`), `network_mode: host` |

### 2.3 Alternate stacks

- **Quantum stack** (`docker-compose.quantum.yml`): replaces the
  langgraph image with `decepticon-quantum-agent:local`
  (`containers/quantum-agent.Dockerfile`, rust:1.100 builder — the
  Rust runtime of §1.1) and adds a dedicated `quantum-postgres`
  (postgres:17-alpine). Same two-network shape, with `!override`
  network surgery.
- **dev / watch** composes: override-only files that re-point the
  `langgraph` (and `cli`) services for local development; no new
  services.

### 2.4 What crosses between the planes

- `langgraph` (both nets) drives the sandbox: HTTP to the sandbox
  daemon, or `docker exec` in the legacy path (the langgraph image
  carries the Docker CLI; the host socket is *not* mounted into
  langgraph — the exec target is the compose-managed container).
- `neo4j` (both nets): agents query via langgraph; sandbox-side
  tooling (cypher-shell) reaches Bolt directly.
- Everything else is single-plane. The sandbox has **no route to the
  management plane's services** (LiteLLM, Postgres, Skillogy, CLI)
  except through langgraph's agency; model access from inside the
  sandbox is not direct — agents run in langgraph, tools run in the
  sandbox.
- Host exposure: localhost-only ports for operator services; the
  OpenShell gateway (profile) is the one host-networked,
  socket-holding component.

## 3. Behavioural contract — authorization, RoE, approvals, outputs

### 3.1 The RoE document

`plan/roe.json` in the engagement workspace. Two layers
(`packages/decepticon-core/decepticon_core/types/engagement.py`,
class `RoE`):

- **Document layer** (operator/legal): `engagement_name`, `client`,
  dates, `engagement_type`, `testing_window` (free text),
  `in_scope` / `out_of_scope` (`ScopeEntry{target, type, notes}`),
  `prohibited_actions` (defaults: DoS/DDoS, social engineering of
  employees, physical access, exfiltration of real customer data,
  modification/deletion of production data — each "unless
  authorized"), `permitted_actions`, `escalation_contacts`,
  **`authorization_reference`** ("Reference to signed authorization
  letter or contract"), plus expansion documents Soundwave produces
  (`plan/{conops,deconfliction,threat-profile,contact,data-handling,abort,cleanup}.json`).
- **Machine layer** (`machine_enforcement` block;
  `decepticon_core/types/roe.py`, `MachineEnforcement`): in/out scope
  rules (host / IP / CIDR / single-label domain glob), forbidden
  destinations, forbidden command regexes, authorized + blackout
  windows, concurrency cap, minimum inter-request delay.

Validation is canonical and byte-preserving
(`packages/decepticon/decepticon/authorization.py::validate_operator_roe`):
≤1 MiB, schema-valid, non-empty `engagement_name`,
non-empty `authorization_reference`, ≥1 non-empty in-scope target —
or the document cannot be used as a scope declaration.

### 3.2 Enforcement — what actually enforces, and what no longer does

This is the census's most consequential finding, stated plainly:

- **Fail-closed evaluators exist and are well-built**
  (`decepticon_core/types/roe.py`): `MachineEnforcement()` zero value
  is *unconfigured* and every evaluator refuses it; an empty in-scope
  allowlist is "a missing authorization, never an allow-all default".
  Denials precede the allowlist. Default-denied destinations: cloud
  metadata endpoints (169.254.169.254, fd00:ec2::254,
  metadata.google.internal, metadata.azure.com, 100.100.100.200)
  unless `allow_cloud_metadata`; default-denied TLDs `.gov .mil .edu
  .int` unless `allow_sensitive_tlds`. Decisions are typed:
  `Decision{allow, reason_code, reason_detail, risk, matched_targets}`.
  `build_engagement_roe()` derives an always-enforced machine block
  from creation inputs (targets normalized mechanically; dead
  patterns dropped with a warning; no usable target → error, never
  an unscoped engagement).
- **But the application-layer guardrail was removed.**
  `packages/decepticon/decepticon/middleware/roe.py` is a deprecated
  stub whose own docstring states: *"the RoE guardrail middleware
  was removed… The application-layer target/command checks, request
  pacing, concurrency limits, `.abort` marker and the RoE decision
  ledger no longer exist… `RoEGuardrailMiddleware` is a pass-through
  that enforces nothing."*
- **What enforces today** (per that docstring and the code):
  1. **Kernel network policy**: `middleware/policy_compiler.py`
     compiles the machine RoE into an OpenShell `network_policies`
     mapping, deterministically — `CompiledRoePolicy.canonical_hash`
     (sha256 over canonical JSON) is how a provisioned sandbox proves
     its installed policy matches the RoE. Compilation *refuses*
     (non-empty `errors`) whenever the kernel policy would be wider
     than the parser: rules covering forbidden destinations,
     sensitive-TLD hosts, or out-of-scope entries; non-leading or
     multi-label globs. Ports are pinned per endpoint (default
     80/443/8000/8080/8443) and binaries default to `**` — **both
     adjustable via environment variables**
     (`DECEPTICON_OPENSHELL_ROE_PORTS`, `DECEPTICON_OPENSHELL_ROE_BINARIES`),
     i.e. the compiled contract has an ambient-config input, though
     the output remains hash-bound once compiled.
  2. **Time windows**: `middleware/time_window.py` — checked before
     the run and before every model call; outside a window the run
     pauses via LangGraph interrupt naming `resume_at`; the resumer
     service/`decepticon-cli time-window-resume` resumes it.
  3. **Per-tool gates** in the vuln-research pipeline
     (`tools/research/_roe_gate.py`, `_engagement_scope.py`).
- **Provisioning and approval** (`docs/adr/0020-operator-roe-provisioning.md`,
  status *Proposed*, + `docs/roe-provisioning.md`): the agent
  filesystem **protects `plan/roe.json`** — agents cannot write it.
  The operator imports RoE via the CLI (`/scope import <file>
  --confirm`; `python -m decepticon.provision_roe` creates only a
  *missing* document, atomically, and never overwrites an existing
  authorization). **Red execution requires a separate approval of the
  canonical RoE bytes** (`/mode red approve`;
  `provision_roe --approve-red --confirm`); re-import clears stale
  approval markers, "so restoring scope cannot restore execution
  approval". A validation-only HTTP route exists; no agent tool or
  HTTP mutation route can acquire this authority.
- **HITL approvals mid-run** (`middleware/hitl.py`): configurable
  policy rules (tool name / technique tag) raise an `ApprovalRequest`;
  the run pauses until an `ApprovalDecision` arrives over an
  in-process or file-backed transport.
- **Budgets**: step budget + budget-pause middleware bound runaway
  runs; prompt-injection shield and untrusted-output middleware
  treat tool output as hostile input.

### 3.3 What a run produces

File-mediated workspace (`docs/agent-file-conventions.md` §2):
`plan/` (RoE, planning docs, OPPLAN), per-phase artefact dirs
(`recon/`, `exploit/` — incl. `creds/`, session inventory
`shells.json`, terminal-state markers; `post-exploit/`),
`findings/FIND-*.md` + `findings/evidence/`, `timeline.jsonl`
(append-only), `.sessions/` tmux logs, and at close `report/`
(executive-summary.md, technical-report.md, per-finding files).
Finding schema (`engagement.py::Finding`): CVSS 4.0 score/vector,
CWE, MITRE technique IDs, affected target/component, reproduction
steps, impact, evidence refs, detection status, remediation +
priority, confidence (default `VERIFIED`), and the
finding_verifier's positive-PoC + negative-control discipline (per
`runtime/quantum-agent/README.md`). Attack paths are first-class
(`AttackPath`/`AttackPathStep`). Reporting exports include SARIF
and HackerOne/Bugcrowd formats (`tools/reporting/`). Findings also
land in the Neo4j KG. **Report progress only from these artefacts**
— a running container establishes nothing (estate skill, from the
project's own conventions).

### 3.4 Target scoping in one paragraph

A target is in scope iff the operator provisioned an RoE whose
machine block allows it (host/IP/CIDR/single-label glob), it is not
matched by an out-of-scope rule, a forbidden destination, or a
default-denied class, the current time is inside an authorized
window and outside every blackout window, and — for Red execution —
the operator has approved the exact RoE bytes. Scope is host-based:
ports are not part of RoE matching (a `host:port` target authorizes
the host on all ports at the parser level; the compiled kernel
policy then pins its port list).

## 4. Tool surface (what the agents invoke)

Two layers: **agent tools** (Python, `packages/decepticon/decepticon/tools/`)
and **sandbox binaries** (the Kali image). Interactive CLIs run
through the tmux kernel with prompt detection.

### 4.1 Agent tool packages, by kill-chain phase

| Phase | Package(s) | Contents (from the tree) |
|---|---|---|
| Orchestration | `tools/opplan.py`, `tools/orchestration/` | OPPLAN CRUD + PlanFacts; agent-graph dispatch, parallel dispatch, finish gate, think |
| Recon / OSINT | `tools/network/` (scanners, protocols, vulnerability), `tools/research/` (osint, subdomain takeover, tech detection, secret scanner, CVE/PoC index, exploit intel, coverage ledger) | nmap/masscan wrappers, web probing, OSINT |
| Web / exploit | `tools/web/` (http, graphql, jwt, oauth, session, search), `tools/browser/` | HTTP attack surface, browser automation (Obscura/Playwright tiers) |
| AD | `tools/ad/` | adcs, delegation, dcsync, gpo, kerberos, shadow_creds, BloodHound tooling + BHCE client |
| Post-exploit / C2 | `tools/c2/` (havoc), `tools/proxy/`, `tools/bash/` | Sliver via sandbox client, Havoc, proxies/pivots, the bash tool itself |
| Cloud | `tools/cloud/` | aws, k8s, terraform, metadata |
| Smart contracts | `tools/contracts/` | foundry, slither, patterns |
| Reversing | `tools/reversing/` | binary, ghidra, packer, rop, strings, symbols, REA client |
| Vuln research | `tools/research/` | scanner→detector→verifier→patcher→exploiter pipeline, fuzzing, patch analysis |
| Defence (Blue) | `tools/defense/` | blue_cell, elastic, splunk, sentinel, edr, briefs/conops |
| Evidence / reporting | `tools/evidence/` (chain-of-custody, asciicast, exchange), `tools/reporting/` | CVSS, dedupe, epistemics/quality gates, SARIF, H1/Bugcrowd export, executive report, retest, timeline, viewer |
| Knowledge | `tools/references/` | killchain catalog, methodology, payloads, oneliners, CVE-PoC index, H1 corpus |
| Platform | `tools/mcp/`, `tools/skills.py`, `tools/interaction/`, `tools/filesystem.py`, `tools/ops/` | MCP client/registry, skill loading, ask-user/steering, workspace FS, ops control |

### 4.2 Sandbox image binaries (`containers/sandbox.Dockerfile`, 441 lines)

- **Pinned Go tools** (release binaries, checksum-verified at build,
  version ARGs): subfinder v2.17.0, httpx v1.12.0, katana v1.8.0,
  nuclei v3.11.1, naabu v2.6.1, gobuster v3.8.2.
- **Kali apt layer**: nmap, masscan, whatweb, dnsutils, whois,
  netcat-openbsd, iputils-ping; hydra, sqlmap, nikto, smbclient,
  dirb; openssh-client + sshpass; responder, python3-impacket;
  sliver (client); adb, apktool; yara; nodejs/npm; python3/pip;
  tmux; curl/wget.
- **Flag-gated layers**: exploitdb (~290 MB, on by default),
  Chromium (~1 GB, on by default; Playwright WAF-escalation tier),
  Ghidra 12.1 + radare2 + binwalk + JDK 21 (**off** by default —
  reversing lives in the REA service instead).
- **Built in-image from Rust sources**: Obscura browser,
  `decepticon-sandbox-scanner`; the `decepticon_sandbox` Python
  runtime (kernel/server/web/browser) installed root-owned.
- **Named upstream as NOT wired** (Dockerfile comment, deferred):
  chisel, ligolo-ng, afl++/honggfuzz, plaso, volatility3 (operators
  may pip-install in-session). **No Metasploit package is in the
  image** — msfconsole-class interactive tools are driven via tmux
  when present, but the censused image does not ship one.
- `containers/sandbox-recon-install.sh` (auxiliary installer):
  interactsh-client, trufflehog, gitleaks/detect-secrets, semgrep,
  wafw00f, arjun, dirsearch.

### 4.3 Other images' tooling

- `rea-mcp`: Ghidra 12.1.4 + rea-agents (npm) — headless reversing
  analysis as an MCP service.
- `c2-sliver` / `c2-havoc`: the respective C2 team servers.
- `public-web`: only the Rust `decepticon-sandbox-web` binary —
  deliberately no engagement tools (public-egress fetch sandbox).
- `skillogy`: FastAPI + Neo4j driver only. `litellm`: upstream
  LiteLLM + Decepticon's provider handlers. `langgraph`: the full
  Python workspace + Docker CLI. `cli`: Node TUI + Docker CLI.

## 5. Census residuals (what this census did not establish)

- The desktop app and the Quantum Rust runtime were censused at
  README/manifest level, not line level; both are unreleased /
  not-yet-load-bearing upstream, and neither is a design input
  beyond "upstream is itself moving to Rust".
- `docs/` was sampled (ADR-0020, file conventions, RoE
  provisioning), not read in full; design-relevant ADRs beyond
  0020 may exist.
- Tool *invocation* detail (exact flags per tool) lives in the
  329 in-tree skills and the tool modules; the census maps the
  surface, not every invocation.
- Nothing was executed: no image was pulled or run, no agent was
  started. Behavioural claims rest on code, compose, docs, and the
  project's own candid docstrings (notably `middleware/roe.py`).
