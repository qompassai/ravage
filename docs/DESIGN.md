# Decepticon → estate Rust reimplementation — design

Design date: 2026-12-22 (PT). Basis: `CENSUS.md` in this directory
(upstream `BitterSecurity/Decepticon` @ `8288852e`, Apache-2.0).
Status: **RULED 2026-12-22 (Owner, 00:38 PT): decisions D1–D8 (§8)
adopted as recommended, and Phase 1 commissioned.** D1 name/org =
`ravage` in qompassai · D2 Neo4j kept through Phase 4 · D3 LiteLLM ·
D4 Blue mode out of v1 · D5 skill corpus re-authored · D6 Sliver
before Havoc · D7 flake-only tool admission · D8 web-fetch engine
in Phase 5.
Owner commission: "reverse engineer decepticon into our tiger style
rust replacing the containers with nix flakes" (2026-12-22 00:06 PT).

Clean-room discipline (D-456/D-457): behaviour, architecture,
schemas, and contracts are re-implemented from the census; upstream
code is the specification of record, not a source. Apache-2.0 would
permit more; the estate rule is stricter and governs. Data artefacts
that are facts rather than expression (ATT&CK technique IDs, CVSS
scoring rules, the RoE field semantics) are adopted as facts with
provenance noted.

## 1. Shape of the estate system

One Rust workspace (edition 2024), one Nix flake, two network
namespaces, no containers anywhere. The operator surface is a CLI
first and an MCP server second (dual usability: every operation is
drivable by hand through the CLI and to surgical precision through
typed tools; RoE import/approval are CLI-only by design, §3).

### 1.1 Workspace crates

Binary/lib names below use the proposed codename `ravage`
(Decision D1); substitute the ruled name mechanically if it changes.

| Crate | Contents | Rules |
|---|---|---|
| `ravage-core` | Pure types: RoE document + machine block, OPPLAN (objectives, lifecycle transitions, PlanFacts), Finding / AttackPath / Evidence, planning documents, Decision. Serde schemas versioned like upstream's (`opplan` schema v2 shape). | No IO, no env, no clock. Everything testable as values. |
| `ravage-roe` | **The authorization gate**: a pure, total `decide()` (§3) + the deterministic policy compiler (RoE → sandbox policy: nftables ruleset + sandbox-unit restrictions, canonicalised and sha256-bound, exactly the upstream compiler's contract). | Pure functions over typed inputs. Refuses to compile any policy wider than the RoE. |
| `ravage-store` | State: engagement workspace files (upstream layout, §4), append-only **hash-chained event log** (bareback pattern), KG client (Bolt/Neo4j, Phase-1 Decision D2), checkpointing of executor state. | The store is the only writer of record; agents hold no state. |
| `ravage-planner` | Soundwave-equivalent: conversational planning, drafts the seven planning documents into `plan/`. | Cannot write `roe.json`, cannot write the OPPLAN, has no execution tools. |
| `ravage-exec` | OPPLAN executor / orchestrator: objective lifecycle enforcement, specialist dispatch, HITL pauses, time-window pauses + resume, step/budget bounds, sequential OPPLAN mutation. | Every dispatch and every tool call passes `ravage-roe::decide()` first (§3). |
| `ravage-agents` | Specialist role definitions: role = system prompt + tool allowlist + model tier + budget profile, for the 19 upstream roles + the vuln-research pipeline stages. Roles are data + a small amount of glue, not 19 binaries. | A role cannot hold tools outside its allowlist; allowlists are reviewed as data. |
| `ravage-tools` | Tool implementations by kill-chain phase (census §4.1), each a typed wrapper that either runs natively (HTTP, DNS, file/evidence work) or dispatches into the sandbox via `ravage-sandbox`'s protocol. | Every tool declares its target-extraction (which argument is the network target) so the gate can decide on it — the discipline upstream's removed middleware had and its replacement lost. |
| `ravage-sandbox` | The in-sandbox agent: the **only** crate that runs inside the sandbox namespace. Bash execution, background jobs, and the tmux kernel with prompt-marker detection for interactive CLIs (msfconsole-class, sliver-client, evil-winrm). Protocol-compatible in shape with upstream's daemon (HTTP + typed job/session verbs). | Holds no model credentials, no RoE write access, no management-plane route. Executes only gate-approved commands (§3). |
| `ravage-llm` | Model access: per-role catalog + fallback chains, talking to the model-gateway service (§2) over the management namespace. Provider credentials are referenced, never embedded; subscription-OAuth handlers are isolated per provider. | Engagement data egress is a declared property of the role's model tier (operator sees the provider before the run, as upstream's skill demands). |
| `ravage-report` | Findings → deliverables: `report/` generation, evidence chain-of-custody, SARIF + HackerOne/Bugcrowd exports, retest bookkeeping. | Reports render only from store artefacts, never from agent prose. |
| `ravage-mcp` | MCP server surface (engagements, findings, interactive sessions, lifecycle, status/doctor) with a gunsmith card, Tiger-Style MCP contract (bounded surface, complete schemas, annotations from birth). | No RoE mutation tools, no approval tools — MCP grants reach, not authorization (upstream's own rule, kept). |
| `ravage-cli` | Operator binary: stack lifecycle (flake + namespace management), `scope import` / `scope approve`, `mode`, `run`, `status --json`, `doctor --json`, `logs`, `export-transcript`. Mirrors the upstream launcher/TUI verb set where the verbs are honest. | The TUI is a later phase; the CLI is complete without it (dual usability is CLI + MCP, not TUI + nothing). |

### 1.2 What is deliberately not a crate

- No LangGraph equivalent is built. The executor is a bounded
  state machine over the OPPLAN lifecycle (Tiger Style: explicit
  contracts, bounded work) — the graph framework upstream uses is
  an implementation choice, not a behaviour.
- No plugin/entry-point system in v1. Upstream's bundle/plugin
  machinery (`decepticon.bundles` entry points, plugin registry in
  core) is **NOT ADAPTED** for v1 (parity table); roles and tools
  are compiled in and reviewed as data.

## 2. Nix flake design — replacing every container

Flake home: the new repo (§5). Pinned nixpkgs rev per estate
practice (the estate skill-flake pin of record at design time,
`efdebbee…`, rolled forward by the normal flake-refresh discipline;
the pin is stated in `flake.lock` and nowhere else).

**Deployment model (no Docker, no OCI):** the flake provides
(a) packages — the Rust binaries + the tool environments,
(b) systemd units — services with `NetworkNamespacePath` pointing
at two namespaces created by a oneshot setup unit, sandboxing
directives (`PrivateUsers`, `CapabilityBoundingSet`, `ProtectSystem`,
…) doing the work container flags did, and (c) a NixOS module
rendering the same units for NixOS hosts. Primo is Arch + systemd,
so the systemd route is the deployable one and is designed first;
nixos-container is a rendering, not a second design.

**The two namespaces** (the two-network model without Docker):
- `ns-mgmt` — model gateway, KG, skill index, executor, planner,
  MCP, CLI-spawned services. Egress: model providers + estate
  package sources only.
- `ns-sandbox` — `ravage-sandbox`, C2 servers (on demand), REA
  equivalents. **No route to `ns-mgmt`** (separate routing tables,
  forwarding off, default-deny). Egress to target networks exists
  only as the RoE-compiled nftables ruleset (§3): destination
  allowlist = the RoE in-scope set, compiled-in denies for cloud
  metadata + sensitive TLDs, everything else dropped and logged.
- Dual-homed, deliberately and only: the **executor** (a veth into
  `ns-sandbox` carrying only the sandbox protocol) and the **KG
  service** (a veth carrying only Bolt) — the same two bridges
  upstream has (langgraph, neo4j), made explicit and minimal.
- Operator reachability: operator services bind inside `ns-mgmt`
  and are exposed to the host only through localhost socket units;
  nothing binds a host LAN interface. The sandbox namespace has no
  host-published ports at all.
- On-demand infrastructure (Sliver, Havoc, BloodHound) = transient
  systemd units started by the executor into the right namespace —
  upstream's "spawned on demand, not always-on" property, kept.

### 2.1 Container → flake mapping (complete over census §2)

| # | Upstream container | Estate replacement | Kind |
|---|---|---|---|
| 1 | `litellm` | Model-gateway service in `ns-mgmt`: nixpkgs LiteLLM package where the pin provides it, else a flake derivation from the pinned upstream wheel (packaging task, Phase 2); config rendered from the role catalog by `ravage-llm`. Provider credential files referenced via the estate secret store, never bind-mounted operator home files. | flake service |
| 2 | `postgres` (LiteLLM store) | PostgreSQL from nixpkgs as a `ns-mgmt` service, data under the stack state dir. | flake service |
| 3 | `neo4j` (KG) | Neo4j from nixpkgs as a dual-homed service (interfaces in both namespaces, Bolt only on the sandbox side). D2 covers the alternative. | flake service |
| 4 | `sandbox` (Kali image) | **The sandbox environment**: a flake package set reproducing the tool inventory (census §4.2) from nixpkgs where present (nmap, masscan, sqlmap, nikto, hydra, gobuster, nuclei, subfinder, httpx, katana, naabu, impacket, responder, exploitdb, chromium, yara, …) + per-tool flake packages with hash-pinned release fetches where nixpkgs lacks the tool (mirroring upstream's checksum-verified go-tools discipline) + `ravage-sandbox` as the resident agent. Runs as a service in `ns-sandbox` with `CapabilityBoundingSet` = upstream's cap_add set (NET_RAW, NET_BIND_SERVICE, SYS_PTRACE, SETUID, SETGID, CHOWN, DAC_OVERRIDE, FOWNER, KILL), memory bound = systemd `MemoryMax` (upstream: 4g). **Not a Kali userland** — the tools and their versions are the contract, not the distro (gap G1). | flake env + namespace service |
| 5 | `langgraph` | `ravage-exec` + `ravage-planner` + `ravage-agents` as `ns-mgmt` services (dual-homed executor). No container; the LangGraph server is not reproduced (its HTTP contract is an upstream client detail — the estate's own surfaces are the CLI + MCP). | Rust services |
| 6 | `time-window-resumer` | Not a unit: the window scheduler inside `ravage-exec` (pause/resume is executor state + a timer). | folded |
| 7 | `skillogy` | **Not replaced as a service.** Skill serving is the estate's existing route (gunsmith skills-over-MCP, server of record); the run-time skill *index* is a `ravage-store` artefact built from the estate skill tree. Upstream's Neo4j skill catalog is NOT ADAPTED (parity table). | estate route |
| 8 | `cli` (TS TUI + docker.sock) | `ravage-cli` (host binary, no socket, no root requirement beyond stack management via polkit/systemd). The TUI is Phase 5 polish, not a dependency. | Rust binary |
| 9 | `c2-sliver` | Transient service in `ns-sandbox`, started on demand by the executor; Sliver server packaged by the flake (nixpkgs if the pin has it, else hash-pinned release fetch). State dir per engagement. | flake service (on demand) |
| 10 | `c2-havoc` | Same pattern as Sliver (Phase 5; Havoc is a source build — packaging risk named, G2). | flake service (on demand) |
| 11 | `rea-mcp` (Ghidra service) | **Not replaced**: reversing routes to **fathom**, the estate RE MCP of record (Ghidra-based, deployed). `ravage-agents::reverser` calls fathom tools. The REA npm/Ghidra bundle is NOT ADAPTED. | estate route |
| 12 | `bhce` + `bhce-neo4j` + `bhce-postgres-init` | Phase-5 set in `ns-mgmt`: BloodHound CE server as a flake package (release fetch, hash-pinned; G3) with its own Neo4j 4.4 + a database on the stack Postgres — three services, same split as upstream, on-demand profile only. | flake services (on demand) |
| 13 | `openshell-gateway` + `-init` | **Not replaced as a component** (NVIDIA's gateway is an external product; the estate does not vendor it). Its *function* — policy-bound sandbox provisioning — is performed by `ravage-roe`'s compiler + the namespace units: the compiled policy is the nftables ruleset + unit restrictions, hash-bound to the RoE exactly as upstream binds `canonical_hash`. | function adapted |
| 14 | `openshell-public-web-image` | A minimal fetch service in a **third namespace** (`ns-web`, public egress only, no route to either plane) running a `ravage-webfetch` binary (fetch/search with the SSRF/redirect/WAF-tier discipline of upstream's Rust `sandbox-web`, re-implemented from its documented module contract). Phase 5 (D8). | flake env + namespace service |
| 15 | `quantum-agent` stack (`quantum-postgres` + Rust langgraph image) | Not replaced: upstream's own in-progress Rust port is study material; the estate build supersedes it. Its dedicated Postgres has no estate counterpart (the stack Postgres serves). | NOT ADAPTED |
| 16 | `docker-compose.dev.yml` / `.watch.yml` | `nix develop` shells + `cargo watch`-class dev loop from the flake. | devShell |

**Gaps (named, with options — none silently dropped):**
- **G1 — Kali userland fidelity.** Some sandbox behaviours are
  Kali-distro-shaped (package availability, default configs). The
  flake reproduces *tools at pinned versions*, not the distro.
  Option A (recommended): accept tool-level parity; census §4.2 is
  the checklist and Phase 2's gate includes the inventory diff.
  Option B: a NixOS image with the Kali package set approximated —
  rejected: it is a container in all but name and still isn't Kali.
- **G2 — Havoc build.** Havoc's team server is a source-built Go/C
  artefact with a heavy build; flake packaging is unproven. Options:
  Phase-5 attempt with a time-box; on failure, Havoc stays NOT
  ADAPTED and Sliver is the C2 of record (upstream treats them as
  alternatives, so parity loss is one of two C2 options).
- **G3 — BloodHound CE packaging.** BHCE's server/DB pairing is
  version-sensitive (upstream pins a commit-sha image). Options:
  hash-pinned release fetch of the CE server binary + nixpkgs
  Neo4j 4.4 (Phase 5); fallback: AD collection analysis via
  `ravage-tools` native graph writes into the main KG, BHCE UI
  NOT ADAPTED.
- **G4 — Tools absent from both nixpkgs and release binaries**
  (upstream itself defers chisel, ligolo-ng, afl++, plaso,
  volatility3, and ships **no Metasploit**). Estate posture matches
  upstream's: deferred tools are named in the tool inventory as
  *not supplied*; in-session operator installs are **not** permitted
  by the estate design (they would bypass the flake's pinning) —
  a tool joins by a flake change, reviewed like code. This is
  stricter than upstream and is intended.

## 3. The authorization gate (the centre of the design)

`ravage-roe::decide()` — a pure, total function in the
bareback/ache pattern:

```
decide(auth: &Authorization, roe: &RoE, approval: &Approval,
       action: &Action, now: Timestamp) -> Decision
```

- **Typed inputs, never ambient config.** `Authorization` = the
  written-authorization record (reference string as upstream
  requires, authorizing party, document hash). `RoE` = the parsed,
  canonicalised RoE document; the gate works on the value, and the
  executor binds it by canonical sha256 (upstream's
  `canonical_hash` discipline, generalised from policy to document).
  `Approval` = the operator's approval *of that hash* — approval of
  any other bytes is not approval. `Action` = a typed enum:
  `NetworkContact{host, port, protocol}`, `ToolCall{tool, target_args, command_digest}`,
  `Dispatch{role, objective}`, `Egress{provider}` (model calls),
  `Write{path_class}`. There is no "misc" variant.
- **Fail-closed, total**: every input combination yields a
  `Decision`; unconfigured/absent/malformed anything is a refusal
  with a reason code (upstream's evaluator semantics: unconfigured
  ruleset refuses; empty allowlist = missing authorization; denials
  precede allows; metadata endpoints and `.gov/.mil/.edu/.int`
  denied unless the *RoE document itself* opts in — the opt-in
  lives in the approved bytes, never in an environment variable).
- **Decides, in order**: authorization present and hash-matching →
  approval present for this RoE hash → time window (authorized ∌
  now, or blackout ∋ now → refuse-with-resume-at) → target scope
  (out-of-scope / forbidden destination / default-denied class →
  refuse; not in-scope → refuse) → forbidden command patterns →
  prohibited actions → HITL policy (→ `Decision::RequireApproval`,
  a first-class outcome, not an exception) → allow.
- **Every decision is appended to the hash-chained event log**
  (`ravage-store`) with its inputs' hashes and reason code. This
  restores upstream's removed RoE decision ledger, in the estate's
  stronger form (hash chain, per bareback).
- **The compiled sandbox policy is a second, independent layer**
  (defence in depth, as upstream intends): `ravage-roe` also
  compiles the RoE into the `ns-sandbox` nftables ruleset +
  unit restrictions, refusing to compile anything wider than the
  parser's semantics (upstream compiler's refusal rules, adopted).
  Ports/binaries narrowing is fixed in the compiler or carried in
  the RoE — **never read from the environment** (delta, §6).
- **Provisioning boundary** (ADR-0020's, kept verbatim in effect):
  RoE bytes enter only via `ravage-cli scope import` (operator,
  creates-or-refuses; never overwrites an existing authorization);
  Red execution requires `ravage-cli scope approve` over the exact
  canonical bytes; re-import clears approval. Agents, the MCP
  surface, and every HTTP route have **no** RoE-write or approval
  path. The sandbox cannot read the RoE except as the compiled
  policy it runs under.

## 4. State, outputs, and run lifecycle

- Workspace layout adopts upstream's file conventions (census
  §3.3): `plan/`, phase dirs, `findings/FIND-*.md` + `evidence/`,
  `report/`, `timeline.jsonl` — plus the estate addition
  `events.jsonl` (the hash-chained decision/action log). Engagement
  isolation is physical (one directory tree per engagement), as
  upstream.
- OPPLAN lifecycle, objective transitions, and PlanFact semantics
  adopt upstream's typed model (census §1.2) — the transition table
  is data in `ravage-core`, exhaustively tested.
- Findings adopt upstream's schema shape (CVSS 4.0, CWE, MITRE,
  evidence, confidence, verification discipline: a finding is
  `VERIFIED` only with a positive PoC **and** a negative control —
  upstream's verifier rule, kept as an executor invariant).
- Run lifecycle: provision (RoE import → approve → policy compile →
  namespaces up) → plan (Soundwave-equivalent, optional for Red as
  upstream allows) → execute (objectives, HITL/window pauses) →
  close (cleanup plan executed, report rendered from the store,
  namespaces torn down, C2/data retention per the RoE's data-handling
  document).

## 5. Repo, org, name

- **Org: qompassai** (SFW side; the estate's Decepticon skill is
  SFW-labelled and red-team-under-written-authorization is a
  qompassai capability class alongside the RE/security tooling).
- **Name proposal: `ravage`** — checked 2026-12-22: crates.io
  `ravage` → 404 (unregistered), GitHub `qompassai/ravage` → 404
  (no repo). On-theme (a Decepticon operative) without colliding
  with the upstream product name. Alternatives checked the same
  day: `decepticon` — also free on both, but reusing the upstream
  name for a clean-room reimplementation invites exactly the
  confusion the clean-room rule exists to prevent (not recommended);
  `soundwave` — free on both, but names the whole system after its
  planner component; `frenzy` / `rumble` — already registered on
  crates.io.
- Local mirror per estate rule: `~/.GH/Qompass/ravage` on primo is
  where work happens once the repo exists (repo creation is an
  Owner-visible act at Phase 0 close, not part of this design).

## 6. Parity table

ADOPT = behaviour carried over as specified · ADAPT = same
capability, estate-shaped mechanism · NOT ADAPTED = deliberately
not carried, with reason.

| Upstream capability | Estate home | Verdict |
|---|---|---|
| RoE document + machine block (schema/semantics) | `ravage-core` types | ADOPT |
| RoE validation (byte-preserving, fail-closed) | `ravage-cli scope import` + `ravage-core` | ADOPT |
| Machine evaluators (target/command/window) | `ravage-roe::decide()` | ADOPT (semantics) |
| Application-layer enforcement on every action | `ravage-roe` in `ravage-exec` + `ravage-tools` | **ADAPT — stricter than upstream**: upstream removed its app-layer guardrail (census §3.2); the estate restores it as the primary gate, with the compiled kernel policy as the second layer |
| RoE decision ledger | `ravage-store` hash-chained event log | **ADAPT — stricter**: upstream removed it; estate restores it hash-chained |
| Policy compilation to sandbox network policy, hash-bound | `ravage-roe` compiler → nftables + unit restrictions | ADAPT (OpenShell YAML → estate policy artefacts) |
| Policy ports/binaries via environment variables | — | **NOT ADAPTED — deliberately**: ambient config must not widen an approved contract (delta, §3) |
| Operator-only RoE provisioning + byte-bound approval (ADR-0020) | `ravage-cli` | ADOPT |
| Soundwave planning documents (7) | `ravage-planner` | ADOPT |
| OPPLAN + objective lifecycle + PlanFacts | `ravage-core` + `ravage-exec` | ADOPT |
| 19 specialist roles + coordinator | `ravage-agents` | ADOPT (as data-defined roles) |
| Vuln-research pipeline (scanner→…→exploiter) | `ravage-agents` + `ravage-tools/research` | ADOPT |
| HITL approval middleware | `ravage-exec` (`Decision::RequireApproval`) | ADAPT (policy outcome inside `decide()`, transport = CLI/MCP prompt) |
| Time windows + pause/resume | `ravage-exec` scheduler | ADOPT |
| Step/budget bounds | `ravage-exec` | ADOPT |
| Prompt-injection shield / untrusted-output handling | `ravage-exec` + `ravage-tools` | ADAPT (estate middleware equivalents in the dispatch path) |
| Sandbox daemon (bash/jobs/tmux prompt detection) | `ravage-sandbox` | ADAPT (same protocol shape, Rust, namespace-resident) |
| Kali tool inventory | flake package set (§2.1 #4) | ADAPT (tool-level parity; not the distro — G1) |
| Knowledge graph (Neo4j) | `ravage-store` KG client + flake Neo4j | ADOPT (D2 alternative noted) |
| Skill corpus (329 SKILL.md) + Skillogy service | estate skills via gunsmith; run-time index in `ravage-store` | ADAPT / NOT ADAPTED (service not adapted; corpus re-authored as estate skills per phase family, D5) |
| Model gateway (LiteLLM + catalog + fallback chains) | flake LiteLLM service + `ravage-llm` | ADAPT (Phase 2 packaging; D3) |
| Subscription-OAuth provider handlers | `ravage-llm` provider modules | ADAPT (phased; API-key providers first) |
| MCP server surface | `ravage-mcp` | ADAPT (Tiger-Style MCP contract; no authorization-bearing tools, as upstream) |
| Operator CLI (launcher verbs) + TUI | `ravage-cli` (TUI Phase 5) | ADAPT |
| Findings/reporting (report/, SARIF, H1/Bugcrowd) | `ravage-report` | ADOPT |
| Evidence chain-of-custody + session recordings | `ravage-store` + `ravage-sandbox` logs | ADOPT |
| C2: Sliver | on-demand flake service | ADAPT |
| C2: Havoc | on-demand flake service (Phase 5, G2) | ADAPT (at risk) |
| BloodHound CE stack | Phase-5 flake services (G3) | ADAPT (at risk) |
| Reversing service (REA/Ghidra container) | fathom (estate RE MCP) | ADAPT (estate route) |
| Public-web fetch sandbox (Rust web engine) | `ravage-webfetch` in `ns-web` (Phase 5, D8) | ADAPT |
| Blue mode (defensive investigation) | — in v1 | NOT ADAPTED for v1 (D4; upstream itself split the sensor stack to AutoBot) |
| Plugin/bundle entry-point system | — | NOT ADAPTED for v1 (roles/tools compiled in, reviewed as data) |
| Desktop app (Tauri, unreleased upstream) | — | NOT ADAPTED |
| Quantum Rust runtime (upstream's port) | — | NOT ADAPTED (superseded by this build; study material) |
| Telemetry gateway (upstream's) | estate observability (event log + operator status) | NOT ADAPTED as a component; engagement telemetry is a local artefact |
| Benchmark/CTF mode (XBOW-style) | Phase-5 evaluation harness against estate-owned lab targets | ADAPT (later; self-reported upstream numbers are not a gate) |

### Authorization-gate deltas, stated plainly

The estate design is stricter than upstream **as shipped today** in
four named ways: (1) an application-layer `decide()` gates every
action — upstream removed theirs; (2) no environment variable can
widen or narrow the compiled policy — upstream reads two; (3) the
decision ledger exists and is hash-chained — upstream removed
theirs; (4) tools join the sandbox only by reviewed flake change —
upstream permits in-session installs. Each delta is intended; none
is a parity defect. In the other direction, the estate design is
**not** stricter anywhere upstream is already fail-closed: the
evaluator semantics, default-denied classes, byte-bound approval,
and agent-side RoE immutability are adopted as they stand.

## 7. Phased build plan (each phase closes ADOPT or NOT ADAPTED)

- **Phase 0 — design gate.** This document + census. Owner rules
  D1–D8 (§8). Repo creation on the ruling.
- **Phase 1 — the gate and the types.** `ravage-core`,
  `ravage-roe` (decide + compiler), `ravage-store` (workspace +
  hash-chained log). Gates: property tests over `decide()` against
  a conformance corpus derived from upstream's *documented*
  evaluator semantics (denial precedence, default denies, window
  logic, glob rules); compiler refusal tests (every wider-than-RoE
  case refuses); estate test split (half validation, half
  adversarial — forged approvals, hash mismatches, dead patterns,
  empty allowlists). No network code exists yet; nothing can act.
- **Phase 2 — the sandbox and the namespaces.** Flake tool
  environment (inventory diff vs census §4.2 as a gate),
  `ravage-sandbox`, namespace stack + compiled-policy enforcement.
  Gates: cross-plane refusal proofs (sandbox→mgmt unreachable,
  out-of-scope egress dropped + logged, metadata endpoints dead);
  tmux interactive-session proof (sliver-client class).
- **Phase 3 — planner, executor, core specialists.** `ravage-planner`,
  `ravage-exec`, recon/exploit/postexploit/analyst roles,
  `ravage-report`. Gate: a full engagement against an estate-owned
  lab target range (flake-provided vulnerable target in `ns-sandbox`
  or a dedicated lab namespace), producing the complete artefact
  set (plan/, findings with verified PoCs, report/) with the
  decision log reconciling every action.
- **Phase 4 — operator surface and model gateway.** `ravage-cli`
  parity verbs, `ravage-mcp` + gunsmith card, LiteLLM service +
  `ravage-llm` (API-key providers), HITL + time-window end-to-end.
  Gate: an engagement driven entirely through the MCP surface
  (minus authorization acts, which stay CLI-only — proven by their
  absence from the tool list).
- **Phase 5 — the long tail, family by family.** Remaining
  specialists (AD incl. G3 set, cloud, contracts, mobile, wireless,
  IoT/ICS, forensics, supply chain, OSINT depth), Sliver then Havoc
  (G2), subscription-OAuth providers, `ravage-webfetch` (D8), TUI
  if still wanted. Each family closes with its own gate against
  lab targets; Blue mode is re-decided here (D4).

## 8. Decisions for the Owner — RULED 2026-12-22, all eight adopted as recommended

- **D1 — Name/org.** `ravage` in `qompassai` (both registries free,
  checked 2026-12-22). *Recommendation: adopt.* (Alternatives in §5.)
- **D2 — Knowledge graph.** Keep Neo4j as a flake service (parity:
  upstream's KG schema and Cypher-shaped tooling carry over) vs an
  estate-native graph store in `ravage-store` (one less JVM
  service; a real migration of the KG type surface).
  *Recommendation: Neo4j for Phases 1–4; re-decide with Phase 3's
  usage evidence.*
- **D3 — Model gateway.** Package LiteLLM in the flake (parity of
  catalog/fallback semantics) vs route `ravage-llm` at estate model
  infrastructure (rose/twilight) and skip LiteLLM.
  *Recommendation: LiteLLM service (it is also what makes the
  subscription-OAuth providers work); revisit if the estate infra
  grows a catalog/fallback contract.*
- **D4 — Blue mode in v1.** *Recommendation: no* — upstream itself
  split the sensor stack out (AutoBot); Blue *investigation tools*
  can be a Phase-5 family decision with the defence companion skill
  as the requirement source.
- **D5 — Skill corpus.** Re-author upstream's 329 skills as estate
  skills, family by family (Apache-2.0 permits adaptation with
  attribution; estate skills are held to estate authoring
  standards, so import-as-is would fail the skill gates anyway).
  *Recommendation: re-author, upstream skills as study corpus,
  attribution recorded per family.*
- **D6 — C2 order.** Sliver first, Havoc as a Phase-5 attempt with
  G2's time-box. *Recommendation: adopt.*
- **D7 — Tool packaging rule.** Tools enter the sandbox only via
  reviewed flake changes (no in-session installs), accepting G4's
  stricter-than-upstream posture. *Recommendation: adopt.*
- **D8 — Public-web engine.** Build `ravage-webfetch` in Phase 5
  vs drop the capability (recon's web research then uses only the
  standard HTTP tools). *Recommendation: Phase 5, from upstream's
  documented module contract; the SSRF discipline is the part that
  must not be improvised.*

## 9. Design residuals

- Per-tool packaging verdicts (nixpkgs presence at the ruled pin,
  per-tool licence for *packaged* binaries — Sliver and BloodHound
  CE licences bind at packaging time, not at census time) are
  Phase-2 gate work, listed in §2.1/G1–G4, not settled here.
- The conformance corpus for `decide()` (Phase 1) is derived from
  upstream's documented semantics + evaluator docstrings; where
  documentation and code disagree, code governs and the
  disagreement is recorded (the census's `middleware/roe.py`
  finding is the standing example of why).
- Upstream is moving (v2.2.2 → v3.0.0 Rust cutover in progress).
  This design freezes its basis at the census commit; upstream
  drift is re-censused at Phase 3, not chased continuously.
