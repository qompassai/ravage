# ravage

Ravage is the estate's Tiger Style Rust reimplementation of the
Decepticon red-team agent system: an autonomous offensive-security
platform that operates **only** under a written authorization and an
operator-approved Rules of Engagement (RoE) document.

The centre of the system is the authorization gate,
`ravage_roe::decide()` — a pure, total function that decides every
action (network contact, tool call, dispatch, model egress, write)
against the approved RoE bytes before anything acts. Every decision
is appended to a hash-chained decision ledger. A second, independent
layer compiles the same RoE into the sandbox's network policy,
hash-bound to the document; no environment variable can widen or
narrow the compiled contract.

Clean-room: ravage is an original implementation written from a
read-only census of the upstream project (Apache-2.0). Upstream code
is the specification of record, not a source. See `docs/CENSUS.md`
and `docs/DESIGN.md`.

## Status

Phase 1 — the gate and the types:

- `ravage-core` — pure types: the RoE document + machine block,
  canonicalisation and the canonical sha256 the operator approves,
  the OPPLAN lifecycle model, findings / attack paths / evidence,
  planning documents, and the decision-ledger record type. No IO,
  no environment, no clock.
- `ravage-roe` — the authorization gate (`decide()`) and the
  deterministic policy compiler (RoE → nftables ruleset + unit
  restrictions, refusing anything wider than the RoE).
- `ravage-store` — the engagement workspace layout and the
  append-only, hash-chained decision/event log.

Nothing in Phase 1 acts on any target: there is no network code, no
executor, and no tool execution. Later phases add the sandbox and
namespaces, the planner/executor, and the operator surface (CLI
first, MCP second). The phased plan and the Owner's rulings D1–D8
are recorded in `docs/DESIGN.md`.

## Rules of the house

- RoE bytes enter only through the operator CLI (`scope import`,
  create-or-refuse, never overwrites an existing authorization);
  execution requires `scope approve` over the exact canonical bytes.
  Re-import clears approval. Agents and the MCP surface have no
  RoE-write or approval path. (These surfaces land in Phase 4; the
  gate types already encode the contract.)
- Tools join the sandbox only by reviewed flake change — no
  in-session installs.
- A finding is `VERIFIED` only with a positive proof-of-concept
  **and** a negative control.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
