//! ravage-store — state of record.
//!
//! Two responsibilities in Phase 1:
//!
//! - [`workspace`] — the engagement workspace layout (upstream
//!   file conventions, census §3.3, plus the estate's
//!   `events.jsonl`).
//! - [`eventlog`] — the append-only, hash-chained log every gate
//!   decision is written to. Agents hold no state; the store is
//!   the only writer of record.
//!
//! The knowledge-graph client the design assigns to this crate
//! lands with its first consumer (Phase 3/4, per ruling D2 Neo4j
//! is kept through Phase 4); Phase 1 has no graph writes to make.

pub mod eventlog;
pub mod workspace;

pub use eventlog::{EventLog, StoreError};
pub use workspace::Workspace;
