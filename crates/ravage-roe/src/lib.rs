//! ravage-roe — the authorization gate.
//!
//! [`decide`] is the enforcement of record: a pure, total
//! function from (authorization, RoE, approval, action, gate
//! state, now) to a decision. It reads no environment, no files,
//! and no clock — the compiled sandbox policy ([`compile`]) is a
//! second, independent layer beneath it, and neither layer can be
//! influenced by ambient configuration.
//!
//! This restores, as the primary gate, the application-layer
//! enforcement upstream removed (census §3.2).

pub mod compile;
pub mod decide;

pub use compile::{CompileError, CompiledPolicy, compile_policy};
pub use decide::{GateState, decide};
