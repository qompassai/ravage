//! ravage-core — pure types for the ravage authorization system.
//!
//! This crate is values only: no IO, no environment access, no
//! clock. Every behaviour in it is a function of its inputs, which
//! is what makes the authorization gate in `ravage-roe` decidable
//! and testable as data.
//!
//! Contents:
//! - [`time`] — timestamps and half-open time windows.
//! - [`hash`] — sha256 digests and canonical JSON.
//! - [`roe`] — the Rules of Engagement document, its machine
//!   enforcement block, canonicalisation, and the written
//!   authorization / operator approval records bound to it.
//! - [`action`] — the typed actions the gate decides on.
//! - [`decision`] — the gate's decisions and reason codes.
//! - [`opplan`] — the OPPLAN objective lifecycle model.
//! - [`finding`] — findings, attack paths, and evidence records.
//! - [`plan_docs`] — the seven planning documents.
//! - [`ledger`] — the hash-chained decision-ledger record type.

pub mod action;
pub mod decision;
pub mod finding;
pub mod hash;
pub mod ledger;
pub mod opplan;
pub mod plan_docs;
pub mod roe;
pub mod time;
