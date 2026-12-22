//! The decision-ledger record (design §3): every gate decision
//! is appended to a hash-chained log with its inputs' hashes and
//! its reason code. This restores upstream's removed RoE decision
//! ledger in the estate's stronger, hash-chained form.
//!
//! The record type is pure; the file-backed chain lives in
//! `ravage-store`. A record's `hash` covers every other field plus
//! the previous record's hash, so any edit, deletion, or
//! reordering of history breaks verification.

use serde::{Deserialize, Serialize};

use crate::decision::ReasonCode;
use crate::hash::{Sha256Digest, canonical_bytes};
use crate::time::Timestamp;

/// One gate decision, as written to the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    /// Position in the chain, from 0.
    pub seq: u64,
    /// Hash of the previous record; [`Sha256Digest::ZERO`] at
    /// genesis.
    pub prev_hash: Sha256Digest,
    /// When the decision was made (supplied by the writer; the
    /// gate itself reads no clock).
    pub timestamp: Timestamp,
    /// Canonical hash of the RoE decided under.
    pub roe_hash: Sha256Digest,
    /// Digest of the authorization record, if one was supplied.
    #[serde(default)]
    pub authorization_digest: Option<Sha256Digest>,
    /// Digest of the approval record, if one was supplied.
    #[serde(default)]
    pub approval_digest: Option<Sha256Digest>,
    /// Canonical digest of the action decided on.
    pub action_digest: Sha256Digest,
    /// [`crate::action::Action::kind_name`] of the action.
    pub action_kind: String,
    /// `allow`, `refuse`, or `require_approval`.
    pub decision: String,
    pub reason_code: ReasonCode,
    /// This record's chain hash; see [`DecisionRecord::seal`].
    pub hash: Sha256Digest,
}

/// The unsealed content of a decision record: everything except
/// its position in the chain and its hash. The writer
/// (`ravage-store`) builds a draft per decision; [`DecisionRecord::seal`]
/// places it in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionDraft {
    pub timestamp: Timestamp,
    pub roe_hash: Sha256Digest,
    pub authorization_digest: Option<Sha256Digest>,
    pub approval_digest: Option<Sha256Digest>,
    pub action_digest: Sha256Digest,
    pub action_kind: String,
    pub decision: String,
    pub reason_code: ReasonCode,
}

/// The chain hash of a record: sha256 over `prev_hash` followed
/// by the canonical bytes of the record with `hash` zeroed.
fn hash_fields(record: &DecisionRecord) -> Sha256Digest {
    let mut unsigned = record.clone();
    unsigned.hash = Sha256Digest::ZERO;
    let mut material = record.prev_hash.0.to_vec();
    material.extend_from_slice(&canonical_bytes(&unsigned));
    Sha256Digest::of(&material)
}

impl DecisionRecord {
    /// Seal a draft into the chain at `seq`, after `prev_hash`:
    /// the record's hash is computed and filled in.
    pub fn seal(seq: u64, prev_hash: Sha256Digest, draft: DecisionDraft) -> DecisionRecord {
        let mut record = DecisionRecord {
            seq,
            prev_hash,
            timestamp: draft.timestamp,
            roe_hash: draft.roe_hash,
            authorization_digest: draft.authorization_digest,
            approval_digest: draft.approval_digest,
            action_digest: draft.action_digest,
            action_kind: draft.action_kind,
            decision: draft.decision,
            reason_code: draft.reason_code,
            hash: Sha256Digest::ZERO,
        };
        record.hash = hash_fields(&record);
        record
    }

    /// Recompute this record's hash from its fields.
    pub fn recomputed_hash(&self) -> Sha256Digest {
        hash_fields(self)
    }

    pub fn hash_is_valid(&self) -> bool {
        self.hash == self.recomputed_hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(seq: u64, prev: Sha256Digest, reason: ReasonCode) -> DecisionRecord {
        DecisionRecord::seal(
            seq,
            prev,
            DecisionDraft {
                timestamp: Timestamp::from_unix_seconds(1_700_000_000),
                roe_hash: Sha256Digest::of(b"roe"),
                authorization_digest: None,
                approval_digest: None,
                action_digest: Sha256Digest::of(b"action"),
                action_kind: "tool_call".to_string(),
                decision: "refuse".to_string(),
                reason_code: reason,
            },
        )
    }

    #[test]
    fn sealed_records_verify_and_tampering_shows() {
        let r = record(0, Sha256Digest::ZERO, ReasonCode::NotInScope);
        assert!(r.hash_is_valid());
        let mut tampered = r.clone();
        tampered.reason_code = ReasonCode::Allowed;
        assert!(!tampered.hash_is_valid());
    }

    #[test]
    fn chain_links_change_the_hash() {
        let a = record(0, Sha256Digest::ZERO, ReasonCode::Allowed);
        let b1 = record(1, a.hash, ReasonCode::Allowed);
        let b2 = record(1, Sha256Digest::of(b"other"), ReasonCode::Allowed);
        assert_ne!(b1.hash, b2.hash);
    }

    #[test]
    fn identical_inputs_give_identical_hashes() {
        let a = record(3, Sha256Digest::of(b"p"), ReasonCode::BlackoutWindow);
        let b = record(3, Sha256Digest::of(b"p"), ReasonCode::BlackoutWindow);
        assert_eq!(a.hash, b.hash);
    }
}
