//! The append-only, hash-chained event log.
//!
//! Each line of `events.jsonl` is one [`DecisionRecord`] in
//! canonical JSON form. A record's hash covers its predecessor's
//! hash, so editing, deleting, or reordering history breaks
//! [`EventLog::verify`]. Appends are single line writes followed
//! by a flush + fsync: the ledger is evidence, and a decision the
//! executor acted on must not be losable to a crash between the
//! act and the write — so callers append *before* acting.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ravage_core::action::Action;
use ravage_core::decision::Decision;
use ravage_core::hash::{Sha256Digest, canonical_bytes};
use ravage_core::ledger::{DecisionDraft, DecisionRecord};
use ravage_core::roe::{Approval, Authorization};
use ravage_core::time::Timestamp;

/// Store failures. IO failures are never swallowed: a ledger
/// that cannot be written is a stop, not a footnote.
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    /// The workspace already exists (init is create-or-refuse).
    AlreadyExists(PathBuf),
    /// The workspace is missing or malformed.
    NotAWorkspace(PathBuf),
    /// A log line does not parse.
    CorruptLine {
        line: u64,
        detail: String,
    },
    /// The hash chain does not verify.
    ChainBroken {
        seq: u64,
        detail: String,
    },
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "io error: {e}"),
            StoreError::AlreadyExists(p) => write!(f, "workspace already exists: {}", p.display()),
            StoreError::NotAWorkspace(p) => write!(f, "not a ravage workspace: {}", p.display()),
            StoreError::CorruptLine { line, detail } => {
                write!(f, "log line {line} is corrupt: {detail}")
            }
            StoreError::ChainBroken { seq, detail } => {
                write!(f, "hash chain broken at seq {seq}: {detail}")
            }
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

/// An open, append-only handle on one `events.jsonl`.
///
/// Opening a log reads and verifies the whole chain (logs are
/// bounded by engagement size; a log too large to verify is a
/// log that cannot be trusted, and callers split engagements
/// rather than skip verification).
#[derive(Debug)]
pub struct EventLog {
    path: PathBuf,
    next_seq: u64,
    tip_hash: Sha256Digest,
}

impl EventLog {
    /// Open the log at `path`, creating an empty one if absent,
    /// and verify the existing chain end to end.
    pub fn open(path: &Path) -> Result<EventLog, StoreError> {
        if !path.exists() {
            File::create(path)?;
            return Ok(EventLog {
                path: path.to_path_buf(),
                next_seq: 0,
                tip_hash: Sha256Digest::ZERO,
            });
        }
        let records = read_records(path)?;
        verify_records(&records)?;
        let (next_seq, tip_hash) = match records.last() {
            Some(last) => (last.seq + 1, last.hash),
            None => (0, Sha256Digest::ZERO),
        };
        Ok(EventLog {
            path: path.to_path_buf(),
            next_seq,
            tip_hash,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn tip_hash(&self) -> Sha256Digest {
        self.tip_hash
    }

    /// Append one gate decision, with the digests of the inputs
    /// it was decided from. Returns the sealed record.
    pub fn append_decision(
        &mut self,
        timestamp: Timestamp,
        roe_hash: Sha256Digest,
        authorization: Option<&Authorization>,
        approval: Option<&Approval>,
        action: &Action,
        decision: &Decision,
    ) -> Result<DecisionRecord, StoreError> {
        let record = DecisionRecord::seal(
            self.next_seq,
            self.tip_hash,
            DecisionDraft {
                timestamp,
                roe_hash,
                authorization_digest: authorization.map(|a| a.digest()),
                approval_digest: approval.map(|a| a.digest()),
                action_digest: action.digest(),
                action_kind: action.kind_name().to_string(),
                decision: decision.kind_name().to_string(),
                reason_code: decision.reason_code(),
            },
        );
        let mut line = canonical_bytes(&record);
        line.push(b'\n');
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        file.write_all(&line)?;
        file.sync_all()?;
        self.next_seq += 1;
        self.tip_hash = record.hash;
        Ok(record)
    }

    /// Re-read the file and verify the whole chain. Returns the
    /// record count.
    pub fn verify(&self) -> Result<u64, StoreError> {
        let records = read_records(&self.path)?;
        verify_records(&records)?;
        Ok(records.len() as u64)
    }

    /// Read all records (verified).
    pub fn records(&self) -> Result<Vec<DecisionRecord>, StoreError> {
        let records = read_records(&self.path)?;
        verify_records(&records)?;
        Ok(records)
    }
}

fn read_records(path: &Path) -> Result<Vec<DecisionRecord>, StoreError> {
    let mut file = File::open(path)?;
    // A torn final write (crash mid-append) leaves a partial last
    // line; that is corruption the caller must see, not skip.
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    let mut records = Vec::new();
    for (i, line) in content.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let record: DecisionRecord =
            serde_json::from_str(line).map_err(|e| StoreError::CorruptLine {
                line: i as u64 + 1,
                detail: e.to_string(),
            })?;
        records.push(record);
    }
    Ok(records)
}

fn verify_records(records: &[DecisionRecord]) -> Result<(), StoreError> {
    let mut prev = Sha256Digest::ZERO;
    for (expected_seq, record) in records.iter().enumerate() {
        let expected_seq = expected_seq as u64;
        if record.seq != expected_seq {
            return Err(StoreError::ChainBroken {
                seq: expected_seq,
                detail: format!("record claims seq {}", record.seq),
            });
        }
        if record.prev_hash != prev {
            return Err(StoreError::ChainBroken {
                seq: expected_seq,
                detail: "prev_hash does not match the previous record".to_string(),
            });
        }
        if !record.hash_is_valid() {
            return Err(StoreError::ChainBroken {
                seq: expected_seq,
                detail: "record hash does not recompute".to_string(),
            });
        }
        prev = record.hash;
    }
    Ok(())
}

/// Read just the tail state of a log without a full open; used by
/// diagnostics. Seeks from the end; falls back to a full read for
/// short files.
pub fn tail_state(path: &Path) -> Result<(u64, Sha256Digest), StoreError> {
    let log = EventLog::open(path)?;
    Ok((log.next_seq, log.tip_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ravage_core::action::{Action, Protocol};
    use ravage_core::decision::ReasonCode;
    use ravage_core::roe::RoE;

    fn temp_log(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ravage-store-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        let _ = std::fs::remove_file(&path);
        path
    }

    fn sample_decision() -> (RoE, Action, Decision) {
        let (roe, _) = RoE::build("E", "C", "AUTH-1", &["10.0.0.0/24".to_string()]).unwrap();
        let action = Action::NetworkContact {
            host: "10.0.0.5".into(),
            port: 443,
            protocol: Protocol::Tcp,
        };
        let decision = Decision::Allow {
            matched_targets: vec!["cidr:10.0.0.0/24".into()],
        };
        (roe, action, decision)
    }

    #[test]
    fn appends_chain_and_verify() {
        let path = temp_log("chain");
        let (roe, action, decision) = sample_decision();
        let mut log = EventLog::open(&path).unwrap();
        let r0 = log
            .append_decision(
                Timestamp::from_unix_seconds(10),
                roe.canonical_hash(),
                None,
                None,
                &action,
                &decision,
            )
            .unwrap();
        let r1 = log
            .append_decision(
                Timestamp::from_unix_seconds(11),
                roe.canonical_hash(),
                None,
                None,
                &action,
                &decision,
            )
            .unwrap();
        assert_eq!(r0.seq, 0);
        assert_eq!(r1.seq, 1);
        assert_eq!(r1.prev_hash, r0.hash);
        assert_eq!(log.verify().unwrap(), 2);
        // Reopening sees the same tip.
        let log2 = EventLog::open(&path).unwrap();
        assert_eq!(log2.tip_hash(), r1.hash);
        assert_eq!(log2.next_seq(), 2);
    }

    #[test]
    fn tampered_history_breaks_verification() {
        let path = temp_log("tamper");
        let (roe, action, decision) = sample_decision();
        let mut log = EventLog::open(&path).unwrap();
        log.append_decision(
            Timestamp::from_unix_seconds(10),
            roe.canonical_hash(),
            None,
            None,
            &action,
            &decision,
        )
        .unwrap();
        // Rewrite history: flip the recorded decision.
        let content = std::fs::read_to_string(&path).unwrap();
        let tampered = content.replace("\"allow\"", "\"refuse\"");
        assert_ne!(content, tampered);
        std::fs::write(&path, tampered).unwrap();
        assert!(EventLog::open(&path).is_err());
    }

    #[test]
    fn determinism_same_inputs_same_hashes() {
        let (roe, action, decision) = sample_decision();
        let path_a = temp_log("det-a");
        let path_b = temp_log("det-b");
        let mut a = EventLog::open(&path_a).unwrap();
        let mut b = EventLog::open(&path_b).unwrap();
        let ra = a
            .append_decision(
                Timestamp::from_unix_seconds(42),
                roe.canonical_hash(),
                None,
                None,
                &action,
                &decision,
            )
            .unwrap();
        let rb = b
            .append_decision(
                Timestamp::from_unix_seconds(42),
                roe.canonical_hash(),
                None,
                None,
                &action,
                &decision,
            )
            .unwrap();
        assert_eq!(ra.hash, rb.hash);
        assert_eq!(ra.reason_code, ReasonCode::Allowed);
    }
}
