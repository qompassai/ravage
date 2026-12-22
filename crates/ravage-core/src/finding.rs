//! Findings, attack paths, and evidence records (census §3.3,
//! schema shape adopted).
//!
//! The verification discipline is an invariant of the type, not
//! a convention: a finding is [`Confidence::Verified`] only via
//! [`Finding::verify`], which requires a positive
//! proof-of-concept **and** a negative control.

use serde::{Deserialize, Serialize};

use crate::hash::Sha256Digest;
use crate::opplan::Priority;

/// A reference to an evidence artefact in the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub id: String,
    /// What the artefact is: `poc`, `negative-control`,
    /// `screenshot`, `capture`, `log`, …
    pub kind: String,
    /// Workspace-relative path.
    pub path: String,
    #[serde(default)]
    pub sha256: Option<Sha256Digest>,
}

/// The proof pair a verified finding stands on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub poc: EvidenceRef,
    pub negative_control: EvidenceRef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Confidence {
    Verified,
    Unverified,
}

/// One finding. CVSS 4.0 score + vector, CWE, MITRE technique
/// ids, affected target/component, reproduction, impact,
/// evidence, detection status, remediation, priority (census
/// §3.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub cvss_score: f32,
    pub cvss_vector: String,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
    pub target: String,
    #[serde(default)]
    pub component: Option<String>,
    #[serde(default)]
    pub reproduction_steps: Vec<String>,
    #[serde(default)]
    pub impact: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default)]
    pub detection_status: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub priority: Priority,
    /// Defaults to `Unverified` in this implementation. (Upstream
    /// defaults the field to VERIFIED; the estate keeps the
    /// verifier rule as an invariant instead — a finding earns
    /// `Verified` through [`Finding::verify`] only. Named
    /// deviation, design §4.)
    #[serde(default = "default_confidence")]
    pub confidence: Confidence,
    #[serde(default)]
    pub verification: Option<Verification>,
}

fn default_confidence() -> Confidence {
    Confidence::Unverified
}

impl Finding {
    /// A new finding starts unverified, whatever its evidence.
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        target: impl Into<String>,
    ) -> Finding {
        Finding {
            id: id.into(),
            title: title.into(),
            cvss_score: 0.0,
            cvss_vector: String::new(),
            cwe: None,
            mitre_techniques: Vec::new(),
            target: target.into(),
            component: None,
            reproduction_steps: Vec::new(),
            impact: String::new(),
            evidence: Vec::new(),
            detection_status: String::new(),
            remediation: String::new(),
            priority: Priority::Normal,
            confidence: Confidence::Unverified,
            verification: None,
        }
    }

    /// Mark the finding verified. Requires both halves of the
    /// proof pair; the pair is recorded on the finding.
    pub fn verify(&mut self, poc: EvidenceRef, negative_control: EvidenceRef) {
        self.verification = Some(Verification {
            poc,
            negative_control,
        });
        self.confidence = Confidence::Verified;
    }

    /// True iff the finding claims verification and carries the
    /// proof pair. (A deserialised finding claiming `Verified`
    /// without the pair fails this check; renderers and the
    /// executor must consult it, not the bare field.)
    pub fn is_verified(&self) -> bool {
        self.confidence == Confidence::Verified && self.verification.is_some()
    }
}

/// One step of an attack path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathStep {
    pub order: u32,
    #[serde(default)]
    pub technique: Option<String>,
    pub description: String,
    #[serde(default)]
    pub finding_id: Option<String>,
}

/// An attack path: an ordered chain of steps across findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPath {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub steps: Vec<AttackPathStep>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(id: &str, kind: &str) -> EvidenceRef {
        EvidenceRef {
            id: id.into(),
            kind: kind.into(),
            path: format!("findings/evidence/{id}"),
            sha256: None,
        }
    }

    #[test]
    fn verification_requires_the_proof_pair() {
        let mut f = Finding::new("FIND-1", "Thing", "10.0.0.5");
        assert!(!f.is_verified());
        f.verify(evidence("e1", "poc"), evidence("e2", "negative-control"));
        assert!(f.is_verified());
        // A bare claim without the pair does not verify.
        let mut g = Finding::new("FIND-2", "Other", "10.0.0.6");
        g.confidence = Confidence::Verified;
        assert!(!g.is_verified());
    }

    #[test]
    fn deserialised_finding_defaults_to_unverified() {
        let f: Finding = serde_json::from_str(
            r#"{"id":"FIND-3","title":"T","cvss_score":5.0,"cvss_vector":"CVSS:4.0/AV:N","target":"h"}"#,
        )
        .expect("parses");
        assert_eq!(f.confidence, Confidence::Unverified);
    }
}
