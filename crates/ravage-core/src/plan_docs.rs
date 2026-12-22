//! The seven planning documents (census §1.1): what the planner
//! produces alongside the RoE in `plan/`. Document-only — the
//! planner has no execution tools and cannot write the RoE or the
//! OPPLAN.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlanDocKind {
    Conops,
    Deconfliction,
    ThreatProfile,
    Contact,
    DataHandling,
    Abort,
    Cleanup,
}

impl PlanDocKind {
    pub const ALL: [PlanDocKind; 7] = [
        PlanDocKind::Conops,
        PlanDocKind::Deconfliction,
        PlanDocKind::ThreatProfile,
        PlanDocKind::Contact,
        PlanDocKind::DataHandling,
        PlanDocKind::Abort,
        PlanDocKind::Cleanup,
    ];

    /// The file stem under `plan/` (upstream file conventions,
    /// census §3.1).
    pub fn file_stem(self) -> &'static str {
        match self {
            PlanDocKind::Conops => "conops",
            PlanDocKind::Deconfliction => "deconfliction",
            PlanDocKind::ThreatProfile => "threat-profile",
            PlanDocKind::Contact => "contact",
            PlanDocKind::DataHandling => "data-handling",
            PlanDocKind::Abort => "abort",
            PlanDocKind::Cleanup => "cleanup",
        }
    }
}

/// One planning document: a kind, a title, and a body. The body
/// is prose for the operator; nothing in it is machine-enforced —
/// enforcement lives in the RoE's machine block alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanningDocument {
    pub kind: PlanDocKind,
    pub title: String,
    pub body: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seven_documents_have_distinct_stems() {
        let mut stems: Vec<&str> = PlanDocKind::ALL.iter().map(|k| k.file_stem()).collect();
        stems.sort();
        stems.dedup();
        assert_eq!(stems.len(), 7);
    }
}
