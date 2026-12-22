//! The OPPLAN model: objectives with a typed lifecycle, and
//! PlanFacts (census §1.2, adopted as a typed model whose
//! transition table is data, exhaustively tested).
//!
//! Lifecycle: `pending → in-progress → completed / blocked /
//! cancelled`, with invalidation transitions for reopening
//! (`completed → in-progress`, `blocked → in-progress`).

use serde::{Deserialize, Serialize};

/// An objective identifier (the plan's own string ids).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ObjectiveId(pub String);

impl std::fmt::Display for ObjectiveId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObjectiveStatus {
    Pending,
    InProgress,
    Completed,
    Blocked,
    Cancelled,
}

/// The transition table, as data (upstream
/// `OBJECTIVE_STATUS_TRANSITIONS`, adopted). `Cancelled` is
/// terminal; `Completed → InProgress` and
/// `Blocked → InProgress` are the invalidation/reopening
/// transitions.
pub const OBJECTIVE_STATUS_TRANSITIONS: &[(ObjectiveStatus, ObjectiveStatus)] = &[
    (ObjectiveStatus::Pending, ObjectiveStatus::InProgress),
    (ObjectiveStatus::Pending, ObjectiveStatus::Cancelled),
    (ObjectiveStatus::InProgress, ObjectiveStatus::Completed),
    (ObjectiveStatus::InProgress, ObjectiveStatus::Blocked),
    (ObjectiveStatus::InProgress, ObjectiveStatus::Cancelled),
    (ObjectiveStatus::Blocked, ObjectiveStatus::InProgress),
    (ObjectiveStatus::Blocked, ObjectiveStatus::Cancelled),
    (ObjectiveStatus::Completed, ObjectiveStatus::InProgress),
];

impl ObjectiveStatus {
    pub fn can_transition_to(self, next: ObjectiveStatus) -> bool {
        OBJECTIVE_STATUS_TRANSITIONS.contains(&(self, next))
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, ObjectiveStatus::Cancelled)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Low,
    #[default]
    Normal,
    High,
    Critical,
}

/// One objective in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Objective {
    pub id: ObjectiveId,
    pub title: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub priority: Priority,
    pub status: ObjectiveStatus,
    /// All of these must be completed before this objective's
    /// dependencies are satisfied.
    #[serde(default)]
    pub blocked_by: Vec<ObjectiveId>,
    /// Satisfied when any one of these is completed. Empty = no
    /// any-of dependency.
    #[serde(default)]
    pub any_of: Vec<ObjectiveId>,
}

/// A recorded plan fact (upstream PlanFacts:
/// `record_plan_fact` / `revoke_plan_fact`). Facts are revoked,
/// never edited or deleted — the plan keeps its history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanFact {
    pub id: String,
    pub fact: String,
    #[serde(default)]
    pub source_objective: Option<ObjectiveId>,
    #[serde(default)]
    pub revoked: bool,
}

/// The OPPLAN document. Schema version 2, adopting upstream's
/// shape (census §1.2: `plan/opplan.json`, schema version "2").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpPlan {
    pub schema_version: u32,
    #[serde(default)]
    pub objectives: Vec<Objective>,
    #[serde(default)]
    pub facts: Vec<PlanFact>,
}

/// Why a plan mutation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    UnknownObjective(ObjectiveId),
    IllegalTransition {
        from: ObjectiveStatus,
        to: ObjectiveStatus,
    },
    DuplicateObjective(ObjectiveId),
    DuplicateFact(String),
    UnknownFact(String),
    FactAlreadyRevoked(String),
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::UnknownObjective(id) => write!(f, "unknown objective: {id}"),
            PlanError::IllegalTransition { from, to } => {
                write!(f, "illegal objective transition: {from:?} -> {to:?}")
            }
            PlanError::DuplicateObjective(id) => write!(f, "duplicate objective: {id}"),
            PlanError::DuplicateFact(id) => write!(f, "duplicate fact: {id}"),
            PlanError::UnknownFact(id) => write!(f, "unknown fact: {id}"),
            PlanError::FactAlreadyRevoked(id) => write!(f, "fact already revoked: {id}"),
        }
    }
}

impl std::error::Error for PlanError {}

impl OpPlan {
    /// The schema version this implementation writes.
    pub const SCHEMA_VERSION: u32 = 2;

    pub fn new() -> OpPlan {
        OpPlan {
            schema_version: OpPlan::SCHEMA_VERSION,
            objectives: Vec::new(),
            facts: Vec::new(),
        }
    }

    pub fn objective(&self, id: &ObjectiveId) -> Option<&Objective> {
        self.objectives.iter().find(|o| &o.id == id)
    }

    pub fn add_objective(&mut self, objective: Objective) -> Result<(), PlanError> {
        if self.objective(&objective.id).is_some() {
            return Err(PlanError::DuplicateObjective(objective.id));
        }
        self.objectives.push(objective);
        Ok(())
    }

    /// Apply one lifecycle transition. Illegal transitions are
    /// refused and change nothing.
    pub fn transition(&mut self, id: &ObjectiveId, next: ObjectiveStatus) -> Result<(), PlanError> {
        let objective = self
            .objectives
            .iter_mut()
            .find(|o| &o.id == id)
            .ok_or_else(|| PlanError::UnknownObjective(id.clone()))?;
        if !objective.status.can_transition_to(next) {
            return Err(PlanError::IllegalTransition {
                from: objective.status,
                to: next,
            });
        }
        objective.status = next;
        Ok(())
    }

    /// Are `objective`'s dependencies satisfied? Every
    /// `blocked_by` objective completed, and — if `any_of` is
    /// non-empty — at least one of them completed. An objective
    /// naming an unknown dependency is not satisfied.
    pub fn dependencies_satisfied(&self, objective: &Objective) -> bool {
        let completed = |id: &ObjectiveId| {
            self.objective(id)
                .is_some_and(|o| o.status == ObjectiveStatus::Completed)
        };
        objective.blocked_by.iter().all(completed)
            && (objective.any_of.is_empty() || objective.any_of.iter().any(completed))
    }

    pub fn record_fact(&mut self, fact: PlanFact) -> Result<(), PlanError> {
        if self.facts.iter().any(|f| f.id == fact.id) {
            return Err(PlanError::DuplicateFact(fact.id));
        }
        self.facts.push(fact);
        Ok(())
    }

    pub fn revoke_fact(&mut self, id: &str) -> Result<(), PlanError> {
        let fact = self
            .facts
            .iter_mut()
            .find(|f| f.id == id)
            .ok_or_else(|| PlanError::UnknownFact(id.to_string()))?;
        if fact.revoked {
            return Err(PlanError::FactAlreadyRevoked(id.to_string()));
        }
        fact.revoked = true;
        Ok(())
    }

    /// The live (unrevoked) facts.
    pub fn active_facts(&self) -> impl Iterator<Item = &PlanFact> {
        self.facts.iter().filter(|f| !f.revoked)
    }
}

impl Default for OpPlan {
    fn default() -> Self {
        OpPlan::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn objective(id: &str, status: ObjectiveStatus) -> Objective {
        Objective {
            id: ObjectiveId(id.into()),
            title: id.into(),
            detail: String::new(),
            phase: String::new(),
            priority: Priority::Normal,
            status,
            blocked_by: Vec::new(),
            any_of: Vec::new(),
        }
    }

    #[test]
    fn transition_table_is_exactly_the_adopted_lifecycle() {
        use ObjectiveStatus::*;
        let all = [Pending, InProgress, Completed, Blocked, Cancelled];
        let legal = [
            (Pending, InProgress),
            (Pending, Cancelled),
            (InProgress, Completed),
            (InProgress, Blocked),
            (InProgress, Cancelled),
            (Blocked, InProgress),
            (Blocked, Cancelled),
            (Completed, InProgress),
        ];
        for from in all {
            for to in all {
                assert_eq!(
                    from.can_transition_to(to),
                    legal.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
            }
        }
    }

    #[test]
    fn plan_enforces_transitions_and_dependencies() {
        let mut plan = OpPlan::new();
        plan.add_objective(objective("a", ObjectiveStatus::Pending))
            .unwrap();
        let mut b = objective("b", ObjectiveStatus::Pending);
        b.blocked_by = vec![ObjectiveId("a".into())];
        plan.add_objective(b).unwrap();
        assert!(!plan.dependencies_satisfied(plan.objective(&ObjectiveId("b".into())).unwrap()));
        assert!(
            plan.transition(&ObjectiveId("a".into()), ObjectiveStatus::Completed)
                .is_err()
        );
        plan.transition(&ObjectiveId("a".into()), ObjectiveStatus::InProgress)
            .unwrap();
        plan.transition(&ObjectiveId("a".into()), ObjectiveStatus::Completed)
            .unwrap();
        assert!(plan.dependencies_satisfied(plan.objective(&ObjectiveId("b".into())).unwrap()));
        // Reopening a completed objective un-satisfies dependents.
        plan.transition(&ObjectiveId("a".into()), ObjectiveStatus::InProgress)
            .unwrap();
        assert!(!plan.dependencies_satisfied(plan.objective(&ObjectiveId("b".into())).unwrap()));
        // Cancelled is terminal.
        plan.transition(&ObjectiveId("b".into()), ObjectiveStatus::Cancelled)
            .unwrap();
        assert!(
            plan.transition(&ObjectiveId("b".into()), ObjectiveStatus::InProgress)
                .is_err()
        );
    }

    #[test]
    fn facts_are_revoked_never_deleted() {
        let mut plan = OpPlan::new();
        plan.record_fact(PlanFact {
            id: "f1".into(),
            fact: "host runs ssh".into(),
            source_objective: None,
            revoked: false,
        })
        .unwrap();
        assert_eq!(plan.active_facts().count(), 1);
        plan.revoke_fact("f1").unwrap();
        assert_eq!(plan.active_facts().count(), 0);
        assert_eq!(plan.facts.len(), 1);
        assert!(plan.revoke_fact("f1").is_err());
        assert!(plan.revoke_fact("nope").is_err());
    }
}
