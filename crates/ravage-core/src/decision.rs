//! Gate decisions and their reason codes.
//!
//! Every input combination yields a [`Decision`]; there is no
//! error path. Refusals carry a typed [`ReasonCode`], a bounded
//! human detail, and — for window and pacing refusals — the time
//! at which the action may be retried.

use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

/// Why the gate decided as it did. Codes are stable: the ledger
/// records them, and conformance tests name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    Allowed,
    /// The RoE document itself is malformed.
    RoEInvalid,
    /// No written-authorization record was supplied.
    AuthorizationMissing,
    /// The authorization's reference does not match the RoE's
    /// `authorization_reference`.
    AuthorizationReferenceMismatch,
    /// The authorization names a different document hash.
    AuthorizationHashMismatch,
    /// No operator approval was supplied.
    ApprovalMissing,
    /// The approval names a different RoE hash than the document
    /// under decision.
    ApprovalHashMismatch,
    /// The machine block is the zero value: unconfigured.
    Unconfigured,
    /// The machine block is configured but its in-scope allowlist
    /// is empty — a missing authorization, never an allow-all.
    EmptyAllowlist,
    /// `now` is outside every authorized window.
    OutsideAuthorizedWindow,
    /// `now` is inside a blackout window.
    BlackoutWindow,
    /// The target matches a forbidden destination.
    ForbiddenDestination,
    /// The target is a cloud metadata endpoint and the RoE does
    /// not opt in.
    CloudMetadataDenied,
    /// The target is under a default-denied TLD and the RoE does
    /// not opt in.
    SensitiveTldDenied,
    /// The target matches an explicit out-of-scope rule.
    OutOfScope,
    /// The target matches no in-scope rule.
    NotInScope,
    /// The command matches a forbidden command pattern.
    ForbiddenCommandPattern,
    /// The action's declared effect is prohibited by the RoE and
    /// not authorised there.
    ProhibitedAction,
    /// A write to the RoE path class was attempted as an action.
    RoeWriteForbidden,
    /// The RoE's concurrency ceiling is reached.
    ConcurrencyCapReached,
    /// The RoE's minimum inter-request delay has not elapsed.
    PacingViolation,
    /// HITL policy: a human must approve this action first.
    HitlApprovalRequired,
}

/// A gate decision. `RequireApproval` is a first-class outcome,
/// not an exception (design §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    Allow {
        /// Canonical strings of the in-scope rules that matched
        /// the target (empty for targetless actions).
        matched_targets: Vec<String>,
    },
    Refuse {
        code: ReasonCode,
        detail: String,
        /// When the action may succeed on time grounds alone
        /// (window opening, blackout end, pacing deadline).
        #[serde(default)]
        resume_at: Option<Timestamp>,
    },
    RequireApproval {
        detail: String,
    },
}

impl Decision {
    pub fn refuse(code: ReasonCode, detail: impl Into<String>) -> Decision {
        Decision::Refuse {
            code,
            detail: detail.into(),
            resume_at: None,
        }
    }

    pub fn refuse_until(
        code: ReasonCode,
        detail: impl Into<String>,
        resume_at: Timestamp,
    ) -> Decision {
        Decision::Refuse {
            code,
            detail: detail.into(),
            resume_at: Some(resume_at),
        }
    }

    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }

    pub fn reason_code(&self) -> ReasonCode {
        match self {
            Decision::Allow { .. } => ReasonCode::Allowed,
            Decision::Refuse { code, .. } => *code,
            Decision::RequireApproval { .. } => ReasonCode::HitlApprovalRequired,
        }
    }

    /// Ledger-facing kind name.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Decision::Allow { .. } => "allow",
            Decision::Refuse { .. } => "refuse",
            Decision::RequireApproval { .. } => "require_approval",
        }
    }
}
