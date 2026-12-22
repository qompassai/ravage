//! `decide()` — the pure, total authorization gate (design §3).
//!
//! Decision order, as designed:
//!
//! 1. the RoE itself is well-formed;
//! 2. a written authorization is present, names this document's
//!    reference, and hashes to this document;
//! 3. an operator approval is present for this RoE's canonical
//!    hash;
//! 4. the machine block is configured;
//! 5. time: blackout first, then authorized windows (refusals
//!    carry `resume_at`);
//! 6. an RoE write attempted as an action is refused outright;
//! 7. target scope (for actions with a target): forbidden
//!    destinations, then the default-denied classes (cloud
//!    metadata, sensitive TLDs), then explicit out-of-scope, then
//!    the in-scope allowlist — denials precede allows throughout;
//! 8. forbidden command patterns;
//! 9. prohibited actions;
//! 10. pacing and concurrency bounds;
//! 11. HITL policy → `RequireApproval`;
//! 12. allow.
//!
//! Two inputs extend the design's schematic signature, both
//! because a pure function may not keep hidden state: `approval`
//! and `auth` are `Option` (absence must be expressible — absent
//! anything is a refusal), and [`GateState`] carries the pacing /
//! concurrency counters the executor owns between calls.

use ravage_core::action::{Action, PathClass};
use ravage_core::decision::{Decision, ReasonCode};
use ravage_core::roe::{Approval, Authorization, RoE, TargetQuery};
use ravage_core::time::Timestamp;

/// Executor-owned counters the gate decides against. The gate
/// reads this value and never mutates it; the executor updates it
/// from the decisions it acts on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GateState {
    /// When the last target-touching action was allowed.
    pub last_action_at: Option<Timestamp>,
    /// Target-touching actions currently in flight.
    pub in_flight: u32,
}

/// Decide one action. Total: every input combination produces a
/// decision; malformed, absent, or unconfigured inputs refuse.
pub fn decide(
    auth: Option<&Authorization>,
    roe: &RoE,
    approval: Option<&Approval>,
    action: &Action,
    state: &GateState,
    now: Timestamp,
) -> Decision {
    // 1. The document itself.
    let errors = roe.validate();
    if !errors.is_empty() {
        return Decision::refuse(
            ReasonCode::RoEInvalid,
            format!("RoE is malformed: {}", errors[0]),
        );
    }

    // 2. Written authorization, bound to these bytes.
    let Some(auth) = auth else {
        return Decision::refuse(
            ReasonCode::AuthorizationMissing,
            "no written authorization supplied",
        );
    };
    if auth.reference.trim().is_empty() || auth.reference != roe.document.authorization_reference {
        return Decision::refuse(
            ReasonCode::AuthorizationReferenceMismatch,
            "authorization reference does not match the RoE",
        );
    }
    let roe_hash = roe.canonical_hash();
    if auth.document_hash != roe_hash {
        return Decision::refuse(
            ReasonCode::AuthorizationHashMismatch,
            "authorization names a different document hash",
        );
    }

    // 3. Operator approval of this hash.
    let Some(approval) = approval else {
        return Decision::refuse(ReasonCode::ApprovalMissing, "no operator approval supplied");
    };
    if approval.roe_hash != roe_hash {
        return Decision::refuse(
            ReasonCode::ApprovalHashMismatch,
            "approval names a different RoE hash",
        );
    }

    // 4. Configured machine block.
    let machine = &roe.machine_enforcement;
    if !machine.is_configured() {
        return Decision::refuse(
            ReasonCode::Unconfigured,
            "machine enforcement block is unconfigured",
        );
    }

    // 5. Time windows. Blackouts bind even inside an authorized
    // window; both refusals name when to resume.
    for blackout in &machine.blackout_windows {
        if blackout.contains(now) {
            return Decision::refuse_until(
                ReasonCode::BlackoutWindow,
                "inside a blackout window",
                blackout.end,
            );
        }
    }
    if !machine.authorized_windows.is_empty()
        && !machine.authorized_windows.iter().any(|w| w.contains(now))
    {
        let resume = machine
            .authorized_windows
            .iter()
            .map(|w| w.start)
            .filter(|start| *start > now)
            .min();
        return match resume {
            Some(start) => Decision::refuse_until(
                ReasonCode::OutsideAuthorizedWindow,
                "outside every authorized window",
                start,
            ),
            None => Decision::refuse(
                ReasonCode::OutsideAuthorizedWindow,
                "outside every authorized window; none opens again",
            ),
        };
    }

    // 6. RoE writes are not actions.
    if matches!(
        action,
        Action::Write {
            path_class: PathClass::RoE
        }
    ) {
        return Decision::refuse(
            ReasonCode::RoeWriteForbidden,
            "RoE bytes enter only through the operator import path",
        );
    }

    // 7. Target scope.
    let mut matched_targets: Vec<String> = Vec::new();
    if let Some(target_raw) = action.target() {
        let query = TargetQuery::parse(target_raw);
        if machine
            .forbidden_destinations
            .iter()
            .any(|r| r.matches(&query))
        {
            return Decision::refuse(
                ReasonCode::ForbiddenDestination,
                format!("target is a forbidden destination: {}", query.canonical()),
            );
        }
        if query.is_cloud_metadata() && !machine.allow_cloud_metadata {
            return Decision::refuse(
                ReasonCode::CloudMetadataDenied,
                "cloud metadata endpoints are denied unless the RoE opts in",
            );
        }
        if query.has_sensitive_tld() && !machine.allow_sensitive_tlds {
            return Decision::refuse(
                ReasonCode::SensitiveTldDenied,
                "sensitive TLDs (.gov/.mil/.edu/.int) are denied unless the RoE opts in",
            );
        }
        if machine.out_of_scope.iter().any(|r| r.matches(&query)) {
            return Decision::refuse(
                ReasonCode::OutOfScope,
                format!("target matches an out-of-scope rule: {}", query.canonical()),
            );
        }
        if machine.in_scope.is_empty() {
            return Decision::refuse(
                ReasonCode::EmptyAllowlist,
                "the in-scope allowlist is empty: a missing authorization, never an allow-all",
            );
        }
        let matched: Vec<String> = machine
            .in_scope
            .iter()
            .filter(|r| r.matches(&query))
            .map(|r| r.canonical())
            .collect();
        if matched.is_empty() {
            return Decision::refuse(
                ReasonCode::NotInScope,
                format!("target matches no in-scope rule: {}", query.canonical()),
            );
        }
        matched_targets = matched;
    }

    // 8. Forbidden command patterns.
    if let Action::ToolCall { command, .. } = action {
        for pattern in &machine.forbidden_command_patterns {
            if pattern.is_match(command) {
                return Decision::refuse(
                    ReasonCode::ForbiddenCommandPattern,
                    format!("command matches a forbidden pattern: {}", pattern.source()),
                );
            }
        }
    }

    // 9. Prohibited actions.
    if let Some(kind) = action.effect().prohibited_kind() {
        let prohibited = roe
            .document
            .prohibited_actions
            .iter()
            .any(|p| p.kind == Some(kind));
        if prohibited && !machine.authorized_effects.contains(&kind) {
            return Decision::refuse(
                ReasonCode::ProhibitedAction,
                format!("action effect is prohibited by the RoE: {kind:?}"),
            );
        }
    }

    // 10. Pacing and concurrency (target-touching actions only).
    if action.touches_target() {
        if machine.max_concurrent_actions > 0 && state.in_flight >= machine.max_concurrent_actions {
            return Decision::refuse(
                ReasonCode::ConcurrencyCapReached,
                "the RoE concurrency ceiling is reached",
            );
        }
        if machine.min_inter_request_delay_ms > 0 {
            if let Some(last) = state.last_action_at {
                let earliest = last.add_millis(machine.min_inter_request_delay_ms as i64);
                if now < earliest {
                    return Decision::refuse_until(
                        ReasonCode::PacingViolation,
                        "minimum inter-request delay has not elapsed",
                        earliest,
                    );
                }
            }
        }
    }

    // 11. HITL policy.
    if let Action::ToolCall {
        tool, technique, ..
    } = action
    {
        if machine.hitl.requires_approval(tool, technique.as_deref()) {
            return Decision::RequireApproval {
                detail: format!("HITL policy requires approval for tool {tool}"),
            };
        }
    }

    // 12. Allow.
    Decision::Allow { matched_targets }
}
