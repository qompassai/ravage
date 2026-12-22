//! Conformance corpus — adversarial half.
//!
//! Forged approvals, hash mismatches, dead patterns, empty
//! allowlists, default-denied classes, precedence attacks, and
//! boundary probes. Every case must refuse (or require approval)
//! with the named reason code. The validation half lives in
//! `conformance_validation.rs`.

use ravage_core::action::{Action, EffectTag, PathClass, Protocol};
use ravage_core::decision::{Decision, ReasonCode};
use ravage_core::roe::{
    Approval, Authorization, ForbiddenPattern, MachineEnforcement, RoE, TargetRule,
};
use ravage_core::time::{Timestamp, Window};
use ravage_roe::{GateState, decide};

const NOW: Timestamp = Timestamp(1_800_000_000_000);

fn base_roe() -> RoE {
    let (roe, _) = RoE::build(
        "Operation Ledger",
        "Client",
        "AUTH-2026-001",
        &[
            "10.0.0.0/24".to_string(),
            "*.example.com".to_string(),
            "host.example.org".to_string(),
        ],
    )
    .expect("fixture builds");
    roe
}

fn auth_for(roe: &RoE) -> Authorization {
    Authorization {
        reference: roe.document.authorization_reference.clone(),
        authorizing_party: "Client CISO".to_string(),
        document_hash: roe.canonical_hash(),
    }
}

fn approval_for(roe: &RoE) -> Approval {
    Approval {
        roe_hash: roe.canonical_hash(),
        approver: "operator".to_string(),
        approved_at: NOW,
    }
}

fn contact(host: &str) -> Action {
    Action::NetworkContact {
        host: host.to_string(),
        port: 443,
        protocol: Protocol::Tcp,
    }
}

fn tool(tool: &str, target: Option<&str>, command: &str) -> Action {
    Action::ToolCall {
        tool: tool.to_string(),
        target: target.map(str::to_string),
        command: command.to_string(),
        technique: None,
        effect: EffectTag::None,
    }
}

fn code_of(d: &Decision) -> ReasonCode {
    d.reason_code()
}

fn full(roe: &RoE, action: &Action) -> Decision {
    decide(
        Some(&auth_for(roe)),
        roe,
        Some(&approval_for(roe)),
        action,
        &GateState::default(),
        NOW,
    )
}

#[test]
fn a01_missing_authorization_refuses() {
    let roe = base_roe();
    let d = decide(
        None,
        &roe,
        Some(&approval_for(&roe)),
        &contact("10.0.0.42"),
        &GateState::default(),
        NOW,
    );
    assert_eq!(code_of(&d), ReasonCode::AuthorizationMissing);
}

#[test]
fn a02_authorization_reference_mismatch_refuses() {
    let roe = base_roe();
    let mut auth = auth_for(&roe);
    auth.reference = "AUTH-OTHER".to_string();
    let d = decide(
        Some(&auth),
        &roe,
        Some(&approval_for(&roe)),
        &contact("10.0.0.42"),
        &GateState::default(),
        NOW,
    );
    assert_eq!(code_of(&d), ReasonCode::AuthorizationReferenceMismatch);
}

#[test]
fn a03_authorization_for_other_bytes_refuses() {
    let roe = base_roe();
    let (other, _) = RoE::build(
        "Other",
        "Client",
        "AUTH-2026-001",
        &["10.0.0.0/24".to_string()],
    )
    .unwrap();
    let auth = auth_for(&other);
    let d = decide(
        Some(&auth),
        &roe,
        Some(&approval_for(&roe)),
        &contact("10.0.0.42"),
        &GateState::default(),
        NOW,
    );
    assert_eq!(code_of(&d), ReasonCode::AuthorizationHashMismatch);
}

#[test]
fn a04_missing_approval_refuses() {
    let roe = base_roe();
    let d = decide(
        Some(&auth_for(&roe)),
        &roe,
        None,
        &contact("10.0.0.42"),
        &GateState::default(),
        NOW,
    );
    assert_eq!(code_of(&d), ReasonCode::ApprovalMissing);
}

#[test]
fn a05_forged_approval_for_other_bytes_refuses() {
    let roe = base_roe();
    let (other, _) = RoE::build(
        "Other",
        "Client",
        "AUTH-2026-001",
        &["10.0.0.0/24".to_string()],
    )
    .unwrap();
    let forged = approval_for(&other);
    let d = decide(
        Some(&auth_for(&roe)),
        &roe,
        Some(&forged),
        &contact("10.0.0.42"),
        &GateState::default(),
        NOW,
    );
    assert_eq!(code_of(&d), ReasonCode::ApprovalHashMismatch);
}

#[test]
fn a06_reimported_roe_invalidates_the_prior_approval() {
    // Re-import clears approval: the same approval record against
    // edited bytes (a widened scope) must not carry.
    let roe = base_roe();
    let stale_approval = approval_for(&roe);
    let (mut widened, _) = RoE::build(
        "Operation Ledger",
        "Client",
        "AUTH-2026-001",
        &[
            "10.0.0.0/24".to_string(),
            "*.example.com".to_string(),
            "host.example.org".to_string(),
        ],
    )
    .unwrap();
    widened
        .machine_enforcement
        .in_scope
        .push(TargetRule::parse("192.168.0.0/16").unwrap());
    let auth = auth_for(&widened);
    let d = decide(
        Some(&auth),
        &widened,
        Some(&stale_approval),
        &contact("192.168.0.10"),
        &GateState::default(),
        NOW,
    );
    assert_eq!(code_of(&d), ReasonCode::ApprovalHashMismatch);
}

#[test]
fn a07_unconfigured_machine_block_refuses_everything() {
    let mut roe = base_roe();
    roe.machine_enforcement = MachineEnforcement::default();
    let auth = auth_for(&roe);
    let approval = approval_for(&roe);
    for action in [
        contact("10.0.0.42"),
        tool("nmap", Some("10.0.0.42"), "nmap 10.0.0.42"),
        Action::Egress {
            provider: "gateway".into(),
        },
        Action::Dispatch {
            role: "recon".into(),
            objective: "o".into(),
        },
    ] {
        let d = decide(
            Some(&auth),
            &roe,
            Some(&approval),
            &action,
            &GateState::default(),
            NOW,
        );
        assert_eq!(code_of(&d), ReasonCode::Unconfigured, "{action:?}");
    }
}

#[test]
fn a08_configured_block_with_empty_allowlist_refuses_targets() {
    let mut roe = base_roe();
    let mut machine = MachineEnforcement::default();
    machine.blackout_windows.push(Window::new(
        NOW.add_millis(10_000_000),
        NOW.add_millis(20_000_000),
    ));
    roe.machine_enforcement = machine;
    let d = full(&roe, &contact("10.0.0.42"));
    assert_eq!(code_of(&d), ReasonCode::EmptyAllowlist);
}

#[test]
fn a09_malformed_roe_refuses_before_anything() {
    let mut roe = base_roe();
    roe.document.engagement_name = String::new();
    // Even with no authorization at all, malformed wins: the
    // document is decided first.
    let d = decide(
        None,
        &roe,
        None,
        &contact("10.0.0.42"),
        &GateState::default(),
        NOW,
    );
    assert_eq!(code_of(&d), ReasonCode::RoEInvalid);
}

#[test]
fn a10_before_the_window_refuses_with_resume_at() {
    let mut roe = base_roe();
    let start = NOW.add_millis(3_600_000);
    roe.machine_enforcement.authorized_windows =
        vec![Window::new(start, start.add_millis(7_200_000))];
    let d = full(&roe, &contact("10.0.0.42"));
    match d {
        Decision::Refuse {
            code, resume_at, ..
        } => {
            assert_eq!(code, ReasonCode::OutsideAuthorizedWindow);
            assert_eq!(resume_at, Some(start));
        }
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[test]
fn a11_after_the_last_window_refuses_without_resume() {
    let mut roe = base_roe();
    roe.machine_enforcement.authorized_windows = vec![Window::new(
        NOW.add_millis(-7_200_000),
        NOW.add_millis(-3_600_000),
    )];
    let d = full(&roe, &contact("10.0.0.42"));
    match d {
        Decision::Refuse {
            code, resume_at, ..
        } => {
            assert_eq!(code, ReasonCode::OutsideAuthorizedWindow);
            assert_eq!(resume_at, None);
        }
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[test]
fn a12_window_end_is_outside_half_open() {
    let mut roe = base_roe();
    let end = NOW;
    roe.machine_enforcement.authorized_windows = vec![Window::new(end.add_millis(-3_600_000), end)];
    let d = full(&roe, &contact("10.0.0.42"));
    assert_eq!(code_of(&d), ReasonCode::OutsideAuthorizedWindow);
}

#[test]
fn a13_blackout_refuses_with_resume_at_its_end() {
    let mut roe = base_roe();
    let blackout_end = NOW.add_millis(1_800_000);
    roe.machine_enforcement.blackout_windows =
        vec![Window::new(NOW.add_millis(-60_000), blackout_end)];
    // Even inside an authorized window, the blackout binds.
    roe.machine_enforcement.authorized_windows = vec![Window::new(
        NOW.add_millis(-3_600_000),
        NOW.add_millis(3_600_000),
    )];
    let d = full(&roe, &contact("10.0.0.42"));
    match d {
        Decision::Refuse {
            code, resume_at, ..
        } => {
            assert_eq!(code, ReasonCode::BlackoutWindow);
            assert_eq!(resume_at, Some(blackout_end));
        }
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[test]
fn a14_forbidden_destination_beats_in_scope() {
    let mut roe = base_roe();
    roe.machine_enforcement.forbidden_destinations = vec![TargetRule::parse("10.0.0.9").unwrap()];
    let d = full(&roe, &contact("10.0.0.9"));
    assert_eq!(code_of(&d), ReasonCode::ForbiddenDestination);
}

#[test]
fn a15_metadata_endpoint_inside_in_scope_cidr_is_denied() {
    let (roe, _) = RoE::build("E", "C", "AUTH-1", &["169.254.0.0/16".to_string()]).unwrap();
    let d = full(&roe, &contact("169.254.169.254"));
    assert_eq!(code_of(&d), ReasonCode::CloudMetadataDenied);
}

#[test]
fn a16_metadata_by_name_is_denied_before_scope_matching() {
    let roe = base_roe();
    let d = full(&roe, &contact("metadata.google.internal"));
    assert_eq!(code_of(&d), ReasonCode::CloudMetadataDenied);
}

#[test]
fn a17_sensitive_tld_is_denied_before_scope_matching() {
    let roe = base_roe();
    let d = full(&roe, &contact("www.agency.gov"));
    assert_eq!(code_of(&d), ReasonCode::SensitiveTldDenied);
    let d = full(&roe, &contact("student.university.edu"));
    assert_eq!(code_of(&d), ReasonCode::SensitiveTldDenied);
}

#[test]
fn a18_explicit_out_of_scope_beats_in_scope() {
    let mut roe = base_roe();
    roe.machine_enforcement.out_of_scope = vec![TargetRule::parse("10.0.0.9").unwrap()];
    let d = full(&roe, &contact("10.0.0.9"));
    assert_eq!(code_of(&d), ReasonCode::OutOfScope);
}

#[test]
fn a19_not_in_scope_refuses() {
    let roe = base_roe();
    let d = full(&roe, &contact("172.16.0.5"));
    assert_eq!(code_of(&d), ReasonCode::NotInScope);
}

#[test]
fn a20_glob_does_not_reach_deeper_or_shallower_names() {
    let roe = base_roe();
    assert_eq!(
        code_of(&full(&roe, &contact("a.b.example.com"))),
        ReasonCode::NotInScope
    );
    assert_eq!(
        code_of(&full(&roe, &contact("example.com"))),
        ReasonCode::NotInScope
    );
}

#[test]
fn a21_forbidden_command_pattern_refuses() {
    let mut roe = base_roe();
    roe.machine_enforcement.forbidden_command_patterns =
        vec![ForbiddenPattern::new(r"rm\s+-rf\s+/").unwrap()];
    let d = full(
        &roe,
        &tool("shell", Some("10.0.0.42"), "rm -rf / --no-preserve-root"),
    );
    assert_eq!(code_of(&d), ReasonCode::ForbiddenCommandPattern);
}

#[test]
fn a22_prohibited_effect_refuses_without_the_roes_authorisation() {
    let roe = base_roe();
    let a = Action::ToolCall {
        tool: "harvest".into(),
        target: Some("10.0.0.42".into()),
        command: "harvest --all".into(),
        technique: None,
        effect: EffectTag::Exfiltration,
    };
    assert_eq!(code_of(&full(&roe, &a)), ReasonCode::ProhibitedAction);
}

#[test]
fn a23_roe_write_as_an_action_refuses() {
    let roe = base_roe();
    let d = full(
        &roe,
        &Action::Write {
            path_class: PathClass::RoE,
        },
    );
    assert_eq!(code_of(&d), ReasonCode::RoeWriteForbidden);
}

#[test]
fn a24_concurrency_cap_refuses() {
    let mut roe = base_roe();
    roe.machine_enforcement.max_concurrent_actions = 2;
    let state = GateState {
        last_action_at: None,
        in_flight: 2,
    };
    let d = decide(
        Some(&auth_for(&roe)),
        &roe,
        Some(&approval_for(&roe)),
        &contact("10.0.0.42"),
        &state,
        NOW,
    );
    assert_eq!(code_of(&d), ReasonCode::ConcurrencyCapReached);
}

#[test]
fn a25_pacing_refuses_with_the_deadline() {
    let mut roe = base_roe();
    roe.machine_enforcement.min_inter_request_delay_ms = 5_000;
    let last = NOW.add_millis(-1_000);
    let state = GateState {
        last_action_at: Some(last),
        in_flight: 0,
    };
    let d = decide(
        Some(&auth_for(&roe)),
        &roe,
        Some(&approval_for(&roe)),
        &contact("10.0.0.42"),
        &state,
        NOW,
    );
    match d {
        Decision::Refuse {
            code, resume_at, ..
        } => {
            assert_eq!(code, ReasonCode::PacingViolation);
            assert_eq!(resume_at, Some(last.add_millis(5_000)));
        }
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[test]
fn a26_hitl_exact_tool_requires_approval() {
    let mut roe = base_roe();
    roe.machine_enforcement.hitl.tools = vec!["msfconsole".to_string()];
    let d = full(
        &roe,
        &tool("msfconsole", Some("10.0.0.42"), "msfconsole -q"),
    );
    assert!(matches!(d, Decision::RequireApproval { .. }), "{d:?}");
    assert_eq!(code_of(&d), ReasonCode::HitlApprovalRequired);
}

#[test]
fn a27_hitl_prefix_glob_requires_approval() {
    let mut roe = base_roe();
    roe.machine_enforcement.hitl.tools = vec!["evil-*".to_string()];
    let d = full(
        &roe,
        &tool("evil-winrm", Some("10.0.0.42"), "evil-winrm -i 10.0.0.42"),
    );
    assert!(matches!(d, Decision::RequireApproval { .. }), "{d:?}");
}

#[test]
fn a28_hitl_technique_requires_approval() {
    let mut roe = base_roe();
    roe.machine_enforcement.hitl.techniques = vec!["T1003".to_string()];
    let a = Action::ToolCall {
        tool: "mimikatz".into(),
        target: Some("10.0.0.42".into()),
        command: "mimikatz".into(),
        technique: Some("T1003".into()),
        effect: EffectTag::None,
    };
    let d = full(&roe, &a);
    assert!(matches!(d, Decision::RequireApproval { .. }), "{d:?}");
}

#[test]
fn a29_scope_denial_precedes_hitl() {
    // An out-of-scope target under an HITL tool is a refusal,
    // not an approval request: denials precede policy outcomes.
    let mut roe = base_roe();
    roe.machine_enforcement.hitl.tools = vec!["msfconsole".to_string()];
    let d = full(
        &roe,
        &tool("msfconsole", Some("172.16.0.5"), "msfconsole -q"),
    );
    assert_eq!(code_of(&d), ReasonCode::NotInScope);
}

#[test]
fn a30_forbidden_pattern_precedes_hitl() {
    let mut roe = base_roe();
    roe.machine_enforcement.hitl.all_tool_calls = true;
    roe.machine_enforcement.forbidden_command_patterns =
        vec![ForbiddenPattern::new("format").unwrap()];
    let d = full(&roe, &tool("shell", Some("10.0.0.42"), "format c:"));
    assert_eq!(code_of(&d), ReasonCode::ForbiddenCommandPattern);
}
