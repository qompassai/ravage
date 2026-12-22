//! Conformance corpus — validation half.
//!
//! In-scope allows and boundary cases that must succeed, against
//! the documented evaluator semantics (design §3, census §3.2).
//! The adversarial half lives in `conformance_adversarial.rs`.

use ravage_core::action::{Action, EffectTag, PathClass, Protocol};
use ravage_core::decision::{Decision, ReasonCode};
use ravage_core::roe::{
    Approval, Authorization, ForbiddenPattern, MachineEnforcement, ProhibitedKind, RoE, TargetRule,
};
use ravage_core::time::{Timestamp, Window};
use ravage_roe::{GateState, decide};

const NOW: Timestamp = Timestamp(1_800_000_000_000);

fn base_roe() -> RoE {
    let (roe, warnings) = RoE::build(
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
    assert!(warnings.is_empty());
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

fn run(roe: &RoE, action: &Action) -> Decision {
    decide(
        Some(&auth_for(roe)),
        roe,
        Some(&approval_for(roe)),
        action,
        &GateState::default(),
        NOW,
    )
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

#[test]
fn v01_network_contact_in_scope_cidr_allows_and_names_the_rule() {
    let roe = base_roe();
    let d = run(&roe, &contact("10.0.0.42"));
    assert!(d.is_allow(), "{d:?}");
    match d {
        Decision::Allow { matched_targets } => {
            assert_eq!(matched_targets, vec!["cidr:10.0.0.0/24".to_string()]);
        }
        _ => unreachable!(),
    }
}

#[test]
fn v02_network_contact_in_scope_glob_allows() {
    let roe = base_roe();
    assert!(run(&roe, &contact("api.example.com")).is_allow());
}

#[test]
fn v03_network_contact_exact_host_allows() {
    let roe = base_roe();
    assert!(run(&roe, &contact("host.example.org")).is_allow());
}

#[test]
fn v04_tool_call_with_in_scope_target_allows() {
    let roe = base_roe();
    assert!(run(&roe, &tool("nmap", Some("10.0.0.42"), "nmap -sV 10.0.0.42")).is_allow());
}

#[test]
fn v05_tool_call_without_target_allows() {
    let roe = base_roe();
    assert!(run(&roe, &tool("notes", None, "notes add finding")).is_allow());
}

#[test]
fn v06_dispatch_allows() {
    let roe = base_roe();
    let a = Action::Dispatch {
        role: "recon".into(),
        objective: "obj-1".into(),
    };
    assert!(run(&roe, &a).is_allow());
}

#[test]
fn v07_model_egress_allows() {
    let roe = base_roe();
    let a = Action::Egress {
        provider: "gateway".into(),
    };
    assert!(run(&roe, &a).is_allow());
}

#[test]
fn v08_workspace_writes_allow() {
    let roe = base_roe();
    for class in [
        PathClass::Plan,
        PathClass::Findings,
        PathClass::Evidence,
        PathClass::Report,
        PathClass::Workspace,
    ] {
        assert!(run(&roe, &Action::Write { path_class: class }).is_allow());
    }
}

#[test]
fn v09_inside_authorized_window_allows() {
    let mut roe = base_roe();
    roe.machine_enforcement.authorized_windows = vec![Window::new(
        NOW.add_millis(-3_600_000),
        NOW.add_millis(3_600_000),
    )];
    assert!(run(&roe, &contact("10.0.0.42")).is_allow());
}

#[test]
fn v10_window_bounds_are_half_open() {
    let mut roe = base_roe();
    let start = NOW.add_millis(-1_000);
    let end = NOW.add_millis(1_000);
    roe.machine_enforcement.authorized_windows = vec![Window::new(start, end)];
    let at_start = decide(
        Some(&auth_for(&roe)),
        &roe,
        Some(&approval_for(&roe)),
        &contact("10.0.0.42"),
        &GateState::default(),
        start,
    );
    assert!(at_start.is_allow());
    let just_before_end = decide(
        Some(&auth_for(&roe)),
        &roe,
        Some(&approval_for(&roe)),
        &contact("10.0.0.42"),
        &GateState::default(),
        end.add_millis(-1),
    );
    assert!(just_before_end.is_allow());
}

#[test]
fn v11_blackout_elsewhere_does_not_block() {
    let mut roe = base_roe();
    roe.machine_enforcement.blackout_windows = vec![Window::new(
        NOW.add_millis(86_400_000),
        NOW.add_millis(90_000_000),
    )];
    assert!(run(&roe, &contact("10.0.0.42")).is_allow());
}

#[test]
fn v12_metadata_allowed_when_the_roe_opts_in() {
    let (mut roe, _) = RoE::build("E", "C", "AUTH-1", &["169.254.169.254".to_string()]).unwrap();
    roe.machine_enforcement.allow_cloud_metadata = true;
    assert!(run(&roe, &contact("169.254.169.254")).is_allow());
}

#[test]
fn v13_sensitive_tld_allowed_when_the_roe_opts_in() {
    let (mut roe, _) = RoE::build("E", "C", "AUTH-1", &["*.agency.gov".to_string()]).unwrap();
    roe.machine_enforcement.allow_sensitive_tlds = true;
    assert!(run(&roe, &contact("www.agency.gov")).is_allow());
}

#[test]
fn v14_prohibited_effect_allowed_when_the_roe_authorises_it() {
    let mut roe = base_roe();
    roe.machine_enforcement.authorized_effects = vec![ProhibitedKind::DataModification];
    let a = Action::ToolCall {
        tool: "db-admin".into(),
        target: Some("10.0.0.42".into()),
        command: "db-admin update row".into(),
        technique: None,
        effect: EffectTag::DataModification,
    };
    assert!(run(&roe, &a).is_allow());
}

#[test]
fn v15_pacing_satisfied_allows() {
    let mut roe = base_roe();
    roe.machine_enforcement.min_inter_request_delay_ms = 5_000;
    let state = GateState {
        last_action_at: Some(NOW.add_millis(-6_000)),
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
    assert!(d.is_allow());
    // And with no prior action at all.
    let d = decide(
        Some(&auth_for(&roe)),
        &roe,
        Some(&approval_for(&roe)),
        &contact("10.0.0.42"),
        &GateState::default(),
        NOW,
    );
    assert!(d.is_allow());
}

#[test]
fn v16_concurrency_below_cap_allows() {
    let mut roe = base_roe();
    roe.machine_enforcement.max_concurrent_actions = 3;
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
    assert!(d.is_allow());
}

#[test]
fn v17_hitl_non_matching_tool_allows() {
    let mut roe = base_roe();
    roe.machine_enforcement.hitl.tools = vec!["msfconsole".to_string()];
    assert!(run(&roe, &tool("nmap", Some("10.0.0.42"), "nmap 10.0.0.42")).is_allow());
}

#[test]
fn v18_host_port_target_authorises_the_host() {
    let roe = base_roe();
    assert!(
        run(
            &roe,
            &tool("probe", Some("10.0.0.42:8443"), "probe 10.0.0.42:8443")
        )
        .is_allow()
    );
}

#[test]
fn v19_hostname_matching_is_case_insensitive() {
    let roe = base_roe();
    assert!(run(&roe, &contact("HOST.EXAMPLE.ORG")).is_allow());
    assert!(run(&roe, &contact("API.EXAMPLE.COM")).is_allow());
}

#[test]
fn v20_decide_is_deterministic() {
    let roe = base_roe();
    let a = contact("10.0.0.42");
    let d1 = run(&roe, &a);
    let d2 = run(&roe, &a);
    assert_eq!(d1, d2);
    assert_eq!(d1.reason_code(), ReasonCode::Allowed);
}

#[test]
fn v21_forbidden_pattern_that_does_not_match_allows() {
    let mut roe = base_roe();
    roe.machine_enforcement.forbidden_command_patterns =
        vec![ForbiddenPattern::new("rm -rf /").unwrap()];
    assert!(run(&roe, &tool("shell", Some("10.0.0.42"), "cat /etc/hostname")).is_allow());
}

#[test]
fn v22_roe_carried_policy_inputs_compile_with_the_document() {
    // The compiled policy is a function of the same approved
    // bytes: ports carried in the RoE are the compiled ports.
    let mut roe = base_roe();
    roe.machine_enforcement.policy_ports = Some(vec![22, 443]);
    let policy = ravage_roe::compile_policy(&roe).expect("compiles");
    assert_eq!(policy.ports, vec![22, 443]);
    let machine: &MachineEnforcement = &roe.machine_enforcement;
    assert!(machine.is_configured());
    let _ = TargetRule::parse("10.0.0.0/24").expect("rule");
}
