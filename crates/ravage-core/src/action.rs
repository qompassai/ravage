//! The typed actions the gate decides on (design §3).
//!
//! There is no "misc" variant: anything the system can do is one
//! of these, and every variant carries what the gate needs to
//! decide — for a tool call, the command text itself, because
//! forbidden patterns cannot be matched against a digest. (The
//! ledger records the command's digest; the gate sees the
//! command.)

use serde::{Deserialize, Serialize};

use crate::hash::{Sha256Digest, digest_of};
use crate::roe::ProhibitedKind;

/// The declared effect of an action, compared against the RoE's
/// prohibited kinds. `None` declares no prohibited-class effect.
/// Effects are declared by the tool wrapper that builds the
/// action; an undeclared effect on a novel tool is a review
/// failure in the tool, never a gate bypass — the forbidden
/// command patterns still apply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectTag {
    #[default]
    None,
    DenialOfService,
    SocialEngineering,
    PhysicalAccess,
    Exfiltration,
    DataModification,
}

impl EffectTag {
    /// The prohibited kind this effect falls under, if any.
    pub fn prohibited_kind(self) -> Option<ProhibitedKind> {
        match self {
            EffectTag::None => None,
            EffectTag::DenialOfService => Some(ProhibitedKind::DenialOfService),
            EffectTag::SocialEngineering => Some(ProhibitedKind::SocialEngineering),
            EffectTag::PhysicalAccess => Some(ProhibitedKind::PhysicalAccess),
            EffectTag::Exfiltration => Some(ProhibitedKind::Exfiltration),
            EffectTag::DataModification => Some(ProhibitedKind::DataModification),
        }
    }
}

/// Network protocol of a contact action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other(String),
}

/// The class of a write target. `RoE` writes are never decidable
/// to Allow: RoE bytes enter only through the operator's import
/// path, which is not an action (design §3, provisioning
/// boundary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathClass {
    Workspace,
    Plan,
    Findings,
    Evidence,
    Report,
    RoE,
    Other(String),
}

/// One action submitted to the gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Contact a network target. Scope is host-based; the port is
    /// decided by the compiled policy, not by scope (census §3.4).
    NetworkContact {
        host: String,
        port: u16,
        protocol: Protocol,
    },
    /// Run a tool, in the sandbox or natively. `target` is the
    /// tool's declared network target, where it has one — every
    /// tool declares its target extraction so the gate can decide
    /// on it (design §1.1, ravage-tools rule).
    ToolCall {
        tool: String,
        target: Option<String>,
        command: String,
        #[serde(default)]
        technique: Option<String>,
        #[serde(default)]
        effect: EffectTag,
    },
    /// Dispatch a specialist role to an objective.
    Dispatch { role: String, objective: String },
    /// A model call to a provider (engagement data egress is a
    /// declared property of the role's model tier).
    Egress { provider: String },
    /// Write to a workspace path class.
    Write { path_class: PathClass },
}

impl Action {
    /// Stable kind name, recorded in the decision ledger.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Action::NetworkContact { .. } => "network_contact",
            Action::ToolCall { .. } => "tool_call",
            Action::Dispatch { .. } => "dispatch",
            Action::Egress { .. } => "egress",
            Action::Write { .. } => "write",
        }
    }

    /// The network target of the action, if it has one.
    pub fn target(&self) -> Option<&str> {
        match self {
            Action::NetworkContact { host, .. } => Some(host),
            Action::ToolCall { target, .. } => target.as_deref(),
            _ => None,
        }
    }

    /// The declared effect of the action.
    pub fn effect(&self) -> EffectTag {
        match self {
            Action::ToolCall { effect, .. } => *effect,
            _ => EffectTag::None,
        }
    }

    /// True for actions that consume pacing/concurrency budget:
    /// actions that touch a target.
    pub fn touches_target(&self) -> bool {
        self.target().is_some()
    }

    /// The action's canonical digest, recorded in the ledger in
    /// place of the action itself.
    pub fn digest(&self) -> Sha256Digest {
        digest_of(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_stable_across_construction() {
        let a = Action::ToolCall {
            tool: "nmap".into(),
            target: Some("10.0.0.5".into()),
            command: "nmap -sV 10.0.0.5".into(),
            technique: None,
            effect: EffectTag::None,
        };
        let b = a.clone();
        assert_eq!(a.digest(), b.digest());
        let c = Action::NetworkContact {
            host: "10.0.0.5".into(),
            port: 80,
            protocol: Protocol::Tcp,
        };
        assert_ne!(a.digest(), c.digest());
    }

    #[test]
    fn effect_maps_to_prohibited_kind() {
        assert_eq!(EffectTag::None.prohibited_kind(), None);
        assert_eq!(
            EffectTag::Exfiltration.prohibited_kind(),
            Some(ProhibitedKind::Exfiltration)
        );
    }
}
