//! The policy compiler: RoE → the sandbox's compiled policy
//! (design §3, second layer).
//!
//! Deterministic and hash-bound, exactly the upstream compiler's
//! contract: the same RoE compiles to the same policy and the
//! same `canonical_hash`, and a provisioned sandbox proves its
//! installed policy matches the RoE by that hash. The compiler
//! **refuses** whenever the compiled policy would be wider than
//! the RoE's semantics — an in-scope rule covering a forbidden
//! destination, an out-of-scope entry, a default-denied class the
//! RoE has not opted into, or a malformed glob.
//!
//! Ports and binaries are fixed in this compiler or carried in
//! the RoE. They are **never read from the environment** (the
//! estate delta over upstream, design §6): ambient configuration
//! must not widen or narrow an approved contract.

use ravage_core::hash::{Sha256Digest, digest_of};
use ravage_core::roe::{RoE, SENSITIVE_TLDS, TargetQuery, TargetRule, validate_glob};
use serde::Serialize;

/// Ports pinned when the RoE does not carry its own list
/// (upstream's compiler defaults, adopted).
pub const DEFAULT_POLICY_PORTS: &[u16] = &[80, 443, 8000, 8080, 8443];

/// Binaries permitted when the RoE does not carry its own list
/// (upstream's compiler default, adopted).
pub const DEFAULT_POLICY_BINARIES: &[&str] = &["**"];

/// A compiled, hash-bound sandbox policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy {
    /// Canonical hash of the RoE this policy was compiled from.
    pub roe_hash: Sha256Digest,
    /// In-scope destinations, in canonical order.
    pub destinations: Vec<TargetRule>,
    /// Pinned ports, sorted.
    pub ports: Vec<u16>,
    /// Permitted binaries.
    pub binaries: Vec<String>,
    /// sha256 over the canonical policy form. A provisioned
    /// sandbox proves its policy by this hash.
    pub canonical_hash: Sha256Digest,
}

/// The canonical projection that is hashed: everything a
/// provisioned sandbox runs under, and nothing else.
#[derive(Serialize)]
struct PolicyProjection {
    roe: String,
    destinations: Vec<String>,
    ports: Vec<u16>,
    binaries: Vec<String>,
}

/// Why compilation refused. Compilation never produces a policy
/// wider than the RoE; these are the ways an RoE can ask for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    RoEInvalid(Vec<String>),
    Unconfigured,
    EmptyAllowlist,
    InvalidGlob(String),
    /// An in-scope rule covers a forbidden destination.
    ScopeCoversForbidden {
        rule: String,
        forbidden: String,
    },
    /// An in-scope rule covers an out-of-scope entry.
    ScopeCoversOutOfScope {
        rule: String,
        out_of_scope: String,
    },
    /// An in-scope rule covers a cloud metadata endpoint and the
    /// RoE does not opt in.
    ScopeCoversCloudMetadata {
        rule: String,
    },
    /// An in-scope rule reaches a sensitive TLD and the RoE does
    /// not opt in.
    ScopeCoversSensitiveTld {
        rule: String,
    },
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompileError::RoEInvalid(e) => write!(f, "RoE is malformed: {}", e.join("; ")),
            CompileError::Unconfigured => write!(f, "machine enforcement block is unconfigured"),
            CompileError::EmptyAllowlist => write!(f, "in-scope allowlist is empty"),
            CompileError::InvalidGlob(g) => write!(f, "invalid domain glob: {g}"),
            CompileError::ScopeCoversForbidden { rule, forbidden } => {
                write!(
                    f,
                    "in-scope rule {rule} covers forbidden destination {forbidden}"
                )
            }
            CompileError::ScopeCoversOutOfScope { rule, out_of_scope } => {
                write!(
                    f,
                    "in-scope rule {rule} covers out-of-scope entry {out_of_scope}"
                )
            }
            CompileError::ScopeCoversCloudMetadata { rule } => {
                write!(
                    f,
                    "in-scope rule {rule} covers a cloud metadata endpoint without the RoE opt-in"
                )
            }
            CompileError::ScopeCoversSensitiveTld { rule } => {
                write!(
                    f,
                    "in-scope rule {rule} reaches a sensitive TLD without the RoE opt-in"
                )
            }
        }
    }
}

impl std::error::Error for CompileError {}

/// Compile an RoE into its sandbox policy. Pure and
/// deterministic: no environment, no clock, no IO.
pub fn compile_policy(roe: &RoE) -> Result<CompiledPolicy, Vec<CompileError>> {
    let invalid = roe.validate();
    if !invalid.is_empty() {
        return Err(vec![CompileError::RoEInvalid(
            invalid.iter().map(|e| e.to_string()).collect(),
        )]);
    }
    let machine = &roe.machine_enforcement;
    if !machine.is_configured() {
        return Err(vec![CompileError::Unconfigured]);
    }
    if machine.in_scope.is_empty() {
        return Err(vec![CompileError::EmptyAllowlist]);
    }

    let mut errors: Vec<CompileError> = Vec::new();
    for rule in &machine.in_scope {
        if let TargetRule::Glob(g) = rule {
            if validate_glob(g).is_err() {
                errors.push(CompileError::InvalidGlob(g.clone()));
            }
        }
        // Default-denied classes: a compiled allow must not reach
        // them unless the RoE document itself opted in.
        if !machine.allow_cloud_metadata {
            for host in ravage_core::roe::CLOUD_METADATA_HOSTS {
                if rule.matches(&TargetQuery::parse(host)) {
                    errors.push(CompileError::ScopeCoversCloudMetadata {
                        rule: rule.canonical(),
                    });
                    break;
                }
            }
        }
        if !machine.allow_sensitive_tlds && reaches_sensitive_tld(rule) {
            errors.push(CompileError::ScopeCoversSensitiveTld {
                rule: rule.canonical(),
            });
        }
        for forbidden in &machine.forbidden_destinations {
            if rule.may_overlap(forbidden) {
                errors.push(CompileError::ScopeCoversForbidden {
                    rule: rule.canonical(),
                    forbidden: forbidden.canonical(),
                });
            }
        }
        for out in &machine.out_of_scope {
            if rule.may_overlap(out) {
                errors.push(CompileError::ScopeCoversOutOfScope {
                    rule: rule.canonical(),
                    out_of_scope: out.canonical(),
                });
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    let mut ports: Vec<u16> = machine
        .policy_ports
        .clone()
        .unwrap_or_else(|| DEFAULT_POLICY_PORTS.to_vec());
    ports.sort_unstable();
    ports.dedup();
    let binaries: Vec<String> = machine.policy_binaries.clone().unwrap_or_else(|| {
        DEFAULT_POLICY_BINARIES
            .iter()
            .map(|s| s.to_string())
            .collect()
    });

    let mut destinations = machine.in_scope.clone();
    destinations.sort_by_key(|r| r.canonical());
    destinations.dedup();

    let projection = PolicyProjection {
        roe: roe.canonical_hash().to_hex(),
        destinations: destinations.iter().map(|r| r.canonical()).collect(),
        ports: ports.clone(),
        binaries: binaries.clone(),
    };
    Ok(CompiledPolicy {
        roe_hash: roe.canonical_hash(),
        destinations,
        ports,
        binaries,
        canonical_hash: digest_of(&projection),
    })
}

fn reaches_sensitive_tld(rule: &TargetRule) -> bool {
    match rule {
        TargetRule::Host(h) => TargetQuery::parse(h).has_sensitive_tld(),
        TargetRule::Glob(g) => {
            let suffix = g.strip_prefix("*.").unwrap_or(g);
            suffix
                .rsplit('.')
                .next()
                .is_some_and(|tld| SENSITIVE_TLDS.contains(&tld))
        }
        TargetRule::Cidr(_) => false,
    }
}

impl CompiledPolicy {
    /// Render the nftables ruleset for `ns-sandbox`. Address rules
    /// are emitted for CIDR destinations; name destinations are
    /// recorded as comments — resolving names to addresses is the
    /// namespace resolver's work (Phase 2), and the hash above is
    /// what binds the two together. Rendering is deterministic.
    pub fn render_nftables(&self) -> String {
        let ports = self
            .ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let mut out = String::new();
        out.push_str("# ravage compiled sandbox policy — generated, do not edit\n");
        out.push_str(&format!("# roe {}\n", self.roe_hash));
        out.push_str(&format!("# policy {}\n", self.canonical_hash));
        out.push_str("table inet ravage_sandbox {\n");
        out.push_str("    chain egress {\n");
        out.push_str("        type filter hook output priority 0; policy drop;\n");
        for dest in &self.destinations {
            match dest {
                TargetRule::Cidr(c) => {
                    let family = if matches!(c.network, std::net::IpAddr::V4(_)) {
                        "ip"
                    } else {
                        "ip6"
                    };
                    out.push_str(&format!(
                        "        {family} daddr {} tcp dport {{ {ports} }} accept\n",
                        c.canonical()
                    ));
                    out.push_str(&format!(
                        "        {family} daddr {} udp dport {{ {ports} }} accept\n",
                        c.canonical()
                    ));
                }
                TargetRule::Host(h) => {
                    out.push_str(&format!(
                        "        # host:{h} — resolved by the namespace resolver; bound by the policy hash\n"
                    ));
                }
                TargetRule::Glob(g) => {
                    out.push_str(&format!(
                        "        # glob:{g} — resolved by the namespace resolver; bound by the policy hash\n"
                    ));
                }
            }
        }
        out.push_str("        log prefix \"ravage:default-drop \" drop\n");
        out.push_str("    }\n");
        out.push_str("}\n");
        out
    }

    /// Render the sandbox-unit restrictions (systemd form).
    /// Address allows mirror the CIDR destinations; name
    /// destinations cannot appear here — systemd address families
    /// are address-based — and are enforced by the nftables layer
    /// plus the resolver.
    pub fn render_unit_restrictions(&self) -> String {
        let mut out = String::new();
        out.push_str("# ravage sandbox unit restrictions — generated, do not edit\n");
        out.push_str(&format!("# policy {}\n", self.canonical_hash));
        out.push_str("IPAddressDeny=any\n");
        for dest in &self.destinations {
            if let TargetRule::Cidr(c) = dest {
                out.push_str(&format!("IPAddressAllow={}\n", c.canonical()));
            }
        }
        out.push_str("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n");
        out.push_str("NoNewPrivileges=yes\n");
        out.push_str("ProtectSystem=strict\n");
        out.push_str("MemoryMax=4G\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ravage_core::roe::{MachineEnforcement, RoEDocument, ScopeEntry, ScopeKind};

    fn roe(in_scope: Vec<TargetRule>, machine_extra: impl Fn(&mut MachineEnforcement)) -> RoE {
        let mut machine = MachineEnforcement {
            in_scope: in_scope.clone(),
            ..Default::default()
        };
        machine_extra(&mut machine);
        let entries = in_scope
            .iter()
            .map(|r| ScopeEntry {
                target: r.canonical(),
                kind: ScopeKind::Other("rule".into()),
                notes: String::new(),
            })
            .collect();
        RoE {
            document: RoEDocument {
                engagement_name: "E".into(),
                client: "C".into(),
                engagement_type: String::new(),
                start_date: String::new(),
                end_date: String::new(),
                testing_window: String::new(),
                in_scope: entries,
                out_of_scope: Vec::new(),
                prohibited_actions: Vec::new(),
                permitted_actions: Vec::new(),
                escalation_contacts: Vec::new(),
                authorization_reference: "AUTH-1".into(),
            },
            machine_enforcement: machine,
        }
    }

    fn rule(s: &str) -> TargetRule {
        TargetRule::parse(s).expect("rule parses")
    }

    #[test]
    fn compiles_and_binds_the_hash() {
        let r = roe(vec![rule("10.0.0.0/24"), rule("*.example.com")], |_| {});
        let policy = compile_policy(&r).expect("compiles");
        assert_eq!(policy.roe_hash, r.canonical_hash());
        assert_eq!(policy.ports, vec![80, 443, 8000, 8080, 8443]);
        assert_eq!(policy.binaries, vec!["**".to_string()]);
        let again = compile_policy(&r).expect("compiles");
        assert_eq!(policy.canonical_hash, again.canonical_hash);
        assert!(policy.render_nftables().contains("10.0.0.0/24"));
        assert!(
            policy
                .render_unit_restrictions()
                .contains("IPAddressAllow=10.0.0.0/24")
        );
    }

    #[test]
    fn refuses_scope_covering_a_forbidden_destination() {
        let r = roe(vec![rule("10.0.0.0/24")], |m| {
            m.forbidden_destinations = vec![rule("10.0.0.9")];
        });
        let errors = compile_policy(&r).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| matches!(e, CompileError::ScopeCoversForbidden { .. }))
        );
    }

    #[test]
    fn refuses_scope_covering_an_out_of_scope_entry() {
        let r = roe(vec![rule("10.0.0.0/24")], |m| {
            m.out_of_scope = vec![rule("10.0.0.0/25")];
        });
        let errors = compile_policy(&r).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| matches!(e, CompileError::ScopeCoversOutOfScope { .. }))
        );
    }

    #[test]
    fn refuses_metadata_and_sensitive_tld_without_opt_in() {
        let r = roe(vec![rule("169.254.0.0/16")], |_| {});
        assert!(
            compile_policy(&r)
                .unwrap_err()
                .iter()
                .any(|e| matches!(e, CompileError::ScopeCoversCloudMetadata { .. }))
        );
        let r = roe(vec![rule("*.agency.gov")], |_| {});
        assert!(
            compile_policy(&r)
                .unwrap_err()
                .iter()
                .any(|e| matches!(e, CompileError::ScopeCoversSensitiveTld { .. }))
        );
        // The document's own opt-in compiles.
        let r = roe(vec![rule("*.agency.gov")], |m| {
            m.allow_sensitive_tlds = true
        });
        assert!(compile_policy(&r).is_ok());
    }

    #[test]
    fn refuses_unconfigured_and_empty() {
        let r = roe(vec![], |_| {});
        assert!(compile_policy(&r).is_err());
        let mut r2 = roe(vec![rule("10.0.0.0/24")], |_| {});
        r2.machine_enforcement = MachineEnforcement::default();
        assert_eq!(
            compile_policy(&r2).unwrap_err(),
            vec![CompileError::Unconfigured]
        );
    }
}
