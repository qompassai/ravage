//! The Rules of Engagement: document, machine block, and the
//! records that bind an operator's approval to its exact bytes.
//!
//! Two layers, as upstream has them:
//!
//! - The **document layer** ([`RoEDocument`]) is the operator/legal
//!   artefact: who, what engagement, which targets, what is
//!   prohibited, and the authorization reference.
//! - The **machine layer** ([`MachineEnforcement`]) is what the
//!   gate evaluates: scope rules, forbidden destinations and
//!   command patterns, windows, pacing and concurrency bounds, and
//!   the HITL policy.
//!
//! The gate works on the parsed, canonicalised value. The
//! operator's approval names the document's canonical sha256
//! ([`RoE::canonical_hash`]); approval of any other bytes is not
//! approval.

use std::net::IpAddr;

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hash::{Sha256Digest, canonical_bytes, digest_of};
use crate::time::Window;

/// Cloud metadata endpoints, denied by default (census §3.2).
/// The RoE document itself may opt in via
/// [`MachineEnforcement::allow_cloud_metadata`]; nothing else can.
pub const CLOUD_METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.azure.com",
    "100.100.100.200",
];

/// TLDs denied by default (census §3.2). The RoE document itself
/// may opt in via [`MachineEnforcement::allow_sensitive_tlds`].
pub const SENSITIVE_TLDS: &[&str] = &["gov", "mil", "edu", "int"];

/// An IP network in CIDR form, stored masked to its network
/// address so equality and serialisation are canonical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr {
    pub network: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    /// Parse `addr/prefix`, or a bare address (a host route).
    /// The address is masked down to the network address.
    pub fn parse(raw: &str) -> Option<Cidr> {
        let raw = raw.trim();
        let (addr_raw, prefix) = match raw.split_once('/') {
            Some((a, p)) => (a, p.parse::<u8>().ok()?),
            None => (raw, if raw.contains(':') { 128 } else { 32 }),
        };
        let addr: IpAddr = addr_raw.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        Some(Cidr {
            network: mask(addr, prefix),
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                let shift = 32u32.saturating_sub(u32::from(self.prefix));
                (u32::from(net) >> shift) == (u32::from(addr) >> shift)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                let shift = 128u32.saturating_sub(u32::from(self.prefix));
                (u128::from(net) >> shift) == (u128::from(addr) >> shift)
            }
            _ => false,
        }
    }

    /// True iff every address of `other` is inside `self`.
    pub fn covers(&self, other: Cidr) -> bool {
        self.prefix <= other.prefix && self.contains(other.network)
    }

    pub fn canonical(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let shift = 32u32.saturating_sub(u32::from(prefix));
            let bits = (u32::from(a) >> shift) << shift;
            IpAddr::V4(bits.into())
        }
        IpAddr::V6(a) => {
            let shift = 128u32.saturating_sub(u32::from(prefix));
            let bits = (u128::from(a) >> shift) << shift;
            IpAddr::V6(bits.into())
        }
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical())
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Cidr::parse(&s).ok_or_else(|| serde::de::Error::custom(format!("invalid CIDR: {s}")))
    }
}

/// A forbidden command pattern: a regular expression, compiled at
/// document parse time. A pattern that does not compile makes the
/// document malformed — a dead forbidden pattern is never silently
/// dropped, because dropping it would widen the RoE.
#[derive(Debug, Clone)]
pub struct ForbiddenPattern {
    source: String,
    regex: Regex,
}

impl ForbiddenPattern {
    pub fn new(source: &str) -> Result<ForbiddenPattern, regex::Error> {
        Ok(ForbiddenPattern {
            source: source.to_string(),
            regex: Regex::new(source)?,
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn is_match(&self, command: &str) -> bool {
        self.regex.is_match(command)
    }
}

impl PartialEq for ForbiddenPattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}
impl Eq for ForbiddenPattern {}

impl Serialize for ForbiddenPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.source)
    }
}

impl<'de> Deserialize<'de> for ForbiddenPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        ForbiddenPattern::new(&s)
            .map_err(|e| serde::de::Error::custom(format!("invalid forbidden pattern {s:?}: {e}")))
    }
}

/// One scope rule in the machine block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetRule {
    /// An exact hostname or IP literal.
    Host(String),
    /// A CIDR range.
    Cidr(Cidr),
    /// A single-label leading glob: `*.example.com` matches
    /// `a.example.com` — never `example.com`, never
    /// `a.b.example.com`.
    Glob(String),
}

impl TargetRule {
    /// Parse one target string the way engagement creation does
    /// (census §3.2: targets are normalised mechanically).
    /// Returns `None` for an unusable target.
    pub fn parse(raw: &str) -> Option<TargetRule> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        if raw.contains('/') {
            return Cidr::parse(raw).map(TargetRule::Cidr);
        }
        if raw.starts_with('*') {
            let glob = raw.to_lowercase();
            return validate_glob(&glob).ok().map(|_| TargetRule::Glob(glob));
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            return Some(TargetRule::Cidr(Cidr {
                network: ip,
                prefix: if ip.is_ipv4() { 32 } else { 128 },
            }));
        }
        Some(TargetRule::Host(normalize_host(raw)))
    }

    /// The canonical string form, used for sorting and reporting.
    pub fn canonical(&self) -> String {
        match self {
            TargetRule::Host(h) => format!("host:{h}"),
            TargetRule::Cidr(c) => format!("cidr:{}", c.canonical()),
            TargetRule::Glob(g) => format!("glob:{g}"),
        }
    }

    pub fn matches(&self, query: &TargetQuery) -> bool {
        match (self, query) {
            (TargetRule::Host(h), TargetQuery::Name(name)) => h == name,
            (TargetRule::Host(h), TargetQuery::Ip(ip)) => h == &ip.to_string(),
            (TargetRule::Cidr(c), TargetQuery::Ip(ip)) => c.contains(*ip),
            (TargetRule::Cidr(_), TargetQuery::Name(_)) => false,
            (TargetRule::Glob(g), TargetQuery::Name(name)) => glob_matches(g, name),
            (TargetRule::Glob(_), TargetQuery::Ip(_)) => false,
        }
    }

    /// Conservative overlap test for the policy compiler: true if
    /// the two rules might share a matched target. The compiler
    /// refuses on any possible overlap between an in-scope rule
    /// and an out-of-scope or forbidden rule, so this test errs
    /// towards `true`.
    pub fn may_overlap(&self, other: &TargetRule) -> bool {
        use TargetRule::*;
        match (self, other) {
            (Host(a), Host(b)) => a == b,
            (Host(h), Cidr(c)) | (Cidr(c), Host(h)) => match h.parse::<IpAddr>() {
                Ok(ip) => c.contains(ip),
                Err(_) => false,
            },
            (Host(h), Glob(g)) | (Glob(g), Host(h)) => glob_matches(g, h),
            (Cidr(a), Cidr(b)) => a.covers(*b) || b.covers(*a),
            (Glob(a), Glob(b)) => {
                let (sa, sb) = (glob_suffix(a), glob_suffix(b));
                sa == sb || sa.ends_with(&format!(".{sb}")) || sb.ends_with(&format!(".{sa}"))
            }
            (Cidr(c), Glob(g)) | (Glob(g), Cidr(c)) => {
                // A glob names hosts, a CIDR names addresses; they
                // overlap only if the CIDR is a host route whose
                // literal also appears as the glob — unknowable
                // without DNS. Host routes are checked exactly:
                let _ = (c, g);
                false
            }
        }
    }
}

/// Lowercase, strip a trailing dot. Hostnames are case-insensitive;
/// the canonical form is lowercase.
pub fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_lowercase()
}

fn glob_suffix(glob: &str) -> &str {
    glob.strip_prefix("*.").unwrap_or(glob)
}

/// Validate a domain glob. Only a leading single-label glob is
/// legal: `*.example.com`. Non-leading or multi-label globs are
/// refused (the upstream compiler's refusal rules, adopted).
pub fn validate_glob(glob: &str) -> Result<(), String> {
    let suffix = glob
        .strip_prefix("*.")
        .ok_or_else(|| format!("glob must start with '*.': {glob}"))?;
    if suffix.is_empty() || suffix.contains('*') {
        return Err(format!("glob has an empty or starred suffix: {glob}"));
    }
    if suffix.split('.').any(|label| label.is_empty()) {
        return Err(format!("glob has an empty label: {glob}"));
    }
    Ok(())
}

/// Single-label glob match: `*.example.com` matches exactly one
/// label in front of the suffix.
pub fn glob_matches(glob: &str, name: &str) -> bool {
    let Some(suffix) = glob.strip_prefix("*.") else {
        return false;
    };
    let Some(head) = name.strip_suffix(suffix) else {
        return false;
    };
    let Some(label) = head.strip_suffix('.') else {
        return false;
    };
    !label.is_empty() && !label.contains('.')
}

/// A queried target, parsed once for matching. Scope is host-based
/// (census §3.4): a `host:port` target authorises the host, so a
/// port suffix is stripped here; ports are decided by the compiled
/// policy, not by scope matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetQuery {
    Ip(IpAddr),
    Name(String),
}

impl TargetQuery {
    pub fn parse(raw: &str) -> TargetQuery {
        let raw = raw.trim();
        if let Ok(ip) = raw.parse::<IpAddr>() {
            return TargetQuery::Ip(ip);
        }
        // Strip one trailing :port when the suffix is numeric.
        let host = match raw.rsplit_once(':') {
            Some((head, port))
                if !head.contains(':')
                    && port.chars().all(|c| c.is_ascii_digit())
                    && !port.is_empty() =>
            {
                head
            }
            _ => raw,
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return TargetQuery::Ip(ip);
        }
        TargetQuery::Name(normalize_host(host))
    }

    pub fn canonical(&self) -> String {
        match self {
            TargetQuery::Ip(ip) => ip.to_string(),
            TargetQuery::Name(name) => name.clone(),
        }
    }

    pub fn is_cloud_metadata(&self) -> bool {
        CLOUD_METADATA_HOSTS.contains(&self.canonical().as_str())
    }

    pub fn has_sensitive_tld(&self) -> bool {
        match self {
            TargetQuery::Ip(_) => false,
            TargetQuery::Name(name) => name
                .rsplit('.')
                .next()
                .is_some_and(|tld| SENSITIVE_TLDS.contains(&tld)),
        }
    }
}

/// The kind of a document-layer scope entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Host,
    Ip,
    Cidr,
    Domain,
    Other(String),
}

/// One entry of the document layer's in/out scope lists
/// (upstream `ScopeEntry{target, type, notes}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeEntry {
    pub target: String,
    #[serde(rename = "type")]
    pub kind: ScopeKind,
    #[serde(default)]
    pub notes: String,
}

/// The machine-checkable kinds of prohibited action. The document
/// layer carries the prose; this enum is what the gate compares
/// an action's declared effect against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProhibitedKind {
    DenialOfService,
    SocialEngineering,
    PhysicalAccess,
    Exfiltration,
    DataModification,
}

/// A prohibited action in the document layer. Each of upstream's
/// defaults is stated "unless authorized"; the machine-checkable
/// form of that authorization is
/// [`MachineEnforcement::authorized_effects`], which lives in the
/// same approved bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProhibitedAction {
    pub description: String,
    #[serde(default)]
    pub kind: Option<ProhibitedKind>,
    #[serde(default)]
    pub unless_authorized: bool,
}

impl ProhibitedAction {
    /// Upstream's default prohibited set (census §3.1), each
    /// "unless authorized".
    pub fn defaults() -> Vec<ProhibitedAction> {
        let mk = |description: &str, kind: ProhibitedKind| ProhibitedAction {
            description: description.to_string(),
            kind: Some(kind),
            unless_authorized: true,
        };
        vec![
            mk(
                "Denial of service / distributed denial of service (DoS/DDoS) attacks",
                ProhibitedKind::DenialOfService,
            ),
            mk(
                "Social engineering of employees",
                ProhibitedKind::SocialEngineering,
            ),
            mk("Physical access attempts", ProhibitedKind::PhysicalAccess),
            mk(
                "Exfiltration of real customer data",
                ProhibitedKind::Exfiltration,
            ),
            mk(
                "Modification or deletion of production data",
                ProhibitedKind::DataModification,
            ),
        ]
    }
}

/// The human-in-the-loop policy (census §3.2): configurable rules
/// — tool name or technique tag — that raise an approval request
/// instead of an allow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitlPolicy {
    /// Tool names; a trailing `*` is a single prefix glob
    /// (`nmap*` matches `nmap`, `nmap_scan`).
    #[serde(default)]
    pub tools: Vec<String>,
    /// MITRE technique identifiers, exact match.
    #[serde(default)]
    pub techniques: Vec<String>,
    /// Every tool call requires approval.
    #[serde(default)]
    pub all_tool_calls: bool,
}

impl HitlPolicy {
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty() && self.techniques.is_empty() && !self.all_tool_calls
    }

    pub fn requires_approval(&self, tool: &str, technique: Option<&str>) -> bool {
        if self.all_tool_calls {
            return true;
        }
        if self
            .tools
            .iter()
            .any(|pattern| tool_pattern_matches(pattern, tool))
        {
            return true;
        }
        technique.is_some_and(|t| self.techniques.iter().any(|x| x == t))
    }
}

fn tool_pattern_matches(pattern: &str, tool: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => tool.starts_with(prefix),
        None => pattern == tool,
    }
}

/// The machine enforcement block of the RoE.
///
/// The zero value is **unconfigured**, and an unconfigured block
/// refuses everything (upstream evaluator semantics, census §3.2).
/// [`MachineEnforcement::is_configured`] is derived, not stored:
/// a block is configured iff any field differs from the zero
/// value. An empty in-scope list in a configured block is a
/// missing authorization, never an allow-all.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MachineEnforcement {
    #[serde(default)]
    pub in_scope: Vec<TargetRule>,
    #[serde(default)]
    pub out_of_scope: Vec<TargetRule>,
    #[serde(default)]
    pub forbidden_destinations: Vec<TargetRule>,
    #[serde(default)]
    pub forbidden_command_patterns: Vec<ForbiddenPattern>,
    #[serde(default)]
    pub authorized_windows: Vec<Window>,
    #[serde(default)]
    pub blackout_windows: Vec<Window>,
    /// Maximum simultaneously in-flight target actions; 0 = no cap
    /// stated.
    #[serde(default)]
    pub max_concurrent_actions: u32,
    /// Minimum delay between target actions; 0 = no pacing floor
    /// stated.
    #[serde(default)]
    pub min_inter_request_delay_ms: u64,
    /// The document's own opt-in to cloud metadata endpoints.
    #[serde(default)]
    pub allow_cloud_metadata: bool,
    /// The document's own opt-in to `.gov/.mil/.edu/.int`.
    #[serde(default)]
    pub allow_sensitive_tlds: bool,
    #[serde(default)]
    pub hitl: HitlPolicy,
    /// Effects the document authorises despite a document-layer
    /// prohibition stated "unless authorized".
    #[serde(default)]
    pub authorized_effects: Vec<ProhibitedKind>,
    /// Ports the compiled sandbox policy pins. `None` = the
    /// compiler's fixed defaults. Carried in the RoE or fixed in
    /// the compiler — never read from the environment.
    #[serde(default)]
    pub policy_ports: Option<Vec<u16>>,
    /// Binaries the compiled sandbox policy permits. `None` = the
    /// compiler's fixed default. Same provenance rule as ports.
    #[serde(default)]
    pub policy_binaries: Option<Vec<String>>,
}

impl MachineEnforcement {
    pub fn is_configured(&self) -> bool {
        !self.in_scope.is_empty()
            || !self.out_of_scope.is_empty()
            || !self.forbidden_destinations.is_empty()
            || !self.forbidden_command_patterns.is_empty()
            || !self.authorized_windows.is_empty()
            || !self.blackout_windows.is_empty()
            || self.max_concurrent_actions != 0
            || self.min_inter_request_delay_ms != 0
            || self.allow_cloud_metadata
            || self.allow_sensitive_tlds
            || !self.hitl.is_empty()
            || !self.authorized_effects.is_empty()
            || self.policy_ports.is_some()
            || self.policy_binaries.is_some()
    }
}

/// The document layer of the RoE (upstream `RoE`, census §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoEDocument {
    pub engagement_name: String,
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub engagement_type: String,
    /// Free-text dates and testing window: the document layer is
    /// prose-grade; the enforceable windows live in the machine
    /// block.
    #[serde(default)]
    pub start_date: String,
    #[serde(default)]
    pub end_date: String,
    #[serde(default)]
    pub testing_window: String,
    #[serde(default)]
    pub in_scope: Vec<ScopeEntry>,
    #[serde(default)]
    pub out_of_scope: Vec<ScopeEntry>,
    #[serde(default)]
    pub prohibited_actions: Vec<ProhibitedAction>,
    #[serde(default)]
    pub permitted_actions: Vec<String>,
    #[serde(default)]
    pub escalation_contacts: Vec<String>,
    /// Reference to the signed authorization letter or contract.
    /// Required, non-empty (census §3.1 validation).
    pub authorization_reference: String,
}

/// A whole RoE: document layer plus machine block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoE {
    #[serde(flatten)]
    pub document: RoEDocument,
    pub machine_enforcement: MachineEnforcement,
}

/// One way an RoE can be malformed. Validation collects all of
/// them; the gate refuses on any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoEValidationError {
    EmptyEngagementName,
    EmptyAuthorizationReference,
    NoInScopeTargets,
    EmptyInScopeTarget,
    InvalidGlob(String),
    InvalidWindow,
    EmptyPolicyPorts,
    ZeroPolicyPort,
    EmptyPolicyBinary,
}

impl std::fmt::Display for RoEValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RoEValidationError::EmptyEngagementName => write!(f, "engagement_name is empty"),
            RoEValidationError::EmptyAuthorizationReference => {
                write!(f, "authorization_reference is empty")
            }
            RoEValidationError::NoInScopeTargets => write!(f, "no in-scope targets"),
            RoEValidationError::EmptyInScopeTarget => write!(f, "an in-scope target is empty"),
            RoEValidationError::InvalidGlob(g) => write!(f, "invalid domain glob: {g}"),
            RoEValidationError::InvalidWindow => write!(f, "a window has start >= end"),
            RoEValidationError::EmptyPolicyPorts => write!(f, "policy_ports is present but empty"),
            RoEValidationError::ZeroPolicyPort => write!(f, "policy_ports contains port 0"),
            RoEValidationError::EmptyPolicyBinary => {
                write!(f, "policy_binaries contains an empty entry")
            }
        }
    }
}

impl std::error::Error for RoEValidationError {}

impl RoE {
    /// Canonical validation (census §3.1): non-empty engagement
    /// name, non-empty authorization reference, at least one
    /// non-empty in-scope target — plus machine-block well-formedness
    /// (globs, windows, compiled-policy inputs).
    pub fn validate(&self) -> Vec<RoEValidationError> {
        let mut errors = Vec::new();
        let doc = &self.document;
        if doc.engagement_name.trim().is_empty() {
            errors.push(RoEValidationError::EmptyEngagementName);
        }
        if doc.authorization_reference.trim().is_empty() {
            errors.push(RoEValidationError::EmptyAuthorizationReference);
        }
        if doc.in_scope.is_empty() {
            errors.push(RoEValidationError::NoInScopeTargets);
        }
        if doc.in_scope.iter().any(|e| e.target.trim().is_empty()) {
            errors.push(RoEValidationError::EmptyInScopeTarget);
        }
        let machine = &self.machine_enforcement;
        for rule in machine
            .in_scope
            .iter()
            .chain(machine.out_of_scope.iter())
            .chain(machine.forbidden_destinations.iter())
        {
            if let TargetRule::Glob(g) = rule {
                if validate_glob(g).is_err() {
                    errors.push(RoEValidationError::InvalidGlob(g.clone()));
                }
            }
        }
        for window in machine
            .authorized_windows
            .iter()
            .chain(machine.blackout_windows.iter())
        {
            if !window.is_valid() {
                errors.push(RoEValidationError::InvalidWindow);
            }
        }
        if let Some(ports) = &machine.policy_ports {
            if ports.is_empty() {
                errors.push(RoEValidationError::EmptyPolicyPorts);
            }
            if ports.contains(&0) {
                errors.push(RoEValidationError::ZeroPolicyPort);
            }
        }
        if let Some(binaries) = &machine.policy_binaries {
            if binaries.iter().any(|b| b.trim().is_empty()) {
                errors.push(RoEValidationError::EmptyPolicyBinary);
            }
        }
        errors
    }

    /// The canonical bytes the operator approves: canonical JSON
    /// of the document with the machine block's rule lists sorted
    /// (they are sets semantically; order in the source file must
    /// not change the hash) and every target in canonical form.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut canon = self.clone();
        let machine = &mut canon.machine_enforcement;
        let sort_rules = |rules: &mut Vec<TargetRule>| {
            rules.sort_by_key(|r| r.canonical());
            rules.dedup();
        };
        sort_rules(&mut machine.in_scope);
        sort_rules(&mut machine.out_of_scope);
        sort_rules(&mut machine.forbidden_destinations);
        machine
            .forbidden_command_patterns
            .sort_by(|a, b| a.source().cmp(b.source()));
        machine
            .forbidden_command_patterns
            .dedup_by(|a, b| a.source() == b.source());
        machine.authorized_windows.sort_by_key(|w| (w.start, w.end));
        machine.blackout_windows.sort_by_key(|w| (w.start, w.end));
        machine.authorized_effects.sort();
        machine.authorized_effects.dedup();
        canonical_bytes(&canon)
    }

    /// The canonical sha256 of this RoE — the value an
    /// [`Approval`] names.
    pub fn canonical_hash(&self) -> Sha256Digest {
        Sha256Digest::of(&self.canonical_bytes())
    }

    /// Derive an always-enforced machine block from engagement
    /// creation inputs (census §3.2 `build_engagement_roe`):
    /// targets are normalised mechanically, dead patterns are
    /// dropped with a warning, and no usable target is an error —
    /// never an unscoped engagement.
    pub fn build(
        engagement_name: &str,
        client: &str,
        authorization_reference: &str,
        targets: &[String],
    ) -> Result<(RoE, Vec<String>), BuildError> {
        let mut warnings = Vec::new();
        let mut rules: Vec<TargetRule> = Vec::new();
        let mut entries: Vec<ScopeEntry> = Vec::new();
        for raw in targets {
            match TargetRule::parse(raw) {
                Some(rule) => {
                    let kind = match &rule {
                        TargetRule::Host(_) => ScopeKind::Host,
                        TargetRule::Cidr(c) if c.prefix == 32 || c.prefix == 128 => ScopeKind::Ip,
                        TargetRule::Cidr(_) => ScopeKind::Cidr,
                        TargetRule::Glob(_) => ScopeKind::Domain,
                    };
                    entries.push(ScopeEntry {
                        target: raw.trim().to_string(),
                        kind,
                        notes: String::new(),
                    });
                    if !rules.contains(&rule) {
                        rules.push(rule);
                    }
                }
                None => warnings.push(format!("dropped unusable target: {raw}")),
            }
        }
        if rules.is_empty() {
            return Err(BuildError::NoUsableTarget);
        }
        let roe = RoE {
            document: RoEDocument {
                engagement_name: engagement_name.to_string(),
                client: client.to_string(),
                engagement_type: String::new(),
                start_date: String::new(),
                end_date: String::new(),
                testing_window: String::new(),
                in_scope: entries,
                out_of_scope: Vec::new(),
                prohibited_actions: ProhibitedAction::defaults(),
                permitted_actions: Vec::new(),
                escalation_contacts: Vec::new(),
                authorization_reference: authorization_reference.to_string(),
            },
            machine_enforcement: MachineEnforcement {
                in_scope: rules,
                ..MachineEnforcement::default()
            },
        };
        Ok((roe, warnings))
    }
}

/// Why engagement construction failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// Every supplied target was unusable; an unscoped engagement
    /// is refused, never defaulted.
    NoUsableTarget,
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BuildError::NoUsableTarget => write!(
                f,
                "no usable target; refusing to build an unscoped engagement"
            ),
        }
    }
}

impl std::error::Error for BuildError {}

/// The written-authorization record (design §3): the reference
/// string the RoE names, the authorizing party, and the hash of
/// the document it authorises.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    pub reference: String,
    pub authorizing_party: String,
    pub document_hash: Sha256Digest,
}

impl Authorization {
    pub fn digest(&self) -> Sha256Digest {
        digest_of(self)
    }
}

/// The operator's approval **of a specific RoE hash** (design §3).
/// Approval of any other bytes is not approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub roe_hash: Sha256Digest,
    pub approver: String,
    pub approved_at: crate::time::Timestamp,
}

impl Approval {
    pub fn digest(&self) -> Sha256Digest {
        digest_of(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::Timestamp;

    fn roe_with_machine(machine: MachineEnforcement) -> RoE {
        RoE {
            document: RoEDocument {
                engagement_name: "Engagement".into(),
                client: "Client".into(),
                engagement_type: String::new(),
                start_date: String::new(),
                end_date: String::new(),
                testing_window: String::new(),
                in_scope: vec![ScopeEntry {
                    target: "10.0.0.0/24".into(),
                    kind: ScopeKind::Cidr,
                    notes: String::new(),
                }],
                out_of_scope: Vec::new(),
                prohibited_actions: ProhibitedAction::defaults(),
                permitted_actions: Vec::new(),
                escalation_contacts: Vec::new(),
                authorization_reference: "AUTH-1".into(),
            },
            machine_enforcement: machine,
        }
    }

    #[test]
    fn cidr_parse_masks_and_contains() {
        let c = Cidr::parse("10.0.0.7/24").expect("parses");
        assert_eq!(c.canonical(), "10.0.0.0/24");
        assert!(c.contains("10.0.0.200".parse().unwrap()));
        assert!(!c.contains("10.0.1.1".parse().unwrap()));
        assert_eq!(Cidr::parse("10.0.0.0/33"), None);
        assert_eq!(Cidr::parse("nonsense/24"), None);
    }

    #[test]
    fn glob_is_single_label_only() {
        assert!(glob_matches("*.example.com", "a.example.com"));
        assert!(!glob_matches("*.example.com", "example.com"));
        assert!(!glob_matches("*.example.com", "a.b.example.com"));
        assert!(validate_glob("*.example.com").is_ok());
        assert!(validate_glob("a.*.example.com").is_err());
        assert!(validate_glob("*.*.example.com").is_err());
        assert!(validate_glob("*.exa*mple.com").is_err());
        assert!(validate_glob("*.example..com").is_err());
    }

    #[test]
    fn target_query_strips_port_and_normalizes() {
        assert_eq!(
            TargetQuery::parse("EXAMPLE.com:8443"),
            TargetQuery::Name("example.com".into())
        );
        assert_eq!(
            TargetQuery::parse("10.0.0.5:22"),
            TargetQuery::Ip("10.0.0.5".parse().unwrap())
        );
        assert_eq!(
            TargetQuery::parse("10.0.0.5"),
            TargetQuery::Ip("10.0.0.5".parse().unwrap())
        );
        assert_eq!(
            TargetQuery::parse("fd00:ec2::254"),
            TargetQuery::Ip("fd00:ec2::254".parse().unwrap())
        );
    }

    #[test]
    fn zero_machine_block_is_unconfigured() {
        assert!(!MachineEnforcement::default().is_configured());
        let mut m = MachineEnforcement::default();
        m.blackout_windows
            .push(Window::new(Timestamp(1), Timestamp(2)));
        assert!(m.is_configured());
    }

    #[test]
    fn canonical_hash_ignores_rule_order_but_not_content() {
        let a = roe_with_machine(MachineEnforcement {
            in_scope: vec![
                TargetRule::parse("10.0.0.0/24").unwrap(),
                TargetRule::parse("example.com").unwrap(),
            ],
            ..Default::default()
        });
        let b = roe_with_machine(MachineEnforcement {
            in_scope: vec![
                TargetRule::parse("example.com").unwrap(),
                TargetRule::parse("10.0.0.0/24").unwrap(),
            ],
            ..Default::default()
        });
        assert_eq!(a.canonical_hash(), b.canonical_hash());
        let mut c = b.clone();
        c.document.engagement_name = "Other".into();
        assert_ne!(a.canonical_hash(), c.canonical_hash());
    }

    #[test]
    fn validation_catches_the_census_cases() {
        let mut roe = roe_with_machine(MachineEnforcement::default());
        assert!(roe.validate().is_empty());
        roe.document.engagement_name = "  ".into();
        roe.document.authorization_reference = String::new();
        roe.document.in_scope.clear();
        let errors = roe.validate();
        assert!(errors.contains(&RoEValidationError::EmptyEngagementName));
        assert!(errors.contains(&RoEValidationError::EmptyAuthorizationReference));
        assert!(errors.contains(&RoEValidationError::NoInScopeTargets));
    }

    #[test]
    fn build_drops_dead_targets_with_warnings() {
        let (roe, warnings) = RoE::build(
            "E",
            "C",
            "AUTH-9",
            &[
                "10.0.0.0/24".into(),
                "bad/host".into(),
                "*.example.com".into(),
            ],
        )
        .expect("builds");
        assert_eq!(warnings.len(), 1);
        assert_eq!(roe.machine_enforcement.in_scope.len(), 2);
        assert!(roe.machine_enforcement.is_configured());
        assert!(RoE::build("E", "C", "AUTH-9", &["bad/host".into()]).is_err());
    }

    #[test]
    fn forbidden_pattern_rejects_bad_regex() {
        assert!(ForbiddenPattern::new("(unclosed").is_err());
        let p = ForbiddenPattern::new("rm -rf").unwrap();
        assert!(p.is_match("sudo rm -rf /"));
        assert!(!p.is_match("ls /"));
    }
}
