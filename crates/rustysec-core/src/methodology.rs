//! bb-methodology Wave A (alignment plan §3, BM-1..BM-5): engagement
//! type, program rules, hygiene classification, and the
//! Define/Select/Execute session definition. Deterministic Rust
//! types shared by storage (migration 0007), the hunt planner, and
//! the policy gate. Skill text is never authority here; these are
//! operator-supplied program rules enforced in code. Safety
//! precedence (plan §2): minimum sufficient non-destructive proof
//! always overrides maximum-impact escalation.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub const ENGAGEMENT_TYPES: &[&str] = &[
    "bug-bounty",
    "red-team",
    "pentest",
    "internal-audit",
    "lab",
    "learn",
];
pub const PLATFORMS: &[&str] = &[
    "hackerone",
    "bugcrowd",
    "intigriti",
    "immunefi",
    "vdp",
    "private",
    "none",
];
pub const IMPACTS: &[&str] = &[
    "confidentiality",
    "integrity",
    "availability-app-level",
    "ato",
    "rce",
];
pub const ROUTES: &[&str] = &["wide", "deep"];

/// Part 0 mode confirmation: what counts as a finding depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngagementType {
    BugBounty,
    RedTeam,
    Pentest,
    InternalAudit,
    Lab,
    Learn,
}
impl EngagementType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BugBounty => "bug-bounty",
            Self::RedTeam => "red-team",
            Self::Pentest => "pentest",
            Self::InternalAudit => "internal-audit",
            Self::Lab => "lab",
            Self::Learn => "learn",
        }
    }
    /// Legacy operation mode -> engagement type (mode was an explicit
    /// operator/config choice, so the type is determined, not guessed).
    pub fn from_mode(mode: &str) -> Option<Self> {
        match mode {
            "bug-bounty" => Some(Self::BugBounty),
            "audit" => Some(Self::InternalAudit),
            "lab" => Some(Self::Lab),
            "learn" => Some(Self::Learn),
            _ => None,
        }
    }
    /// Operation mode used for tool availability in this engagement.
    pub fn mode_str(&self) -> &'static str {
        match self {
            Self::BugBounty => "bug-bounty",
            Self::RedTeam | Self::Pentest => "bug-bounty",
            Self::InternalAudit => "audit",
            Self::Lab => "lab",
            Self::Learn => "learn",
        }
    }
    /// BM-3: hygiene is a finding only in red-team / pentest (WAPT)
    /// per SoW; in bug-bounty it is context, never a finding.
    pub fn hygiene_is_finding(&self) -> bool {
        matches!(self, Self::RedTeam | Self::Pentest)
    }
    pub fn requires_control_mapping(&self) -> bool {
        matches!(self, Self::InternalAudit)
    }
    /// First line of hunt notes, per methodology Part 0.
    pub fn notes_first_line(&self) -> String {
        format!("engagement_type: {}", self.as_str())
    }
}
impl fmt::Display for EngagementType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl FromStr for EngagementType {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "bug-bounty" | "bugbounty" | "bb" => Ok(Self::BugBounty),
            "red-team" | "redteam" => Ok(Self::RedTeam),
            "pentest" | "wapt" | "penetration-test" => Ok(Self::Pentest),
            "internal-audit" | "audit" => Ok(Self::InternalAudit),
            "lab" => Ok(Self::Lab),
            "learn" => Ok(Self::Learn),
            other => Err(format!(
                "invalid engagement type '{other}' (expected {})",
                ENGAGEMENT_TYPES.join("|")
            )),
        }
    }
}

/// BM-1/BM-2 inference from an operator instruction. Exactly one
/// unambiguous signal determines the type; none or several means
/// ask once, proposing bug-bounty discipline (most validation-strict).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeInference {
    Determined(EngagementType),
    /// Ask once; `proposed` is the discipline to confirm.
    Ambiguous {
        proposed: EngagementType,
    },
}
pub fn infer_engagement_type(instruction: &str) -> TypeInference {
    let text = instruction.to_ascii_lowercase();
    let signals: [(EngagementType, &[&str]); 6] = [
        (
            EngagementType::BugBounty,
            &[
                "bug bounty",
                "bug-bounty",
                "hackerone",
                "bugcrowd",
                "intigriti",
                "immunefi",
                "vdp",
                "bounty program",
            ],
        ),
        (EngagementType::RedTeam, &["red team", "red-team"]),
        (
            EngagementType::Pentest,
            &["pentest", "penetration test", "wapt", "sow"],
        ),
        (
            EngagementType::InternalAudit,
            &[
                "internal audit",
                "compliance audit",
                "pci",
                "iso 27001",
                "nist",
                "gdpr audit",
            ],
        ),
        (EngagementType::Lab, &["lab", "dvwa", "ctf", "sandbox"]),
        (
            EngagementType::Learn,
            &["learn", "tutorial", "explain", "study"],
        ),
    ];
    let found: Vec<EngagementType> = signals
        .iter()
        .filter(|(_, words)| words.iter().any(|w| text.contains(w)))
        .map(|(t, _)| *t)
        .collect();
    match found.as_slice() {
        [only] => TypeInference::Determined(*only),
        _ => TypeInference::Ambiguous {
            proposed: EngagementType::BugBounty,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Hackerone,
    Bugcrowd,
    Intigriti,
    Immunefi,
    Vdp,
    Private,
    None,
}
impl Platform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hackerone => "hackerone",
            Self::Bugcrowd => "bugcrowd",
            Self::Intigriti => "intigriti",
            Self::Immunefi => "immunefi",
            Self::Vdp => "vdp",
            Self::Private => "private",
            Self::None => "none",
        }
    }
}
impl FromStr for Platform {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hackerone" | "h1" => Ok(Self::Hackerone),
            "bugcrowd" => Ok(Self::Bugcrowd),
            "intigriti" => Ok(Self::Intigriti),
            "immunefi" => Ok(Self::Immunefi),
            "vdp" => Ok(Self::Vdp),
            "private" => Ok(Self::Private),
            "none" => Ok(Self::None),
            other => Err(format!(
                "invalid platform '{other}' (expected {})",
                PLATFORMS.join("|")
            )),
        }
    }
}

/// One required request header from the program rules. Values are
/// operator identification (e.g. `X-Bug-Bounty: <username>`), not
/// credentials; they are still redacted in audit/export paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredHeader {
    pub name: String,
    pub value: String,
}

/// Structured program model (migration 0007). Enforcement fields
/// (ineligible classes, prohibited techniques, required headers/UA,
/// testing window) are read by planner/policy; the rest is recorded
/// context for reporting. Free-text RoE is never model authority.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProgramRules {
    pub platform: Option<String>,
    #[serde(default)]
    pub ineligible_classes: Vec<String>,
    #[serde(default)]
    pub required_headers: Vec<RequiredHeader>,
    pub required_user_agent: Option<String>,
    pub test_account_rules: Option<String>,
    #[serde(default)]
    pub prohibited_techniques: Vec<String>,
    /// Severity -> reward table as operator JSON/text (recorded only).
    pub severity_reward: Option<String>,
    pub disclosure_notes: Option<String>,
    /// RFC3339 bounds; active work outside the window is refused.
    pub testing_window_start: Option<String>,
    pub testing_window_end: Option<String>,
    pub roe_notes: Option<String>,
}

fn slug(s: &str) -> String {
    s.trim()
        .to_ascii_lowercase()
        .replace(['_', ' '], "-")
        .trim_matches('-')
        .to_string()
}

impl ProgramRules {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(p) = &self.platform {
            p.parse::<Platform>()?;
        }
        for class in &self.ineligible_classes {
            if !crate::coverage::valid_vuln_class(&slug(class)) {
                return Err(format!("invalid ineligible vuln class '{class}'"));
            }
        }
        for h in &self.required_headers {
            if h.name.is_empty()
                || !h
                    .name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
                || h.value.chars().any(|c| c.is_control())
                || h.value.is_empty()
            {
                return Err(format!("invalid required header '{}'", h.name));
            }
            // Routing/framing headers may not be program-required:
            // injecting them breaks request integrity.
            if matches!(
                h.name.to_ascii_lowercase().as_str(),
                "host" | "content-length" | "transfer-encoding" | "connection"
            ) {
                return Err(format!(
                    "required header '{}' is a routing/framing header and is denied",
                    h.name
                ));
            }
        }
        if let Some(ua) = &self.required_user_agent
            && (ua.is_empty() || ua.chars().any(|c| c.is_control()))
        {
            return Err("invalid required User-Agent".into());
        }
        for t in &self.prohibited_techniques {
            if slug(t).is_empty() {
                return Err("prohibited technique must not be empty".into());
            }
        }
        for bound in [&self.testing_window_start, &self.testing_window_end] {
            if let Some(b) = bound
                && crate::validate_date(&b.chars().take(10).collect::<String>()).is_err()
            {
                return Err(format!(
                    "invalid testing window bound '{b}' (expected RFC3339 or YYYY-MM-DD)"
                ));
            }
        }
        if let (Some(start), Some(end)) = (&self.testing_window_start, &self.testing_window_end)
            && start > end
        {
            return Err("testing window start is after end".into());
        }
        Ok(())
    }
    pub fn class_ineligible(&self, class: &str) -> bool {
        let class = slug(class);
        self.ineligible_classes.iter().any(|c| slug(c) == class)
    }
    /// Technique match against an intent/tool identifier: exact slug,
    /// or the technique slug appearing as a hyphen-delimited segment
    /// set (e.g. prohibited `sqlmap` matches `sqlmap-detect`).
    pub fn technique_prohibited(&self, identifier: &str) -> bool {
        let id = slug(identifier);
        self.prohibited_techniques.iter().any(|t| {
            let t = slug(t);
            !t.is_empty()
                && (id == t
                    || id.starts_with(&format!("{t}-"))
                    || id.ends_with(&format!("-{t}"))
                    || id.contains(&format!("-{t}-")))
        })
    }
    /// All required headers incl. the required User-Agent as a pair.
    pub fn required_header_pairs(&self) -> Vec<RequiredHeader> {
        let mut out = self.required_headers.clone();
        if let Some(ua) = &self.required_user_agent
            && !out
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("user-agent"))
        {
            out.push(RequiredHeader {
                name: "User-Agent".into(),
                value: ua.clone(),
            });
        }
        out
    }
    /// `now_rfc3339` inside the testing window (open bounds = no cap).
    /// Date-only bounds compare on the date prefix.
    pub fn within_testing_window(&self, now_rfc3339: &str) -> bool {
        if let Some(start) = &self.testing_window_start
            && now_rfc3339 < start.as_str()
            && !(start.len() == 10 && &now_rfc3339[..10.min(now_rfc3339.len())] >= start.as_str())
        {
            return false;
        }
        if let Some(end) = &self.testing_window_end {
            if end.len() == 10 {
                if &now_rfc3339[..10.min(now_rfc3339.len())] > end.as_str() {
                    return false;
                }
            } else if now_rfc3339 > end.as_str() {
                return false;
            }
        }
        true
    }
    pub fn is_empty(&self) -> bool {
        *self == ProgramRules::default()
    }
}

/// Hygiene observations (BM-3): missing headers, version disclosure,
/// SPF/DKIM, introspection alone, permissive CSP, stack traces, EoL
/// banners, best-practice violations without demonstrated impact.
pub fn is_hygiene_observation(class: Option<&str>, title_or_rule: &str) -> bool {
    if let Some(class) = class
        && matches!(slug(class).as_str(), "misconfig" | "info-disclosure")
    {
        return true;
    }
    let text = title_or_rule.to_ascii_lowercase();
    [
        "missing-security-headers",
        "missing security header",
        "security headers",
        "x-frame-options",
        "content-security-policy",
        "permissive csp",
        "csp",
        "hsts",
        "version disclosure",
        "version-disclosure",
        "banner disclosure",
        "stack trace",
        "stacktrace",
        "spf",
        "dkim",
        "dmarc",
        "introspection",
        "end-of-life",
        "end of life",
        "eol software",
        "outdated software",
        "best practice",
        "clickjacking",
        "cookie without",
        "missing cookie flag",
        "tls version",
        "weak cipher",
        "directory listing",
        "server header",
        "x-powered-by",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationClass {
    Finding,
    /// Recorded as context, never a finding (bug-bounty hygiene).
    Context,
    /// Internal-audit finding without a control mapping.
    NeedsControlMapping,
}

/// BM-3 classification. Non-hygiene impact observations are findings
/// in every mode (audit still needs the control mapping).
pub fn classify_observation(
    engagement_type: Option<EngagementType>,
    hygiene: bool,
    control_mapping: Option<&str>,
) -> ObservationClass {
    let Some(kind) = engagement_type else {
        // Unset type: nothing is classified as a finding yet; the
        // mode gate asks first (BM-1).
        return ObservationClass::Context;
    };
    if kind.requires_control_mapping() && control_mapping.map(str::trim).unwrap_or("").is_empty() {
        return ObservationClass::NeedsControlMapping;
    }
    if hygiene && !kind.hygiene_is_finding() {
        // Bug-bounty (and lab/learn/audit): hygiene is context.
        // Audit hygiene with a control mapping is a finding.
        if kind.requires_control_mapping() {
            return ObservationClass::Finding;
        }
        return ObservationClass::Context;
    }
    ObservationClass::Finding
}

/// Define/Select/Execute session definition (BM-4/BM-5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDefinition {
    /// Target feature/domain for this session.
    pub target: String,
    /// confidentiality|integrity|availability-app-level|ato|rce
    pub impact: String,
    /// 1-2 selected vuln classes; planner is constrained to these.
    pub selected_classes: Vec<String>,
    /// wide|deep
    pub route: String,
}
impl SessionDefinition {
    pub fn validate(&self) -> Result<(), String> {
        if self.target.trim().is_empty() || self.target.len() > 512 {
            return Err("define target must be 1-512 chars".into());
        }
        if !IMPACTS.contains(&self.impact.as_str()) {
            return Err(format!(
                "invalid impact '{}' (expected {})",
                self.impact,
                IMPACTS.join("|")
            ));
        }
        if self.selected_classes.is_empty() || self.selected_classes.len() > 2 {
            return Err(format!(
                "select 1-2 vuln classes (got {})",
                self.selected_classes.len()
            ));
        }
        let mut seen = Vec::new();
        for class in &self.selected_classes {
            if !crate::coverage::valid_vuln_class(class) {
                return Err(format!("invalid selected vuln class '{class}'"));
            }
            if seen.contains(class) {
                return Err(format!("duplicate selected vuln class '{class}'"));
            }
            seen.push(class.clone());
        }
        if !ROUTES.contains(&self.route.as_str()) {
            return Err(format!("invalid route '{}' (wide|deep)", self.route));
        }
        Ok(())
    }
    pub fn selects(&self, class: &str) -> bool {
        self.selected_classes.iter().any(|c| c == class)
    }
    /// Deep route: classless surface work only on the defined target.
    pub fn asset_on_target(&self, canonical: &str) -> bool {
        let target = self.target.trim().to_ascii_lowercase();
        !target.is_empty() && canonical.to_ascii_lowercase().contains(&target)
    }
    pub fn summary_line(&self) -> String {
        format!(
            "define: {} -> {} | select: {} | route: {}",
            self.target,
            self.impact,
            self.selected_classes.join(","),
            self.route
        )
    }
}

/// Parse an impact alias (`availability` -> `availability-app-level`;
/// app-level only, never infrastructure DoS).
pub fn parse_impact(raw: &str) -> Result<String, String> {
    match slug(raw).as_str() {
        "confidentiality" | "c" => Ok("confidentiality".into()),
        "integrity" | "i" => Ok("integrity".into()),
        "availability" | "availability-app-level" | "a" => Ok("availability-app-level".into()),
        "ato" | "account-takeover" => Ok("ato".into()),
        "rce" => Ok("rce".into()),
        other => Err(format!(
            "invalid impact '{other}' (expected {})",
            IMPACTS.join("|")
        )),
    }
}

/// Active = can touch the target beyond passive observation.
pub fn is_active_risk(risk_class: &str) -> bool {
    matches!(
        risk_class,
        "network-active" | "intrusive" | "shell-template" | "filesystem-write"
    )
}

// =====================================================================
// Wave B (alignment plan §4, BM-6..BM-9): 5-phase non-linear planner
// state, methodology intent kinds, rotation timers, interest pause,
// effort heuristics, per-intent skill-slice routing. All deterministic;
// timers prompt, never auto-kill or expand scope (BM-7).
// =====================================================================

pub const PHASES: &[&str] = &[
    "session-start",
    "recon",
    "map",
    "find",
    "prove",
    "validate-report",
];

/// Methodology workflow phase (Phase 0 session-start + 5 phases).
/// State is held per engagement and per asset; movement is
/// evidence-driven and non-linear (BM-6), never a one-way pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HuntPhase {
    SessionStart,
    Recon,
    Map,
    Find,
    Prove,
    ValidateReport,
}
impl HuntPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SessionStart => "session-start",
            Self::Recon => "recon",
            Self::Map => "map",
            Self::Find => "find",
            Self::Prove => "prove",
            Self::ValidateReport => "validate-report",
        }
    }
    /// Forward order for display only; transitions ignore it.
    pub fn order(&self) -> u8 {
        match self {
            Self::SessionStart => 0,
            Self::Recon => 1,
            Self::Map => 2,
            Self::Find => 3,
            Self::Prove => 4,
            Self::ValidateReport => 5,
        }
    }
}
impl fmt::Display for HuntPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl FromStr for HuntPhase {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match slug(s).as_str() {
            "session-start" | "session" | "phase-0" => Ok(Self::SessionStart),
            "recon" => Ok(Self::Recon),
            "map" | "mapping" => Ok(Self::Map),
            "find" | "discovery" => Ok(Self::Find),
            "prove" => Ok(Self::Prove),
            "validate-report" | "validate" | "report" => Ok(Self::ValidateReport),
            other => Err(format!(
                "invalid phase '{other}' (expected {})",
                PHASES.join("|")
            )),
        }
    }
}

/// Evidence events that move the phase state machine. Each maps to a
/// target phase regardless of the current phase (back-edges included);
/// the caller records from/to/event/reason as transition evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PhaseEvent {
    /// Define/Select recorded (Phase 0 done) -> Recon.
    SessionDefined,
    /// Live surface found in recon -> Map.
    SurfaceFound,
    /// Auth/flows/JS mapped enough to test -> Find.
    MappingComplete,
    /// New API/endpoint discovered while testing -> back to Map.
    NewApiDiscovered,
    /// WAF/403/storm block while proving -> back to Recon (origin).
    WafBlock,
    /// Low-impact primitive needs a connector gadget -> Prove/chain.
    LowImpactPrimitive,
    /// Confirmed bug -> Find (sibling hunt, A->B signal).
    ConfirmedBug,
    /// Critical found early -> validate/report immediately, then resume.
    CriticalFound,
    /// Minimum sufficient proof reached -> Validate/Report.
    ProofSufficient,
    /// Candidate failed validation -> back to Find (coverage continues).
    ValidationFailed,
    /// Report drafted/submitted -> resume Find.
    ReportDone,
    /// Operator explicitly moves phase (recorded, never silent).
    OperatorMove,
}
impl PhaseEvent {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SessionDefined => "session-defined",
            Self::SurfaceFound => "surface-found",
            Self::MappingComplete => "mapping-complete",
            Self::NewApiDiscovered => "new-api-discovered",
            Self::WafBlock => "waf-block",
            Self::LowImpactPrimitive => "low-impact-primitive",
            Self::ConfirmedBug => "confirmed-bug",
            Self::CriticalFound => "critical-found",
            Self::ProofSufficient => "proof-sufficient",
            Self::ValidationFailed => "validation-failed",
            Self::ReportDone => "report-done",
            Self::OperatorMove => "operator-move",
        }
    }
    pub fn target(&self) -> HuntPhase {
        match self {
            Self::SessionDefined => HuntPhase::Recon,
            Self::SurfaceFound => HuntPhase::Map,
            Self::MappingComplete => HuntPhase::Find,
            Self::NewApiDiscovered => HuntPhase::Map,
            Self::WafBlock => HuntPhase::Recon,
            Self::LowImpactPrimitive => HuntPhase::Prove,
            Self::ConfirmedBug => HuntPhase::Find,
            Self::CriticalFound => HuntPhase::ValidateReport,
            Self::ProofSufficient => HuntPhase::ValidateReport,
            Self::ValidationFailed => HuntPhase::Find,
            Self::ReportDone => HuntPhase::Find,
            // OperatorMove carries its target separately; default Find
            // is never used because callers pass the explicit phase.
            Self::OperatorMove => HuntPhase::Find,
        }
    }
}
impl FromStr for PhaseEvent {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match slug(s).as_str() {
            "session-defined" => Self::SessionDefined,
            "surface-found" => Self::SurfaceFound,
            "mapping-complete" => Self::MappingComplete,
            "new-api-discovered" => Self::NewApiDiscovered,
            "waf-block" => Self::WafBlock,
            "low-impact-primitive" => Self::LowImpactPrimitive,
            "confirmed-bug" => Self::ConfirmedBug,
            "critical-found" => Self::CriticalFound,
            "proof-sufficient" => Self::ProofSufficient,
            "validation-failed" => Self::ValidationFailed,
            "report-done" => Self::ReportDone,
            "operator-move" => Self::OperatorMove,
            other => return Err(format!("invalid phase event '{other}'")),
        })
    }
}

/// One recorded phase transition (evidence-linked, non-linear).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseTransition {
    pub from: HuntPhase,
    pub to: HuntPhase,
    pub event: PhaseEvent,
    pub reason: String,
    /// True when the move goes backwards in display order (back-edge).
    pub back_edge: bool,
}

/// Apply an evidence event. Same-phase events are still recorded by
/// callers when they carry new evidence (e.g. sibling hunt in Find).
pub fn transition(from: HuntPhase, event: PhaseEvent, reason: &str) -> PhaseTransition {
    let to = event.target();
    PhaseTransition {
        from,
        to,
        event,
        reason: reason.chars().take(300).collect(),
        back_edge: to.order() < from.order(),
    }
}

/// Methodology intent kinds added in Wave B (plan §4). Planner may
/// propose the surface/triage kinds deterministically; operator
/// ("manual") proposals of any of these must be typed + budgeted.
pub const METHODOLOGY_INTENT_KINDS: &[&str] = &[
    "map-auth",
    "map-flows",
    "map-js",
    "hypothesis",
    "sibling-hunt",
    "triage",
    "evidence",
    "report-draft",
];

pub fn is_methodology_intent(kind: &str) -> bool {
    METHODOLOGY_INTENT_KINDS.contains(&kind)
}

/// Phase an intent kind belongs to (per-asset phase follows the
/// latest intent executed/proposed for that asset).
pub fn phase_for_intent(kind: &str) -> HuntPhase {
    match kind {
        "recon" | "enumerate" | "fingerprint" | "archive" | "certs" | "dns" | "ports" | "waf" => {
            HuntPhase::Recon
        }
        "crawl" | "discover" | "js" | "params" | "map-auth" | "map-flows" | "map-js" => {
            HuntPhase::Map
        }
        "validate" | "hypothesis" | "sibling-hunt" => HuntPhase::Find,
        "chain" => HuntPhase::Prove,
        "triage" | "evidence" | "report" | "report-draft" => HuntPhase::ValidateReport,
        _ => HuntPhase::Find,
    }
}

/// Fixed risk class for methodology kinds: mapping/sibling work is
/// network-active surface work; hypothesis/triage/evidence/report
/// drafting are read-only deterministic records. A manual intent may
/// never declare a lower risk than this mapping (fail closed).
pub fn methodology_intent_risk(kind: &str) -> Option<&'static str> {
    match kind {
        "map-auth" | "map-flows" | "map-js" | "sibling-hunt" => Some("network-active"),
        "hypothesis" | "triage" | "evidence" | "report-draft" => Some("read-only"),
        _ => None,
    }
}

/// Operator-authored manual intent (plan §4): typed fields only,
/// bounded note, explicit budgets — never free-form shell. The note
/// is a hypothesis/checklist label recorded as data; it is never
/// executed, parsed as a command, or sent as tool arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualIntent {
    pub kind: String,
    pub vuln_class: Option<String>,
    pub note: String,
    pub budget_tokens: u64,
    pub budget_tools: u64,
    pub budget_seconds: u64,
}
impl ManualIntent {
    pub fn validate(&self) -> Result<(), String> {
        if !is_methodology_intent(&self.kind) {
            return Err(format!(
                "manual intent kind '{}' is not a methodology kind ({})",
                self.kind,
                METHODOLOGY_INTENT_KINDS.join("|")
            ));
        }
        let note = self.note.trim();
        if note.is_empty() || note.len() > 500 {
            return Err(
                "manual intent note must be 1-500 chars (typed hypothesis/checklist label)".into(),
            );
        }
        if note.chars().any(|c| c.is_control()) {
            return Err("manual intent note must not contain control characters".into());
        }
        // Shell-shaped notes are refused outright: a manual intent is
        // a typed record, not a command line in disguise.
        let lower = note.to_ascii_lowercase();
        if ["&&", "||", ";", "|", "`", "$(", ">", "<", "\n"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            return Err(
                "manual intent note looks like a shell command; manual intents are typed records, never free-form shell"
                    .into(),
            );
        }
        if let Some(class) = &self.vuln_class
            && !crate::coverage::valid_vuln_class(class)
        {
            return Err(format!("invalid vuln class '{class}'"));
        }
        if matches!(self.kind.as_str(), "hypothesis" | "sibling-hunt") && self.vuln_class.is_none()
        {
            return Err(format!("{} manual intent requires a vuln class", self.kind));
        }
        if !(1..=10_000).contains(&self.budget_tokens) {
            return Err("manual intent budget_tokens must be 1..=10000".into());
        }
        if self.budget_tools > 5 {
            return Err("manual intent budget_tools must be 0..=5".into());
        }
        if methodology_intent_risk(&self.kind) == Some("read-only") && self.budget_tools != 0 {
            return Err(format!(
                "{} is read-only deterministic work; budget_tools must be 0",
                self.kind
            ));
        }
        if !(1..=3_600).contains(&self.budget_seconds) {
            return Err("manual intent budget_seconds must be 1..=3600".into());
        }
        Ok(())
    }
}

// ------------------------------------------------------- rotation timers

/// Rotation clocks (plan §4, BM-7): prompts with a progress summary,
/// never destructive stops and never scope expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimerKind {
    /// 5 min on a host with nothing -> next host.
    HostRecon,
    /// 20 min on an endpoint with nothing -> rotate.
    Endpoint,
    /// 45 min on one parameter -> rabbit hole, stop.
    Parameter,
    /// 20-min class/session rotation clock ("making progress?").
    ClassRotation,
    /// 4 h candidate unreproduced -> drop + document.
    Candidate,
    /// 20 min sibling hunt after a confirmed find.
    SiblingHunt,
}
impl TimerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HostRecon => "host-recon",
            Self::Endpoint => "endpoint",
            Self::Parameter => "parameter",
            Self::ClassRotation => "class-rotation",
            Self::Candidate => "candidate",
            Self::SiblingHunt => "sibling-hunt",
        }
    }
    pub fn threshold_seconds(&self) -> i64 {
        match self {
            Self::HostRecon => 5 * 60,
            Self::Endpoint => 20 * 60,
            Self::Parameter => 45 * 60,
            Self::ClassRotation => 20 * 60,
            Self::Candidate => 4 * 3600,
            Self::SiblingHunt => 20 * 60,
        }
    }
    pub fn prompt_action(&self) -> &'static str {
        match self {
            Self::HostRecon => "nothing after 5 min on this host: rotate to next host",
            Self::Endpoint => "nothing after 20 min on this endpoint: rotate endpoint/class",
            Self::Parameter => "45 min on one parameter (rabbit hole): stop and move on",
            Self::ClassRotation => {
                "20-min rotation clock: making progress? rotate endpoint -> subdomain -> class -> target"
            }
            Self::Candidate => {
                "candidate unreproduced after 4 h: drop it and document the negative"
            }
            Self::SiblingHunt => "20 min sibling hunt after the find: wrap up siblings",
        }
    }
}
impl FromStr for TimerKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match slug(s).as_str() {
            "host-recon" | "host" => Self::HostRecon,
            "endpoint" => Self::Endpoint,
            "parameter" | "param" => Self::Parameter,
            "class-rotation" | "class" | "rotation" => Self::ClassRotation,
            "candidate" => Self::Candidate,
            "sibling-hunt" | "sibling" => Self::SiblingHunt,
            other => return Err(format!("invalid timer kind '{other}'")),
        })
    }
}

/// One tracked rotation clock. `key` is the host/endpoint/parameter/
/// class/candidate/finding the clock is about; `negatives` counts
/// recorded negative results against it (coverage evidence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationTimer {
    pub kind: TimerKind,
    pub key: String,
    pub started_epoch: i64,
    /// Last time a prompt was surfaced; re-prompt only after another
    /// full threshold interval (continue is a real choice, BM-7).
    pub last_prompt_epoch: Option<i64>,
    pub negatives: u64,
    pub progress: String,
    /// active | rotated | continued | stopped | dropped
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationPrompt {
    pub kind: TimerKind,
    pub key: String,
    pub elapsed_seconds: i64,
    pub threshold_seconds: i64,
    pub negatives: u64,
    pub progress: String,
    pub action: String,
    /// Operator choices, always the same three.
    pub choices: Vec<String>,
}
impl RotationPrompt {
    pub fn summary_line(&self) -> String {
        format!(
            "rotation [{}] {}: {}m elapsed (threshold {}m), {} negative(s) recorded — {} [rotate/continue/stop]",
            self.kind.as_str(),
            self.key,
            self.elapsed_seconds / 60,
            self.threshold_seconds / 60,
            self.negatives,
            self.action
        )
    }
}

/// Timers due a prompt at `now_epoch`. Pure: same timers + clock,
/// same prompts. Non-active timers never prompt.
pub fn due_rotation_prompts(timers: &[RotationTimer], now_epoch: i64) -> Vec<RotationPrompt> {
    let mut out = Vec::new();
    for timer in timers {
        if timer.status != "active" {
            continue;
        }
        let threshold = timer.kind.threshold_seconds();
        let anchor = timer.last_prompt_epoch.unwrap_or(timer.started_epoch);
        if now_epoch - anchor < threshold {
            continue;
        }
        out.push(RotationPrompt {
            kind: timer.kind,
            key: timer.key.clone(),
            elapsed_seconds: (now_epoch - timer.started_epoch).max(0),
            threshold_seconds: threshold,
            negatives: timer.negatives,
            progress: timer.progress.clone(),
            action: timer.kind.prompt_action().to_string(),
            choices: vec!["rotate".into(), "continue".into(), "stop".into()],
        });
    }
    out.sort_by(|a, b| {
        b.elapsed_seconds
            .cmp(&a.elapsed_seconds)
            .then_with(|| a.key.cmp(&b.key))
    });
    out
}

/// Operator answer to a rotation prompt. Rotate/stop close the clock
/// (negatives stay recorded); continue re-arms it for one interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationDecision {
    Rotate,
    Continue,
    Stop,
}
impl FromStr for RotationDecision {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "rotate" | "r" => Self::Rotate,
            "continue" | "c" => Self::Continue,
            "stop" | "s" => Self::Stop,
            other => {
                return Err(format!(
                    "invalid rotation decision '{other}' (rotate|continue|stop)"
                ));
            }
        })
    }
}

// -------------------------------------------------------- interest pause

/// BM-8 default: pause when a newly observed asset scores >= 20 on
/// the existing deterministic interest scorer.
pub const INTEREST_PAUSE_THRESHOLD: i64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterestDecision {
    Continue,
    Skip,
    Later,
}
impl InterestDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::Skip => "skip",
            Self::Later => "later",
        }
    }
}
impl FromStr for InterestDecision {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "continue" | "c" | "yes" | "y" => Self::Continue,
            "skip" | "s" | "no" | "n" => Self::Skip,
            "later" | "l" | "mark" => Self::Later,
            other => {
                return Err(format!(
                    "invalid interest decision '{other}' (continue|skip|later)"
                ));
            }
        })
    }
}

/// Pause only on a threshold crossing for an asset with no recorded
/// decision yet (a decided asset never re-pauses the hunt).
pub fn should_interest_pause(score: i64, threshold: i64, already_decided: bool) -> bool {
    !already_decided && threshold > 0 && score >= threshold
}

// ----------------------------------------------------- effort heuristics

/// Planning guidance by engagement type (plan §4): recon/map vs find
/// vs prove/validate-report percentages. Guidance in the summary,
/// never a hard quota. Lab/learn reuse a balanced split (disclosed
/// as guidance, not methodology figures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffortGuidance {
    pub label: String,
    pub recon_map_pct: u8,
    pub find_pct: u8,
    pub prove_report_pct: u8,
}
impl EffortGuidance {
    pub fn summary_line(&self) -> String {
        format!(
            "effort guidance ({}): recon/map {}% / find {}% / prove+validate-report {}% (planning guidance, not a quota)",
            self.label, self.recon_map_pct, self.find_pct, self.prove_report_pct
        )
    }
}
pub fn effort_guidance(kind: EngagementType) -> EffortGuidance {
    let (label, recon_map_pct, find_pct, prove_report_pct) = match kind {
        EngagementType::BugBounty => ("SaaS bug-bounty", 10, 70, 20),
        EngagementType::RedTeam => ("red-team", 40, 30, 30),
        EngagementType::Pentest => ("WAPT", 0, 60, 40),
        EngagementType::InternalAudit => ("on-prem/audit", 5, 50, 45),
        EngagementType::Lab => ("lab (balanced guidance)", 20, 60, 20),
        EngagementType::Learn => ("learn (balanced guidance)", 20, 60, 20),
    };
    EffortGuidance {
        label: label.to_string(),
        recon_map_pct,
        find_pct,
        prove_report_pct,
    }
}

// ------------------------------------------------- skill slice routing

/// BM-9: per-intent skill context cap (total across loaded skills)
/// and max topic-matched skills loaded at once.
pub const MAX_SKILL_SLICE_TOKENS: u64 = 1_200;
pub const MAX_SKILLS_PER_INTENT: usize = 3;
/// bb-methodology is the workflow authority; `optional/bug-bounty`
/// style orchestrators are routing/checklist sources only and are
/// never loaded alongside it as a competing orchestrator.
pub const WORKFLOW_AUTHORITY_SKILL: &str = "bb-methodology";
pub const COMPETING_ORCHESTRATORS: &[&str] = &["bug-bounty", "bugbounty", "bb-orchestrator"];

/// Ordered skill candidates for an intent: workflow authority first,
/// then the class checklist (`hunt-<class>` primary), then a topic
/// skill for the intent kind. Availability filtering happens in
/// `select_skill_slices`.
pub fn skill_candidates_for_intent(kind: &str, vuln_class: Option<&str>) -> Vec<String> {
    let mut out = vec![WORKFLOW_AUTHORITY_SKILL.to_string()];
    if let Some(class) = vuln_class {
        out.push(format!("hunt-{class}"));
        out.push(format!("vuln-{class}"));
    }
    let topic = match kind {
        "map-auth" => Some("hunt-auth-bypass"),
        "map-flows" => Some("hunt-business-logic"),
        "map-js" | "js" => Some("hunt-js-analysis"),
        "sibling-hunt" => Some("hunt-idor"),
        "triage" => Some("triage-validation"),
        "evidence" => Some("evidence-collection"),
        "report-draft" | "report" => Some("report-writing"),
        "enumerate" | "archive" | "certs" | "dns" | "fingerprint" | "recon" | "ports" | "waf" => {
            Some("recon")
        }
        "crawl" | "discover" | "params" | "map" => Some("web2-recon"),
        _ => None,
    };
    if let Some(topic) = topic {
        out.push(topic.to_string());
    }
    out
}

/// Select at most `MAX_SKILLS_PER_INTENT` available skills for one
/// intent: authority first when present, competing orchestrators
/// excluded, duplicates removed, candidate order preserved.
pub fn select_skill_slices(candidates: &[String], available: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for candidate in candidates {
        if out.len() >= MAX_SKILLS_PER_INTENT {
            break;
        }
        if COMPETING_ORCHESTRATORS.contains(&candidate.as_str()) {
            continue;
        }
        if out.contains(candidate) || !available(candidate) {
            continue;
        }
        out.push(candidate.clone());
    }
    out
}

/// Token allocation per selected skill under the per-intent cap:
/// authority gets a bounded workflow slice, the class checklist gets
/// the remainder (it is the working content for the intent).
pub fn skill_slice_budgets(selected: &[String]) -> Vec<(String, u64)> {
    match selected.len() {
        0 => Vec::new(),
        1 => vec![(selected[0].clone(), MAX_SKILL_SLICE_TOKENS)],
        _ => {
            let authority = if selected[0] == WORKFLOW_AUTHORITY_SKILL {
                400
            } else {
                0
            };
            let rest = MAX_SKILL_SLICE_TOKENS - authority;
            let per = rest / (selected.len() as u64 - u64::from(authority > 0));
            let mut out = Vec::new();
            let mut used = 0u64;
            for (i, name) in selected.iter().enumerate() {
                let budget = if i == 0 && authority > 0 {
                    authority
                } else if i == selected.len() - 1 {
                    MAX_SKILL_SLICE_TOKENS - used
                } else {
                    per
                };
                used += budget;
                out.push((name.clone(), budget));
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_parsing_and_hygiene_rules() {
        assert_eq!(
            "bug-bounty".parse::<EngagementType>().unwrap(),
            EngagementType::BugBounty
        );
        assert!("nope".parse::<EngagementType>().is_err());
        assert!(!EngagementType::BugBounty.hygiene_is_finding());
        assert!(EngagementType::RedTeam.hygiene_is_finding());
        assert!(EngagementType::Pentest.hygiene_is_finding());
        assert!(EngagementType::InternalAudit.requires_control_mapping());
    }

    #[test]
    fn ambiguous_instruction_proposes_bug_bounty_and_asks() {
        assert_eq!(
            infer_engagement_type("hunt this target"),
            TypeInference::Ambiguous {
                proposed: EngagementType::BugBounty
            }
        );
        // Mixed signals are ambiguous too (BM-2).
        assert!(matches!(
            infer_engagement_type("bug bounty or red team?"),
            TypeInference::Ambiguous { .. }
        ));
        assert_eq!(
            infer_engagement_type("my hackerone program"),
            TypeInference::Determined(EngagementType::BugBounty)
        );
        assert_eq!(
            infer_engagement_type("internal audit for pci"),
            TypeInference::Determined(EngagementType::InternalAudit)
        );
    }

    #[test]
    fn hygiene_context_vs_finding_vs_audit() {
        assert!(is_hygiene_observation(
            Some("misconfig"),
            "missing-security-headers"
        ));
        assert!(is_hygiene_observation(None, "SPF record missing"));
        assert!(!is_hygiene_observation(Some("idor"), "IDOR in /api/users"));
        assert_eq!(
            classify_observation(Some(EngagementType::BugBounty), true, None),
            ObservationClass::Context
        );
        assert_eq!(
            classify_observation(Some(EngagementType::RedTeam), true, None),
            ObservationClass::Finding
        );
        assert_eq!(
            classify_observation(Some(EngagementType::Pentest), true, None),
            ObservationClass::Finding
        );
        assert_eq!(
            classify_observation(Some(EngagementType::InternalAudit), true, None),
            ObservationClass::NeedsControlMapping
        );
        assert_eq!(
            classify_observation(Some(EngagementType::InternalAudit), true, Some("NIST AC-3")),
            ObservationClass::Finding
        );
        assert_eq!(
            classify_observation(None, false, None),
            ObservationClass::Context
        );
    }

    #[test]
    fn program_rules_enforcement_fields() {
        let rules = ProgramRules {
            platform: Some("hackerone".into()),
            ineligible_classes: vec!["open-redirect".into()],
            required_headers: vec![RequiredHeader {
                name: "X-Bug-Bounty".into(),
                value: "researcher".into(),
            }],
            required_user_agent: Some("researcher-agent".into()),
            prohibited_techniques: vec!["sqlmap".into(), "brute-force".into()],
            testing_window_start: Some("2026-12-01".into()),
            testing_window_end: Some("2026-12-31".into()),
            ..Default::default()
        };
        rules.validate().unwrap();
        assert!(rules.class_ineligible("open_redirect"));
        assert!(!rules.class_ineligible("xss"));
        assert!(rules.technique_prohibited("sqlmap_detect"));
        assert!(!rules.technique_prohibited("dalfox_xss"));
        assert_eq!(rules.required_header_pairs().len(), 2);
        assert!(rules.within_testing_window("2026-12-12T00:00:00Z"));
        assert!(!rules.within_testing_window("2027-01-01T00:00:00Z"));
        let bad = ProgramRules {
            required_headers: vec![RequiredHeader {
                name: "Host".into(),
                value: "x".into(),
            }],
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn session_definition_validation() {
        let def = SessionDefinition {
            target: "checkout".into(),
            impact: parse_impact("availability").unwrap(),
            selected_classes: vec!["idor".into(), "race".into()],
            route: "deep".into(),
        };
        def.validate().unwrap();
        assert!(def.selects("idor") && !def.selects("xss"));
        assert!(def.asset_on_target("https://h/checkout?id=1"));
        let too_many = SessionDefinition {
            selected_classes: vec!["idor".into(), "xss".into(), "ssrf".into()],
            ..def.clone()
        };
        assert!(too_many.validate().is_err());
        let none = SessionDefinition {
            selected_classes: vec![],
            ..def
        };
        assert!(none.validate().is_err());
    }

    #[test]
    fn wave_b_phase_back_edges_are_non_linear() {
        // Forward path.
        assert_eq!(
            transition(
                HuntPhase::SessionStart,
                PhaseEvent::SessionDefined,
                "defined"
            )
            .to,
            HuntPhase::Recon
        );
        assert_eq!(
            transition(HuntPhase::Recon, PhaseEvent::SurfaceFound, "live hosts").to,
            HuntPhase::Map
        );
        assert_eq!(
            transition(HuntPhase::Map, PhaseEvent::MappingComplete, "auth mapped").to,
            HuntPhase::Find
        );
        // Back-edges (BM-6): new API in Find -> Map; WAF in Prove -> Recon.
        let back = transition(HuntPhase::Find, PhaseEvent::NewApiDiscovered, "new /api/v2");
        assert_eq!(back.to, HuntPhase::Map);
        assert!(back.back_edge);
        let back = transition(HuntPhase::Prove, PhaseEvent::WafBlock, "403 storm");
        assert_eq!(back.to, HuntPhase::Recon);
        assert!(back.back_edge);
        // Low-impact primitive -> Prove/chain; confirmed -> sibling Find;
        // early Critical -> validate/report immediately, then resume Find.
        assert_eq!(
            transition(
                HuntPhase::Find,
                PhaseEvent::LowImpactPrimitive,
                "open redirect"
            )
            .to,
            HuntPhase::Prove
        );
        assert_eq!(
            transition(HuntPhase::Prove, PhaseEvent::ConfirmedBug, "idor confirmed").to,
            HuntPhase::Find
        );
        assert_eq!(
            transition(HuntPhase::Recon, PhaseEvent::CriticalFound, "rce in recon").to,
            HuntPhase::ValidateReport
        );
        assert_eq!(
            transition(
                HuntPhase::ValidateReport,
                PhaseEvent::ReportDone,
                "submitted"
            )
            .to,
            HuntPhase::Find
        );
        assert_eq!(
            transition(
                HuntPhase::ValidateReport,
                PhaseEvent::ValidationFailed,
                "fp"
            )
            .to,
            HuntPhase::Find
        );
        assert_eq!(
            "validate-report".parse::<HuntPhase>().unwrap(),
            HuntPhase::ValidateReport
        );
        assert!("sideways".parse::<HuntPhase>().is_err());
        // Intent kinds map to phases.
        assert_eq!(phase_for_intent("map-auth"), HuntPhase::Map);
        assert_eq!(phase_for_intent("sibling-hunt"), HuntPhase::Find);
        assert_eq!(phase_for_intent("triage"), HuntPhase::ValidateReport);
        assert_eq!(phase_for_intent("enumerate"), HuntPhase::Recon);
    }

    #[test]
    fn wave_b_manual_intents_typed_budgeted_never_shell() {
        let ok = ManualIntent {
            kind: "hypothesis".into(),
            vuln_class: Some("idor".into()),
            note: "order id in path may lack ownership check".into(),
            budget_tokens: 1200,
            budget_tools: 0,
            budget_seconds: 1200,
        };
        ok.validate().unwrap();
        // Shell-shaped note refused.
        let shell = ManualIntent {
            note: "curl https://h/x; id".into(),
            ..ok.clone()
        };
        assert!(shell.validate().is_err());
        // Unbudgeted / over-budget refused.
        let unbudgeted = ManualIntent {
            budget_tokens: 0,
            ..ok.clone()
        };
        assert!(unbudgeted.validate().is_err());
        // Hypothesis needs a class; read-only kinds take no tool budget.
        let classless = ManualIntent {
            vuln_class: None,
            ..ok.clone()
        };
        assert!(classless.validate().is_err());
        let triage_tools = ManualIntent {
            kind: "triage".into(),
            budget_tools: 1,
            ..ok
        };
        assert!(triage_tools.validate().is_err());
    }

    #[test]
    fn wave_b_rotation_timers_prompt_at_thresholds() {
        let timer = |kind: TimerKind, key: &str, started: i64| RotationTimer {
            kind,
            key: key.into(),
            started_epoch: started,
            last_prompt_epoch: None,
            negatives: 2,
            progress: "no signal yet".into(),
            status: "active".into(),
        };
        let timers = vec![
            timer(TimerKind::HostRecon, "a.example.com", 0),
            timer(TimerKind::Endpoint, "https://h/item", 0),
            timer(TimerKind::Parameter, "id", 0),
            timer(TimerKind::ClassRotation, "xss", 0),
            timer(TimerKind::Candidate, "find_1", 0),
            timer(TimerKind::SiblingHunt, "find_1", 0),
        ];
        assert!(due_rotation_prompts(&timers, 299).is_empty());
        let due = due_rotation_prompts(&timers, 5 * 60);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].kind, TimerKind::HostRecon);
        assert_eq!(due[0].choices, vec!["rotate", "continue", "stop"]);
        assert!(due[0].summary_line().contains("negative"));
        let due = due_rotation_prompts(&timers, 20 * 60);
        assert_eq!(due.len(), 4, "host+endpoint+class+sibling at 20m");
        let due = due_rotation_prompts(&timers, 45 * 60);
        assert_eq!(due.len(), 5, "parameter rabbit hole joins at 45m");
        let due = due_rotation_prompts(&timers, 4 * 3600);
        assert_eq!(due.len(), 6, "candidate drop prompt at 4h");
        // Continue re-arms: prompted at 20m, next prompt at 40m.
        let mut continued = timer(TimerKind::Endpoint, "https://h/item", 0);
        continued.last_prompt_epoch = Some(20 * 60);
        assert!(due_rotation_prompts(&[continued.clone()], 39 * 60).is_empty());
        assert_eq!(due_rotation_prompts(&[continued], 40 * 60).len(), 1);
        // Rotated/stopped timers never prompt again.
        let mut rotated = timer(TimerKind::Endpoint, "https://h/item", 0);
        rotated.status = "rotated".into();
        assert!(due_rotation_prompts(&[rotated], 10 * 3600).is_empty());
    }

    #[test]
    fn wave_b_interest_effort_and_skill_slices() {
        assert!(should_interest_pause(20, INTEREST_PAUSE_THRESHOLD, false));
        assert!(!should_interest_pause(19, INTEREST_PAUSE_THRESHOLD, false));
        assert!(!should_interest_pause(90, INTEREST_PAUSE_THRESHOLD, true));
        assert_eq!(effort_guidance(EngagementType::BugBounty).find_pct, 70);
        assert_eq!(effort_guidance(EngagementType::RedTeam).recon_map_pct, 40);
        assert_eq!(
            effort_guidance(EngagementType::Pentest).prove_report_pct,
            40
        );
        assert_eq!(
            effort_guidance(EngagementType::InternalAudit).prove_report_pct,
            45
        );
        // Skill routing: authority first, max 3, no competing orchestrator.
        let candidates = skill_candidates_for_intent("validate", Some("idor"));
        assert_eq!(candidates[0], "bb-methodology");
        let available = |name: &str| {
            matches!(
                name,
                "bb-methodology" | "hunt-idor" | "vuln-idor" | "bug-bounty"
            )
        };
        let mut with_orchestrator = candidates.clone();
        with_orchestrator.push("bug-bounty".into());
        let selected = select_skill_slices(&with_orchestrator, &available);
        assert_eq!(selected, vec!["bb-methodology", "hunt-idor", "vuln-idor"]);
        let budgets = skill_slice_budgets(&selected);
        assert_eq!(budgets.iter().map(|(_, b)| b).sum::<u64>(), 1_200);
        assert_eq!(budgets[0].1, 400, "authority slice is bounded");
        assert_eq!(
            skill_slice_budgets(&["hunt-xss".to_string()]),
            vec![("hunt-xss".to_string(), 1_200)]
        );
    }
}
