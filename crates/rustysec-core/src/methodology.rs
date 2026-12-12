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
}
