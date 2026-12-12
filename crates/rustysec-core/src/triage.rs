//! bb-methodology Wave D (alignment plan §6, BM-15..BM-18):
//! validation gates that block a submittable report until they
//! pass — the 7-Question Gate (structured, ordered, one failure
//! kills the finding, not the engagement), the four
//! pre-submission gates, the Pre-Severity Gate with multi-tool
//! reproduction for Critical/High, the never-submit /
//! chain-required table (mode/program aware), and the evidence
//! hygiene gate for export. Deterministic Rust; skill text is
//! never authority. Safety precedence (plan §2): minimum
//! sufficient proof outranks severity escalation — a failed
//! Pre-Severity Gate downgrades, it never invites more impact.

use crate::discipline::CandidateState;
use crate::methodology::EngagementType;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

// ------------------------------------------------------------ severity

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}
impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
    pub fn downgraded(&self) -> Severity {
        match self {
            Self::Critical => Self::High,
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low | Self::Info => Self::Info,
        }
    }
    /// Critical/High claims carry the Pre-Severity burden (BM-16).
    pub fn needs_pre_severity(&self) -> bool {
        matches!(self, Self::Critical | Self::High)
    }
}
impl FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" | "none" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(format!(
                "invalid severity '{other}' (expected info|low|medium|high|critical)"
            )),
        }
    }
}

fn present(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(|v| !v.trim().is_empty())
}
fn slug(s: &str) -> String {
    s.trim()
        .to_ascii_lowercase()
        .replace(['_', ' '], "-")
        .trim_matches('-')
        .to_string()
}

// ------------------------------------------- theoretical phrasing (BM-18)

/// Banned theoretical phrasing: either it does the thing or it
/// does not. Checked deterministically in titles, impact text,
/// attacker-gain statements, and platform reports.
pub const BANNED_PHRASES: &[&str] = &[
    "could potentially",
    "may allow",
    "could be used to",
    "potentially allow",
    "might allow",
    "could allow",
    "could lead to",
    "may lead to",
    "potentially leads to",
    "in theory",
    "theoretically",
];

pub fn find_theoretical_phrasing(text: &str) -> Vec<&'static str> {
    let lower = text.to_ascii_lowercase();
    BANNED_PHRASES
        .iter()
        .copied()
        .filter(|p| lower.contains(p))
        .collect()
}

/// Title formula: `[Class] in [Endpoint] allows [role] to
/// [impact] [victim scope]`.
pub fn build_title(
    class: &str,
    endpoint: &str,
    role: &str,
    impact: &str,
    victim_scope: &str,
) -> String {
    format!(
        "{} in {} allows {} to {} {}",
        class.trim(),
        endpoint.trim(),
        role.trim(),
        impact.trim(),
        victim_scope.trim()
    )
    .trim()
    .to_string()
}

pub fn validate_title(title: &str) -> Result<(), String> {
    let t = title.trim();
    if t.len() < 20 {
        return Err("title too short/vague: use [Class] in [Endpoint] allows [role] to [impact] [victim scope]".into());
    }
    if !t.contains(" in ") || !t.contains(" allows ") || !t.contains(" to ") {
        return Err(format!(
            "title '{t}' does not follow [Class] in [Endpoint] allows [role] to [impact] [victim scope]"
        ));
    }
    let banned = find_theoretical_phrasing(t);
    if !banned.is_empty() {
        return Err(format!(
            "title contains banned theoretical phrasing: {}",
            banned.join(", ")
        ));
    }
    Ok(())
}

pub fn word_count(text: &str) -> usize {
    text.split_whitespace().count()
}

/// Sentence count for the 1–2 sentence remediation rule.
pub fn sentence_count(text: &str) -> usize {
    text.split(['.', '!', '?'])
        .filter(|s| !s.trim().is_empty())
        .count()
}

// -------------------------------------------------- never-submit table

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClassDisposition {
    /// May be submitted (subject to the other gates).
    Allowed,
    /// Never submit standalone in bug-bounty mode.
    NeverSubmit,
    /// Held as context until the required chain is proven.
    ChainRequired,
    /// Hygiene in red-team/pentest: a finding per SoW (BM-3).
    FindingPerSow,
    /// Internal audit: blocked until a control mapping exists.
    NeedsControlMapping,
    /// Lab/learn: context/learning note, not a program submission.
    ContextOnly,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassVerdict {
    pub disposition: ClassDisposition,
    pub matched: Option<String>,
    pub required_chain: Option<String>,
    pub valid_result: Option<String>,
    pub reason: String,
}
impl ClassVerdict {
    pub fn allowed() -> Self {
        Self {
            disposition: ClassDisposition::Allowed,
            matched: None,
            required_chain: None,
            valid_result: None,
            reason: "not on the never-submit / chain-required table".into(),
        }
    }
    /// True when this verdict alone blocks submittable status.
    pub fn blocks_submission(&self) -> bool {
        matches!(
            self.disposition,
            ClassDisposition::NeverSubmit
                | ClassDisposition::ChainRequired
                | ClassDisposition::NeedsControlMapping
                | ClassDisposition::ContextOnly
        )
    }
}

struct ClassEntry {
    slug: &'static str,
    keys: &'static [&'static str],
    /// None = never-submit; Some((chain, valid result)).
    chain: Option<(&'static str, &'static str)>,
}

/// Never-submit list + conditionally-valid table (plan §6).
/// Chain-required entries are matched before never-submit ones so
/// e.g. GraphQL introspection resolves to its chain, not hygiene.
const CHAIN_REQUIRED: &[ClassEntry] = &[
    ClassEntry {
        slug: "open-redirect",
        keys: &["open-redirect", "open redirect"],
        chain: Some(("OAuth redirect_uri -> auth code theft", "ATO (Critical)")),
    },
    ClassEntry {
        slug: "clickjacking",
        keys: &["clickjacking"],
        chain: Some(("sensitive action + working PoC", "Medium")),
    },
    ClassEntry {
        slug: "cors",
        keys: &["cors"],
        chain: Some(("credentialed request exfils user PII", "High")),
    },
    ClassEntry {
        slug: "csrf",
        keys: &["csrf", "cross-site-request-forgery"],
        chain: Some((
            "sensitive action (transfer funds, change email, delete account)",
            "High",
        )),
    },
    ClassEntry {
        slug: "rate-limit-bypass",
        keys: &["rate-limit-bypass", "rate limit bypass"],
        chain: Some(("OTP/reset token brute force succeeds", "Medium/High")),
    },
    ClassEntry {
        slug: "ssrf-dns-only",
        keys: &[
            "ssrf-dns",
            "dns-only-ssrf",
            "ssrf dns",
            "dns callback only",
            "dns-only",
        ],
        chain: Some(("internal service access + data returned", "Medium")),
    },
    ClassEntry {
        slug: "host-header",
        keys: &["host-header", "host header"],
        chain: Some(("password reset email uses injected host", "High")),
    },
    ClassEntry {
        slug: "prompt-injection",
        keys: &["prompt-injection", "prompt injection"],
        chain: Some(("reads other user's data (IDOR)", "High")),
    },
    ClassEntry {
        slug: "s3-bucket-listing",
        keys: &["s3-bucket-listing", "bucket listing", "s3 listing"],
        chain: Some((
            "JS bundles contain API keys or OAuth secrets",
            "Medium/High",
        )),
    },
    ClassEntry {
        slug: "self-xss",
        keys: &["self-xss", "self xss"],
        chain: Some((
            "CSRF triggers it on a victim without their knowledge",
            "Medium",
        )),
    },
    ClassEntry {
        slug: "subdomain-takeover",
        keys: &["subdomain-takeover", "subdomain takeover"],
        chain: Some((
            "OAuth redirect_uri registered at that subdomain",
            "Critical",
        )),
    },
    ClassEntry {
        slug: "graphql-introspection",
        keys: &["graphql-introspection", "introspection"],
        chain: Some(("auth bypass mutation or IDOR on node()", "High")),
    },
];

const NEVER_SUBMIT: &[ClassEntry] = &[
    ClassEntry {
        slug: "missing-security-headers",
        keys: &[
            "missing-security-header",
            "security headers",
            "missing csp",
            "missing hsts",
            "content-security-policy",
            "x-frame-options",
        ],
        chain: None,
    },
    ClassEntry {
        slug: "missing-email-auth",
        keys: &["spf", "dkim", "dmarc"],
        chain: None,
    },
    ClassEntry {
        slug: "banner-version-disclosure",
        keys: &[
            "banner disclosure",
            "version disclosure",
            "banner-disclosure",
            "version-disclosure",
        ],
        chain: None,
    },
    ClassEntry {
        slug: "tabnabbing",
        keys: &["tabnabbing"],
        chain: None,
    },
    ClassEntry {
        slug: "csv-injection",
        keys: &["csv-injection", "csv injection"],
        chain: None,
    },
    ClassEntry {
        slug: "logout-csrf",
        keys: &["logout-csrf", "logout csrf"],
        chain: None,
    },
    ClassEntry {
        slug: "oauth-client-secret-mobile",
        keys: &[
            "client-secret-in-mobile",
            "client_secret in mobile",
            "oauth client secret",
        ],
        chain: None,
    },
    ClassEntry {
        slug: "rate-limit-noncritical",
        keys: &["rate-limit", "rate limit", "missing rate limiting"],
        chain: None,
    },
    ClassEntry {
        slug: "session-not-invalidated",
        keys: &["session-not-invalidated", "session not invalidated"],
        chain: None,
    },
    ClassEntry {
        slug: "concurrent-sessions",
        keys: &["concurrent-session", "concurrent session"],
        chain: None,
    },
    ClassEntry {
        slug: "internal-ip-disclosure",
        keys: &["internal ip", "internal-ip"],
        chain: None,
    },
    ClassEntry {
        slug: "mixed-content",
        keys: &["mixed-content", "mixed content"],
        chain: None,
    },
    ClassEntry {
        slug: "weak-tls-ciphers",
        keys: &["weak cipher", "ssl weak", "weak-tls", "tls cipher"],
        chain: None,
    },
    ClassEntry {
        slug: "missing-cookie-flags",
        keys: &[
            "httponly",
            "missing cookie flag",
            "cookie without",
            "secure flag",
        ],
        chain: None,
    },
    ClassEntry {
        slug: "broken-external-links",
        keys: &["broken external link", "broken-link"],
        chain: None,
    },
    ClassEntry {
        slug: "autocomplete-password",
        keys: &["autocomplete"],
        chain: None,
    },
    ClassEntry {
        slug: "pre-account-takeover",
        keys: &["pre-account-takeover", "pre account takeover"],
        chain: None,
    },
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClassifyInput {
    pub vuln_class: Option<String>,
    pub title: String,
    pub engagement_type: Option<String>,
    /// Program ineligible classes (ProgramRules); always win.
    #[serde(default)]
    pub program_ineligible_classes: Vec<String>,
    /// Required chain proven end-to-end (not merely plausible).
    #[serde(default)]
    pub chain_proven: bool,
    pub chain_description: Option<String>,
    /// Internal-audit control mapping recorded (BM-3).
    #[serde(default)]
    pub control_mapping_present: bool,
}

/// Mode/program-aware classification. Program ineligibility beats
/// every mode; a proven chain releases a chain-required class;
/// hygiene is context in bug-bounty, a finding per SoW in
/// red-team/pentest, control-mapped in audit, context in lab/learn.
pub fn classify_submission(input: &ClassifyInput) -> ClassVerdict {
    let class_slug = input.vuln_class.as_deref().map(slug).unwrap_or_default();
    if !class_slug.is_empty()
        && input
            .program_ineligible_classes
            .iter()
            .any(|c| slug(c) == class_slug)
    {
        return ClassVerdict {
            disposition: ClassDisposition::NeverSubmit,
            matched: Some(class_slug.clone()),
            required_chain: None,
            valid_result: None,
            reason: format!(
                "class '{class_slug}' is on the program's ineligible list; program rules win in every mode"
            ),
        };
    }
    let haystack = format!("{} {}", class_slug, input.title.to_ascii_lowercase());
    let matched = CHAIN_REQUIRED
        .iter()
        .chain(NEVER_SUBMIT.iter())
        .find(|e| e.keys.iter().any(|k| haystack.contains(k)));
    let Some(entry) = matched else {
        return ClassVerdict::allowed();
    };
    let mode = input
        .engagement_type
        .as_deref()
        .and_then(|m| m.parse::<EngagementType>().ok())
        .unwrap_or(EngagementType::BugBounty);
    let (required_chain, valid_result) = match entry.chain {
        Some((chain, result)) => (Some(chain.to_string()), Some(result.to_string())),
        None => (None, None),
    };
    let base = |disposition, reason: String| ClassVerdict {
        disposition,
        matched: Some(entry.slug.to_string()),
        required_chain: required_chain.clone(),
        valid_result: valid_result.clone(),
        reason,
    };
    if entry.chain.is_some() && input.chain_proven && present(&input.chain_description) {
        return base(
            ClassDisposition::Allowed,
            format!(
                "'{}' chain proven end-to-end ({}); report the chain result, not the standalone primitive",
                entry.slug,
                input.chain_description.as_deref().unwrap_or_default()
            ),
        );
    }
    match mode {
        EngagementType::RedTeam | EngagementType::Pentest => base(
            ClassDisposition::FindingPerSow,
            format!(
                "'{}' is hygiene/conditionally-valid: a finding in {} per SoW (BM-3), context in bug-bounty",
                entry.slug,
                mode.as_str()
            ),
        ),
        EngagementType::InternalAudit => {
            if input.control_mapping_present {
                base(
                    ClassDisposition::Allowed,
                    format!("'{}' with recorded control mapping (BM-3)", entry.slug),
                )
            } else {
                base(
                    ClassDisposition::NeedsControlMapping,
                    format!(
                        "'{}' in internal-audit needs a control mapping before it is a finding (BM-3)",
                        entry.slug
                    ),
                )
            }
        }
        EngagementType::Lab | EngagementType::Learn => base(
            ClassDisposition::ContextOnly,
            format!(
                "'{}' is context/learning material in {} mode, never a program submission",
                entry.slug,
                mode.as_str()
            ),
        ),
        EngagementType::BugBounty => match entry.chain {
            Some((chain, result)) => base(
                ClassDisposition::ChainRequired,
                format!(
                    "'{}' standalone is held as context; required chain: {chain} -> {result}. Prove it end-to-end, then report",
                    entry.slug
                ),
            ),
            None => base(
                ClassDisposition::NeverSubmit,
                format!(
                    "'{}' is on the never-submit list in bug-bounty mode; held as context, coverage continues",
                    entry.slug
                ),
            ),
        },
    }
}

// --------------------------------------------------- 7-Question Gate

pub const Q1_TEMPLATE_BUDGET_MINUTES: u32 = 5;
pub const Q6_POC_RABBIT_HOLE_MINUTES: u32 = 30;
pub const MAX_SIMULTANEOUS_PRECONDITIONS: usize = 2;

/// Q1 attacker template: setup / exact request / result /
/// impact / cost. No real HTTP request in step 2 = kill.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttackerTemplate {
    pub setup: String,
    pub request: String,
    pub result: String,
    pub impact: String,
    pub cost_minutes: Option<u32>,
    pub cost_capital: Option<String>,
    /// Minutes spent filling the template (5-minute kill-fast).
    pub minutes_to_fill: Option<u32>,
    #[serde(default)]
    pub preconditions: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccessRequirement {
    None,
    Realistic,
    AdminOnly,
    PhysicalOrMfa,
    CompromisedVictim,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SevenQuestionInput {
    pub claimed_severity: Severity,
    pub q1: AttackerTemplate,
    /// Q2: impact on the program's accepted list, not excluded.
    pub q2_impact_accepted: bool,
    #[serde(default)]
    pub q2_excluded: bool,
    /// Q3: root cause in an in-scope production (or explicitly
    /// in-scope) asset, not a third-party service.
    pub q3_in_scope_asset: bool,
    #[serde(default = "default_true")]
    pub q3_production_or_explicit: bool,
    #[serde(default)]
    pub q3_third_party: bool,
    /// Q4: privileged access an attacker cannot realistically get.
    pub q4_access: AccessRequirement,
    /// Q5: already known / accepted behavior (after searching).
    #[serde(default)]
    pub q5_known_or_accepted: bool,
    #[serde(default)]
    pub q5_searched: Vec<String>,
    /// Q6: impact proven beyond "technically possible".
    pub q6_proof_beyond_theoretical: bool,
    pub q6_lesser_proven_impact: Option<String>,
    pub q6_poc_minutes: Option<u32>,
    pub q6_proof_ref: Option<String>,
    /// Q7: known-invalid class without a proven chain. The
    /// classify verdict is also consulted when supplied.
    #[serde(default)]
    pub q7_known_invalid: bool,
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SevenQOutcome {
    Pass,
    Kill,
    /// Q6 only: lesser proven impact remains at lower severity.
    Downgrade,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SevenQVerdict {
    pub outcome: SevenQOutcome,
    pub failed_question: Option<u8>,
    /// Questions actually evaluated, in order (short-circuit is
    /// visible: a Q1 kill never evaluates Q2..Q7).
    pub evaluated: Vec<u8>,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub effective_severity: Severity,
}
impl SevenQVerdict {
    pub fn blocks_submission(&self) -> bool {
        self.outcome == SevenQOutcome::Kill
    }
}

fn is_real_http_request(request: &str) -> bool {
    let first = request.trim().lines().next().unwrap_or_default().trim();
    let method = first.split_whitespace().next().unwrap_or_default();
    let method_ok = matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "CURL"
    );
    method_ok
        && (first.contains('/') || request.contains("http://") || request.contains("https://"))
}

/// Ask in order; one failure kills the finding (not the
/// engagement). Q6 failure downgrades where lesser proven
/// impact remains; otherwise it kills.
pub fn evaluate_seven_questions(
    input: &SevenQuestionInput,
    class_verdict: Option<&ClassVerdict>,
) -> SevenQVerdict {
    let mut evaluated = Vec::new();
    let mut warnings = Vec::new();
    let kill = |q: u8, reason: String, evaluated: Vec<u8>, warnings: Vec<String>| SevenQVerdict {
        outcome: SevenQOutcome::Kill,
        failed_question: Some(q),
        evaluated,
        reasons: vec![reason],
        warnings,
        effective_severity: input.claimed_severity,
    };
    // Q1
    evaluated.push(1);
    let q1 = &input.q1;
    if q1.preconditions.len() > MAX_SIMULTANEOUS_PRECONDITIONS {
        return kill(
            1,
            format!(
                "Q1 kill: {} simultaneous preconditions (> {}); kill-fast rule",
                q1.preconditions.len(),
                MAX_SIMULTANEOUS_PRECONDITIONS
            ),
            evaluated,
            warnings,
        );
    }
    if let Some(m) = q1.minutes_to_fill
        && m > Q1_TEMPLATE_BUDGET_MINUTES
    {
        warnings.push(format!(
            "Q1 time-box: template took {m} min (> {Q1_TEMPLATE_BUDGET_MINUTES} min prompt); move on unless the request is now exact"
        ));
    }
    let missing: Vec<&str> = [
        ("setup", q1.setup.as_str()),
        ("request", q1.request.as_str()),
        ("result", q1.result.as_str()),
        ("impact", q1.impact.as_str()),
    ]
    .iter()
    .filter(|(_, v)| v.trim().is_empty())
    .map(|(n, _)| *n)
    .collect();
    if !missing.is_empty() || q1.cost_minutes.is_none() || !present(&q1.cost_capital) {
        return kill(
            1,
            format!(
                "Q1 kill: attacker template incomplete (missing: {}{}); cannot write it step by step right now",
                missing.join(", "),
                if q1.cost_minutes.is_none() || !present(&q1.cost_capital) {
                    " cost"
                } else {
                    ""
                }
            ),
            evaluated,
            warnings,
        );
    }
    if !is_real_http_request(&q1.request) {
        return kill(
            1,
            "Q1 kill: step 2 is not a real copy-paste-ready HTTP request (method + URL/path)"
                .into(),
            evaluated,
            warnings,
        );
    }
    // Q2
    evaluated.push(2);
    if input.q2_excluded || !input.q2_impact_accepted {
        return kill(
            2,
            "Q2 kill: impact is not on the program's accepted list or maps to a listed exclusion"
                .into(),
            evaluated,
            warnings,
        );
    }
    // Q3
    evaluated.push(3);
    if !input.q3_in_scope_asset || !input.q3_production_or_explicit || input.q3_third_party {
        return kill(
            3,
            "Q3 kill: root cause is not in an in-scope production asset (or is a third-party service)"
                .into(),
            evaluated,
            warnings,
        );
    }
    // Q4
    evaluated.push(4);
    match input.q4_access {
        AccessRequirement::AdminOnly => {
            return kill(
                4,
                "Q4 kill: 'admin can do X' is centralization risk, not a bug".into(),
                evaluated,
                warnings,
            );
        }
        AccessRequirement::PhysicalOrMfa => {
            return kill(
                4,
                "Q4 kill: requires physical access / victim MFA device an attacker cannot realistically get"
                    .into(),
                evaluated,
                warnings,
            );
        }
        AccessRequirement::CompromisedVictim => {
            warnings.push("Q4: requires a compromised victim account; low severity at best".into());
        }
        AccessRequirement::None | AccessRequirement::Realistic => {}
    }
    // Q5
    evaluated.push(5);
    if input.q5_known_or_accepted {
        return kill(
            5,
            "Q5 kill: already known or accepted/documented behavior".into(),
            evaluated,
            warnings,
        );
    }
    if input.q5_searched.is_empty() {
        warnings.push(
            "Q5: no dedup sources recorded (disclosed reports, GitHub issues, changelog, docs)"
                .into(),
        );
    }
    // Q6 (downgrade, not kill, where lesser impact is proven)
    evaluated.push(6);
    let mut outcome = SevenQOutcome::Pass;
    let mut reasons = Vec::new();
    let mut effective = input.claimed_severity;
    if !input.q6_proof_beyond_theoretical {
        if let Some(m) = input.q6_poc_minutes
            && m > Q6_POC_RABBIT_HOLE_MINUTES
            && !present(&input.q6_lesser_proven_impact)
        {
            return kill(
                6,
                format!(
                    "Q6 kill: {m} min on the PoC with no reproducible proof (> {Q6_POC_RABBIT_HOLE_MINUTES} min rabbit-hole signal)"
                ),
                evaluated,
                warnings,
            );
        }
        if present(&input.q6_lesser_proven_impact) {
            outcome = SevenQOutcome::Downgrade;
            effective = input.claimed_severity.downgraded();
            reasons.push(format!(
                "Q6 downgrade: claimed impact is only technically possible; lesser proven impact '{}' remains at {}",
                input.q6_lesser_proven_impact.as_deref().unwrap_or_default(),
                effective.as_str()
            ));
        } else {
            return kill(
                6,
                "Q6 kill: impact is only 'technically possible' with no lesser proven impact; prove it or kill it"
                    .into(),
                evaluated,
                warnings,
            );
        }
    }
    // Q7
    evaluated.push(7);
    if input.q7_known_invalid {
        return SevenQVerdict {
            outcome: SevenQOutcome::Kill,
            failed_question: Some(7),
            evaluated,
            reasons: vec!["Q7 kill: known-invalid bug class without a proven chain".into()],
            warnings,
            effective_severity: effective,
        };
    }
    if let Some(verdict) = class_verdict
        && verdict.blocks_submission()
    {
        return SevenQVerdict {
            outcome: SevenQOutcome::Kill,
            failed_question: Some(7),
            evaluated,
            reasons: vec![format!("Q7 kill: {}", verdict.reason)],
            warnings,
            effective_severity: effective,
        };
    }
    SevenQVerdict {
        outcome,
        failed_question: None,
        evaluated,
        reasons,
        warnings,
        effective_severity: effective,
    }
}

// ---------------------------------------------- four pre-submission gates

/// (gate, time budget seconds) in run order.
pub const PRE_SUBMISSION_GATES: &[(&str, u32)] = &[
    ("reality", 30),
    ("impact", 120),
    ("deduplication", 300),
    ("report-quality", 600),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RealityGate {
    pub real_http_confirmed: bool,
    pub in_scope_checked: bool,
    pub reproducible_fresh_session: bool,
    pub evidence_ready: bool,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImpactGate {
    pub attacker_gain_answered: bool,
    pub more_than_nonsensitive_data: bool,
    pub real_victim: bool,
    pub not_unlikely_victim_action: bool,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DedupGate {
    pub searched_disclosed_reports: bool,
    pub searched_github_issues: bool,
    pub read_recent_disclosed: bool,
    pub checked_known_issue_docs: bool,
    pub searched_web: bool,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportQualityGate {
    pub title_formula: bool,
    pub paste_ready_steps: bool,
    pub evidence_of_impact: bool,
    pub severity_matches: bool,
    pub remediation_1_2_sentences: bool,
    pub no_theoretical_phrasing: bool,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreSubmissionInput {
    pub reality: RealityGate,
    pub impact: ImpactGate,
    pub deduplication: DedupGate,
    pub report_quality: ReportQualityGate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateResult {
    pub gate: String,
    pub budget_seconds: u32,
    pub passed: bool,
    pub missing: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreSubmissionVerdict {
    pub passed: bool,
    pub gates: Vec<GateResult>,
}
impl PreSubmissionVerdict {
    pub fn blockers(&self) -> Vec<String> {
        self.gates
            .iter()
            .filter(|g| !g.passed)
            .map(|g| {
                format!(
                    "pre-submission gate '{}' ({}s) missing: {}",
                    g.gate,
                    g.budget_seconds,
                    g.missing.join(", ")
                )
            })
            .collect()
    }
}

fn gate(name: &str, budget: u32, checks: &[(&str, bool)]) -> GateResult {
    let missing: Vec<String> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(label, _)| label.to_string())
        .collect();
    GateResult {
        gate: name.to_string(),
        budget_seconds: budget,
        passed: missing.is_empty(),
        missing,
    }
}

/// All four must pass, in sequence, before submittable.
pub fn evaluate_pre_submission(input: &PreSubmissionInput) -> PreSubmissionVerdict {
    let gates = vec![
        gate(
            "reality",
            30,
            &[
                (
                    "bug real: confirmed with actual HTTP requests, not code reading alone",
                    input.reality.real_http_confirmed,
                ),
                (
                    "in scope: program scope page checked explicitly",
                    input.reality.in_scope_checked,
                ),
                (
                    "reproducible from a fresh session",
                    input.reality.reproducible_fresh_session,
                ),
                (
                    "evidence ready (screenshot/response/video)",
                    input.reality.evidence_ready,
                ),
            ],
        ),
        gate(
            "impact",
            120,
            &[
                (
                    "'what can attacker DO that they could not before' answered",
                    input.impact.attacker_gain_answered,
                ),
                (
                    "more than non-sensitive data (unless program pays for it)",
                    input.impact.more_than_nonsensitive_data,
                ),
                (
                    "real victim: other user / company data / financial loss",
                    input.impact.real_victim,
                ),
                (
                    "not relying on unlikely victim action",
                    input.impact.not_unlikely_victim_action,
                ),
            ],
        ),
        gate(
            "deduplication",
            300,
            &[
                (
                    "searched disclosed reports for program + class/endpoint",
                    input.deduplication.searched_disclosed_reports,
                ),
                (
                    "searched GitHub issues for target repo",
                    input.deduplication.searched_github_issues,
                ),
                (
                    "read most recent 5 disclosed reports",
                    input.deduplication.read_recent_disclosed,
                ),
                (
                    "not a known issue in changelog/public docs",
                    input.deduplication.checked_known_issue_docs,
                ),
                (
                    "web search: target + endpoint + bug bounty",
                    input.deduplication.searched_web,
                ),
            ],
        ),
        gate(
            "report-quality",
            600,
            &[
                (
                    "title: [Class] in [Endpoint] allows [actor] to [impact]",
                    input.report_quality.title_formula,
                ),
                (
                    "steps: copy-pasteable HTTP request",
                    input.report_quality.paste_ready_steps,
                ),
                (
                    "evidence of actual impact, not just 200 status",
                    input.report_quality.evidence_of_impact,
                ),
                (
                    "severity matches CVSS and program definitions",
                    input.report_quality.severity_matches,
                ),
                (
                    "remediation 1-2 sentences",
                    input.report_quality.remediation_1_2_sentences,
                ),
                (
                    "never used 'could potentially' / 'may allow'",
                    input.report_quality.no_theoretical_phrasing,
                ),
            ],
        ),
    ];
    PreSubmissionVerdict {
        passed: gates.iter().all(|g| g.passed),
        gates,
    }
}

// --------------------------------- Pre-Severity + multi-tool reproduction

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reproduction {
    /// Tool/stack label, e.g. curl, python-requests, burp, browser.
    pub stack: String,
    /// Paste-ready command (no placeholders except redaction).
    pub command: String,
    pub succeeded: bool,
    /// Python alternative when the curl form is fragile.
    pub python_alternative: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreSeverityInput {
    pub claimed_severity: Severity,
    pub full_chain_validated: bool,
    /// One concrete sentence: what the attacker walks away with.
    pub attacker_gain: String,
    #[serde(default)]
    pub reproductions: Vec<Reproduction>,
    /// A validation step (inheritance/signature/audience check)
    /// still gates the chain.
    #[serde(default)]
    pub gating_step_remaining: bool,
    pub remaining_gates_checked: bool,
    pub program_severity_cap: Option<Severity>,
    #[serde(default)]
    pub program_rejected_this_class_before: bool,
    /// curl form is fragile (quoting/binary/multipart): a Python
    /// alternative is then required.
    #[serde(default)]
    pub curl_fragile: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreSeverityVerdict {
    pub required: bool,
    pub passed: bool,
    pub claimed_severity: Severity,
    pub effective_severity: Severity,
    pub successful_reproductions: usize,
    pub independent_stacks: Vec<String>,
    pub blockers: Vec<String>,
    pub downgrade_reasons: Vec<String>,
}

/// Normalize a stack label so two curl runs are one stack.
pub fn normalize_stack(stack: &str) -> String {
    let s = slug(stack);
    for (needle, canonical) in [
        ("curl", "curl"),
        ("python", "python"),
        ("requests", "python"),
        ("burp", "burp"),
        ("browser", "browser"),
        ("devtools", "browser"),
        ("postman", "postman"),
        ("httpie", "httpie"),
        ("forge", "foundry"),
        ("foundry", "foundry"),
        ("hardhat", "hardhat"),
        ("sqlmap", "sqlmap"),
        ("nuclei", "nuclei"),
        ("dalfox", "dalfox"),
    ] {
        if s.contains(needle) {
            return canonical.to_string();
        }
    }
    s
}

/// Paste-ready: a real command a triager can run as-is. Redacted
/// credential placeholders are allowed; TODO/your-token are not.
pub fn paste_ready_problem(command: &str) -> Option<String> {
    let cmd = command.trim();
    if cmd.is_empty() {
        return Some("empty command".into());
    }
    let first = cmd.split_whitespace().next().unwrap_or_default();
    if !matches!(
        first,
        "curl"
            | "python"
            | "python3"
            | "http"
            | "https"
            | "forge"
            | "npx"
            | "GET"
            | "POST"
            | "PUT"
            | "PATCH"
            | "DELETE"
    ) {
        return Some(format!(
            "command must start with a runnable tool/method (curl/python3/forge/...), got '{first}'"
        ));
    }
    let lower = cmd.to_ascii_lowercase();
    for bad in [
        "todo",
        "xxx",
        "your-token",
        "your_token",
        "<token>",
        "<session>",
        "example-token",
    ] {
        if lower.contains(bad) {
            return Some(format!(
                "command contains placeholder '{bad}'; not paste-ready"
            ));
        }
    }
    // Angle placeholders other than redaction markers.
    let mut rest = cmd;
    while let Some(start) = rest.find('<') {
        let tail = &rest[start..];
        let Some(end) = tail.find('>') else { break };
        let placeholder = &tail[..=end];
        if !matches!(
            placeholder.to_ascii_lowercase().as_str(),
            "<redacted>" | "<redacted — real value masked>"
        ) {
            return Some(format!(
                "command contains placeholder '{placeholder}'; use a redacted marker or a real test-account value"
            ));
        }
        rest = &tail[end + 1..];
    }
    None
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Paste-ready curl command. Credential header values must
/// already be redacted by the caller; this never invents one.
pub fn curl_command(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut out = format!(
        "curl -s -X {} {}",
        method.to_ascii_uppercase(),
        shell_quote(url)
    );
    for (name, value) in headers {
        out.push_str(&format!(" -H {}", shell_quote(&format!("{name}: {value}"))));
    }
    if let Some(body) = body {
        out.push_str(&format!(" --data {}", shell_quote(body)));
    }
    out
}

/// Python alternative for fragile curl forms. The session value
/// comes from the triager's own environment, never from evidence.
pub fn python_alternative(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let header_lines: Vec<String> = headers
        .iter()
        .map(|(n, v)| format!("    {n:?}: {v:?},"))
        .collect();
    format!(
        "python3 - <<'PY'\nimport os, requests\nheaders = {{\n{}\n}}\nheaders[\"Authorization\"] = \"Bearer \" + os.environ[\"TEST_SESSION\"]\nr = requests.request({:?}, {:?}, headers=headers{})\nprint(r.status_code)\nprint(r.text[:2000])\nPY",
        header_lines.join("\n"),
        method.to_ascii_uppercase(),
        url,
        body.map(|b| format!(", data={b:?}")).unwrap_or_default()
    )
}

pub const MIN_REPRODUCTIONS_CRITICAL_HIGH: usize = 2;
pub const MIN_STACKS_CRITICAL_HIGH: usize = 2;

/// BM-15/BM-16: Critical/High need the full chain validated,
/// concrete attacker gain, >=2 reproductions on >=2 independent
/// stacks with paste-ready commands, remaining gates checked,
/// and program caps honored. Otherwise the claim is downgraded
/// below High (capped at Medium) — never escalated for proof.
pub fn evaluate_pre_severity(input: &PreSeverityInput) -> PreSeverityVerdict {
    let successful: Vec<&Reproduction> =
        input.reproductions.iter().filter(|r| r.succeeded).collect();
    let mut stacks: Vec<String> = successful
        .iter()
        .map(|r| normalize_stack(&r.stack))
        .collect();
    stacks.sort();
    stacks.dedup();
    if !input.claimed_severity.needs_pre_severity() {
        let effective = match input.program_severity_cap {
            Some(cap) => input.claimed_severity.min(cap),
            None => input.claimed_severity,
        };
        return PreSeverityVerdict {
            required: false,
            passed: true,
            claimed_severity: input.claimed_severity,
            effective_severity: effective,
            successful_reproductions: successful.len(),
            independent_stacks: stacks,
            blockers: Vec::new(),
            downgrade_reasons: if effective < input.claimed_severity {
                vec![format!(
                    "program severity cap {} applied",
                    effective.as_str()
                )]
            } else {
                Vec::new()
            },
        };
    }
    let mut blockers = Vec::new();
    if !input.full_chain_validated {
        blockers.push(
            "full chain to attacker-attainable impact not validated (primitive in the middle is not the chain)"
                .into(),
        );
    }
    let gain = input.attacker_gain.trim();
    if gain.is_empty() || !find_theoretical_phrasing(gain).is_empty() {
        blockers.push(
            "attacker gain is not one concrete sentence (empty or theoretical phrasing)".into(),
        );
    }
    if successful.len() < MIN_REPRODUCTIONS_CRITICAL_HIGH {
        blockers.push(format!(
            "chain reproduced {} time(s); Critical/High require >= {} end-to-end reproductions",
            successful.len(),
            MIN_REPRODUCTIONS_CRITICAL_HIGH
        ));
    }
    if stacks.len() < MIN_STACKS_CRITICAL_HIGH {
        blockers.push(format!(
            "reproduced on {} independent stack(s) ({}); Critical/High require >= {}",
            stacks.len(),
            stacks.join(", "),
            MIN_STACKS_CRITICAL_HIGH
        ));
    }
    for repro in &successful {
        if let Some(problem) = paste_ready_problem(&repro.command) {
            blockers.push(format!(
                "reproduction on '{}' is not paste-ready: {problem}",
                repro.stack
            ));
        }
    }
    if input.curl_fragile
        && !successful
            .iter()
            .any(|r| present(&r.python_alternative) || normalize_stack(&r.stack) == "python")
    {
        blockers
            .push("curl form is fragile and no Python alternative reproduction is recorded".into());
    }
    if input.gating_step_remaining {
        blockers.push(
            "a gating validation step (inheritance/signature/audience) still gates the chain; document as primitive at lower severity"
                .into(),
        );
    }
    if !input.remaining_gates_checked {
        blockers.push("remaining gates (7Q, four pre-submission, hygiene) not checked".into());
    }
    if input.program_rejected_this_class_before
        && input
            .program_severity_cap
            .is_none_or(|cap| cap >= input.claimed_severity)
    {
        blockers.push(
            "program has rejected/capped this severity class before; record the program cap or downgrade"
                .into(),
        );
    }
    let mut downgrade_reasons = Vec::new();
    let mut effective = input.claimed_severity;
    if !blockers.is_empty() {
        effective = effective.min(Severity::Medium);
        downgrade_reasons.push(format!(
            "Pre-Severity Gate failed; {} claim downgraded to {} until the blockers are cleared",
            input.claimed_severity.as_str(),
            effective.as_str()
        ));
    }
    if let Some(cap) = input.program_severity_cap
        && cap < effective
    {
        downgrade_reasons.push(format!("program severity cap {} applied", cap.as_str()));
        effective = cap;
    }
    PreSeverityVerdict {
        required: true,
        passed: blockers.is_empty(),
        claimed_severity: input.claimed_severity,
        effective_severity: effective,
        successful_reproductions: successful.len(),
        independent_stacks: stacks,
        blockers,
        downgrade_reasons,
    }
}

// ------------------------------------------------ evidence hygiene gate

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HygieneViolation {
    pub kind: String,
    /// Redacted description; never carries the secret value.
    pub detail: String,
}

fn is_placeholder(value: &str) -> bool {
    let v = value
        .trim()
        .trim_matches(['"', '\'', ',', ';', ')', ']', '}']);
    v.is_empty()
        || v.starts_with('[')
        || v.starts_with('<')
        || v.starts_with("${")
        || v.eq_ignore_ascii_case("redacted")
        || v.eq_ignore_ascii_case("example")
        || (!v.is_empty() && v.chars().all(|c| c == '*' || c == 'x'))
}

/// Values following `name:`/`name=` (header or assignment shape).
fn assignment_values(text: &str, names: &[&str]) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for name in names {
        let mut search = 0;
        while let Some(pos) = lower[search..].find(name) {
            let abs = search + pos;
            let tail = &text[abs + name.len()..];
            let trimmed = tail.trim_start_matches([' ', '\t', '"', '\'']);
            if trimmed.starts_with(':') || trimmed.starts_with('=') {
                let value = trimmed[1..].trim_start_matches([' ', '\t', '"', '\'']);
                let end = value
                    .find(['\n', '\r', '"', '\'', ',', '}', ' '])
                    .unwrap_or(value.len());
                out.push(value[..end].to_string());
            }
            search = abs + name.len();
            if search >= text.len() {
                break;
            }
        }
    }
    out
}

fn looks_like_jwt(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 3
        && parts[0].starts_with("eyJ")
        && parts.iter().all(|p| {
            p.len() >= 8
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

fn jwt_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .filter(|t| looks_like_jwt(t))
        .map(str::to_string)
        .collect()
}

fn email_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '-' | '_' | '+')))
        .filter(|t| {
            let mut parts = t.split('@');
            matches!((parts.next(), parts.next(), parts.next()),
                (Some(local), Some(domain), None)
                    if !local.is_empty() && domain.contains('.') && !domain.starts_with('.'))
        })
        .map(str::to_string)
        .collect()
}

fn email_allowed(email: &str, keep: &[String]) -> bool {
    if keep.iter().any(|k| k.eq_ignore_ascii_case(email)) {
        return true;
    }
    let domain = email
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    domain.starts_with("example.")
        || domain.ends_with(".test")
        || domain == "test.com"
        || domain.ends_with(".example")
}

fn digit_groups(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_ascii_digit()
            || (c == '-' && !current.is_empty())
            || (c == '+' && current.is_empty())
        {
            current.push(c);
        } else {
            if current.chars().filter(|c| c.is_ascii_digit()).count() >= 9 {
                out.push(current.clone());
            }
            current.clear();
        }
    }
    if current.chars().filter(|c| c.is_ascii_digit()).count() >= 9 {
        out.push(current);
    }
    out
}

fn is_ssn(token: &str) -> bool {
    let parts: Vec<&str> = token.split('-').collect();
    parts.len() == 3
        && parts[0].len() == 3
        && parts[1].len() == 2
        && parts[2].len() == 4
        && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit()))
}

fn is_phone(token: &str) -> bool {
    // +1-555-867-5309 / 555-867-5309 shapes; bare timestamps and
    // trace IDs (no dashes in this grouping) do not match.
    let t = token.trim_start_matches('+');
    let parts: Vec<&str> = t.split('-').collect();
    (parts.len() == 3 || parts.len() == 4)
        && parts.iter().enumerate().all(|(i, p)| {
            // Optional 1-3 digit country code, then 3/3/4 groups.
            let len_ok = if i == 0 && parts.len() == 4 {
                (1..=3).contains(&p.len())
            } else {
                (3..=4).contains(&p.len())
            };
            len_ok && p.chars().all(|c| c.is_ascii_digit())
        })
        && parts.last().is_some_and(|p| p.len() == 4)
}

/// Scan export text for unredacted session material and
/// other-user PII. Trace IDs, timestamps, endpoint/method, field
/// shapes, and kept test-account IDs/emails are triager-useful
/// metadata and are deliberately not violations.
pub fn hygiene_violations(text: &str, keep: &[String]) -> Vec<HygieneViolation> {
    let mut out: Vec<HygieneViolation> = Vec::new();
    let mut push = |kind: &str, detail: String| {
        if !out.iter().any(|v| v.kind == kind) {
            out.push(HygieneViolation {
                kind: kind.to_string(),
                detail,
            });
        }
    };
    for value in assignment_values(text, &["authorization"]) {
        if !is_placeholder(&value) && !value.eq_ignore_ascii_case("bearer") {
            push("authorization", "unredacted Authorization value".into());
        }
    }
    let lower = text.to_ascii_lowercase();
    if let Some(pos) = lower.find("bearer ") {
        let value = text[pos + 7..].trim_start();
        let token: String = value
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        if token.len() >= 8 && !is_placeholder(&token) {
            push("bearer-token", "unredacted Bearer token".into());
        }
    }
    if !jwt_tokens(text).is_empty() {
        push("jwt", "unredacted JWT".into());
    }
    for (names, kind, label) in [
        (
            &["cookie", "set-cookie"][..],
            "session-cookie",
            "unredacted Cookie/Set-Cookie value",
        ),
        (
            &[
                "x-csrf-token",
                "csrf-token",
                "csrf_token",
                "authenticity_token",
                "_csrf",
            ][..],
            "csrf-token",
            "unredacted CSRF token",
        ),
        (
            &["phpsessid", "sessionid", "session_id", "authn"][..],
            "session-cookie",
            "unredacted session cookie value",
        ),
    ] {
        for value in assignment_values(text, names) {
            // Whole-header redaction leaves the marker; a real
            // value (or name=value pair) is a violation. Cookie
            // attributes alone (Path=/, HttpOnly) carry no session.
            let session_bearing = !value.is_empty()
                && !is_placeholder(&value)
                && !matches!(
                    value.to_ascii_lowercase().as_str(),
                    "path" | "httponly" | "secure" | "samesite"
                );
            if session_bearing {
                push(kind, label.into());
            }
        }
    }
    let leaked_emails: Vec<String> = email_tokens(text)
        .into_iter()
        .filter(|e| !email_allowed(e, keep))
        .collect();
    if !leaked_emails.is_empty() {
        push(
            "other-user-pii",
            format!(
                "{} email address(es) not in the keep list (test accounts); mask the local part",
                leaked_emails.len()
            ),
        );
    }
    for token in digit_groups(text) {
        if is_ssn(&token) {
            push(
                "other-user-pii",
                "unredacted government ID (SSN shape)".into(),
            );
        } else if is_phone(&token) {
            push("other-user-pii", "unredacted phone number".into());
        }
    }
    out
}

/// Redact for export, extending the existing redaction gate
/// (BM-17): session cookies, CSRF tokens, Authorization/Bearer/
/// JWT, session-bearing Set-Cookie, other-user PII. Kept values
/// (test-account IDs/emails) and triager metadata survive.
pub fn redact_export(text: &str, keep: &[String]) -> String {
    let mut out = crate::redact::redact(text);
    for jwt in jwt_tokens(&out) {
        out = out.replace(&jwt, crate::redact::MASK);
    }
    for email in email_tokens(&out) {
        if !email_allowed(&email, keep) {
            let domain = email.rsplit('@').next().unwrap_or_default();
            out = out.replace(&email, &format!("<REDACTED>@{domain}"));
        }
    }
    for token in digit_groups(&out) {
        if is_ssn(&token) || is_phone(&token) {
            out = out.replace(&token, "<REDACTED>");
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HygieneReport {
    pub redacted_text: String,
    /// Violations found in the original (what was redacted).
    pub redactions: Vec<HygieneViolation>,
    /// Verified by search: the redacted text scans clean.
    pub verified: bool,
    pub remaining: Vec<HygieneViolation>,
}

/// Evidence hygiene gate before export: redact, then verify by
/// searching the result. Export is blocked when verification
/// still finds session material or other-user PII.
pub fn evidence_hygiene_gate(text: &str, keep: &[String]) -> HygieneReport {
    let redactions = hygiene_violations(text, keep);
    let redacted_text = redact_export(text, keep);
    let remaining = hygiene_violations(&redacted_text, keep);
    HygieneReport {
        verified: remaining.is_empty(),
        redacted_text,
        redactions,
        remaining,
    }
}

// ------------------------------------- numbered evidence + five steps

/// Numbered evidence filename:
/// `{finding}-step{step}-{description}.{ext}`.
pub fn evidence_filename(
    finding_no: u32,
    step: u32,
    description: &str,
    extension: &str,
) -> Result<String, String> {
    let desc: String = description
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let desc = desc.trim_matches('-');
    let mut collapsed = String::new();
    let mut last_dash = false;
    for c in desc.chars() {
        if c == '-' {
            if !last_dash {
                collapsed.push(c);
            }
            last_dash = true;
        } else {
            collapsed.push(c);
            last_dash = false;
        }
    }
    let ext = extension
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if collapsed.is_empty() {
        return Err("evidence description must not be empty".into());
    }
    if ext.is_empty() || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("invalid evidence extension '{extension}'"));
    }
    if finding_no == 0 || step == 0 {
        return Err("finding and step numbers start at 1".into());
    }
    Ok(format!("{finding_no:02}-step{step}-{collapsed}.{ext}"))
}

/// Five-step state-change pattern, in capture order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceStep {
    PreState,
    Bug,
    PostNegative,
    PostPositive,
    OutOfBand,
}
impl EvidenceStep {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PreState => "pre",
            Self::Bug => "bug",
            Self::PostNegative => "post-negative",
            Self::PostPositive => "post-positive",
            Self::OutOfBand => "out-of-band",
        }
    }
    pub fn all() -> [EvidenceStep; 5] {
        [
            Self::PreState,
            Self::Bug,
            Self::PostNegative,
            Self::PostPositive,
            Self::OutOfBand,
        ]
    }
}
impl FromStr for EvidenceStep {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match slug(s).as_str() {
            "pre" | "pre-state" => Ok(Self::PreState),
            "bug" => Ok(Self::Bug),
            "post-negative" => Ok(Self::PostNegative),
            "post-positive" => Ok(Self::PostPositive),
            "out-of-band" | "oob" => Ok(Self::OutOfBand),
            other => Err(format!(
                "invalid evidence step '{other}' (expected pre|bug|post-negative|post-positive|out-of-band)"
            )),
        }
    }
}

/// Missing/out-of-order steps for a state-change finding. Empty
/// means the five-step pattern is complete and ordered.
pub fn five_step_problems(present_steps: &[EvidenceStep]) -> Vec<String> {
    let mut problems = Vec::new();
    for step in EvidenceStep::all() {
        if !present_steps.contains(&step) {
            problems.push(format!("missing step '{}'", step.as_str()));
        }
    }
    let order: Vec<usize> = present_steps
        .iter()
        .map(|s| EvidenceStep::all().iter().position(|a| a == s).unwrap_or(0))
        .collect();
    if order.windows(2).any(|w| w[0] >= w[1]) {
        problems.push(
            "steps out of order or duplicated (pre -> bug -> post-negative -> post-positive -> out-of-band)"
                .into(),
        );
    }
    problems
}

// ------------------------------------------------- finding lifecycle

/// Existing candidate->validated->reported->resolved lifecycle
/// plus the Wave D platform states.
pub const FINDING_STATUSES: &[&str] = &[
    "candidate",
    "unverified",
    "validated",
    "reported",
    "needs-info",
    "triaged",
    "accepted",
    "paid",
    "disclosed",
    "duplicate",
    "retracted",
    "resolved",
    "rejected-false-positive",
];

/// Legal finding lifecycle transitions (force-with-reason remains
/// the operator override in storage). Duplicate/retracted/
/// rejected-false-positive are terminal.
pub fn legal_finding_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        (
            "candidate",
            "unverified" | "validated" | "rejected-false-positive" | "retracted"
        ) | (
            "unverified",
            "validated" | "rejected-false-positive" | "retracted"
        ) | (
            "validated",
            "reported" | "rejected-false-positive" | "retracted"
        ) | (
            "reported",
            "needs-info" | "triaged" | "duplicate" | "retracted" | "resolved"
        ) | (
            "needs-info",
            "reported" | "triaged" | "duplicate" | "retracted"
        ) | (
            "triaged",
            "accepted" | "needs-info" | "duplicate" | "retracted" | "resolved"
        ) | ("accepted", "paid" | "disclosed" | "resolved" | "retracted")
            | ("paid", "disclosed" | "resolved")
            | ("disclosed", "resolved")
            | ("resolved", "disclosed")
    )
}

/// Candidate state -> corresponding finding status. This is a
/// correspondence map, not a promotion: `validated` still
/// requires bound proof in storage (DH-10).
pub fn candidate_to_finding_status(state: CandidateState) -> &'static str {
    match state {
        CandidateState::Hypothesis | CandidateState::Signal => "candidate",
        CandidateState::Reproduced | CandidateState::ChainProven => "unverified",
        CandidateState::SevenQPassed | CandidateState::ReportReady => "validated",
        CandidateState::Rejected => "rejected-false-positive",
        CandidateState::Retracted => "retracted",
    }
}

/// Finding status -> corresponding candidate state. Post-report
/// platform states map back to `report-ready` (the candidate
/// lifecycle ends at submission; the platform lifecycle is the
/// finding's). Duplicate maps to `rejected` (killed as a
/// submission, history intact).
pub fn finding_status_to_candidate(status: &str) -> Option<CandidateState> {
    match status {
        "candidate" => Some(CandidateState::Hypothesis),
        "unverified" => Some(CandidateState::Signal),
        "validated" => Some(CandidateState::SevenQPassed),
        "reported" | "needs-info" | "triaged" | "accepted" | "paid" | "disclosed" | "resolved" => {
            Some(CandidateState::ReportReady)
        }
        "duplicate" | "rejected-false-positive" => Some(CandidateState::Rejected),
        "retracted" => Some(CandidateState::Retracted),
        _ => None,
    }
}

// ------------------------------------------------ submittable aggregate

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubmittableVerdict {
    pub submittable: bool,
    pub blockers: Vec<String>,
    pub effective_severity: Severity,
    pub downgrade_reasons: Vec<String>,
}

/// BM-15: 7Q + four gates + Pre-Severity + never-submit class +
/// evidence hygiene + platform report shape all block
/// submittable status. Failures kill/downgrade the finding,
/// never the hunt.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_submittable(
    seven_q: &SevenQVerdict,
    gates: &PreSubmissionVerdict,
    pre_severity: &PreSeverityVerdict,
    class_verdict: &ClassVerdict,
    hygiene_verified: bool,
    platform_errors: &[String],
) -> SubmittableVerdict {
    let mut blockers = Vec::new();
    if seven_q.blocks_submission() {
        blockers.extend(seven_q.reasons.iter().cloned());
    }
    blockers.extend(gates.blockers());
    // A failed Pre-Severity Gate downgrades the claim; it blocks
    // submittable *at the claimed severity*, not submission at
    // the effective severity.
    if class_verdict.blocks_submission() {
        blockers.push(class_verdict.reason.clone());
    }
    if !hygiene_verified {
        blockers.push(
            "evidence hygiene gate not verified: export still contains session material or other-user PII"
                .into(),
        );
    }
    blockers.extend(platform_errors.iter().cloned());
    let mut downgrade_reasons = Vec::new();
    if seven_q.outcome == SevenQOutcome::Downgrade {
        downgrade_reasons.extend(seven_q.reasons.iter().cloned());
    }
    downgrade_reasons.extend(pre_severity.downgrade_reasons.iter().cloned());
    SubmittableVerdict {
        submittable: blockers.is_empty(),
        blockers,
        effective_severity: seven_q
            .effective_severity
            .min(pre_severity.effective_severity),
        downgrade_reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_7q() -> SevenQuestionInput {
        SevenQuestionInput {
            claimed_severity: Severity::High,
            q1: AttackerTemplate {
                setup: "own free account + victim user id".into(),
                request: "GET /api/users/456/orders HTTP/1.1\nHost: example.com".into(),
                result: "read victim order history".into(),
                impact: "mass PII read".into(),
                cost_minutes: Some(5),
                cost_capital: Some("$0".into()),
                minutes_to_fill: Some(3),
                preconditions: vec!["free account".into()],
            },
            q2_impact_accepted: true,
            q2_excluded: false,
            q3_in_scope_asset: true,
            q3_production_or_explicit: true,
            q3_third_party: false,
            q4_access: AccessRequirement::Realistic,
            q5_known_or_accepted: false,
            q5_searched: vec!["hacktivity".into()],
            q6_proof_beyond_theoretical: true,
            q6_lesser_proven_impact: None,
            q6_poc_minutes: Some(10),
            q6_proof_ref: Some("ev_1".into()),
            q7_known_invalid: false,
        }
    }

    #[test]
    fn seven_q_ordered_blocking_and_q6_downgrade() {
        let verdict = evaluate_seven_questions(&passing_7q(), None);
        assert_eq!(verdict.outcome, SevenQOutcome::Pass);
        assert_eq!(verdict.evaluated, vec![1, 2, 3, 4, 5, 6, 7]);
        // Q1 kill short-circuits: later questions never evaluated.
        let mut bad = passing_7q();
        bad.q1.request = "somehow access the data".into();
        bad.q2_excluded = true;
        let verdict = evaluate_seven_questions(&bad, None);
        assert_eq!(verdict.outcome, SevenQOutcome::Kill);
        assert_eq!(verdict.failed_question, Some(1));
        assert_eq!(verdict.evaluated, vec![1]);
        // >2 preconditions kill at Q1.
        let mut bad = passing_7q();
        bad.q1.preconditions = vec!["a".into(), "b".into(), "c".into()];
        assert_eq!(
            evaluate_seven_questions(&bad, None).failed_question,
            Some(1)
        );
        // Q4 admin-only kills; Q5 known kills.
        let mut bad = passing_7q();
        bad.q4_access = AccessRequirement::AdminOnly;
        assert_eq!(
            evaluate_seven_questions(&bad, None).failed_question,
            Some(4)
        );
        // Q6 theoretical with lesser proven impact downgrades.
        let mut down = passing_7q();
        down.q6_proof_beyond_theoretical = false;
        down.q6_lesser_proven_impact = Some("read own-order metadata only".into());
        let verdict = evaluate_seven_questions(&down, None);
        assert_eq!(verdict.outcome, SevenQOutcome::Downgrade);
        assert_eq!(verdict.effective_severity, Severity::Medium);
        assert!(!verdict.blocks_submission());
        // Q6 theoretical, no lesser impact, rabbit hole: kill.
        let mut bad = passing_7q();
        bad.q6_proof_beyond_theoretical = false;
        bad.q6_poc_minutes = Some(45);
        let verdict = evaluate_seven_questions(&bad, None);
        assert_eq!(verdict.failed_question, Some(6));
        // Q7 via classify verdict.
        let class = classify_submission(&ClassifyInput {
            vuln_class: Some("open-redirect".into()),
            title: "Open redirect on /login".into(),
            ..Default::default()
        });
        let verdict = evaluate_seven_questions(&passing_7q(), Some(&class));
        assert_eq!(verdict.failed_question, Some(7));
    }

    #[test]
    fn four_gates_all_must_pass() {
        let mut input = PreSubmissionInput::default();
        let verdict = evaluate_pre_submission(&input);
        assert!(!verdict.passed);
        assert_eq!(verdict.gates.len(), 4);
        assert_eq!(verdict.gates[0].budget_seconds, 30);
        assert_eq!(verdict.gates[3].budget_seconds, 600);
        input.reality = RealityGate {
            real_http_confirmed: true,
            in_scope_checked: true,
            reproducible_fresh_session: true,
            evidence_ready: true,
        };
        input.impact = ImpactGate {
            attacker_gain_answered: true,
            more_than_nonsensitive_data: true,
            real_victim: true,
            not_unlikely_victim_action: true,
        };
        input.deduplication = DedupGate {
            searched_disclosed_reports: true,
            searched_github_issues: true,
            read_recent_disclosed: true,
            checked_known_issue_docs: true,
            searched_web: true,
        };
        input.report_quality = ReportQualityGate {
            title_formula: true,
            paste_ready_steps: true,
            evidence_of_impact: true,
            severity_matches: true,
            remediation_1_2_sentences: true,
            no_theoretical_phrasing: true,
        };
        assert!(evaluate_pre_submission(&input).passed);
    }

    fn repro(stack: &str) -> Reproduction {
        Reproduction {
            stack: stack.into(),
            command: "curl -s 'https://example.com/api/users/456/orders' -H 'Authorization: Bearer <redacted>'".into(),
            succeeded: true,
            python_alternative: None,
        }
    }

    #[test]
    fn pre_severity_critical_high_reps_stacks_and_downgrade() {
        let mut input = PreSeverityInput {
            claimed_severity: Severity::Critical,
            full_chain_validated: true,
            attacker_gain: "attacker reads any customer's invoice data".into(),
            reproductions: vec![repro("curl"), repro("curl-cli")],
            gating_step_remaining: false,
            remaining_gates_checked: true,
            program_severity_cap: None,
            program_rejected_this_class_before: false,
            curl_fragile: false,
        };
        // Two curl runs = one stack: downgrade below High.
        let verdict = evaluate_pre_severity(&input);
        assert!(!verdict.passed);
        assert_eq!(verdict.effective_severity, Severity::Medium);
        assert_eq!(verdict.independent_stacks, vec!["curl".to_string()]);
        // Second stack passes.
        input.reproductions[1] = repro("python-requests");
        let verdict = evaluate_pre_severity(&input);
        assert!(verdict.passed, "{:?}", verdict.blockers);
        assert_eq!(verdict.effective_severity, Severity::Critical);
        // Program cap applies even when the gate passes.
        input.program_severity_cap = Some(Severity::High);
        assert_eq!(
            evaluate_pre_severity(&input).effective_severity,
            Severity::High
        );
        // Fragile curl without Python alternative blocks.
        input.program_severity_cap = None;
        input.curl_fragile = true;
        input.reproductions[1] = repro("burp");
        assert!(!evaluate_pre_severity(&input).passed);
        // Placeholder command is not paste-ready.
        assert!(
            paste_ready_problem("curl https://example.com -H 'Authorization: Bearer <token>'")
                .is_some()
        );
        assert!(paste_ready_problem("curl -s 'https://example.com/x'").is_none());
        // Generated commands are paste-ready.
        let cmd = curl_command(
            "GET",
            "https://example.com/api/users/456/orders",
            &[("Authorization".into(), "Bearer <redacted>".into())],
            None,
        );
        assert!(paste_ready_problem(&cmd).is_none(), "{cmd}");
        let py = python_alternative("GET", "https://example.com/x", &[], None);
        assert!(py.contains("TEST_SESSION"));
        // Medium claims do not carry the burden.
        input.claimed_severity = Severity::Medium;
        input.reproductions.clear();
        assert!(evaluate_pre_severity(&input).passed);
    }

    #[test]
    fn never_submit_chain_required_mode_program_aware() {
        let classify = |class: &str, title: &str, mode: &str| {
            classify_submission(&ClassifyInput {
                vuln_class: Some(class.into()),
                title: title.into(),
                engagement_type: Some(mode.into()),
                ..Default::default()
            })
        };
        // BB: chain-required held as context with the required chain.
        let v = classify("open-redirect", "Open redirect", "bug-bounty");
        assert_eq!(v.disposition, ClassDisposition::ChainRequired);
        assert!(v.required_chain.unwrap().contains("OAuth"));
        // Proven chain releases it.
        let v = classify_submission(&ClassifyInput {
            vuln_class: Some("open-redirect".into()),
            title: "Open redirect".into(),
            chain_proven: true,
            chain_description: Some("redirect_uri auth code theft -> ATO".into()),
            ..Default::default()
        });
        assert_eq!(v.disposition, ClassDisposition::Allowed);
        // BB never-submit; pentest finding per SoW; audit mapping;
        // lab context.
        assert_eq!(
            classify("misconfig", "Missing security headers", "bug-bounty").disposition,
            ClassDisposition::NeverSubmit
        );
        assert_eq!(
            classify("misconfig", "Missing security headers", "pentest").disposition,
            ClassDisposition::FindingPerSow
        );
        assert_eq!(
            classify("misconfig", "Missing security headers", "internal-audit").disposition,
            ClassDisposition::NeedsControlMapping
        );
        assert_eq!(
            classify("cors", "CORS wildcard", "lab").disposition,
            ClassDisposition::ContextOnly
        );
        // Program ineligibility wins in every mode.
        let v = classify_submission(&ClassifyInput {
            vuln_class: Some("idor".into()),
            title: "IDOR".into(),
            engagement_type: Some("pentest".into()),
            program_ineligible_classes: vec!["idor".into()],
            ..Default::default()
        });
        assert_eq!(v.disposition, ClassDisposition::NeverSubmit);
        // Ordinary impact class allowed.
        assert_eq!(
            classify("idor", "IDOR in /orders", "bug-bounty").disposition,
            ClassDisposition::Allowed
        );
        // GraphQL introspection resolves to its chain, not hygiene.
        assert_eq!(
            classify(
                "info-disclosure",
                "GraphQL introspection enabled",
                "bug-bounty"
            )
            .matched
            .as_deref(),
            Some("graphql-introspection")
        );
    }

    #[test]
    fn hygiene_gate_redacts_and_verifies_keeping_metadata() {
        let raw = "GET /api/users/456/orders HTTP/1.1\nHost: example.com\n\
                   Authorization: Bearer abcdef1234567890token\n\
                   Cookie: PHPSESSID=synthetic-session-1; theme=dark\n\
                   X-CSRF-Token: csrfvalue123456\n\
                   x-request-id: req-12345\n\
                   {\"email\":\"victim.person@realmail.org\",\"phone\":\"+1-555-867-5309\",\
                   \"attacker\":\"attacker@example.com\",\"trace\":\"x-datadog-trace-id: 987654321\"}";
        let keep = vec!["attacker@example.com".to_string()];
        let violations = hygiene_violations(raw, &keep);
        let kinds: Vec<&str> = violations.iter().map(|v| v.kind.as_str()).collect();
        assert!(kinds.contains(&"bearer-token"), "{kinds:?}");
        assert!(kinds.contains(&"session-cookie"), "{kinds:?}");
        assert!(kinds.contains(&"csrf-token"), "{kinds:?}");
        assert!(kinds.contains(&"other-user-pii"), "{kinds:?}");
        let report = evidence_hygiene_gate(raw, &keep);
        assert!(report.verified, "{:?}", report.remaining);
        for leaked in [
            "abcdef1234567890token",
            "synthetic-session-1",
            "csrfvalue123456",
            "victim.person@",
            "555-867-5309",
        ] {
            assert!(!report.redacted_text.contains(leaked), "{leaked}");
        }
        // Triager metadata + test account survive.
        assert!(report.redacted_text.contains("x-request-id: req-12345"));
        assert!(report.redacted_text.contains("attacker@example.com"));
        assert!(report.redacted_text.contains("/api/users/456/orders"));
        // JWT shape is caught and masked.
        let jwt = "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123 end";
        assert!(!hygiene_violations(jwt, &[]).is_empty());
        assert!(evidence_hygiene_gate(jwt, &[]).verified);
    }

    #[test]
    fn filenames_five_steps_title_and_lifecycle_map() {
        assert_eq!(
            evidence_filename(4, 1, "Verify true before!", "PNG").unwrap(),
            "04-step1-verify-true-before.png"
        );
        assert!(evidence_filename(0, 1, "x", "png").is_err());
        let steps = vec![
            EvidenceStep::PreState,
            EvidenceStep::Bug,
            EvidenceStep::PostNegative,
            EvidenceStep::PostPositive,
            EvidenceStep::OutOfBand,
        ];
        assert!(five_step_problems(&steps).is_empty());
        assert_eq!(five_step_problems(&steps[..3]).len(), 2);
        let title = build_title(
            "IDOR",
            "/api/users/{id}/orders",
            "authenticated user",
            "read any customer's order history",
            "for all registered users",
        );
        validate_title(&title).unwrap();
        assert!(validate_title("IDOR vulnerability found").is_err());
        assert!(!find_theoretical_phrasing("this could potentially allow access").is_empty());
        // Lifecycle transitions + candidate map.
        assert!(legal_finding_transition("reported", "triaged"));
        assert!(legal_finding_transition("triaged", "accepted"));
        assert!(legal_finding_transition("accepted", "paid"));
        assert!(legal_finding_transition("paid", "disclosed"));
        assert!(legal_finding_transition("reported", "duplicate"));
        assert!(legal_finding_transition("needs-info", "reported"));
        assert!(!legal_finding_transition("candidate", "paid"));
        assert!(!legal_finding_transition("duplicate", "reported"));
        assert_eq!(
            candidate_to_finding_status(CandidateState::ReportReady),
            "validated"
        );
        assert_eq!(
            finding_status_to_candidate("paid"),
            Some(CandidateState::ReportReady)
        );
        assert_eq!(
            finding_status_to_candidate("duplicate"),
            Some(CandidateState::Rejected)
        );
    }
}
