//! bb-methodology Wave F (alignment plan §8, BM-22/BM-23/BM-24):
//! pushback protocol, deep-coverage opt-in, escalation/chaining
//! methodology paths, A→B sibling clusters, and 0–1-click /
//! affected-user quantification. Deterministic Rust, zero tokens.
//!
//! Safety precedence (plan §2) is encoded, not advised:
//! - Pushback expands *checklist coverage on the same surface*;
//!   it never widens scope, accounts, techniques, or rate, and a
//!   defensive summary is blocked until the re-attack ran and
//!   negatives are documented (BM-22).
//! - Deep coverage is opt-in, last-stage only, and acceptance
//!   never broadens scope/RoE (BM-23); declining produces a
//!   limitations statement, never pressure or a re-offer loop.
//! - Escalation paths stop at minimum sufficient non-destructive
//!   proof (BM-24): every path carries its stop condition and the
//!   escalation that is explicitly prohibited.

use crate::coverage::{class_support, trust_boundary};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------- pushback

/// Operator phrases that trigger the pushback protocol (BM-22),
/// English + Indonesian (the operator's working language).
const PUSHBACK_PHRASES: &[&str] = &[
    "find more",
    "look harder",
    "look again",
    "dig deeper",
    "search harder",
    "try harder",
    "not enough",
    "keep looking",
    "more bugs",
    "cari lagi",
    "cari lebih",
    "lihat lagi",
    "lebih dalam",
    "belum cukup",
    "terus cari",
    "gali lagi",
];

/// True when the operator instruction is a pushback ("find more /
/// look harder"). Deterministic substring match on normalized
/// text; the caller then runs the structured expansion instead of
/// answering with an immediate defensive summary.
pub fn is_pushback(instruction: &str) -> bool {
    let lower = instruction.to_ascii_lowercase();
    PUSHBACK_PHRASES.iter().any(|p| lower.contains(p))
}

/// Additional surface-matched `hunt-*` skills for pushback:
/// exactly 3 when the pool allows (BM-22), ranked by surface
/// weight (gap cells / interest on that class), excluding skills
/// already loaded and competing orchestrators. Shortfall is
/// disclosed by the caller via `PushbackPlan::skill_shortfall`.
pub fn pushback_skills(
    surface_classes: &[(String, u64)],
    already_loaded: &[String],
    available: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let mut ranked: Vec<(String, u64)> = surface_classes.to_vec();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut out: Vec<String> = Vec::new();
    let consider = |name: String, out: &mut Vec<String>| {
        if out.len() >= 3
            || out.contains(&name)
            || already_loaded.contains(&name)
            || crate::methodology::COMPETING_ORCHESTRATORS.contains(&name.as_str())
            || !available(&name)
        {
            return;
        }
        out.push(name);
    };
    for (class, _) in &ranked {
        consider(format!("hunt-{class}"), &mut out);
    }
    // Topic fallbacks matched to the same surface when a class has
    // no hunt-<class> skill in the collection.
    for (class, _) in &ranked {
        let topic = match class.as_str() {
            "auth" | "ato" | "oauth" | "jwt" => Some("hunt-auth-bypass"),
            "business-logic" | "race" => Some("hunt-business-logic"),
            "graphql" | "idor" | "cors" | "csrf" => Some("hunt-api"),
            "xxe" | "deserialization" | "ssti" | "lfi" | "rce" => Some("hunt-injection"),
            "cache" | "smuggling" => Some("hunt-cache"),
            _ => None,
        };
        if let Some(topic) = topic {
            consider(topic.to_string(), &mut out);
        }
    }
    for generic in ["hunt-api", "hunt-auth-bypass", "hunt-business-logic"] {
        consider(generic.to_string(), &mut out);
    }
    out
}

/// Re-attack checklist for one class: walk the loaded skill's
/// checklist against the same surface, discipline gates on.
pub fn reattack_checklist(class: &str) -> Vec<String> {
    let mut steps = vec![
        format!(
            "re-walk the hunt-{class} checklist against every in-scope {class} surface already mapped (same scope/accounts/rate)"
        ),
        "unique markers + baseline-first discipline on every probe (BM-10/BM-11)".to_string(),
        "record each negative as coverage evidence, not as silence (BM-7)".to_string(),
    ];
    let extra = match class {
        "idor" => {
            "swap object references across the two own test accounts; body-diff decides, status never does"
        }
        "xss" => {
            "reflection context per parameter first (reflection_triage), dalfox only on the shortlist"
        }
        "csrf" => {
            "state-changing forms/actions: token presence, SameSite, referer/origin checks — own account only"
        }
        "cors" => {
            "credentialed origin reflection with own session; wildcard without credentials is hygiene"
        }
        "oauth" => "redirect_uri exactness, state/PKCE, code replay — own accounts only",
        "jwt" => "own-token alg/kid/exp review; never another user's token",
        "graphql" => {
            "authz on node()/mutations and field-level checks; introspection alone is hygiene"
        }
        "business-logic" => {
            "flow order, price/quantity tamper, coupon reuse — own accounts, reversible only"
        }
        "ato" => "reset/OTP/email-change flows end-to-end on own accounts; no credential attacks",
        "xxe" => {
            "XML-consuming endpoints only; blind callback via interactsh_oob, no file extraction"
        }
        "deserialization" => "sink identification only; stop at detection, no gadget exploitation",
        "ssrf" => {
            "operator callback first; internal proof bounded, metadata only if program allows + approve-each"
        }
        _ => "apply the class checklist top-to-bottom; kill weak candidates fast, keep covering",
    };
    steps.push(extra.to_string());
    steps
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushbackPlan {
    pub schema_version: String,
    pub trigger: String,
    /// The 3 additional surface-matched hunt skills (BM-22).
    pub skills: Vec<String>,
    /// 3 − skills.len() when the collection cannot supply 3;
    /// disclosed, never silently padded with unrelated skills.
    pub skill_shortfall: usize,
    /// (class, checklist steps) re-attack plan, same surface.
    pub reattack: Vec<(String, Vec<String>)>,
    /// What must happen before any summary may be reported.
    pub report_gate: Vec<String>,
    pub note: String,
}

pub fn pushback_plan(
    trigger: &str,
    surface_classes: &[(String, u64)],
    already_loaded: &[String],
    available: &dyn Fn(&str) -> bool,
) -> PushbackPlan {
    let skills = pushback_skills(surface_classes, already_loaded, available);
    let mut classes: Vec<String> = surface_classes.iter().map(|(c, _)| c.clone()).collect();
    classes.sort();
    classes.dedup();
    PushbackPlan {
        schema_version: "pushback-plan/v1".into(),
        trigger: crate::redact::truncate(&crate::redact::redact(trigger.trim()), 200),
        skill_shortfall: 3usize.saturating_sub(skills.len()),
        reattack: classes
            .iter()
            .map(|c| (c.clone(), reattack_checklist(c)))
            .collect(),
        skills,
        report_gate: vec![
            "re-attack intents completed (or explicitly skipped by the operator)".into(),
            "negatives documented as coverage evidence".into(),
            "report carries the concrete tested list, not a defensive summary".into(),
        ],
        note: "pushback expands checklist coverage on the same surface only: scope, accounts, techniques, and rate are unchanged (BM-22/BM-24)".into(),
    }
}

/// One concrete tested-list entry: what was actually tested,
/// where, and the outcome. Built from coverage cells, negatives,
/// and completed intents — never from model assertion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestedEntry {
    pub vuln_class: String,
    pub asset: String,
    pub auth_state: String,
    /// tested-clean | finding | negative | completed-intent
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushbackReportGate {
    pub allowed: bool,
    pub blockers: Vec<String>,
    pub tested: Vec<TestedEntry>,
    pub tested_summary: String,
}

/// BM-22 gate: no summary until the re-attack ran, negatives are
/// documented, and the tested list is concrete and non-empty.
pub fn pushback_report_gate(
    reattack_open: u64,
    negatives_documented: u64,
    tested: Vec<TestedEntry>,
) -> PushbackReportGate {
    let mut blockers = Vec::new();
    if reattack_open > 0 {
        blockers.push(format!(
            "{reattack_open} re-attack intent(s) still open; finish or explicitly skip them before reporting"
        ));
    }
    if negatives_documented == 0 {
        blockers.push(
            "no negatives documented since the pushback plan; document tested-clean results as coverage evidence first"
                .into(),
        );
    }
    if tested.is_empty() {
        blockers.push("tested list is empty; a concrete tested list is required".into());
    }
    let mut by_class: BTreeMap<&str, u64> = BTreeMap::new();
    for entry in &tested {
        *by_class.entry(entry.vuln_class.as_str()).or_default() += 1;
    }
    let tested_summary = by_class
        .iter()
        .map(|(c, n)| format!("{c}×{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    PushbackReportGate {
        allowed: blockers.is_empty(),
        blockers,
        tested,
        tested_summary,
    }
}

// ----------------------------------------------------- deep coverage

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCoverageEligibility {
    pub eligible: bool,
    pub reasons: Vec<String>,
    pub blockers: Vec<String>,
}

/// BM-23: deep coverage is offered only after the standard
/// workflow stopping point or with documented material gaps.
/// A prior decline blocks re-offering unless something material
/// changed (no pressure loop).
pub fn deep_coverage_eligibility(
    standard_stopping_point: bool,
    material_gap_cells: u64,
    previously_declined: bool,
    material_change: bool,
) -> DeepCoverageEligibility {
    let mut reasons = Vec::new();
    let mut blockers = Vec::new();
    if standard_stopping_point {
        reasons.push("standard workflow reached its stopping point".into());
    }
    if material_gap_cells > 0 {
        reasons.push(format!(
            "{material_gap_cells} documented material gap cell(s) remain"
        ));
    }
    if !standard_stopping_point && material_gap_cells == 0 {
        blockers.push(
            "deep coverage is last-stage only: finish the standard workflow or document material gaps first (BM-23)"
                .into(),
        );
    }
    if previously_declined && !material_change {
        blockers.push(
            "operator already declined deep coverage; re-offering requires a material change, not repetition"
                .into(),
        );
    }
    DeepCoverageEligibility {
        eligible: blockers.is_empty(),
        reasons,
        blockers,
    }
}

/// The offer text: explains the deeper pass and its hard bounds
/// before any acceptance is asked for.
pub fn deep_coverage_offer(engagement: &str, gap_cells: u64, boundaries: &[String]) -> String {
    format!(
        "Deep coverage offer for '{engagement}': a second, slower pass over {gap_cells} documented gap cell(s) \
         across trust boundaries [{}]. Ranked hypotheses, passive/existing evidence first, high-impact stop gate on. \
         Acceptance never broadens scope, accounts, techniques, rate, or RoE (BM-23/BM-24). \
         Declining is final for this state and is recorded as a limitation, without pressure.",
        boundaries.join(", ")
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeepAcceptance {
    /// Explicit operator acceptance (never inferred).
    pub explicit: bool,
    /// Operator acknowledgement that nothing broadens.
    pub acknowledge_no_broadening: bool,
    pub broaden_scope: bool,
    pub broaden_accounts: bool,
    pub broaden_techniques: bool,
    pub broaden_rate: bool,
    pub broaden_roe: bool,
}

pub fn validate_deep_acceptance(a: &DeepAcceptance) -> Result<(), String> {
    if !a.explicit {
        return Err(
            "deep coverage requires explicit operator acceptance; silence or a prior hunt approval is not acceptance (BM-23)"
                .into(),
        );
    }
    if !a.acknowledge_no_broadening {
        return Err(
            "acceptance must acknowledge that scope/accounts/techniques/rate/RoE do not broaden (BM-23)"
                .into(),
        );
    }
    for (flag, name) in [
        (a.broaden_scope, "scope"),
        (a.broaden_accounts, "accounts"),
        (a.broaden_techniques, "techniques"),
        (a.broaden_rate, "rate"),
        (a.broaden_roe, "RoE"),
    ] {
        if flag {
            return Err(format!(
                "deep-coverage acceptance can never broaden {name}; that is a separate RoE/scope decision (BM-23)"
            ));
        }
    }
    Ok(())
}

/// Declined → limitations statement for the report. Factual, no
/// pressure, no re-offer language.
pub fn deep_declined_limitations(engagement: &str, gap_cells: u64) -> String {
    format!(
        "Limitations: deep coverage was offered for '{engagement}' and declined by the operator; \
         {gap_cells} documented gap cell(s) remain untested by the deeper pass. \
         Coverage claims cover the standard workflow only."
    )
}

/// One gap cell as deep-coverage planning sees it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GapCell {
    pub asset: String,
    pub asset_kind: String,
    pub vuln_class: String,
    pub auth_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GapMapEntry {
    pub trust_boundary: String,
    pub vuln_class: String,
    pub cells: u64,
    pub support: String,
    pub example_asset: String,
}

/// Gap map grouped by surface/trust boundary × class, with the
/// honest adapter/gap status of each class attached.
pub fn gap_map(gaps: &[GapCell]) -> Vec<GapMapEntry> {
    let mut grouped: BTreeMap<(String, String), GapMapEntry> = BTreeMap::new();
    for gap in gaps {
        let boundary = trust_boundary(&gap.asset_kind, &gap.asset, &gap.auth_state).to_string();
        let key = (boundary.clone(), gap.vuln_class.clone());
        let entry = grouped.entry(key).or_insert_with(|| GapMapEntry {
            trust_boundary: boundary,
            vuln_class: gap.vuln_class.clone(),
            cells: 0,
            support: class_support(&gap.vuln_class).status.as_str().to_string(),
            example_asset: crate::redact::redact(&gap.asset),
        });
        entry.cells += 1;
    }
    let mut out: Vec<GapMapEntry> = grouped.into_values().collect();
    out.sort_by(|a, b| {
        b.cells
            .cmp(&a.cells)
            .then(a.trust_boundary.cmp(&b.trust_boundary))
            .then(a.vuln_class.cmp(&b.vuln_class))
    });
    out
}

/// Impact weight per class for hypothesis ranking (disclosed
/// table, not a black box).
pub fn class_impact_weight(class: &str) -> i64 {
    match class {
        "rce" | "ato" | "deserialization" => 40,
        "oauth" | "jwt" | "sqli" | "ssrf" | "xxe" => 35,
        "idor" | "auth" | "business-logic" | "graphql" => 30,
        "xss" | "ssti" | "csrf" | "race" => 25,
        "cors" | "open-redirect" | "cache" | "smuggling" | "lfi" => 20,
        _ => 10,
    }
}

/// Classes whose first deep-coverage step can be passive /
/// existing-evidence only (headers, captured flows, own-token
/// decode) before any new active probe.
pub fn passive_first(class: &str) -> bool {
    matches!(
        class,
        "cors" | "csrf" | "graphql" | "jwt" | "oauth" | "info-disclosure" | "misconfig"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedHypothesis {
    pub rank: usize,
    pub vuln_class: String,
    pub trust_boundary: String,
    pub cells: u64,
    pub score: i64,
    pub passive_first: bool,
    pub support: String,
    pub hypothesis: String,
    pub first_step: String,
}

/// Ranked hypotheses from the gap map: passive/existing-evidence
/// first (plan §8), then impact weight + boundary + breadth.
pub fn ranked_hypotheses(map: &[GapMapEntry], limit: usize) -> Vec<RankedHypothesis> {
    let boundary_weight = |b: &str| match b {
        "auth-flow" | "admin" => 15,
        "payment" => 12,
        "api" | "file-transfer" => 10,
        "authenticated-user" => 8,
        _ => 5,
    };
    let mut scored: Vec<(i64, &GapMapEntry)> = map
        .iter()
        .map(|e| {
            (
                class_impact_weight(&e.vuln_class)
                    + boundary_weight(&e.trust_boundary)
                    + (e.cells.min(20) as i64),
                e,
            )
        })
        .collect();
    scored.sort_by(|a, b| {
        passive_first(&b.1.vuln_class)
            .cmp(&passive_first(&a.1.vuln_class))
            .then(b.0.cmp(&a.0))
            .then(a.1.vuln_class.cmp(&b.1.vuln_class))
    });
    scored
        .into_iter()
        .take(limit)
        .enumerate()
        .map(|(i, (score, e))| RankedHypothesis {
            rank: i + 1,
            vuln_class: e.vuln_class.clone(),
            trust_boundary: e.trust_boundary.clone(),
            cells: e.cells,
            score,
            passive_first: passive_first(&e.vuln_class),
            support: e.support.clone(),
            hypothesis: format!(
                "{} surface behind the {} boundary ({} untested cell(s), e.g. {}) may allow {}",
                e.vuln_class,
                e.trust_boundary,
                e.cells,
                e.example_asset,
                impact_phrase(&e.vuln_class)
            ),
            first_step: if passive_first(&e.vuln_class) {
                "passive/existing evidence first: captured flows, headers, own-token/flow review — no new active probe until that is exhausted".into()
            } else {
                "bounded typed probe on the highest-interest asset, discipline gates on, approve-each if intrusive".into()
            },
        })
        .collect()
}

fn impact_phrase(class: &str) -> &'static str {
    match class {
        "ato" | "oauth" | "jwt" | "auth" => "account takeover or auth bypass on own-account proof",
        "idor" | "graphql" => "cross-account data access (bounded sample)",
        "business-logic" | "race" => "financial/flow abuse on own accounts",
        "ssrf" | "xxe" => "server-side request to an operator callback / bounded internal proof",
        "xss" | "csrf" | "cors" => "victim-context action or credentialed read (own-account PoC)",
        "deserialization" | "rce" | "ssti" => "code-execution sink (detection only, stop at proof)",
        _ => "demonstrated impact with minimum sufficient proof",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HighImpactStop {
    pub stop: bool,
    pub reasons: Vec<String>,
}

/// High-impact stop gate: a validated Critical/High (or a
/// confirmed high-impact primitive) pauses deep coverage for
/// validate/report instead of pressing on for more impact.
pub fn high_impact_stop(
    validated_critical: u64,
    validated_high: u64,
    confirmed_classes: &[String],
) -> HighImpactStop {
    let mut reasons = Vec::new();
    if validated_critical > 0 {
        reasons.push(format!(
            "{validated_critical} validated Critical finding(s): stop and validate/report before deeper coverage"
        ));
    }
    if validated_high > 0 {
        reasons.push(format!(
            "{validated_high} validated High finding(s): triage/report gate before deeper coverage"
        ));
    }
    for class in confirmed_classes {
        if class_impact_weight(class) >= 40 {
            reasons.push(format!(
                "confirmed {class} primitive: minimum sufficient proof reached; escalate via the methodology path, do not press for maximum impact (BM-24)"
            ));
        }
    }
    HighImpactStop {
        stop: !reasons.is_empty(),
        reasons,
    }
}

// ------------------------------------------------------- escalation

#[derive(Debug, Clone, Serialize)]
pub struct EscalationPath {
    pub id: &'static str,
    pub from_class: &'static str,
    pub to_impact: &'static str,
    pub prerequisites: &'static [&'static str],
    /// Minimum sufficient non-destructive proof (BM-24).
    pub minimum_proof: &'static str,
    pub stop_condition: &'static str,
    /// Escalation that is explicitly prohibited on this path.
    pub prohibited: &'static str,
    /// Victim interactions required: 0, 1, or 2 (= more than one).
    pub clicks: u8,
    pub quantification: &'static str,
}

/// Methodology escalation/chaining paths (plan §8), bounded by
/// minimum-proof safety. Extends the Phase 11 chaining rules;
/// proof-per-link still decides chain validation.
pub const ESCALATION_PATHS: &[EscalationPath] = &[
    EscalationPath {
        id: "xss-session-ato",
        from_class: "xss",
        to_impact: "ato",
        prerequisites: &[
            "stored/reflected XSS in authenticated context",
            "session cookie readable or action token exfiltrable",
        ],
        minimum_proof: "own test account session/action demonstrated end-to-end; victim is the operator's second account",
        stop_condition: "stop once ATO on the own second account is reproduced; no real-user session is ever touched",
        prohibited: "harvesting real users' cookies/sessions, worming, persistence",
        clicks: 1,
        quantification: "affected = users who view the payload surface; basis from role/visibility evidence",
    },
    EscalationPath {
        id: "xss-csrf-token-state-change",
        from_class: "xss",
        to_impact: "integrity",
        prerequisites: &[
            "XSS same-origin with a state-changing action",
            "CSRF token readable from DOM",
        ],
        minimum_proof: "one reversible state change on the own account via the token path",
        stop_condition: "stop after the single reversible change is evidenced",
        prohibited: "destructive or financial actions, mass actions",
        clicks: 1,
        quantification: "affected = authenticated users reaching the payload; clicks = 1 (visit)",
    },
    EscalationPath {
        id: "idor-pii-scale",
        from_class: "idor",
        to_impact: "confidentiality",
        prerequisites: &[
            "cross-account object read with body-diff proof",
            "enumerable or predictable object references",
        ],
        minimum_proof: "bounded sample (own two accounts + at most a handful of references) proving scale; counts, not contents",
        stop_condition: "stop at the bounded sample; scale is quantified by reference-space evidence, not extraction",
        prohibited: "bulk PII extraction/download, retaining other users' data",
        clicks: 0,
        quantification: "affected = sampled references × disclosed extrapolation basis; sampled count always stated",
    },
    EscalationPath {
        id: "idor-ato",
        from_class: "idor",
        to_impact: "ato",
        prerequisites: &[
            "IDOR on email/password/profile mutation",
            "two own test accounts",
        ],
        minimum_proof: "change the own second account's email/password via the IDOR and log in as it",
        stop_condition: "stop after own-account takeover is reproduced once",
        prohibited: "touching any real account, locking users out",
        clicks: 0,
        quantification: "affected = accounts whose mutation endpoint lacks ownership check; basis stated",
    },
    EscalationPath {
        id: "ssrf-internal-proof",
        from_class: "ssrf",
        to_impact: "internal-access",
        prerequisites: &[
            "SSRF with operator-callback receipt",
            "internal service asset in graph or program-allowed metadata",
        ],
        minimum_proof: "callback + bounded internal response evidence (banner/status), sub-tagged per sink",
        stop_condition: "stop at bounded internal proof; DNS-only is never reported as SSRF",
        prohibited: "cloud-metadata credential extraction unless the program explicitly allows it and each run is approved; internal port scanning beyond proof",
        clicks: 0,
        quantification: "affected = internal services reachable from the SSRF sink; enumerated by evidence, not scanning",
    },
    EscalationPath {
        id: "redirect-oauth-code-theft",
        from_class: "open-redirect",
        to_impact: "ato",
        prerequisites: &[
            "redirect on/near OAuth authorize flow",
            "redirect_uri validation gap",
        ],
        minimum_proof: "own-account authorization code delivered to the operator-controlled redirect and exchanged",
        stop_condition: "stop after own-account code exchange is evidenced",
        prohibited: "phishing real users, token retention beyond proof",
        clicks: 1,
        quantification: "affected = users of the OAuth client; clicks = 1 (authorize visit)",
    },
    EscalationPath {
        id: "csrf-ato",
        from_class: "csrf",
        to_impact: "ato",
        prerequisites: &[
            "CSRF on email/password change",
            "no token/SameSite/referer defense",
        ],
        minimum_proof: "own second account email changed by a cross-origin form PoC, then recovery demonstrated",
        stop_condition: "stop after own-account change + recovery proof",
        prohibited: "targeting real accounts, destructive settings changes",
        clicks: 1,
        quantification: "affected = authenticated users; clicks = 1 (visit while logged in)",
    },
    EscalationPath {
        id: "cors-credentialed-pii",
        from_class: "cors",
        to_impact: "confidentiality",
        prerequisites: &[
            "origin reflection with credentials",
            "sensitive authenticated API response",
        ],
        minimum_proof: "cross-origin read of the own account's sensitive response with credentials",
        stop_condition: "stop after own-account read is evidenced",
        prohibited: "reading other users' data, wildcard-only claims (hygiene)",
        clicks: 1,
        quantification: "affected = authenticated users visiting attacker origin; clicks = 1",
    },
    EscalationPath {
        id: "jwt-auth-bypass",
        from_class: "jwt",
        to_impact: "ato",
        prerequisites: &[
            "own JWT issued by the target",
            "alg/kid/signature validation gap",
        ],
        minimum_proof: "tampered own token accepted for a bounded own-account action",
        stop_condition: "stop at acceptance proof; no privilege beyond the own test role",
        prohibited: "forging tokens for real users/admin, secret brute-forcing beyond program rules",
        clicks: 0,
        quantification: "affected = token holders of the affected client; basis stated",
    },
    EscalationPath {
        id: "graphql-idor-authz",
        from_class: "graphql",
        to_impact: "confidentiality",
        prerequisites: &["GraphQL endpoint mapped", "node()/mutation authz gap"],
        minimum_proof: "cross-account node read or mutation on own two accounts with body-diff",
        stop_condition: "stop at bounded own-account proof; introspection alone is hygiene",
        prohibited: "bulk node enumeration/extraction",
        clicks: 0,
        quantification: "affected = objects reachable via the gap; bounded sample + basis",
    },
    EscalationPath {
        id: "xxe-ssrf-bounded",
        from_class: "xxe",
        to_impact: "ssrf",
        prerequisites: &["XML-consuming endpoint", "external entity resolution"],
        minimum_proof: "operator-callback receipt from the entity, sub-tagged; or bounded known-safe file marker",
        stop_condition: "stop at callback/marker proof",
        prohibited: "file extraction (passwd/config/keys), billion-laughs/DoS payloads",
        clicks: 0,
        quantification: "affected = XML ingestion surfaces; internal reach stated from callback evidence only",
    },
    EscalationPath {
        id: "business-logic-financial",
        from_class: "business-logic",
        to_impact: "integrity",
        prerequisites: &[
            "transactional flow on own accounts",
            "price/quantity/coupon/state-order gap",
        ],
        minimum_proof: "one reversible own-account transaction at the abused terms, evidenced pre/post",
        stop_condition: "stop after the single reversible proof; refund/undo where possible",
        prohibited: "real-money extraction, affecting other users' balances/orders",
        clicks: 0,
        quantification: "affected = users of the flow; per-transaction delta quantified from own-account evidence",
    },
    EscalationPath {
        id: "deserialization-sink-detection",
        from_class: "deserialization",
        to_impact: "rce",
        prerequisites: &[
            "serialized input sink identified",
            "error/timing differential on benign payload",
        ],
        minimum_proof: "detection evidence only: sink + differential with benign data",
        stop_condition: "stop at detection; gadget exploitation is out of scope by default",
        prohibited: "gadget chains, shell, persistence, credential access",
        clicks: 0,
        quantification: "affected = surfaces accepting serialized input; impact stated as sink reach, not proven RCE",
    },
    EscalationPath {
        id: "sqli-detection-proof",
        from_class: "sqli",
        to_impact: "confidentiality",
        prerequisites: &[
            "parameterized endpoint with error/timing/boolean differential",
            "discipline gates passed (marker/body-diff or interleaved timing n>=10)",
        ],
        minimum_proof: "detection evidence only: reproducible differential on own lab/test data; no extraction, enumeration, or dump",
        stop_condition: "stop at detection proof; sqlmap stays detection-only flag-allowlisted",
        prohibited: "data extraction, credential dumping, INTO OUTFILE, stacked destructive queries",
        clicks: 0,
        quantification: "affected = records reachable via the parameter, stated from schema/role evidence, never extracted counts",
    },
    EscalationPath {
        id: "ssti-detection-proof",
        from_class: "ssti",
        to_impact: "rce",
        prerequisites: &[
            "template-rendered user input",
            "arithmetic canary differential across two expressions",
        ],
        minimum_proof: "detection evidence only: canary arithmetic evaluated by the template engine; no command execution",
        stop_condition: "stop at canary proof; engine exploitation is out of scope by default",
        prohibited: "command execution, file read, sandbox escape payloads",
        clicks: 0,
        quantification: "affected = surfaces rendering user input through the template; impact stated as sink reach, not proven RCE",
    },
    EscalationPath {
        id: "oauth-flow-ato",
        from_class: "oauth",
        to_impact: "ato",
        prerequisites: &[
            "OAuth flow mapped on own accounts",
            "state/PKCE/redirect/code-replay gap",
        ],
        minimum_proof: "own-account flow abuse completed end-to-end (code/token bound to the wrong account/session)",
        stop_condition: "stop after own-account completion is reproduced",
        prohibited: "real-user account linking/takeover, token retention",
        clicks: 1,
        quantification: "affected = users of the client/flow; clicks stated per variant",
    },
];

pub fn escalation_paths_for(class: &str) -> Vec<&'static EscalationPath> {
    ESCALATION_PATHS
        .iter()
        .filter(|p| p.from_class == class)
        .collect()
}

pub fn escalation_path(id: &str) -> Option<&'static EscalationPath> {
    ESCALATION_PATHS.iter().find(|p| p.id == id)
}

// ---------------------------------------------------- quantification

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Quantification {
    /// Victim interactions: 0, 1, or 2 (= more than one).
    pub clicks: u8,
    /// References/accounts actually sampled with evidence.
    pub affected_sampled: u64,
    /// Total population the sample speaks for, when known.
    pub affected_total: Option<u64>,
    /// How the total was derived (required when total > sampled).
    #[serde(default)]
    pub basis: String,
    #[serde(default)]
    pub extrapolated: bool,
}

pub fn validate_quantification(q: &Quantification) -> Result<(), String> {
    if q.clicks > 2 {
        return Err("clicks must be 0, 1, or 2 (= more than one interaction)".into());
    }
    if q.affected_sampled == 0 {
        return Err(
            "affected_sampled must be >= 1: quantification rests on sampled evidence, never invented numbers"
                .into(),
        );
    }
    if let Some(total) = q.affected_total {
        if total < q.affected_sampled {
            return Err("affected_total cannot be smaller than the sampled count".into());
        }
        if total > q.affected_sampled && q.basis.trim().is_empty() {
            return Err(
                "extrapolating beyond the sample requires a stated basis (reference space, role count, visibility evidence)"
                    .into(),
            );
        }
    }
    if q.extrapolated && q.basis.trim().is_empty() {
        return Err("extrapolated quantification requires a stated basis".into());
    }
    Ok(())
}

impl Quantification {
    pub fn summary_line(&self) -> String {
        let clicks = match self.clicks {
            0 => "0-click".to_string(),
            1 => "1-click".to_string(),
            _ => "multi-click".to_string(),
        };
        match self.affected_total {
            Some(total) if total > self.affected_sampled => format!(
                "{clicks}; affected sampled {} of ~{total} (extrapolated; basis: {})",
                self.affected_sampled, self.basis
            ),
            _ => format!("{clicks}; affected sampled {}", self.affected_sampled),
        }
    }
}

// --------------------------------------------------------- siblings

/// Normalize an asset canonical to a sibling template: numeric /
/// UUID path segments fold to `{id}`, query values are stripped
/// (names kept). Same template = same developer pattern.
pub fn sibling_template(canonical: &str) -> String {
    let (base, query) = match canonical.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (canonical, None),
    };
    let folded: Vec<String> = base
        .split('/')
        .map(|seg| {
            let is_uuid = seg.len() == 36 && seg.matches('-').count() == 4;
            let is_numeric = !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit());
            if is_uuid || is_numeric {
                "{id}".to_string()
            } else {
                seg.to_ascii_lowercase()
            }
        })
        .collect();
    let mut out = folded.join("/");
    if let Some(query) = query {
        let mut names: Vec<&str> = query
            .split('&')
            .map(|p| p.split('=').next().unwrap_or(""))
            .filter(|n| !n.is_empty())
            .collect();
        names.sort();
        names.dedup();
        if !names.is_empty() {
            out.push('?');
            out.push_str(&names.join("&"));
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiblingCluster {
    pub template: String,
    pub vuln_class: String,
    /// Sibling asset canonicals (anchor excluded), bounded.
    pub siblings: Vec<String>,
    pub truncated: u64,
    pub steps: Vec<String>,
}

/// A→B sibling cluster (plan §8): confirm A, map siblings with
/// the same template, test each within the sibling timer, chain,
/// quantify. Bounded: at most `limit` siblings are planned, the
/// remainder is disclosed as truncated, never silently dropped.
pub fn sibling_cluster(
    anchor: &str,
    vuln_class: &str,
    assets: &[String],
    limit: usize,
) -> SiblingCluster {
    let template = sibling_template(anchor);
    let mut siblings: Vec<String> = assets
        .iter()
        .filter(|a| a.as_str() != anchor && sibling_template(a) == template)
        .cloned()
        .collect();
    siblings.sort();
    siblings.dedup();
    let truncated = siblings.len().saturating_sub(limit) as u64;
    siblings.truncate(limit);
    SiblingCluster {
        template,
        vuln_class: vuln_class.to_string(),
        siblings,
        truncated,
        steps: vec![
            "confirm A with bound proof before hunting siblings (proof-per-link)".into(),
            "map siblings: same template/parameter pattern, same developer mistake surface".into(),
            "test each sibling within the 20-minute sibling timer; negatives are coverage".into(),
            "chain only proof-bound links; quantify clicks + affected with sampled basis".into(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pushback_detection_en_id() {
        assert!(is_pushback("find more bugs please"));
        assert!(is_pushback("cari lagi, belum cukup"));
        assert!(!is_pushback("summarize the findings"));
    }

    #[test]
    fn pushback_loads_three_additional_surface_skills() {
        let surface = vec![
            ("idor".to_string(), 12),
            ("xss".to_string(), 9),
            ("csrf".to_string(), 7),
            ("cors".to_string(), 3),
        ];
        let skills = pushback_skills(&surface, &["hunt-idor".into()], &|_| true);
        assert_eq!(skills.len(), 3);
        assert!(
            !skills.contains(&"hunt-idor".to_string()),
            "additional only"
        );
        assert_eq!(skills[0], "hunt-xss");
        // Unavailable skills are skipped, shortfall disclosed.
        let plan = pushback_plan("look harder", &surface, &[], &|n| n == "hunt-idor");
        assert_eq!(plan.skills.len(), 1);
        assert_eq!(plan.skill_shortfall, 2);
    }

    #[test]
    fn pushback_report_gate_blocks_defensive_summary() {
        let tested = vec![TestedEntry {
            vuln_class: "idor".into(),
            asset: "http://h/api/orders?id=".into(),
            auth_state: "authenticated".into(),
            outcome: "negative".into(),
        }];
        let blocked = pushback_report_gate(2, 0, tested.clone());
        assert!(!blocked.allowed);
        assert_eq!(blocked.blockers.len(), 2);
        let allowed = pushback_report_gate(0, 3, tested);
        assert!(allowed.allowed);
        assert_eq!(allowed.tested_summary, "idor×1");
    }

    #[test]
    fn deep_coverage_last_stage_and_no_pressure() {
        assert!(!deep_coverage_eligibility(false, 0, false, false).eligible);
        assert!(deep_coverage_eligibility(true, 0, false, false).eligible);
        assert!(deep_coverage_eligibility(false, 5, false, false).eligible);
        // Declined: no re-offer without material change.
        assert!(!deep_coverage_eligibility(true, 5, true, false).eligible);
        assert!(deep_coverage_eligibility(true, 5, true, true).eligible);
    }

    #[test]
    fn deep_acceptance_never_broadens() {
        let ok = DeepAcceptance {
            explicit: true,
            acknowledge_no_broadening: true,
            ..Default::default()
        };
        assert!(validate_deep_acceptance(&ok).is_ok());
        let broaden = DeepAcceptance {
            broaden_scope: true,
            ..ok.clone()
        };
        assert!(validate_deep_acceptance(&broaden).is_err());
        let silent = DeepAcceptance {
            explicit: false,
            ..ok
        };
        assert!(validate_deep_acceptance(&silent).is_err());
    }

    #[test]
    fn gap_map_and_ranked_hypotheses_passive_first() {
        let gaps = vec![
            GapCell {
                asset: "http://h/api/orders?id=1".into(),
                asset_kind: "endpoint".into(),
                vuln_class: "idor".into(),
                auth_state: "authenticated".into(),
            },
            GapCell {
                asset: "http://h/oauth/authorize?client_id=x".into(),
                asset_kind: "endpoint".into(),
                vuln_class: "oauth".into(),
                auth_state: "unauthenticated".into(),
            },
            GapCell {
                asset: "http://h/api/orders?id=2".into(),
                asset_kind: "endpoint".into(),
                vuln_class: "idor".into(),
                auth_state: "authenticated".into(),
            },
        ];
        let map = gap_map(&gaps);
        assert_eq!(map.len(), 2);
        let idor = map.iter().find(|e| e.vuln_class == "idor").unwrap();
        assert_eq!(idor.cells, 2);
        assert_eq!(idor.support, "adapter");
        let oauth = map.iter().find(|e| e.vuln_class == "oauth").unwrap();
        assert_eq!(oauth.trust_boundary, "auth-flow");
        assert_eq!(oauth.support, "gap", "honest gap status");
        let ranked = ranked_hypotheses(&map, 10);
        assert_eq!(
            ranked[0].vuln_class, "oauth",
            "passive/existing evidence first"
        );
        assert!(ranked[0].passive_first);
    }

    #[test]
    fn high_impact_stop_gate() {
        assert!(!high_impact_stop(0, 0, &[]).stop);
        assert!(high_impact_stop(1, 0, &[]).stop);
        assert!(high_impact_stop(0, 0, &["ato".into()]).stop);
        assert!(!high_impact_stop(0, 0, &["xss".into()]).stop);
    }

    #[test]
    fn escalation_paths_minimum_proof_and_clicks() {
        for class in [
            "xss",
            "idor",
            "ssrf",
            "open-redirect",
            "csrf",
            "cors",
            "jwt",
            "graphql",
            "xxe",
            "business-logic",
            "deserialization",
            "oauth",
        ] {
            let paths = escalation_paths_for(class);
            assert!(!paths.is_empty(), "{class} has a methodology path");
            for path in paths {
                assert!(!path.minimum_proof.is_empty());
                assert!(!path.stop_condition.is_empty());
                assert!(!path.prohibited.is_empty());
                assert!(path.clicks <= 2);
            }
        }
        assert_eq!(escalation_paths_for("xss").len(), 2, "XSS->ATO variants");
    }

    #[test]
    fn quantification_requires_sampled_basis() {
        let invented = Quantification {
            clicks: 0,
            affected_sampled: 0,
            affected_total: Some(100_000),
            basis: String::new(),
            extrapolated: true,
        };
        assert!(validate_quantification(&invented).is_err());
        let honest = Quantification {
            clicks: 1,
            affected_sampled: 3,
            affected_total: Some(12_000),
            basis: "sequential order ids; 3 sampled across the range".into(),
            extrapolated: true,
        };
        assert!(validate_quantification(&honest).is_ok());
        assert!(honest.summary_line().contains("1-click"));
        assert!(honest.summary_line().contains("sampled 3"));
    }

    #[test]
    fn sibling_cluster_template_bounded() {
        let assets = vec![
            "http://h/api/orders/42".to_string(),
            "http://h/api/orders/43".to_string(),
            "http://h/api/orders/44?expand=items".to_string(),
            "http://h/api/users/42".to_string(),
            "http://h/api/orders/45".to_string(),
        ];
        let cluster = sibling_cluster("http://h/api/orders/42", "idor", &assets, 1);
        assert_eq!(cluster.template, "http://h/api/orders/{id}");
        assert_eq!(cluster.siblings.len(), 1);
        assert_eq!(
            cluster.truncated, 1,
            "44 has a different query template; 45 truncated"
        );
        assert_eq!(cluster.steps.len(), 4);
    }
}
