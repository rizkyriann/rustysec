//! bb-methodology Wave D platform reporting (alignment plan §6,
//! BM-17/BM-18): HAR sanitization verified by search, and
//! platform-shaped reports (HackerOne narrative, Bugcrowd
//! VRT/severity-request, Intigriti severity/video notes,
//! Immunefi PoC-first) with deterministic shape checks — title
//! formula, impact-first first sentence, exact request/response,
//! quantified impact, CVSS matching demonstrated impact,
//! remediation 1–2 sentences, <600 words, banned theoretical
//! phrasing blocked. Rendering is offline and zero-token; a
//! report that fails a check is not rendered as submittable.

use rustysec_core::methodology::Platform;
use rustysec_core::triage::{
    Severity, build_title, find_theoretical_phrasing, hygiene_violations, redact_export,
    sentence_count, validate_title, word_count,
};
use serde::{Deserialize, Serialize};

pub const MAX_PLATFORM_REPORT_WORDS: usize = 600;

// ------------------------------------------------------------ HAR

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarSanitizeReport {
    pub entries: usize,
    pub redactions: usize,
    /// Verified by search: no original secret value and no
    /// hygiene violation remains in the sanitized HAR.
    pub verified: bool,
    pub remaining: Vec<String>,
}

const HAR_SECRET_HEADERS: &[&str] = &[
    "cookie",
    "set-cookie",
    "authorization",
    "x-csrf-token",
    "csrf-token",
    "x-api-key",
    "x-auth-token",
];
const HAR_SECRET_PARAMS: &[&str] = &[
    "password",
    "passwd",
    "token",
    "access_token",
    "auth_token",
    "api_key",
    "apikey",
    "secret",
    "session",
    "sessionid",
    "csrf",
    "csrf_token",
];

fn redact_named_array(
    items: Option<&mut Vec<serde_json::Value>>,
    secret_names: &[&str],
    secrets: &mut Vec<String>,
    redactions: &mut usize,
    keep: &[String],
) {
    let Some(items) = items else { return };
    for item in items.iter_mut() {
        let name = item
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if let Some(value) = item.get_mut("value")
            && let Some(text) = value.as_str()
        {
            if secret_names.contains(&name.as_str()) {
                if text.len() >= 4 && text != "<REDACTED>" {
                    secrets.push(text.to_string());
                    *redactions += 1;
                }
                *value = serde_json::Value::String("<REDACTED>".into());
            } else {
                let cleaned = redact_export(text, keep);
                if cleaned != text {
                    *redactions += 1;
                    *value = serde_json::Value::String(cleaned);
                }
            }
        }
    }
}

/// Sanitize a HAR document (parsed JSON): Cookie/Set-Cookie/
/// Authorization/CSRF headers, cookie arrays, secret query/post
/// params, and PII in bodies are redacted; trace IDs, timestamps,
/// endpoint/method, and field shapes stay. Verification searches
/// the serialized result for every original secret value and
/// re-runs the hygiene gate — a leak fails closed.
pub fn sanitize_har(
    har: &mut serde_json::Value,
    keep: &[String],
) -> Result<HarSanitizeReport, String> {
    let entries = har
        .get_mut("log")
        .and_then(|log| log.get_mut("entries"))
        .and_then(|e| e.as_array_mut())
        .ok_or("not a HAR document: log.entries array missing")?;
    let entry_count = entries.len();
    let mut secrets: Vec<String> = Vec::new();
    let mut redactions = 0usize;
    for entry in entries.iter_mut() {
        for side in ["request", "response"] {
            let Some(message) = entry.get_mut(side) else {
                continue;
            };
            // URL query secrets (request side) via redact_export
            // on the whole URL would mangle kept params; params
            // arrays below carry the structured form.
            if let Some(url) = message.get_mut("url")
                && let Some(text) = url.as_str()
            {
                let cleaned = redact_export(text, keep);
                if cleaned != text {
                    redactions += 1;
                    *url = serde_json::Value::String(cleaned);
                }
            }
            redact_named_array(
                message.get_mut("headers").and_then(|h| h.as_array_mut()),
                HAR_SECRET_HEADERS,
                &mut secrets,
                &mut redactions,
                keep,
            );
            // Every cookie value is session material by default.
            if let Some(cookies) = message.get_mut("cookies").and_then(|c| c.as_array_mut()) {
                for cookie in cookies.iter_mut() {
                    if let Some(value) = cookie.get_mut("value")
                        && let Some(text) = value.as_str()
                        && text.len() >= 4
                        && text != "<REDACTED>"
                    {
                        secrets.push(text.to_string());
                        redactions += 1;
                        *value = serde_json::Value::String("<REDACTED>".into());
                    }
                }
            }
            redact_named_array(
                message
                    .get_mut("queryString")
                    .and_then(|q| q.as_array_mut()),
                HAR_SECRET_PARAMS,
                &mut secrets,
                &mut redactions,
                keep,
            );
            if let Some(post) = message.get_mut("postData") {
                redact_named_array(
                    post.get_mut("params").and_then(|p| p.as_array_mut()),
                    HAR_SECRET_PARAMS,
                    &mut secrets,
                    &mut redactions,
                    keep,
                );
                if let Some(text) = post.get_mut("text")
                    && let Some(body) = text.as_str()
                {
                    let cleaned = redact_export(body, keep);
                    if cleaned != body {
                        redactions += 1;
                        *text = serde_json::Value::String(cleaned);
                    }
                }
            }
            if let Some(content) = message.get_mut("content")
                && let Some(text) = content.get_mut("text")
                && let Some(body) = text.as_str()
            {
                let cleaned = redact_export(body, keep);
                if cleaned != body {
                    redactions += 1;
                    *text = serde_json::Value::String(cleaned);
                }
            }
        }
    }
    // Verify by search.
    let serialized = har.to_string();
    let mut remaining: Vec<String> = Vec::new();
    for secret in &secrets {
        if secret.len() >= 4 && serialized.contains(secret.as_str()) {
            remaining.push("original secret value still present after sanitization".into());
            break;
        }
    }
    for violation in hygiene_violations(&serialized, keep) {
        remaining.push(format!("{}: {}", violation.kind, violation.detail));
    }
    Ok(HarSanitizeReport {
        entries: entry_count,
        redactions,
        verified: remaining.is_empty(),
        remaining,
    })
}

// --------------------------------------------------- platform reports

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlatformReportInput {
    pub vuln_class: String,
    pub endpoint: String,
    pub attacker_role: String,
    pub impact: String,
    pub victim_scope: String,
    /// Impact-first first sentence of the summary.
    pub impact_sentence: String,
    pub summary: Option<String>,
    /// Exact request (copy-paste ready, credentials redacted).
    pub request: String,
    /// Exact response showing the bug.
    pub response: String,
    /// Quantified impact (must carry a number: users/records/$).
    pub quantified_impact: String,
    pub severity: Severity,
    pub cvss_vector: Option<String>,
    /// Remediation, 1–2 sentences.
    pub remediation: String,
    /// Bugcrowd VRT category, e.g. "Broken Access Control > IDOR".
    pub vrt_category: Option<String>,
    /// Bugcrowd severity-request paragraph (first body section
    /// when the VRT default rates below the demonstrated impact).
    pub severity_request: Option<String>,
    /// Intigriti video note: attachment name or explicit
    /// "not recorded" with reason.
    pub video_note: Option<String>,
    /// Immunefi: protocol name + working PoC code.
    pub protocol: Option<String>,
    pub poc_code: Option<String>,
    pub expected: Option<String>,
    pub actual: Option<String>,
    #[serde(default)]
    pub evidence_filenames: Vec<String>,
    /// Chain identity: genuine chains are one report listing
    /// their links; independent chains are separate reports.
    pub chain_id: Option<String>,
    #[serde(default)]
    pub chain_links: Vec<String>,
    /// Distinct independent roots claimed in this one report
    /// (>1 must be split into separate reports).
    #[serde(default)]
    pub independent_roots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlatformReport {
    pub platform: String,
    pub title: String,
    pub body: String,
    pub word_count: usize,
    pub cvss_score: Option<f64>,
}

fn first_sentence(text: &str) -> &str {
    let trimmed = text.trim();
    match trimmed.find(". ") {
        Some(pos) => &trimmed[..=pos],
        None => trimmed,
    }
}

/// Deterministic shape checks shared by every platform. Returns
/// every error found (empty = shape-valid).
pub fn validate_platform_input(platform: Platform, input: &PlatformReportInput) -> Vec<String> {
    let mut errors = Vec::new();
    let title = build_title(
        &input.vuln_class,
        &input.endpoint,
        &input.attacker_role,
        &input.impact,
        &input.victim_scope,
    );
    if let Err(e) = validate_title(&title) {
        errors.push(e);
    }
    // Impact-first: the first sentence states exact impact, it
    // does not narrate discovery.
    let sentence = input.impact_sentence.trim();
    if sentence.is_empty() {
        errors.push("impact_sentence is required (impact-first first sentence)".into());
    } else {
        let lower = sentence.to_ascii_lowercase();
        if lower.starts_with("i found")
            || lower.starts_with("during testing")
            || lower.starts_with("while testing")
            || lower.starts_with("there is a vulnerability")
        {
            errors.push(
                "first sentence narrates discovery; state exact impact first (who can do what to whom)"
                    .into(),
            );
        }
        if !lower.contains("attacker") && !lower.contains(&input.attacker_role.to_ascii_lowercase())
        {
            errors.push("impact-first sentence must name the attacker role and the impact".into());
        }
    }
    if input.request.trim().is_empty() {
        errors.push("exact request is required (copy-paste ready)".into());
    }
    if input.response.trim().is_empty() {
        errors.push("exact response showing the bug is required".into());
    }
    if !input.quantified_impact.chars().any(|c| c.is_ascii_digit()) {
        errors.push("quantified impact must carry a number (users/records/amount at risk)".into());
    }
    let remediation_sentences = sentence_count(&input.remediation);
    if !(1..=2).contains(&remediation_sentences) {
        errors.push(format!(
            "remediation must be 1-2 sentences (got {remediation_sentences})"
        ));
    }
    // CVSS matching demonstrated impact: recomputed band must
    // equal the claimed severity.
    if let Some(vector) = &input.cvss_vector {
        match crate::cvss::base_score(vector) {
            Ok(score) => {
                let band = crate::cvss::severity_band(score);
                if band != input.severity.as_str() {
                    errors.push(format!(
                        "CVSS {score:.1} ({band}) does not match claimed severity {}; score the demonstrated impact or downgrade the claim",
                        input.severity.as_str()
                    ));
                }
            }
            Err(e) => errors.push(format!("invalid CVSS vector: {e}")),
        }
    }
    // Evidence filenames are numbered (evidence hygiene).
    for name in &input.evidence_filenames {
        let numbered = name.len() > 8
            && name.as_bytes()[..2].iter().all(|b| b.is_ascii_digit())
            && name[2..].starts_with("-step");
        if !numbered {
            errors.push(format!(
                "evidence filename '{name}' is not numbered ({{finding}}-step{{n}}-{{description}}.{{ext}})"
            ));
        }
    }
    if input.independent_roots.len() > 1 {
        errors.push(format!(
            "independent chains ({}) are reported separately, not merged into one report",
            input.independent_roots.join(", ")
        ));
    }
    match platform {
        Platform::Bugcrowd => {
            if input
                .vrt_category
                .as_deref()
                .is_none_or(|v| v.trim().is_empty())
            {
                errors.push("Bugcrowd report requires a VRT category".into());
            }
        }
        Platform::Intigriti => {
            if input
                .video_note
                .as_deref()
                .is_none_or(|v| v.trim().is_empty())
            {
                errors.push(
                    "Intigriti report requires a video note (attachment name, or explicit 'not recorded' with reason); triagers prefer video for complex bugs"
                        .into(),
                );
            }
        }
        Platform::Immunefi => {
            if input
                .poc_code
                .as_deref()
                .is_none_or(|v| v.trim().is_empty())
            {
                errors.push(
                    "Immunefi report is PoC-first: working PoC code is the primary deliverable"
                        .into(),
                );
            }
            if input
                .protocol
                .as_deref()
                .is_none_or(|v| v.trim().is_empty())
            {
                errors.push("Immunefi report requires the protocol name".into());
            }
        }
        _ => {}
    }
    // Theoretical phrasing anywhere in the narrative fields.
    for (field, text) in [
        ("impact_sentence", input.impact_sentence.as_str()),
        ("quantified_impact", input.quantified_impact.as_str()),
        ("remediation", input.remediation.as_str()),
        ("summary", input.summary.as_deref().unwrap_or_default()),
        (
            "severity_request",
            input.severity_request.as_deref().unwrap_or_default(),
        ),
    ] {
        let banned = find_theoretical_phrasing(text);
        if !banned.is_empty() {
            errors.push(format!(
                "{field} contains banned theoretical phrasing: {} (prove it or do not claim it)",
                banned.join(", ")
            ));
        }
    }
    errors
}

/// Independent chains reported separately; genuine chains as
/// one. Two reports sharing a chain link must merge; that is
/// the only cross-report rule.
pub fn validate_report_set(inputs: &[PlatformReportInput]) -> Vec<String> {
    let mut errors = Vec::new();
    for (i, a) in inputs.iter().enumerate() {
        for b in inputs.iter().skip(i + 1) {
            let shared: Vec<&String> = a
                .chain_links
                .iter()
                .filter(|link| b.chain_links.contains(link))
                .collect();
            if !shared.is_empty() {
                errors.push(format!(
                    "reports share chain link(s) {}; a genuine chain is one report listing its links",
                    shared
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
    errors
}

/// Render one platform-shaped report. Fails with every shape
/// error (including the <600-word rule on the rendered body).
pub fn render_platform_report(
    platform: Platform,
    input: &PlatformReportInput,
) -> Result<PlatformReport, Vec<String>> {
    let mut errors = validate_platform_input(platform, input);
    if !errors.is_empty() {
        return Err(errors);
    }
    let title = build_title(
        &input.vuln_class,
        &input.endpoint,
        &input.attacker_role,
        &input.impact,
        &input.victim_scope,
    );
    let cvss_score = input
        .cvss_vector
        .as_deref()
        .and_then(|v| crate::cvss::base_score(v).ok());
    let cvss_line = match (&input.cvss_vector, cvss_score) {
        (Some(vector), Some(score)) => format!(
            "CVSS 3.1: {score:.1} ({}) — {vector}",
            input.severity.as_str()
        ),
        _ => format!("Severity: {}", input.severity.as_str()),
    };
    let summary = input
        .summary
        .clone()
        .unwrap_or_else(|| input.impact_sentence.clone());
    // Impact-first: summary opens with the impact sentence.
    let summary = if summary
        .trim()
        .to_ascii_lowercase()
        .starts_with(&first_sentence(&input.impact_sentence).to_ascii_lowercase())
    {
        summary
    } else {
        format!("{} {}", input.impact_sentence.trim(), summary.trim())
    };
    let evidence = if input.evidence_filenames.is_empty() {
        String::new()
    } else {
        format!(
            "\n## Supporting Materials\n\n{}\n",
            input
                .evidence_filenames
                .iter()
                .map(|name| format!("- `{name}`"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    let steps = format!(
        "1. Send the following request:\n\n```http\n{}\n```\n\n2. Observe the response:\n\n```\n{}\n```\n",
        input.request.trim(),
        input.response.trim()
    );
    let body = match platform {
        Platform::Bugcrowd => format!(
            "# {title}\n\n**VRT Category:** {}\n\n{}\n## Description\n\n{summary}\n\n## Steps to Reproduce\n\n{steps}\n## Expected vs Actual Behavior\n\n**Expected:** {}\n**Actual:** {}\n\n## Severity Justification\n\n{cvss_line}. {}\n\n## Remediation\n\n{}\n{evidence}",
            input.vrt_category.as_deref().unwrap_or_default(),
            input
                .severity_request
                .as_deref()
                .map(|s| format!("## Severity Request\n\n{}\n\n", s.trim()))
                .unwrap_or_default(),
            input.expected.as_deref().unwrap_or("request is rejected"),
            input.actual.as_deref().unwrap_or("request succeeds"),
            input.quantified_impact.trim(),
            input.remediation.trim(),
        ),
        Platform::Intigriti => format!(
            "# {}: {} in {}\n\n## Description\n\n{summary}\n\n## Steps to Reproduce\n\n{steps}\n## Impact\n\n{}\n\n{cvss_line}\n\n## Remediation\n\n{}\n\n## Attachments\n\nVideo: {}\n{evidence}",
            input.vuln_class.trim(),
            input.impact.trim(),
            input.endpoint.trim(),
            input.quantified_impact.trim(),
            input.remediation.trim(),
            input.video_note.as_deref().unwrap_or_default(),
        ),
        Platform::Immunefi => format!(
            "# {} — {} — {}\n\n## Summary\n\n{summary}\n\n## Proof of Concept\n\n```\n{}\n```\n\n## Impact\n\n{}\n\n{cvss_line}\n\n## Recommended Fix\n\n{}\n{evidence}",
            input.vuln_class.trim(),
            input.protocol.as_deref().unwrap_or_default(),
            input.severity.as_str(),
            input.poc_code.as_deref().unwrap_or_default().trim(),
            input.quantified_impact.trim(),
            input.remediation.trim(),
        ),
        // HackerOne narrative is the default shape (also vdp/private).
        _ => format!(
            "# {title}\n\n## Summary\n\n{summary}\n\n## Vulnerability Details\n\n**Vulnerability Type:** {}\n**{cvss_line}**\n**Affected Endpoint:** {}\n\n## Steps to Reproduce\n\n{steps}\n## Impact\n\n{}\n\n## Recommended Fix\n\n{}\n{evidence}",
            input.vuln_class.trim(),
            input.endpoint.trim(),
            input.quantified_impact.trim(),
            input.remediation.trim(),
        ),
    };
    let words = word_count(&body);
    if words >= MAX_PLATFORM_REPORT_WORDS {
        errors.push(format!(
            "report is {words} words; platform reports are < {MAX_PLATFORM_REPORT_WORDS} words (triagers skim long reports)"
        ));
        return Err(errors);
    }
    let banned = find_theoretical_phrasing(&body);
    if !banned.is_empty() {
        errors.push(format!(
            "rendered report contains banned theoretical phrasing: {}",
            banned.join(", ")
        ));
        return Err(errors);
    }
    Ok(PlatformReport {
        platform: platform.as_str().to_string(),
        title,
        body,
        word_count: words,
        cvss_score,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> PlatformReportInput {
        PlatformReportInput {
            vuln_class: "IDOR".into(),
            endpoint: "/api/users/{id}/orders".into(),
            attacker_role: "authenticated user".into(),
            impact: "read any customer's order history".into(),
            victim_scope: "for all registered users".into(),
            impact_sentence:
                "An authenticated attacker can read any customer's order history by changing the user_id parameter."
                    .into(),
            summary: None,
            request: "GET /api/users/456/orders HTTP/1.1\nHost: example.com\nAuthorization: Bearer <redacted>".into(),
            response: "{\"orders\":[{\"id\":789,\"email\":\"<REDACTED>@example.com\"}]}".into(),
            quantified_impact:
                "All 100000 registered users' order history and PII are exposed to any free account."
                    .into(),
            severity: Severity::Medium,
            cvss_vector: Some(
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N".into(),
            ),
            remediation:
                "Add server-side ownership verification comparing the requested user_id with the session user. Return 403 on mismatch."
                    .into(),
            vrt_category: Some("Broken Access Control > IDOR".into()),
            severity_request: None,
            video_note: Some("04-step2-idor-orders.mp4 attached".into()),
            protocol: Some("ExampleProtocol".into()),
            poc_code: Some("forge test --match-test test_exploit -vvvv".into()),
            expected: Some("403 Forbidden".into()),
            actual: Some("200 OK with victim data".into()),
            evidence_filenames: vec!["04-step2-idor-orders.png".into()],
            chain_id: None,
            chain_links: vec![],
            independent_roots: vec![],
        }
    }

    #[test]
    fn platform_shapes_render_impact_first_under_600_words() {
        for platform in [
            Platform::Hackerone,
            Platform::Bugcrowd,
            Platform::Intigriti,
            Platform::Immunefi,
        ] {
            let report = render_platform_report(platform, &input())
                .unwrap_or_else(|e| panic!("{platform:?}: {e:?}"));
            assert!(report.word_count < 600, "{}", report.word_count);
            assert!(
                report.title.contains("allows authenticated user to read"),
                "{}",
                report.title
            );
            assert!(report.body.contains("An authenticated attacker can read"));
        }
        let bugcrowd = render_platform_report(Platform::Bugcrowd, &input()).unwrap();
        assert!(bugcrowd.body.contains("VRT Category"));
        let immunefi = render_platform_report(Platform::Immunefi, &input()).unwrap();
        assert!(
            immunefi.body.find("Proof of Concept").unwrap()
                < immunefi.body.find("## Impact").unwrap(),
            "Immunefi is PoC-first"
        );
    }

    #[test]
    fn platform_shape_errors_block() {
        // Theoretical phrasing blocked deterministically.
        let mut bad = input();
        bad.quantified_impact = "This could potentially allow access to 1000 records.".into();
        let errors = render_platform_report(Platform::Hackerone, &bad).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("theoretical")),
            "{errors:?}"
        );
        // CVSS/severity mismatch blocked.
        let mut bad = input();
        bad.severity = Severity::Critical;
        let errors = render_platform_report(Platform::Hackerone, &bad).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("CVSS")), "{errors:?}");
        // Unquantified impact, long remediation, discovery-first.
        let mut bad = input();
        bad.quantified_impact = "Users are affected.".into();
        bad.remediation = "Fix it. Also audit. Then add tests. Ship it.".into();
        bad.impact_sentence = "I found a bug in the orders endpoint.".into();
        let errors = validate_platform_input(Platform::Hackerone, &bad);
        assert!(errors.len() >= 3, "{errors:?}");
        // Platform-specific requirements.
        let mut bad = input();
        bad.vrt_category = None;
        assert!(!validate_platform_input(Platform::Bugcrowd, &bad).is_empty());
        let mut bad = input();
        bad.video_note = None;
        assert!(!validate_platform_input(Platform::Intigriti, &bad).is_empty());
        let mut bad = input();
        bad.poc_code = None;
        assert!(!validate_platform_input(Platform::Immunefi, &bad).is_empty());
        // >=600 words blocked.
        let mut bad = input();
        bad.summary = Some("word ".repeat(650));
        let errors = render_platform_report(Platform::Hackerone, &bad).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("600")), "{errors:?}");
        // Independent chains separate; genuine chain one report.
        let mut a = input();
        a.chain_links = vec!["redirect".into(), "oauth".into()];
        let mut b = input();
        b.chain_links = vec!["oauth".into()];
        assert!(!validate_report_set(&[a.clone(), b]).is_empty());
        let mut merged = input();
        merged.independent_roots = vec!["idor".into(), "xss".into()];
        assert!(!validate_platform_input(Platform::Hackerone, &merged).is_empty());
    }

    #[test]
    fn har_sanitization_verified_by_search() {
        let mut har = serde_json::json!({
            "log": {"entries": [{
                "startedDateTime": "2026-12-12T10:00:00Z",
                "request": {
                    "method": "GET",
                    "url": "https://example.com/api/users/456/orders",
                    "headers": [
                        {"name": "Cookie", "value": "PHPSESSID=synthetic-session-1; theme=dark"},
                        {"name": "Authorization", "value": "Bearer abcdef1234567890token"},
                        {"name": "x-request-id", "value": "req-12345"}
                    ],
                    "cookies": [{"name": "PHPSESSID", "value": "synthetic-session-1"}],
                    "queryString": [{"name": "token", "value": "querysecret123"}]
                },
                "response": {
                    "status": 200,
                    "headers": [
                        {"name": "Set-Cookie", "value": "session=synthetic-session-2; Path=/; HttpOnly"}
                    ],
                    "cookies": [],
                    "content": {"text": "{\"email\":\"victim.person@realmail.org\",\"id\":456}"}
                }
            }]}
        });
        let report = sanitize_har(&mut har, &[]).unwrap();
        assert!(report.verified, "{:?}", report.remaining);
        assert_eq!(report.entries, 1);
        assert!(report.redactions >= 4, "{report:?}");
        let serialized = har.to_string();
        for leaked in [
            "synthetic-session-1",
            "synthetic-session-2",
            "abcdef1234567890token",
            "querysecret123",
            "victim.person@",
        ] {
            assert!(!serialized.contains(leaked), "{leaked}");
        }
        // Triager metadata survives.
        assert!(serialized.contains("req-12345"));
        assert!(serialized.contains("2026-12-12T10:00:00Z"));
        assert!(serialized.contains("/api/users/456/orders"));
        assert!(sanitize_har(&mut serde_json::json!({}), &[]).is_err());
    }
}
