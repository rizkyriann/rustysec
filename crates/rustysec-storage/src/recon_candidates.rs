//! Deterministic recon candidates (junior P0/P1): query-parameter
//! links/endpoints seen in successful HTTP tool envelopes are stored
//! as `hypothesis` candidates (migration 0009 table) with an evidence
//! reference, a deterministic hypothesis, and a concrete next step in
//! the original signal. They are never findings: no finding row is
//! created or promoted here, and a rejected/retracted candidate is
//! never resurrected by re-observation (dedup covers every state).
//!
//! Safety/token discipline: parameter *values* are stripped (names
//! only), credential-naming parameters are skipped, userinfo URLs are
//! rejected, text is redacted/truncated before persist, and at most
//! [`MAX_CANDIDATES_PER_ENVELOPE`] new candidates come from one
//! envelope. Zero LLM calls.

use crate::{CandidateRow, StorageError, Store};
use rusqlite::{OptionalExtension, params};

pub const MAX_CANDIDATES_PER_ENVELOPE: usize = 20;

/// Tools whose successful envelopes carry HTTP surface worth
/// candidate extraction. Local/read-only tools never qualify.
const HTTP_TOOLS: &[&str] = &[
    "http_request",
    "http_probe_set",
    "param_discover",
    "arjun_params",
    "katana_crawl",
    "js_analyze",
    "archive_urls",
    "waymore_archive",
    "httpx_probe",
    "ffuf_discover",
    "reflection_triage",
    "url_dedup",
    "auth_login",
    "browser_visit",
];

/// Parameter names that must never be persisted even name-only.
const SENSITIVE_PARAMS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "secret",
    "session",
    "sessionid",
    "auth",
    "authorization",
    "cookie",
    "csrf",
    "xsrf",
    "otp",
    "code",
];

/// One extracted candidate, ready to persist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconCandidate {
    pub title: String,
    pub asset: String,
    pub param: String,
    pub hypothesis: String,
    pub next_step: String,
    pub signal: String,
}

fn clean(text: &str, max: usize) -> String {
    rustysec_core::redact::truncate(&rustysec_core::redact::redact(text.trim()), max)
}

fn valid_param(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'))
        && !SENSITIVE_PARAMS.contains(&name.to_ascii_lowercase().as_str())
}

/// Split an absolute http(s) URL into (origin, path, query). Rejects
/// userinfo and non-http(s) schemes.
fn split_url(url: &str) -> Option<(String, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains(char::is_whitespace) {
        return None;
    }
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (tail.to_string(), String::new()),
    };
    let path = if path.is_empty() { "/".into() } else { path };
    Some((format!("{scheme}://{authority}"), path, query))
}

/// Resolve a possibly-relative link against a base URL.
fn resolve(base: Option<&str>, link: &str) -> Option<String> {
    let link = link
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>'));
    if link.is_empty()
        || link.starts_with('#')
        || link.starts_with("javascript:")
        || link.starts_with("mailto:")
        || link.starts_with("data:")
        || link.contains(char::is_whitespace)
    {
        return None;
    }
    if link.starts_with("http://") || link.starts_with("https://") {
        return Some(link.to_string());
    }
    let (origin, base_path, _) = split_url(base?)?;
    if let Some(rest) = link.strip_prefix("//") {
        let scheme = origin.split("://").next().unwrap_or("https");
        return Some(format!("{scheme}://{rest}"));
    }
    if link.starts_with('/') {
        return Some(format!("{origin}{link}"));
    }
    if let Some(query) = link.strip_prefix('?') {
        return Some(format!("{origin}{base_path}?{query}"));
    }
    // Relative path: resolve against the base directory.
    let dir = base_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    Some(format!("{origin}{dir}/{link}"))
}

/// Deterministic hypothesis from the parameter name (data-only
/// heuristic; never a finding, never model opinion).
fn hypothesis_for(param: &str, reflected: bool) -> String {
    let p = param.to_ascii_lowercase();
    let base = if [
        "id", "user", "account", "order", "customer", "profile", "doc", "invoice",
    ]
    .iter()
    .any(|k| p == *k || p.ends_with(&format!("_{k}")) || p.starts_with(&format!("{k}_")))
    {
        "object-reference parameter: possible IDOR/authZ boundary if the value selects another user's object"
    } else if [
        "url", "redirect", "next", "return", "callback", "dest", "target", "goto", "continue",
    ]
    .contains(&p.as_str())
    {
        "URL/redirect parameter: possible open-redirect or SSRF surface if the value is fetched or reflected into a Location header"
    } else if [
        "file", "path", "page", "template", "include", "view", "lang", "locale", "name",
    ]
    .contains(&p.as_str())
        && !reflected
    {
        "file/path parameter: possible LFI/path-traversal surface if the value reaches a filesystem path"
    } else if ["sort", "order_by", "orderby", "filter", "column", "field"].contains(&p.as_str()) {
        "sorting/filter parameter: possible SQLi surface if the value reaches a query clause unsanitized"
    } else if reflected {
        "reflected parameter: possible reflected-XSS surface if the value is rendered without encoding"
    } else {
        "input parameter: unknown handling; possible injection/reflection surface until a benign differential probe says otherwise"
    };
    base.to_string()
}

fn candidate_for(
    tool: &str,
    url: &str,
    param: &str,
    reflected: bool,
    evidence_id: Option<&str>,
) -> Option<ReconCandidate> {
    if !valid_param(param) {
        return None;
    }
    let (origin, path, _query) = split_url(url)?;
    // Asset keeps the parameter name only; values never persist.
    let asset = clean(&format!("{origin}{path}?{param}="), 500);
    let hypothesis = hypothesis_for(param, reflected);
    let next_step = format!(
        "send one baseline http_request for {path}, then a single benign marker/differential probe varying `{param}` through the approval gate; treat as a finding only with proof"
    );
    let signal = clean(
        &format!(
            "recon candidate from {tool}; evidence={}; hypothesis: {hypothesis}; next: {next_step}",
            evidence_id.unwrap_or("none")
        ),
        1000,
    );
    Some(ReconCandidate {
        title: clean(
            &format!("Parameter `{param}` on {path} (recon candidate)"),
            300,
        ),
        asset,
        param: param.to_string(),
        hypothesis,
        next_step,
        signal,
    })
}

fn push_candidate(out: &mut Vec<ReconCandidate>, cand: Option<ReconCandidate>) {
    if let Some(cand) = cand
        && out.len() < MAX_CANDIDATES_PER_ENVELOPE
        && !out
            .iter()
            .any(|c| c.title == cand.title && c.asset == cand.asset)
    {
        out.push(cand);
    }
}

/// Collect candidate URLs from an arbitrary envelope-data string:
/// absolute URLs, and href/src/action attributes in HTML previews.
fn urls_in_text(text: &str, base: Option<&str>, out: &mut Vec<String>) {
    for token in
        text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')'))
    {
        let token = token.trim_end_matches(['.', ',', ';']);
        if (token.starts_with("http://") || token.starts_with("https://"))
            && token.contains('?')
            && let Some(url) = resolve(base, token)
        {
            out.push(url);
        }
    }
    let lower = text.to_ascii_lowercase();
    for attr in ["href=", "src=", "action="] {
        let mut rest = lower.as_str();
        let mut offset = 0usize;
        while let Some(i) = rest.find(attr) {
            let start = offset + i + attr.len();
            let tail = &text[start..];
            let tail = tail.trim_start_matches(['"', '\'']);
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '>' | '#'))
                .unwrap_or(tail.len());
            let link = &tail[..end];
            if link.contains('?')
                && let Some(url) = resolve(base, link)
            {
                out.push(url);
            }
            offset = start;
            rest = &lower[offset..];
        }
    }
}

fn collect_urls(
    value: &serde_json::Value,
    base: Option<&str>,
    out: &mut Vec<String>,
    depth: usize,
) {
    if depth > 6 || out.len() > 200 {
        return;
    }
    match value {
        serde_json::Value::String(s) => urls_in_text(s, base, out),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_urls(item, base, out, depth + 1);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                // Findings are handled by the findings sink; never
                // re-derive candidates from finding text.
                if key == "findings" {
                    continue;
                }
                collect_urls(item, base, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Extract recon candidates from one successful tool envelope.
/// Pure and deterministic; the caller decides success (`Status::Ok`)
/// and persistence.
pub fn extract_recon_candidates(
    tool: &str,
    target: Option<&str>,
    data: &serde_json::Value,
    evidence_id: Option<&str>,
) -> Vec<ReconCandidate> {
    if !HTTP_TOOLS.contains(&tool) {
        return Vec::new();
    }
    let base = data
        .get("final_url")
        .and_then(|v| v.as_str())
        .or_else(|| data.get("target").and_then(|v| v.as_str()))
        .or_else(|| data.get("url").and_then(|v| v.as_str()))
        .or(target)
        .and_then(|u| resolve(None, u).or_else(|| Some(u.to_string())));
    let base_ref = base.as_deref();

    let mut out: Vec<ReconCandidate> = Vec::new();

    // param_discover / arjun: discovered parameter names on a target.
    if let Some(params) = data
        .get("discovered_params")
        .or_else(|| data.get("params"))
        .and_then(|v| v.as_array())
        && let Some(base_url) = base_ref
    {
        for entry in params {
            let (name, reflected) = match entry {
                serde_json::Value::String(name) => (name.as_str(), false),
                serde_json::Value::Object(obj) => (
                    obj.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    obj.get("reflected")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                ),
                _ => ("", false),
            };
            push_candidate(
                &mut out,
                candidate_for(tool, base_url, name, reflected, evidence_id),
            );
        }
    }

    // Query-parameter links/endpoints anywhere in the envelope data
    // (final_url, handoff targets, crawl/archive lists, body links).
    let mut urls: Vec<String> = Vec::new();
    if let Some(base_url) = base_ref {
        urls.push(base_url.to_string());
    }
    collect_urls(data, base_ref, &mut urls, 0);
    urls.sort();
    urls.dedup();
    for url in &urls {
        let Some((_origin, _path, query)) = split_url(url) else {
            continue;
        };
        for pair in query.split('&') {
            let name = pair.split('=').next().unwrap_or("");
            push_candidate(&mut out, candidate_for(tool, url, name, false, evidence_id));
        }
    }
    out
}

impl Store {
    /// Persist extracted recon candidates as `hypothesis` rows,
    /// deduped by (title, asset) across every state so re-observation
    /// never duplicates and never resurrects a rejected/retracted
    /// candidate. Returns only the newly created rows. No finding is
    /// created or promoted.
    pub fn record_recon_candidates(
        &self,
        tool: &str,
        target: Option<&str>,
        data: &serde_json::Value,
        evidence_id: Option<&str>,
        engagement_id: Option<&str>,
    ) -> Result<Vec<CandidateRow>, StorageError> {
        let extracted = extract_recon_candidates(tool, target, data, evidence_id);
        let mut created = Vec::new();
        for cand in extracted {
            let existing: Option<String> = self
                .conn
                .query_row(
                    "SELECT id FROM candidates WHERE title = ?1 AND asset = ?2 LIMIT 1",
                    params![cand.title, cand.asset],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.is_some() {
                continue;
            }
            let row = self.create_candidate(
                &cand.title,
                None,
                Some(&cand.asset),
                None,
                engagement_id,
                Some(&cand.signal),
            )?;
            debug_assert_eq!(row.state, "hypothesis");
            debug_assert!(row.finding_id.is_none());
            created.push(row);
        }
        Ok(created)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_query_param_links_and_strips_values() {
        let data = serde_json::json!({
            "status": 200,
            "final_url": "https://example.com/orders?id=42&token=secretvalue",
            "body_preview": "<a href=\"/search?q=hello\">s</a> <a href=\"https://example.com/item?item_id=7\">i</a> <a href=\"/about\">a</a>"
        });
        let cands = extract_recon_candidates(
            "http_request",
            Some("https://example.com/orders?id=42"),
            &data,
            Some("ev_123"),
        );
        let params: Vec<&str> = cands.iter().map(|c| c.param.as_str()).collect();
        assert!(params.contains(&"id"), "{params:?}");
        assert!(params.contains(&"q"), "{params:?}");
        assert!(params.contains(&"item_id"), "{params:?}");
        assert!(!params.contains(&"token"), "sensitive param skipped");
        for cand in &cands {
            assert!(!cand.asset.contains("42"), "value stripped: {}", cand.asset);
            assert!(!cand.asset.contains("secretvalue"));
            assert!(cand.signal.contains("evidence=ev_123"), "{}", cand.signal);
            assert!(cand.signal.contains("hypothesis:"), "{}", cand.signal);
            assert!(cand.signal.contains("next:"), "{}", cand.signal);
        }
        let id = cands.iter().find(|c| c.param == "id").unwrap();
        assert!(id.hypothesis.contains("IDOR"), "{}", id.hypothesis);
    }

    #[test]
    fn param_discover_names_become_candidates() {
        let data = serde_json::json!({
            "target": "https://example.com/search",
            "discovered_params": [
                {"name": "debug", "reflected": true},
                {"name": "redirect", "reflected": false}
            ]
        });
        let cands = extract_recon_candidates("param_discover", None, &data, Some("ev_9"));
        assert_eq!(cands.len(), 2);
        assert!(cands[0].hypothesis.contains("reflected-XSS"));
        assert!(cands[1].hypothesis.contains("open-redirect"));
    }

    #[test]
    fn non_http_tools_and_userinfo_yield_nothing() {
        let data = serde_json::json!({"final_url": "https://example.com/?id=1"});
        assert!(extract_recon_candidates("fs_read", None, &data, None).is_empty());
        let data = serde_json::json!({"final_url": "https://user:pass@example.com/?id=1"});
        assert!(extract_recon_candidates("http_request", None, &data, None).is_empty());
    }

    #[test]
    fn record_dedups_and_never_promotes_or_resurrects() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rustysec.db")).unwrap();
        let data = serde_json::json!({
            "final_url": "https://example.com/orders?id=1",
            "body_preview": "<a href=\"/orders?id=2\">x</a>"
        });
        let created = store
            .record_recon_candidates("http_request", None, &data, Some("ev_1"), None)
            .unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].state, "hypothesis");
        assert!(created[0].finding_id.is_none());
        // Re-observation dedups.
        let again = store
            .record_recon_candidates("http_request", None, &data, Some("ev_2"), None)
            .unwrap();
        assert!(again.is_empty());
        // Reject, then re-observe: no resurrection, no duplicate.
        store
            .transition_candidate(
                &created[0].id,
                rustysec_core::discipline::CandidateState::Rejected,
                &rustysec_core::discipline::CandidateTransition {
                    reason: Some("not exploitable".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let after = store
            .record_recon_candidates("http_request", None, &data, Some("ev_3"), None)
            .unwrap();
        assert!(after.is_empty());
        assert_eq!(store.list_candidates(None, None).unwrap().len(), 1);
    }
}
