//! Shared hybrid-wordlist additions for param_discover and
//! puredns_resolve (ffuf keeps its own path-shaped variant in
//! wave_b). Base wordlists are preserved verbatim; deterministic
//! target-derived additions (zero tokens) plus capped AI
//! suggestions (shown in full in approval) are merged over them.
//! Untrusted profile terms are data: sanitized to safe tokens,
//! capped, deduplicated against the base.

use crate::ToolError;
use serde_json::{Value, json};

pub const HYBRID_AI_MAX: usize = 100;
pub const HYBRID_PROFILE_TERMS_MAX: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridKind {
    Param,
    Subdomain,
}

#[derive(Debug, Clone)]
pub struct HybridAdditions {
    pub enabled: bool,
    pub deterministic: Vec<String>,
    pub ai: Vec<String>,
    /// AI words dropped by safety rules (e.g. credential-naming
    /// params); disclosed, never probed.
    pub ai_dropped: usize,
}

impl HybridAdditions {
    pub fn all(&self) -> Vec<String> {
        self.deterministic
            .iter()
            .chain(self.ai.iter())
            .cloned()
            .collect()
    }
    pub fn disclosure(&self, base_entries: usize, coverage_note: &str) -> Value {
        json!({
            "hybrid_enabled": self.enabled,
            "base_entries": base_entries,
            "deterministic_additions": self.deterministic.len(),
            "deterministic_sample": self.deterministic.iter().take(50).collect::<Vec<_>>(),
            "ai_additions": self.ai.len(),
            // AI suggestions are shown in full in the approval prompt.
            "ai_suggested_words": self.ai,
            "ai_dropped_unsafe": self.ai_dropped,
            "effective_entries": base_entries + self.deterministic.len() + self.ai.len(),
            "coverage_note": coverage_note,
        })
    }
}

fn profile_tokens(input: &str) -> Vec<String> {
    const STOP: &[&str] = &[
        "www",
        "com",
        "net",
        "org",
        "the",
        "and",
        "for",
        "with",
        "http",
        "https",
        "index",
        "html",
        "php",
        "login",
        "home",
        "page",
        "site",
        "web",
        "app",
        "localhost",
    ];
    let mut out: Vec<String> = Vec::new();
    for raw in input.split(|c: char| !c.is_ascii_alphanumeric()) {
        let t = raw.to_ascii_lowercase();
        if t.len() < 3 || t.len() > 32 || STOP.contains(&t.as_str()) {
            continue;
        }
        if t.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn sequences(target: &str, profile_terms: &[String]) -> Vec<Vec<String>> {
    let mut seqs: Vec<Vec<String>> = Vec::new();
    // Host labels + path segments from a URL, or bare-domain labels.
    let rest = target.split("://").nth(1).unwrap_or(target);
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = authority.split(':').next().unwrap_or("");
    // Skip bare IPs: no profile signal.
    if host.parse::<std::net::IpAddr>().is_err() {
        let toks = profile_tokens(host);
        if !toks.is_empty() {
            seqs.push(toks);
        }
    }
    for seg in path.split(['/', '?', '&', '=']) {
        let toks = profile_tokens(seg);
        if !toks.is_empty() {
            seqs.push(toks);
        }
    }
    for term in profile_terms.iter().take(HYBRID_PROFILE_TERMS_MAX) {
        let toks = profile_tokens(&term.chars().take(200).collect::<String>());
        if !toks.is_empty() {
            seqs.push(toks);
        }
    }
    seqs
}

fn valid_candidate(kind: HybridKind, cand: &str) -> bool {
    match kind {
        HybridKind::Param => {
            !cand.is_empty()
                && cand.len() <= 64
                && cand
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        }
        HybridKind::Subdomain => {
            !cand.is_empty()
                && cand.len() <= 63 * 3
                && cand.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                })
        }
    }
}

/// Deterministic, zero-token additions derived from the target and
/// profile terms (program name, page titles, crawled paths, JS/HTML
/// terms from prior recon).
pub fn deterministic_additions(
    kind: HybridKind,
    target: &str,
    profile_terms: &[String],
    cap: usize,
) -> Vec<String> {
    let seqs = sequences(target, profile_terms);
    let mut tokens: Vec<String> = Vec::new();
    for seq in &seqs {
        for t in seq {
            if !tokens.contains(t) {
                tokens.push(t.clone());
            }
        }
    }
    tokens.truncate(60);
    let mut out: Vec<String> = Vec::new();
    let push = |cand: String, out: &mut Vec<String>| {
        if out.len() < cap && valid_candidate(kind, &cand) && !out.contains(&cand) {
            out.push(cand);
        }
    };
    let joiner = match kind {
        HybridKind::Param => "_",
        HybridKind::Subdomain => "-",
    };
    // N-grams first (most target-specific), e.g. "RizkyBank Vault"
    // -> rizkybank_vault (param) / rizkybank-vault (subdomain).
    for seq in &seqs {
        for n in [3usize, 2] {
            if seq.len() >= n {
                for win in seq.windows(n) {
                    push(win.join(joiner), &mut out);
                    push(win.concat(), &mut out);
                    if kind == HybridKind::Subdomain {
                        push(win.join("."), &mut out);
                    }
                }
            }
        }
    }
    const PARAM_SUFFIX: &[&str] = &[
        "id", "name", "code", "type", "key", "ref", "no", "number", "status", "flag", "mode",
        "value", "data",
    ];
    const SUB_SUFFIX: &[&str] = &[
        "admin",
        "api",
        "portal",
        "dashboard",
        "internal",
        "dev",
        "staging",
        "test",
        "old",
        "private",
        "secure",
        "console",
        "panel",
        "vault",
        "data",
        "auth",
        "backup",
        "beta",
        "prod",
        "uat",
    ];
    for t in &tokens {
        match kind {
            HybridKind::Param => {
                push(t.clone(), &mut out);
                for suf in PARAM_SUFFIX {
                    if t != suf {
                        push(format!("{t}_{suf}"), &mut out);
                        push(format!("{suf}_{t}"), &mut out);
                        // camelCase variant, e.g. rizkybankId
                        let mut camel = suf.to_string();
                        if let Some(first) = camel.get_mut(0..1) {
                            first.make_ascii_uppercase();
                        }
                        push(format!("{t}{camel}"), &mut out);
                    }
                }
            }
            HybridKind::Subdomain => {
                push(t.clone(), &mut out);
                for suf in SUB_SUFFIX {
                    if t != suf {
                        push(format!("{t}-{suf}"), &mut out);
                        push(format!("{suf}-{t}"), &mut out);
                        push(format!("{t}.{suf}"), &mut out);
                    }
                }
            }
        }
    }
    out
}

/// Validate AI-suggested words: capped, sanitized, deduplicated.
/// `drop` lets callers refuse unsafe classes (credential-naming
/// params) without failing the whole call; dropped words are
/// counted for disclosure. Structurally invalid words fail closed.
pub fn sanitize_ai_words(
    kind: HybridKind,
    words: &[String],
    domain: Option<&str>,
    drop: &dyn Fn(&str) -> bool,
) -> Result<(Vec<String>, usize), ToolError> {
    if words.len() > HYBRID_AI_MAX {
        return Err(ToolError::validation(format!(
            "ai_suggested_words capped at {HYBRID_AI_MAX} entries"
        )));
    }
    let mut out: Vec<String> = Vec::new();
    let mut dropped = 0usize;
    for w in words {
        let mut entry = w
            .trim()
            .trim_start_matches('/')
            .trim_end_matches('.')
            .to_string();
        if kind == HybridKind::Subdomain {
            entry = entry.to_ascii_lowercase();
            // Accept a full host under the target domain, store the
            // relative label(s) the wordlist expects.
            if let Some(domain) = domain {
                if entry == domain {
                    return Err(ToolError::validation(
                        "ai_suggested_words must be subdomain labels, not the apex domain",
                    ));
                }
                if let Some(rel) = entry.strip_suffix(&format!(".{domain}")) {
                    entry = rel.to_string();
                } else if entry.contains('.') && entry.split('.').count() > 2 {
                    return Err(ToolError::validation(format!(
                        "ai_suggested_word '{}' is not a label under {domain}",
                        crate::compact_summary(&entry)
                    )));
                }
            }
        }
        if entry.is_empty() {
            continue;
        }
        if !valid_candidate(kind, &entry) {
            return Err(ToolError::validation(format!(
                "ai_suggested_word '{}' is not a valid {} candidate",
                crate::compact_summary(&entry),
                match kind {
                    HybridKind::Param => "parameter-name",
                    HybridKind::Subdomain => "subdomain-label",
                }
            )));
        }
        if drop(&entry) {
            dropped += 1;
            continue;
        }
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    Ok((out, dropped))
}

/// Build additions over a preserved base. Disabled = no additions
/// (AI words still validated so typos fail closed, then ignored).
#[allow(clippy::too_many_arguments)]
pub fn build_additions(
    kind: HybridKind,
    enabled: bool,
    target: &str,
    profile_terms: &[String],
    ai_words: &[String],
    base: &[String],
    deterministic_cap: usize,
    drop: &dyn Fn(&str) -> bool,
) -> Result<HybridAdditions, ToolError> {
    if profile_terms.len() > HYBRID_PROFILE_TERMS_MAX {
        return Err(ToolError::validation(format!(
            "target_profile_terms capped at {HYBRID_PROFILE_TERMS_MAX}"
        )));
    }
    let domain = match kind {
        HybridKind::Subdomain => Some(target.trim_end_matches('.').to_ascii_lowercase()),
        HybridKind::Param => None,
    };
    let (ai, ai_dropped) = sanitize_ai_words(kind, ai_words, domain.as_deref(), drop)?;
    if !enabled {
        return Ok(HybridAdditions {
            enabled,
            deterministic: Vec::new(),
            ai: Vec::new(),
            ai_dropped,
        });
    }
    let base_set: std::collections::HashSet<String> =
        base.iter().map(|s| s.to_ascii_lowercase()).collect();
    let deterministic: Vec<String> =
        deterministic_additions(kind, target, profile_terms, deterministic_cap)
            .into_iter()
            .filter(|w| !base_set.contains(&w.to_ascii_lowercase()) && !drop(w))
            .collect();
    let det_set: std::collections::HashSet<String> = deterministic
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let ai: Vec<String> = ai
        .into_iter()
        .filter(|w| {
            !base_set.contains(&w.to_ascii_lowercase())
                && !det_set.contains(&w.to_ascii_lowercase())
        })
        .collect();
    Ok(HybridAdditions {
        enabled,
        deterministic,
        ai,
        ai_dropped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn param_and_subdomain_derivations() {
        let terms = vec!["RizkyBank Internal Vault".to_string()];
        let p = deterministic_additions(
            HybridKind::Param,
            "http://127.0.0.1:8080/account",
            &terms,
            250,
        );
        assert!(p.contains(&"rizkybank_id".to_string()), "{p:?}");
        assert!(p.contains(&"rizkybank_internal_vault".to_string()));
        let s =
            deterministic_additions(HybridKind::Subdomain, "rizkybank.example.com", &terms, 500);
        assert!(s.contains(&"rizkybank-vault".to_string()), "{s:?}");
        assert!(s.contains(&"vault".to_string()));
    }

    #[test]
    fn ai_cap_validation_and_drop() {
        let many: Vec<String> = (0..101).map(|i| format!("w{i}")).collect();
        assert!(sanitize_ai_words(HybridKind::Param, &many, None, &|_| false).is_err());
        assert!(
            sanitize_ai_words(HybridKind::Param, &["bad name".into()], None, &|_| false).is_err()
        );
        let (out, dropped) = sanitize_ai_words(
            HybridKind::Param,
            &["api_key".into(), "vault_id".into()],
            None,
            &|w| w.contains("api_key"),
        )
        .unwrap();
        assert_eq!(out, vec!["vault_id"]);
        assert_eq!(dropped, 1);
        let (out, _) = sanitize_ai_words(
            HybridKind::Subdomain,
            &["vault.example.com".into(), "ai-panel".into()],
            Some("example.com"),
            &|_| false,
        )
        .unwrap();
        assert_eq!(out, vec!["vault", "ai-panel"]);
        assert!(
            sanitize_ai_words(
                HybridKind::Subdomain,
                &["vault.other.com".into()],
                Some("example.com"),
                &|_| false
            )
            .is_err()
        );
    }
}
