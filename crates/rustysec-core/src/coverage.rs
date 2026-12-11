//! Coverage-ledger vocabulary shared by tools (parser signals),
//! storage (ledger + gap derivation), and CLI (Phase 11 Wave A).
//! Coverage is asset × vuln-class × auth-state; a cell is derived
//! from evidence-backed execution, never asserted by a model.

/// Canonical vuln classes for coverage cells. Intent proposals may
/// use other validated slugs; these are the classes the ledger
/// knows how to derive gaps for per asset kind.
pub const KNOWN_VULN_CLASSES: &[&str] = &[
    "xss",
    "sqli",
    "ssrf",
    "ssti",
    "idor",
    "csrf",
    "rce",
    "lfi",
    "open-redirect",
    "cors",
    "auth",
    "info-disclosure",
    "misconfig",
    "cve",
    "secrets",
    "subdomain-takeover",
    "race",
    "cache",
    "smuggling",
    "exposed-file",
];

/// Applicable coverage classes per asset kind (gap derivation).
/// Deliberately conservative: a gap means "not yet tested", never
/// "vulnerable"; tested-clean wording avoids "secure" claims.
pub fn applicable_vuln_classes(kind: &str) -> &'static [&'static str] {
    match kind {
        "endpoint" => &[
            "xss",
            "sqli",
            "ssrf",
            "ssti",
            "idor",
            "csrf",
            "open-redirect",
            "cors",
            "auth",
            "info-disclosure",
            "race",
            "cache",
            "smuggling",
        ],
        "parameter" => &["xss", "sqli", "ssrf", "ssti", "idor", "open-redirect"],
        "service" => &["cve", "misconfig", "info-disclosure"],
        "host" | "domain" | "subdomain" => &["subdomain-takeover", "misconfig", "info-disclosure"],
        "technology" | "package" => &["cve"],
        "file" => &["secrets", "info-disclosure"],
        _ => &[],
    }
}

/// Valid auth-state: `unauthenticated`, `authenticated`, or
/// `authenticated:<profile-label>` (label is operator-chosen,
/// never material).
pub fn valid_auth_state(s: &str) -> bool {
    if s == "unauthenticated" || s == "authenticated" {
        return true;
    }
    match s.strip_prefix("authenticated:") {
        Some(label) => {
            !label.is_empty()
                && label.len() <= 64
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        }
        None => false,
    }
}

/// Valid vuln-class slug (known classes plus operator extensions).
pub fn valid_vuln_class(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}
