//! Scope validation (SEC-1/2/4, plan §8): filesystem root confinement and
//! the network allowlist/exclusion matcher. Exclusions win; ambiguity fails
//! closed. No DNS resolution happens here (Phase 5 re-validates resolved
//! addresses and redirects).

use rustysec_core::RiskClass;
use serde::Deserialize;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeVerdict {
    InScope,
    OutOfScope,
    Excluded,
    NoScopeRequired,
}
impl ScopeVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScopeVerdict::InScope => "in-scope",
            ScopeVerdict::OutOfScope => "out-of-scope",
            ScopeVerdict::Excluded => "excluded",
            ScopeVerdict::NoScopeRequired => "no-scope-required",
        }
    }
    pub fn allowed(&self) -> bool {
        matches!(self, ScopeVerdict::InScope | ScopeVerdict::NoScopeRequired)
    }
}

// ---------------------------------------------------------- path confinement

/// Canonicalize configured roots once at startup. Roots must exist.
pub fn canonicalize_roots(roots: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for root in roots {
        let canon = std::fs::canonicalize(root)
            .map_err(|e| format!("scope root {} cannot be resolved: {e}", root.display()))?;
        if !canon.is_dir() {
            return Err(format!("scope root {} is not a directory", root.display()));
        }
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    if out.is_empty() {
        return Err("at least one filesystem root is required".into());
    }
    Ok(out)
}

fn is_under(path: &Path, root: &Path) -> bool {
    // Component-wise prefix, never string prefix (sibling-prefix attack).
    path == root || path.starts_with(root)
}

/// Resolve a requested path against confined roots. Relative paths join the
/// first root. The canonical result (symlinks resolved) must stay inside a
/// root; `..` escapes and symlink escapes are rejected. Non-existent final
/// components resolve through their existing ancestor so error reporting is
/// precise, but tools still fail on missing files at execution.
///
/// TOCTOU limitation (documented, plan §8.1): check-then-open by path; a
/// hostile local process swapping symlinks mid-task is out of the Phase 2
/// threat model.
pub fn resolve_confined(roots: &[PathBuf], requested: &str) -> Result<PathBuf, String> {
    if requested.contains('\0') {
        return Err("path contains NUL byte".into());
    }
    if requested.trim().is_empty() {
        return Err("path must not be empty".into());
    }
    let req = Path::new(requested);
    let joined = if req.is_absolute() {
        req.to_path_buf()
    } else {
        roots[0].join(req)
    };
    // Lexical normalization first so `a/../../etc` is judged on its result.
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    // Canonicalize the longest existing prefix (resolves symlinks), then
    // re-append the non-existent tail lexically.
    let mut existing = normalized.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                existing.pop();
            }
            None => break,
        }
    }
    let canon_existing = std::fs::canonicalize(&existing)
        .map_err(|e| format!("cannot resolve {}: {e}", existing.display()))?;
    let mut resolved = canon_existing;
    for part in tail.iter().rev() {
        resolved.push(part);
    }
    if roots.iter().any(|root| is_under(&resolved, root)) {
        Ok(resolved)
    } else {
        Err(format!(
            "path {} resolves outside the configured roots",
            requested
        ))
    }
}

// ------------------------------------------------------------- network scope

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeFile {
    pub name: Option<String>,
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub exclusions: Vec<String>,
    #[serde(default)]
    pub allowed_risk_classes: Vec<String>,
    pub rate_limit_per_target_per_minute: Option<u64>,
}

#[derive(Debug, Clone)]
enum Entry {
    Domain(String),
    Wildcard(String), // suffix without "*.", matches subdomains, not apex
    Ip(IpAddr),
    Cidr(IpAddr, u8),
    UrlPrefix {
        scheme: Option<String>,
        host: String,
        path_prefix: String,
    },
}

#[derive(Debug, Clone)]
pub struct NetworkScope {
    pub name: Option<String>,
    allow: Vec<Entry>,
    exclude: Vec<Entry>,
    pub allowed_risk_classes: Vec<RiskClass>,
    pub rate_limit_per_target_per_minute: Option<u64>,
    /// SHA-256 of the canonical scope representation, recorded in audit.
    pub hash: String,
}

fn parse_entry(raw: &str) -> Result<Entry, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty scope entry".into());
    }
    if let Some(rest) = s.strip_prefix("*.") {
        let domain = rest.trim_end_matches('.').to_ascii_lowercase();
        validate_domain(&domain)?;
        return Ok(Entry::Wildcard(domain));
    }
    if s.contains("://") {
        // handled below; checked first so URL slashes are not read as CIDR
    } else if let Some((addr, prefix)) = s.split_once('/') {
        if let Ok(ip) = addr.parse::<IpAddr>() {
            let bits: u8 = prefix
                .parse()
                .map_err(|_| format!("invalid CIDR prefix in scope entry '{s}'"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if bits > max {
                return Err(format!(
                    "CIDR prefix /{bits} too large in scope entry '{s}'"
                ));
            }
            return Ok(Entry::Cidr(ip, bits));
        }
        // host/path prefix without scheme
        let host = addr.trim_end_matches('.').to_ascii_lowercase();
        validate_domain_or_ip(&host)?;
        return Ok(Entry::UrlPrefix {
            scheme: None,
            host,
            path_prefix: format!("/{prefix}"),
        });
    }
    if let Some((scheme, rest)) = s.split_once("://") {
        let (hostport, path) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let host = hostport
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        validate_domain_or_ip(&host)?;
        return Ok(Entry::UrlPrefix {
            scheme: Some(scheme.to_ascii_lowercase()),
            host,
            path_prefix: path,
        });
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(Entry::Ip(ip));
    }
    let domain = s.trim_end_matches('.').to_ascii_lowercase();
    validate_domain(&domain)?;
    Ok(Entry::Domain(domain))
}

fn validate_domain(domain: &str) -> Result<(), String> {
    let ok = !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if ok {
        Ok(())
    } else {
        Err(format!("invalid domain in scope entry '{domain}'"))
    }
}

fn validate_domain_or_ip(host: &str) -> Result<(), String> {
    if host.parse::<IpAddr>().is_ok() {
        Ok(())
    } else {
        validate_domain(host)
    }
}

struct ParsedTarget {
    scheme: Option<String>,
    host: String,
    path: String,
}

fn parse_target(raw: &str) -> Option<ParsedTarget> {
    let s = raw.trim();
    if s.is_empty() || s.contains(char::is_whitespace) || s.contains('\0') {
        return None;
    }
    let (scheme, rest) = match s.split_once("://") {
        Some((sch, rest)) => (Some(sch.to_ascii_lowercase()), rest),
        None => (None, s),
    };
    // Strip any userinfo; ambiguity about the real host fails closed below
    // because the remaining host must still validate.
    let rest = match rest.rsplit_once('@') {
        Some((_, after)) => after,
        None => rest,
    };
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        // IPv6 literal [::1]:443
        stripped.split(']').next().unwrap_or("").to_string()
    } else {
        hostport.split(':').next().unwrap_or("").to_string()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if validate_domain_or_ip(&host).is_err() {
        return None;
    }
    Some(ParsedTarget { scheme, host, path })
}

fn ip_in_cidr(ip: IpAddr, network: IpAddr, bits: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            if bits == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - bits as u32);
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            if bits == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - bits as u32);
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn entry_matches(entry: &Entry, target: &ParsedTarget) -> bool {
    match entry {
        Entry::Domain(d) => target.host == *d,
        Entry::Wildcard(suffix) => {
            target.host.len() > suffix.len() + 1
                && target.host.ends_with(suffix)
                && target.host.as_bytes()[target.host.len() - suffix.len() - 1] == b'.'
        }
        Entry::Ip(ip) => target.host.parse::<IpAddr>().ok() == Some(*ip),
        Entry::Cidr(net, bits) => target
            .host
            .parse::<IpAddr>()
            .map(|ip| ip_in_cidr(ip, *net, *bits))
            .unwrap_or(false),
        Entry::UrlPrefix {
            scheme,
            host,
            path_prefix,
        } => {
            if let Some(sch) = scheme {
                if target.scheme.as_deref() != Some(sch.as_str()) {
                    return false;
                }
            }
            target.host == *host && target.path.starts_with(path_prefix.as_str())
        }
    }
}

impl NetworkScope {
    pub fn parse(toml_text: &str) -> Result<Self, String> {
        let file: ScopeFile =
            toml::from_str(toml_text).map_err(|e| format!("invalid scope file: {e}"))?;
        let mut allow = Vec::new();
        for raw in &file.allowlist {
            allow.push(parse_entry(raw)?);
        }
        let mut exclude = Vec::new();
        for raw in &file.exclusions {
            exclude.push(parse_entry(raw)?);
        }
        let mut allowed_risk_classes = Vec::new();
        for raw in &file.allowed_risk_classes {
            allowed_risk_classes.push(
                raw.parse::<RiskClass>()
                    .map_err(|e| format!("scope file: {e}"))?,
            );
        }
        // Canonical representation for the audit hash: sorted raw entries.
        let mut canonical = String::new();
        let mut a = file.allowlist.clone();
        a.sort();
        let mut x = file.exclusions.clone();
        x.sort();
        let mut r = file.allowed_risk_classes.clone();
        r.sort();
        canonical.push_str(&format!(
            "name={}\nallow={}\nexclude={}\nrisk={}\nrate={}",
            file.name.clone().unwrap_or_default(),
            a.join(","),
            x.join(","),
            r.join(","),
            file.rate_limit_per_target_per_minute
                .map(|v| v.to_string())
                .unwrap_or_default()
        ));
        Ok(Self {
            name: file.name,
            allow,
            exclude,
            allowed_risk_classes,
            rate_limit_per_target_per_minute: file.rate_limit_per_target_per_minute,
            hash: crate::sha256_hex(canonical.as_bytes()),
        })
    }

    /// Exclusions win; allowlist match required; unparseable fails closed.
    pub fn verdict(&self, target: &str) -> ScopeVerdict {
        let Some(parsed) = parse_target(target) else {
            return ScopeVerdict::OutOfScope;
        };
        if self.exclude.iter().any(|e| entry_matches(e, &parsed)) {
            return ScopeVerdict::Excluded;
        }
        if self.allow.iter().any(|e| entry_matches(e, &parsed)) {
            ScopeVerdict::InScope
        } else {
            ScopeVerdict::OutOfScope
        }
    }

    pub fn risk_class_allowed(&self, class: RiskClass) -> bool {
        self.allowed_risk_classes.is_empty() || self.allowed_risk_classes.contains(&class)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> NetworkScope {
        NetworkScope::parse(
            r#"
name = "lab"
allowlist = ["example.com", "*.lab.example.com", "10.0.0.0/8", "192.0.2.10", "https://app.example.com/api", "2001:db8::/32"]
exclusions = ["admin.lab.example.com", "10.0.0.5", "https://app.example.com/api/internal"]
allowed_risk_classes = ["network-passive", "network-active"]
rate_limit_per_target_per_minute = 30
"#,
        )
        .unwrap()
    }

    #[test]
    fn matcher_matrix_exclusions_win() {
        let s = scope();
        assert_eq!(s.verdict("example.com"), ScopeVerdict::InScope);
        assert_eq!(s.verdict("https://example.com/x"), ScopeVerdict::InScope);
        assert_eq!(s.verdict("other.com"), ScopeVerdict::OutOfScope);
        // Wildcard matches subdomains, not the apex.
        assert_eq!(s.verdict("a.lab.example.com"), ScopeVerdict::InScope);
        assert_eq!(s.verdict("a.b.lab.example.com"), ScopeVerdict::InScope);
        assert_eq!(s.verdict("lab.example.com"), ScopeVerdict::OutOfScope);
        assert_eq!(s.verdict("evillab.example.com"), ScopeVerdict::OutOfScope);
        // Exclusions win over wildcard and CIDR.
        assert_eq!(s.verdict("admin.lab.example.com"), ScopeVerdict::Excluded);
        assert_eq!(s.verdict("10.1.2.3"), ScopeVerdict::InScope);
        assert_eq!(s.verdict("10.0.0.5"), ScopeVerdict::Excluded);
        assert_eq!(s.verdict("11.0.0.1"), ScopeVerdict::OutOfScope);
        assert_eq!(s.verdict("192.0.2.10"), ScopeVerdict::InScope);
        assert_eq!(s.verdict("192.0.2.11"), ScopeVerdict::OutOfScope);
        assert_eq!(s.verdict("[2001:db8::1]"), ScopeVerdict::InScope);
        assert_eq!(s.verdict("[2001:db9::1]"), ScopeVerdict::OutOfScope);
        // URL prefix + scheme.
        assert_eq!(
            s.verdict("https://app.example.com/api/users"),
            ScopeVerdict::InScope
        );
        assert_eq!(
            s.verdict("https://app.example.com/api/internal/x"),
            ScopeVerdict::Excluded
        );
        assert_eq!(
            s.verdict("http://app.example.com/api/users"),
            ScopeVerdict::OutOfScope
        );
        assert_eq!(
            s.verdict("https://app.example.com/other"),
            ScopeVerdict::OutOfScope
        );
        // Ambiguous/garbage fails closed.
        for bad in ["", "not a host", "exa mple.com", "https://", "..", "a..b"] {
            assert_eq!(s.verdict(bad), ScopeVerdict::OutOfScope, "{bad}");
        }
        assert!(s.risk_class_allowed(RiskClass::NetworkActive));
        assert!(!s.risk_class_allowed(RiskClass::Intrusive));
        assert_eq!(s.hash.len(), 64);
    }

    #[test]
    fn invalid_scope_entries_rejected() {
        assert!(NetworkScope::parse("allowlist = [\"10.0.0.0/99\"]").is_err());
        assert!(NetworkScope::parse("allowlist = [\"-bad-.com\"]").is_err());
        assert!(NetworkScope::parse("allowed_risk_classes = [\"shell\"]").is_err());
        assert!(NetworkScope::parse("bogus_key = 1").is_err());
    }

    #[test]
    fn path_confinement_matrix() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/file.txt"), "x").unwrap();
        std::fs::write(dir.path().join("outside.txt"), "y").unwrap();
        let evil = dir.path().join("root-evil");
        std::fs::create_dir_all(&evil).unwrap();
        let roots = canonicalize_roots(std::slice::from_ref(&root)).unwrap();

        assert!(resolve_confined(&roots, "sub/file.txt").is_ok());
        assert!(resolve_confined(&roots, ".").is_ok());
        assert!(resolve_confined(&roots, "sub/../sub/file.txt").is_ok());
        assert!(resolve_confined(&roots, "../outside.txt").is_err());
        assert!(resolve_confined(&roots, "sub/../../outside.txt").is_err());
        assert!(resolve_confined(&roots, "/etc/passwd").is_err());
        assert!(
            resolve_confined(&roots, &evil.to_string_lossy()).is_err(),
            "sibling-prefix attack"
        );
        // Non-existent inside root resolves (tool reports missing later).
        assert!(resolve_confined(&roots, "sub/missing.txt").is_ok());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("outside.txt"), root.join("escape.txt"))
                .unwrap();
            assert!(
                resolve_confined(&roots, "escape.txt").is_err(),
                "symlink escape"
            );
            std::os::unix::fs::symlink(root.join("sub/file.txt"), root.join("inside-link.txt"))
                .unwrap();
            assert!(resolve_confined(&roots, "inside-link.txt").is_ok());
            std::os::unix::fs::symlink("/etc", root.join("etc-link")).unwrap();
            assert!(resolve_confined(&roots, "etc-link/passwd").is_err());
        }
    }
}
