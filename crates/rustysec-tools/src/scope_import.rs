//! Scope Setup Phase D (SS-10 = SC-1..SC-12 + research headers):
//! deterministic, zero-LLM compilation of an operator `scope.md`
//! (+ optional `target.csv`) into the one shared [`ScopeDraft`].
//! Markdown/CSV are operator input, never a security boundary:
//! only explicit patterns compile (in/out-of-scope sections and
//! lines in English/Indonesian, `Header: Name: value`,
//! `User-Agent: ...`, rate/risk/platform/type lines); every other
//! prose line is reported as unenforced, never guessed into the
//! allowlist. A generic CSV is validated against the compiled
//! scope — out-of-scope rows are rejected with reasons and never
//! widen it. A HackerOne scope CSV (detected by its
//! `identifier`/`asset_type`/`eligible_for_submission` header) is
//! itself the asset list: eligible URL/WILDCARD assets compile to
//! the allowlist, ineligible ones to exclusions, and non-network
//! assets (app IDs etc.) are reported, never network-scoped.
//! CSV parsing is proper quoted/multiline (RFC 4180 style), so
//! instruction fields containing commas/newlines stay one record.
//! A research-header placeholder in prose (e.g.
//! `X-HackerOne-Research: [H1 username]`) is never guessed: it
//! becomes an explicit username input the operator must supply.
//! Credential-looking CSV columns fail the whole import (SC-10).

use crate::scope::{NetworkScope, ScopeVerdict, parse_entry};
use crate::scope_writer::ScopeDraft;
use crate::sha256_hex;
use rustysec_core::methodology::{ProgramRules, RequiredHeader};

pub const MAX_SCOPE_MD_BYTES: usize = 256 * 1024;
pub const MAX_TARGETS_CSV_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_TARGETS_CSV_ROWS: usize = 10_000;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CsvAsset {
    pub line: usize,
    pub target: String,
    pub port: Option<u16>,
    pub scheme: Option<String>,
    pub priority: Option<String>,
    pub notes: Option<String>,
    pub auth_label: Option<String>,
}

/// HackerOne asset that is not a network target (app ID, source
/// code, hardware, ...): reported for the operator, never added
/// to the allowlist/exclusions (an app ID like
/// `com.example.app` would otherwise parse as a domain).
#[derive(Debug, Clone, PartialEq)]
pub struct NonNetworkAsset {
    pub line: usize,
    pub identifier: String,
    pub asset_type: String,
    pub eligible_for_submission: bool,
}

/// Research header whose value is a placeholder in the source
/// prose; the operator must supply the real value explicitly.
#[derive(Debug, Clone, PartialEq)]
pub struct HeaderPlaceholder {
    pub line: usize,
    pub name: String,
    pub placeholder: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CsvRejection {
    pub line: usize,
    pub target: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScopeImport {
    pub draft: ScopeDraft,
    /// Prose that compiled to nothing (SC-2): AI instruction only.
    pub unenforced: Vec<String>,
    /// Ambiguities needing operator confirmation (SS-10/SC-5):
    /// e.g. "must use header X" without a value.
    pub confirmation_items: Vec<String>,
    /// Exact in+out conflicts; exclusion wins (SC-4).
    pub conflicts: Vec<String>,
    /// Invalid explicit entries/values; non-empty = cannot write.
    pub errors: Vec<String>,
    pub csv_accepted: Vec<CsvAsset>,
    pub csv_rejected: Vec<CsvRejection>,
    pub csv_duplicates: Vec<String>,
    /// HackerOne CSV: ineligible URL/WILDCARD assets compiled to
    /// exclusions (not "rejected" — they actively block).
    pub csv_excluded: Vec<CsvAsset>,
    pub non_network_assets: Vec<NonNetworkAsset>,
    pub header_placeholders: Vec<HeaderPlaceholder>,
    /// True when target.csv was a HackerOne scope export.
    pub hackerone_csv: bool,
    /// SC-9 provenance: SHA-256 of the exact source bytes.
    pub scope_md_sha256: String,
    pub targets_csv_sha256: Option<String>,
}

impl ScopeImport {
    /// Supply the real value for a placeholder research header
    /// (explicit operator input, e.g. their HackerOne username).
    /// Validates the value is not itself a placeholder; the value
    /// is stored as the required header and never rendered in
    /// reports. Returns Err with a reason on invalid input.
    pub fn resolve_header_placeholder(&mut self, name: &str, value: &str) -> Result<(), String> {
        let value = value.trim();
        if value.is_empty()
            || is_placeholder_value(value)
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
            || value.len() > 128
        {
            return Err(format!(
                "invalid value for {name}: enter the real username/value explicitly (no spaces, not a placeholder like [H1 username])"
            ));
        }
        if name.eq_ignore_ascii_case("x-hackerone-research")
            && !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err("invalid HackerOne username: expected letters/digits/-/_/. only".into());
        }
        let program = program_mut(&mut self.draft);
        if let Some(existing) = program
            .required_headers
            .iter_mut()
            .find(|h| h.name.eq_ignore_ascii_case(name))
        {
            existing.value = value.to_string();
        } else {
            program.required_headers.push(RequiredHeader {
                name: name.to_string(),
                value: value.to_string(),
            });
        }
        self.header_placeholders
            .retain(|p| !p.name.eq_ignore_ascii_case(name));
        self.confirmation_items
            .retain(|item| !(item.contains(name) && item.contains("placeholder")));
        Ok(())
    }

    /// Operator report. Header values never appear (names only);
    /// unenforced prose and rejected targets are redacted.
    pub fn render_report(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "import: {} allowlist, {} exclusions (deterministic, zero LLM)",
            self.draft.allowlist.len(),
            self.draft.exclusions.len()
        ));
        lines.push(format!(
            "provenance scope.md sha256={}",
            self.scope_md_sha256
        ));
        if let Some(hash) = &self.targets_csv_sha256 {
            lines.push(format!("provenance target.csv sha256={hash}"));
        }
        if let Ok(hash) = self.draft.hash() {
            lines.push(format!("provenance compiled scope hash={hash}"));
        }
        if let Some(program) = &self.draft.program {
            let mut names: Vec<&str> = program
                .required_headers
                .iter()
                .map(|h| h.name.as_str())
                .collect();
            if program.required_user_agent.is_some() {
                names.push("User-Agent");
            }
            if !names.is_empty() {
                lines.push(format!(
                    "required research header(s): {} (values engine-injected, never shown in reports)",
                    names.join(", ")
                ));
            }
        }
        for conflict in &self.conflicts {
            lines.push(format!("conflict: {conflict}"));
        }
        for item in &self.confirmation_items {
            lines.push(format!("needs confirmation (not enforced): {item}"));
        }
        if self.hackerone_csv {
            lines.push(format!(
                "target.csv (HackerOne): {} eligible network asset(s) -> allowlist, {} ineligible -> exclusions, {} non-network asset(s) reported only, {} rejected, {} duplicate(s)",
                self.csv_accepted.len(),
                self.csv_excluded.len(),
                self.non_network_assets.len(),
                self.csv_rejected.len(),
                self.csv_duplicates.len()
            ));
            for asset in &self.csv_excluded {
                lines.push(format!(
                    "  - excluded line {}: {}",
                    asset.line, asset.target
                ));
            }
            for asset in &self.non_network_assets {
                lines.push(format!(
                    "  · non-network line {}: {} ({}, eligible_for_submission={}) — not added to network scope",
                    asset.line,
                    rustysec_core::redact::redact(&asset.identifier),
                    asset.asset_type,
                    asset.eligible_for_submission
                ));
            }
        }
        if !self.csv_accepted.is_empty()
            || !self.csv_rejected.is_empty()
            || !self.csv_duplicates.is_empty()
        {
            if !self.hackerone_csv {
                lines.push(format!(
                    "target.csv: {} in-scope asset(s), {} rejected, {} duplicate(s)",
                    self.csv_accepted.len(),
                    self.csv_rejected.len(),
                    self.csv_duplicates.len()
                ));
            }
            for asset in &self.csv_accepted {
                lines.push(format!("  + line {}: {}", asset.line, asset.target));
            }
            for dup in &self.csv_duplicates {
                lines.push(format!("  = duplicate: {dup}"));
            }
            for rejection in &self.csv_rejected {
                lines.push(format!(
                    "  - line {}: {} ({})",
                    rejection.line,
                    rustysec_core::redact::redact(&rejection.target),
                    rejection.reason
                ));
            }
        }
        if !self.unenforced.is_empty() {
            lines.push(format!(
                "unenforced prose ({} line(s), AI instruction only, not code-enforced):",
                self.unenforced.len()
            ));
            for line in self.unenforced.iter().take(50) {
                lines.push(format!("  · {}", rustysec_core::redact::redact(line)));
            }
            if self.unenforced.len() > 50 {
                lines.push(format!("  · … {} more", self.unenforced.len() - 50));
            }
        }
        for error in &self.errors {
            lines.push(format!("error: {error}"));
        }
        lines.join("\n")
    }
}

/// Compile `scope.md` (+ optional CSV text) into a draft + report.
/// Size limits fail explicitly (SC-11); nothing is truncated.
pub fn import_scope(scope_md: &str, targets_csv: Option<&str>) -> Result<ScopeImport, String> {
    if scope_md.len() > MAX_SCOPE_MD_BYTES {
        return Err(format!(
            "scope.md is {} bytes; limit is {MAX_SCOPE_MD_BYTES} bytes (256 KiB)",
            scope_md.len()
        ));
    }
    if let Some(csv) = targets_csv
        && csv.len() > MAX_TARGETS_CSV_BYTES
    {
        return Err(format!(
            "target.csv is {} bytes; limit is {MAX_TARGETS_CSV_BYTES} bytes (4 MiB)",
            csv.len()
        ));
    }
    let mut import = parse_scope_markdown(scope_md);
    import.scope_md_sha256 = sha256_hex(scope_md.as_bytes());
    if let Some(csv) = targets_csv {
        import.targets_csv_sha256 = Some(sha256_hex(csv.as_bytes()));
        match hackerone_csv_header(csv)? {
            HackerOneCsv::Yes => {
                // The HackerOne export is the asset list itself:
                // it compiles into allowlist/exclusions even when
                // scope.md prose names no explicit entries.
                import.hackerone_csv = true;
                let program = program_mut(&mut import.draft);
                if program.platform.is_none() {
                    program.platform = Some("hackerone".to_string());
                }
                if import.draft.engagement_type.is_none() {
                    import.draft.engagement_type = Some("bug-bounty".to_string());
                }
                apply_hackerone_csv(&mut import, csv)?;
                resolve_conflicts(&mut import);
            }
            HackerOneCsv::Partial(missing) => {
                return Err(format!(
                    "target.csv looks like a HackerOne scope export (identifier/asset_type columns) but is missing {missing}; import refused rather than guessing eligibility"
                ));
            }
            HackerOneCsv::No => {
                // Generic CSV rows validate against the compiled
                // scope; if the draft itself is invalid the caller
                // fails closed on `errors`/validation before write.
                if import.errors.is_empty() {
                    match import.draft.to_network_scope() {
                        Ok(scope) => {
                            let (accepted, rejected, duplicates) = parse_targets_csv(csv, &scope)?;
                            import.csv_accepted = accepted;
                            import.csv_rejected = rejected;
                            import.csv_duplicates = duplicates;
                        }
                        Err(e) => import
                            .errors
                            .push(format!("compiled scope is invalid, CSV not validated: {e}")),
                    }
                }
            }
        }
    }
    Ok(import)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Section {
    None,
    Allow,
    Exclude,
    Rules,
    Other,
}

fn section_for_heading(heading: &str) -> Section {
    let h = heading.to_ascii_lowercase();
    let h = h.trim();
    // Exclusions first: "out of scope" contains "scope".
    if [
        "out of scope",
        "out-of-scope",
        "exclusion",
        "excluded",
        "di luar scope",
        "di luar cakupan",
        "luar cakupan",
        "tidak dalam scope",
        "tidak termasuk",
        "pengecualian",
        "dikecualikan",
        "tidak diizinkan",
        "jangan diuji",
    ]
    .iter()
    .any(|k| h.contains(k))
    {
        return Section::Exclude;
    }
    if [
        "in scope",
        "in-scope",
        "allowlist",
        "allowed",
        "dalam scope",
        "dalam cakupan",
        "cakupan target",
        "target yang diizinkan",
        "aset yang diizinkan",
        "diizinkan",
        "eligible",
    ]
    .iter()
    .any(|k| h.contains(k))
    {
        return Section::Allow;
    }
    if [
        "rule",
        "aturan",
        "ketentuan",
        "policy",
        "kebijakan",
        "header",
        "rate",
    ]
    .iter()
    .any(|k| h.contains(k))
    {
        return Section::Rules;
    }
    Section::Other
}

/// Strip bullet/number/checkbox markers and surrounding backticks.
fn strip_list_marker(line: &str) -> &str {
    let mut s = line.trim();
    for prefix in ["- ", "* ", "+ ", "• "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim_start();
            break;
        }
    }
    // "1. item" / "1) item"
    let digits: usize = s.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0
        && s[digits..].starts_with(['.', ')'])
        && s[digits + 1..].starts_with(char::is_whitespace)
    {
        s = s[digits + 1..].trim_start();
    }
    for prefix in ["[ ] ", "[x] ", "[X] "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim_start();
            break;
        }
    }
    s.trim().trim_matches('`').trim()
}

fn split_entries(value: &str) -> Vec<String> {
    value
        .split([',', ';'])
        .map(|v| {
            v.trim()
                .trim_matches('`')
                .trim_matches(|c| matches!(c, '"' | '\''))
                .trim()
                .to_string()
        })
        .filter(|v| !v.is_empty())
        .collect()
}

fn push_entry(import: &mut ScopeImport, allow: bool, entry: &str, line_no: usize) {
    let entry = entry.trim().trim_end_matches(['.', ',']);
    if entry.is_empty() {
        return;
    }
    // Broad entries compile into the draft so the writer's SS-13
    // validation refuses them with its own message.
    if !matches!(entry, "*" | "0.0.0.0/0" | "::/0")
        && let Err(e) = parse_entry(entry)
    {
        import.errors.push(format!(
            "line {line_no}: invalid {} entry '{entry}': {e}",
            if allow { "allowlist" } else { "exclusions" }
        ));
        return;
    }
    let list = if allow {
        &mut import.draft.allowlist
    } else {
        &mut import.draft.exclusions
    };
    if !list.iter().any(|e| e == entry) {
        list.push(entry.to_string());
    }
}

fn program_mut(draft: &mut ScopeDraft) -> &mut ProgramRules {
    draft.program.get_or_insert_with(ProgramRules::default)
}

/// Candidate entry from a list/table line in an allow/exclude
/// section: the first token, if it parses as a scope entry (or is
/// a broad entry the writer must refuse). Prose returns None.
fn entry_candidate(text: &str) -> Option<String> {
    let first = text.split_whitespace().next()?;
    let candidate = first
        .trim_matches('`')
        .trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | '[' | ']'))
        .trim_end_matches(['.', ',']);
    if candidate.is_empty() {
        return None;
    }
    // A bare word is prose, not a target: "Network DoS attacks"
    // in an out-of-scope list must not compile to an exclusion
    // named `Network`. Inferred section entries must look like
    // entries (dotted host/IP/CIDR/URL/wildcard, or localhost);
    // a single-label intranet host can still be given explicitly
    // via `Allow: db01`.
    let entry_like = candidate.contains('.')
        || candidate.contains("://")
        || candidate == "localhost"
        || candidate.starts_with("localhost:")
        || candidate.parse::<std::net::IpAddr>().is_ok();
    if matches!(candidate, "*" | "0.0.0.0/0" | "::/0")
        || (entry_like && parse_entry(candidate).is_ok())
    {
        Some(candidate.to_string())
    } else {
        None
    }
}

pub fn parse_scope_markdown(text: &str) -> ScopeImport {
    let mut import = ScopeImport::default();
    let mut section = Section::None;
    let mut seen_h1 = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("<!--") {
            continue;
        }
        if let Some(heading) = line.strip_prefix('#') {
            let level = 1 + heading.chars().take_while(|c| *c == '#').count();
            let title = heading.trim_start_matches('#').trim();
            if level == 1 && !seen_h1 {
                seen_h1 = true;
                // "# Scope — program-name" / "# program-name"
                let name = title
                    .strip_prefix("Scope")
                    .or_else(|| title.strip_prefix("scope"))
                    .map(|rest| {
                        rest.trim_start_matches([' ', '—', '-', ':', '–'])
                            .trim()
                            .to_string()
                    })
                    .unwrap_or_else(|| title.to_string());
                if !name.is_empty() && import.draft.name.is_none() {
                    import.draft.name = Some(name);
                }
                section = Section::None;
            } else {
                section = section_for_heading(title);
            }
            continue;
        }

        let content = strip_list_marker(line);

        // Table rows: first non-empty cell is the candidate in
        // allow/exclude sections; header/separator rows skip.
        if content.starts_with('|') {
            let cells: Vec<&str> = content
                .trim_matches('|')
                .split('|')
                .map(|c| c.trim().trim_matches('`'))
                .collect();
            let first = cells.iter().find(|c| !c.is_empty()).copied().unwrap_or("");
            let lower = first.to_ascii_lowercase();
            if first.chars().all(|c| matches!(c, '-' | ':' | ' '))
                || matches!(
                    lower.as_str(),
                    "target" | "host" | "url" | "domain" | "asset" | "aset" | "scope"
                )
            {
                continue;
            }
            match section {
                Section::Allow | Section::Exclude => match entry_candidate(first) {
                    Some(entry) => {
                        push_entry(&mut import, section == Section::Allow, &entry, line_no)
                    }
                    None => import.unenforced.push(line.to_string()),
                },
                _ => import.unenforced.push(line.to_string()),
            }
            continue;
        }

        if let Some((name, placeholder)) = detect_header_placeholder(content) {
            record_header_placeholder(&mut import, line_no, &name, &placeholder);
            import.unenforced.push(line.to_string());
            continue;
        }
        if parse_explicit_line(&mut import, content, line_no) {
            continue;
        }

        // Ambiguity disclosures (SS-10/SC-5): never guessed.
        let lower = content.to_ascii_lowercase();
        if lower.contains("header")
            && ["wajib", "must", "required", "harus", "require"]
                .iter()
                .any(|k| lower.contains(k))
        {
            import.confirmation_items.push(format!(
                "line {line_no}: prose mentions a required header without an explicit value; add `Header: Name: value` to enforce it"
            ));
            import.unenforced.push(line.to_string());
            continue;
        }
        if lower.contains("semua subdomain")
            || lower.contains("all subdomains")
            || lower.contains("seluruh subdomain")
        {
            import.confirmation_items.push(format!(
                "line {line_no}: 'all subdomains' prose is not expanded; add an explicit `*.example.com` entry if that is intended (subdomains only, not the apex)"
            ));
            import.unenforced.push(line.to_string());
            continue;
        }

        match section {
            Section::Allow | Section::Exclude => match entry_candidate(content) {
                // A bare entry, optionally followed by a short
                // parenthetical/dash note. Long prose whose first
                // token happens to parse is still prose.
                Some(entry)
                    if content.split_whitespace().count() <= 4
                        || content[entry.len()..]
                            .trim_start()
                            .starts_with(['(', '-', '—', ':']) =>
                {
                    push_entry(&mut import, section == Section::Allow, &entry, line_no)
                }
                _ => import.unenforced.push(line.to_string()),
            },
            _ => import.unenforced.push(line.to_string()),
        }
    }

    resolve_conflicts(&mut import);
    import
}

/// SC-4: exact in+out conflict — exclusion wins, disclosed.
/// Case-insensitive for host entries (DNS is case-insensitive).
fn resolve_conflicts(import: &mut ScopeImport) {
    let conflicts: Vec<String> = import
        .draft
        .allowlist
        .iter()
        .filter(|e| {
            import
                .draft
                .exclusions
                .iter()
                .any(|x| x.eq_ignore_ascii_case(e))
        })
        .cloned()
        .collect();
    for entry in &conflicts {
        let message = format!("'{entry}' is in both in-scope and out-of-scope; exclusion wins");
        if !import.conflicts.contains(&message) {
            import.conflicts.push(message);
        }
    }
    import.draft.allowlist.retain(|e| {
        !import
            .draft
            .exclusions
            .iter()
            .any(|x| x.eq_ignore_ascii_case(e))
    });
}

/// Placeholder header value: `[H1 username]`, `<username>`,
/// `{username}`, `your-username`, `h1username`, ...
fn is_placeholder_value(value: &str) -> bool {
    let v = value.trim().trim_matches('`').trim();
    let lower = v.to_ascii_lowercase();
    (v.starts_with('[') && v.ends_with(']'))
        || (v.starts_with('<') && v.ends_with('>'))
        || (v.starts_with('{') && v.ends_with('}'))
        || matches!(
            lower.as_str(),
            "h1username"
                | "h1-username"
                | "your-username"
                | "your_username"
                | "username"
                | "your-h1-username"
                | "[h1 username]"
        )
        || lower.contains("your username")
        || lower.contains("your h1")
}

/// Detect `X-HackerOne-Research: [H1 username]`-style prose
/// (also X-Bug-Bounty / X-Research placeholders). Returns
/// (canonical header name, placeholder text).
fn detect_header_placeholder(content: &str) -> Option<(String, String)> {
    let lower = content.to_ascii_lowercase();
    for (needle, canonical) in [
        ("x-hackerone-research", "X-HackerOne-Research"),
        ("x-bug-bounty", "X-Bug-Bounty"),
        ("x-research", "X-Research"),
    ] {
        let Some(pos) = lower.find(needle) else {
            continue;
        };
        let rest = &content[pos + needle.len()..];
        let Some(colon) = rest.find(':') else {
            continue;
        };
        // Only `Name: value` (allow backticks/spaces before colon).
        if !rest[..colon].chars().all(|c| c.is_whitespace() || c == '`') {
            continue;
        }
        let after = rest[colon + 1..].trim_start();
        // Bracketed placeholder may contain spaces: take to the
        // closing bracket; otherwise first token.
        let value = if after.starts_with(['[', '<', '{']) {
            let close = match after.chars().next().unwrap() {
                '[' => ']',
                '<' => '>',
                _ => '}',
            };
            match after.find(close) {
                Some(end) => &after[..=end],
                None => after.split_whitespace().next().unwrap_or(""),
            }
        } else {
            after
                .split(|c: char| c.is_whitespace() || c == '`' || c == ';' || c == ',')
                .next()
                .unwrap_or("")
        };
        let value = value.trim_matches('`').trim_end_matches(['.', ';', ',']);
        if is_placeholder_value(value) {
            return Some((canonical.to_string(), value.to_string()));
        }
    }
    None
}

fn record_header_placeholder(
    import: &mut ScopeImport,
    line_no: usize,
    name: &str,
    placeholder: &str,
) {
    if import
        .header_placeholders
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case(name))
    {
        return;
    }
    import.header_placeholders.push(HeaderPlaceholder {
        line: line_no,
        name: name.to_string(),
        placeholder: placeholder.to_string(),
    });
    import.confirmation_items.push(format!(
        "line {line_no}: {name} value is the placeholder '{placeholder}' in prose; enter your HackerOne username explicitly (--hackerone-username <username> or the interactive prompt) — it is never guessed, and testing without this header may forfeit bounty"
    ));
    if name.eq_ignore_ascii_case("x-hackerone-research") {
        let program = program_mut(&mut import.draft);
        if program.platform.is_none() {
            program.platform = Some("hackerone".to_string());
        }
    }
}

/// Explicit `Key: value` lines (English + Indonesian). Returns
/// true when the line compiled (or errored explicitly).
fn parse_explicit_line(import: &mut ScopeImport, content: &str, line_no: usize) -> bool {
    let Some((key, value)) = content.split_once(':') else {
        return false;
    };
    let key_norm = key.trim().to_ascii_lowercase().replace(['_', '-'], " ");
    let key_norm = key_norm.split_whitespace().collect::<Vec<_>>().join(" ");
    let value = value.trim().trim_matches('`').trim();
    match key_norm.as_str() {
        "allow" | "allowlist" | "in scope" | "diizinkan" | "dalam scope" | "dalam cakupan" => {
            for entry in split_entries(value) {
                push_entry(import, true, &entry, line_no);
            }
            true
        }
        "exclude" | "exclusion" | "exclusions" | "out of scope" | "dikecualikan"
        | "di luar scope" | "di luar cakupan" | "pengecualian" => {
            for entry in split_entries(value) {
                push_entry(import, false, &entry, line_no);
            }
            true
        }
        "name" | "program" | "nama" | "nama program" => {
            if !value.is_empty() {
                import.draft.name = Some(value.to_string());
            }
            true
        }
        "platform" => {
            if !value.is_empty() {
                program_mut(&mut import.draft).platform =
                    Some(value.to_ascii_lowercase().replace(' ', "-"));
            }
            true
        }
        "type" | "engagement type" | "tipe" | "jenis" | "jenis engagement" => {
            if !value.is_empty() {
                import.draft.engagement_type =
                    Some(value.to_ascii_lowercase().replace([' ', '_'], "-"));
            }
            true
        }
        "rate" | "rate limit" | "batas rate" | "batas permintaan" | "rate limit per target" => {
            match value
                .split(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())
                .and_then(|s| s.parse::<u64>().ok())
            {
                Some(rate) if rate >= 1 => {
                    import.draft.rate_limit_per_target_per_minute = Some(rate)
                }
                _ => import.errors.push(format!(
                    "line {line_no}: cannot parse rate limit from '{value}'"
                )),
            }
            true
        }
        "risk classes" | "risk class" | "kelas risiko" | "allowed risk classes" => {
            import.draft.allowed_risk_classes = split_entries(value)
                .into_iter()
                .map(|s| s.to_ascii_lowercase().replace([' ', '_'], "-"))
                .collect();
            true
        }
        "header" | "required header" | "header wajib" | "research header" => {
            // `Header: Name: value` — value may contain colons.
            match value.split_once(':') {
                Some((name, header_value))
                    if !name.trim().is_empty() && is_placeholder_value(header_value.trim()) =>
                {
                    record_header_placeholder(import, line_no, name.trim(), header_value.trim());
                }
                Some((name, header_value))
                    if !name.trim().is_empty() && !header_value.trim().is_empty() =>
                {
                    let header = RequiredHeader {
                        name: name.trim().to_string(),
                        value: header_value.trim().trim_matches('`').to_string(),
                    };
                    let program = program_mut(&mut import.draft);
                    if program
                        .required_headers
                        .iter()
                        .any(|h| h.name.eq_ignore_ascii_case(&header.name))
                    {
                        import.errors.push(format!(
                            "line {line_no}: duplicate required header '{}'",
                            header.name
                        ));
                    } else {
                        program.required_headers.push(header);
                    }
                }
                _ => import.confirmation_items.push(format!(
                    "line {line_no}: header line without `Name: value`; not enforced"
                )),
            }
            true
        }
        "user agent" | "required user agent" | "useragent" => {
            if !value.is_empty() {
                program_mut(&mut import.draft).required_user_agent = Some(value.to_string());
            }
            true
        }
        _ => false,
    }
}

// ------------------------------------------------------------------- CSV

const SECRET_COLUMNS: &[&str] = &[
    "password",
    "passwd",
    "token",
    "cookie",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "credential",
    "credentials",
    "authorization",
    "auth_token",
    "session",
    "private_key",
];

/// Proper quoted/multiline CSV records: returns
/// (starting physical line, cells). Quoted fields may contain
/// the delimiter, doubled quotes (`""`), and newlines; CRLF and
/// a UTF-8 BOM are handled. Unterminated quotes fail explicitly
/// with the record's starting line — never silently truncated.
fn parse_csv_records(text: &str, delimiter: char) -> Result<Vec<(usize, Vec<String>)>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut records = Vec::new();
    let mut cells: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    let mut line = 1usize;
    let mut record_start = 1usize;
    let mut in_quotes = false;
    let mut field_touched = false;
    let mut record_touched = false;

    let finish_field = |cells: &mut Vec<String>, current: &mut String| {
        cells.push(current.trim().to_string());
        current.clear();
    };

    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' => {
                    if chars.peek() == Some(&'"') {
                        current.push('"');
                        chars.next();
                    } else {
                        in_quotes = false;
                    }
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current.push('\n');
                    line += 1;
                }
                '\n' => {
                    current.push('\n');
                    line += 1;
                }
                _ => current.push(c),
            }
            continue;
        }
        match c {
            '"' if !field_touched || current.trim().is_empty() => {
                in_quotes = true;
                field_touched = true;
                record_touched = true;
                current.clear();
            }
            c if c == delimiter => {
                finish_field(&mut cells, &mut current);
                field_touched = false;
                record_touched = true;
            }
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                line += 1;
                if record_touched || field_touched || !cells.is_empty() {
                    finish_field(&mut cells, &mut current);
                    records.push((record_start, std::mem::take(&mut cells)));
                }
                field_touched = false;
                record_touched = false;
                record_start = line;
            }
            _ => {
                current.push(c);
                if !c.is_whitespace() {
                    field_touched = true;
                }
                record_touched = true;
            }
        }
    }
    if in_quotes {
        return Err(format!(
            "target.csv record starting at line {record_start} has an unterminated quoted field; import refused"
        ));
    }
    if record_touched || field_touched || !cells.is_empty() {
        finish_field(&mut cells, &mut current);
        records.push((record_start, cells));
    }
    // Drop blank records (single empty cell).
    records.retain(|(_, cells)| !(cells.len() == 1 && cells[0].trim().is_empty()));
    Ok(records)
}

fn csv_delimiter(text: &str) -> char {
    // Header line decides; quoted delimiters in a header are not
    // a real shape for scope/target CSVs.
    let first = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    if first.matches(';').count() > first.matches(',').count() {
        ';'
    } else {
        ','
    }
}

fn normalize_csv_header(cells: &[String]) -> Vec<String> {
    cells
        .iter()
        .map(|c| {
            c.trim()
                .trim_start_matches('\u{feff}')
                .to_ascii_lowercase()
                .replace([' ', '-'], "_")
        })
        .collect()
}

enum HackerOneCsv {
    Yes,
    Partial(&'static str),
    No,
}

/// Header detection for a HackerOne scope export. The full
/// identifier+asset_type+eligible_for_submission header is the
/// signal; identifier+asset_type without eligibility is a
/// partial export we refuse to guess at.
fn hackerone_csv_header(text: &str) -> Result<HackerOneCsv, String> {
    let records = parse_csv_records(text, csv_delimiter(text))?;
    let Some((_, first)) = records.first() else {
        return Ok(HackerOneCsv::No);
    };
    let header = normalize_csv_header(first);
    let has = |name: &str| header.iter().any(|c| c == name);
    if has("identifier") && has("asset_type") {
        if has("eligible_for_submission") {
            Ok(HackerOneCsv::Yes)
        } else {
            Ok(HackerOneCsv::Partial("eligible_for_submission"))
        }
    } else {
        Ok(HackerOneCsv::No)
    }
}

fn parse_eligible(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Some(true),
        "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

/// Normalize a HackerOne URL/WILDCARD identifier into a scope
/// entry. Exclusion URLs that are just scheme+host widen to the
/// bare host (safe direction: exclusions only block more);
/// allowlist URLs keep their scheme/path prefix exactly.
fn hackerone_entry(identifier: &str, asset_type: &str, eligible: bool) -> Result<String, String> {
    let identifier = identifier.trim().trim_matches('`').trim();
    if identifier.is_empty() {
        return Err("empty identifier".into());
    }
    let entry = if asset_type == "WILDCARD" && !identifier.starts_with("*.") {
        // asset_type carries the wildcard semantics even when the
        // identifier omits the `*.` prefix.
        format!("*.{}", identifier.trim_start_matches('.'))
    } else if !eligible {
        match identifier.split_once("://") {
            Some((_, rest)) if rest.trim_end_matches('/').find('/').is_none() => {
                rest.trim_end_matches('/').to_string()
            }
            _ => identifier.to_string(),
        }
    } else {
        identifier.to_string()
    };
    if matches!(entry.as_str(), "*" | "0.0.0.0/0" | "::/0") {
        return Ok(entry);
    }
    parse_entry(&entry)
        .map_err(|e| format!("invalid {asset_type} identifier '{identifier}': {e}"))?;
    Ok(entry)
}

/// Compile a HackerOne scope CSV into the draft: eligible
/// URL/WILDCARD -> allowlist, ineligible -> exclusions, every
/// other asset type -> non-network report only. Invalid network
/// identifiers are import errors (fail closed): silently
/// dropping an exclusion under a wildcard would widen scope.
fn apply_hackerone_csv(import: &mut ScopeImport, text: &str) -> Result<(), String> {
    let records = parse_csv_records(text, csv_delimiter(text))?;
    let Some((_, header_cells)) = records.first() else {
        return Err("target.csv is empty".into());
    };
    let header = normalize_csv_header(header_cells);
    if header.iter().any(|c| SECRET_COLUMNS.contains(&c.as_str())) {
        return Err(
            "target.csv contains a credential column (password/token/cookie/secret/...); import refused — authentication goes through the auth vault"
                .into(),
        );
    }
    let col = |name: &str| header.iter().position(|c| c == name);
    let (id_col, type_col, elig_col) = (
        col("identifier").unwrap(),
        col("asset_type").unwrap(),
        col("eligible_for_submission").unwrap(),
    );
    let instruction_col = col("instruction");
    let mut data_rows = 0usize;
    for (line_no, cells) in records.iter().skip(1) {
        data_rows += 1;
        if data_rows > MAX_TARGETS_CSV_ROWS {
            return Err(format!(
                "target.csv exceeds {MAX_TARGETS_CSV_ROWS} data rows"
            ));
        }
        if cells.len() != header.len() {
            import.csv_rejected.push(CsvRejection {
                line: *line_no,
                target: cells.first().cloned().unwrap_or_default(),
                reason: format!(
                    "malformed HackerOne row: {} cells for {} header columns",
                    cells.len(),
                    header.len()
                ),
            });
            continue;
        }
        // Credential-looking values fail the import, except in
        // the free-text instruction column (program prose may
        // legitimately mention tokens/cookies).
        if cells
            .iter()
            .enumerate()
            .any(|(i, c)| Some(i) != instruction_col && looks_like_secret_value(c))
        {
            return Err(format!(
                "target.csv line {line_no} contains a credential-looking value; import refused (SC-10)"
            ));
        }
        let identifier = cells[id_col].trim().to_string();
        let asset_type = cells[type_col].trim().to_ascii_uppercase();
        let Some(eligible) = parse_eligible(&cells[elig_col]) else {
            import.errors.push(format!(
                "target.csv line {line_no}: eligible_for_submission '{}' is not true/false for '{identifier}'; refusing to guess",
                cells[elig_col]
            ));
            continue;
        };
        if !matches!(asset_type.as_str(), "URL" | "WILDCARD") {
            if import
                .non_network_assets
                .iter()
                .any(|a| a.identifier == identifier && a.asset_type == asset_type)
            {
                import
                    .csv_duplicates
                    .push(format!("line {line_no}: {identifier} ({asset_type})"));
            } else {
                import.non_network_assets.push(NonNetworkAsset {
                    line: *line_no,
                    identifier,
                    asset_type,
                    eligible_for_submission: eligible,
                });
            }
            continue;
        }
        let entry = match hackerone_entry(&identifier, &asset_type, eligible) {
            Ok(entry) => entry,
            Err(e) => {
                import
                    .errors
                    .push(format!("target.csv line {line_no}: {e}"));
                continue;
            }
        };
        let (list, sink) = if eligible {
            (&mut import.draft.allowlist, &mut import.csv_accepted)
        } else {
            (&mut import.draft.exclusions, &mut import.csv_excluded)
        };
        if list.iter().any(|e| e.eq_ignore_ascii_case(&entry)) {
            import
                .csv_duplicates
                .push(format!("line {line_no}: {entry}"));
            continue;
        }
        list.push(entry.clone());
        sink.push(CsvAsset {
            line: *line_no,
            target: entry,
            ..Default::default()
        });
    }
    Ok(())
}

fn looks_like_secret_value(cell: &str) -> bool {
    let lower = cell.to_ascii_lowercase();
    [
        "password=",
        "password:",
        "token=",
        "cookie:",
        "cookie=",
        "api_key=",
        "apikey=",
        "secret=",
        "bearer ",
        "authorization:",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

pub type CsvParseResult = (Vec<CsvAsset>, Vec<CsvRejection>, Vec<String>);

/// Parse + validate target.csv against the compiled scope (SC-6/7).
/// Secret columns/values fail the whole import (SC-10).
pub fn parse_targets_csv(text: &str, scope: &NetworkScope) -> Result<CsvParseResult, String> {
    if text.len() > MAX_TARGETS_CSV_BYTES {
        return Err(format!(
            "target.csv is {} bytes; limit is {MAX_TARGETS_CSV_BYTES} bytes (4 MiB)",
            text.len()
        ));
    }
    let records = parse_csv_records(text, csv_delimiter(text))?;

    let mut columns: Option<Vec<String>> = None;
    let mut accepted: Vec<CsvAsset> = Vec::new();
    let mut rejected: Vec<CsvRejection> = Vec::new();
    let mut duplicates: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut data_rows = 0usize;

    for (line_no, cells) in &records {
        let line_no = *line_no;
        if columns.is_none() && data_rows == 0 {
            let normalized = normalize_csv_header(cells);
            if normalized
                .iter()
                .any(|c| SECRET_COLUMNS.contains(&c.as_str()))
            {
                return Err(
                    "target.csv contains a credential column (password/token/cookie/secret/...); import refused — authentication goes through the auth vault, `auth_label` may only reference a profile label"
                        .into(),
                );
            }
            if normalized.iter().any(|c| {
                matches!(
                    c.as_str(),
                    "target" | "host" | "url" | "domain" | "asset" | "aset" | "identifier"
                )
            }) {
                columns = Some(normalized);
                continue;
            }
            // No header: first column is the target (SC-6).
            columns = Some(vec!["target".to_string()]);
        }
        data_rows += 1;
        if data_rows > MAX_TARGETS_CSV_ROWS {
            return Err(format!(
                "target.csv exceeds {MAX_TARGETS_CSV_ROWS} data rows"
            ));
        }
        if cells.iter().any(|c| looks_like_secret_value(c)) {
            return Err(format!(
                "target.csv line {line_no} contains a credential-looking value; import refused (SC-10)"
            ));
        }
        let cols = columns.as_ref().unwrap();
        let get = |names: &[&str]| -> Option<String> {
            cols.iter()
                .position(|c| names.contains(&c.as_str()))
                .and_then(|i| cells.get(i))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let Some(target) = get(&[
            "target",
            "host",
            "url",
            "domain",
            "asset",
            "aset",
            "identifier",
        ]) else {
            rejected.push(CsvRejection {
                line: line_no,
                target: cells.first().cloned().unwrap_or_default(),
                reason: "missing target value".into(),
            });
            continue;
        };
        if cols.len() > 1 && cells.len() > cols.len() {
            rejected.push(CsvRejection {
                line: line_no,
                target,
                reason: format!(
                    "malformed row: {} cells for {} header columns",
                    cells.len(),
                    cols.len()
                ),
            });
            continue;
        }
        let port = match get(&["port"]) {
            Some(raw_port) => match raw_port.parse::<u16>() {
                Ok(p) if p >= 1 => Some(p),
                _ => {
                    rejected.push(CsvRejection {
                        line: line_no,
                        target,
                        reason: format!("invalid port '{raw_port}'"),
                    });
                    continue;
                }
            },
            None => None,
        };
        let scheme = get(&["scheme"]).map(|s| s.to_ascii_lowercase());
        if let Some(s) = &scheme
            && !matches!(s.as_str(), "http" | "https")
        {
            rejected.push(CsvRejection {
                line: line_no,
                target,
                reason: format!("unsupported scheme '{s}' (http|https)"),
            });
            continue;
        }
        // Verdict target: URL as-is; else scheme/port compose.
        let check = if target.contains("://") {
            target.clone()
        } else if let Some(s) = &scheme {
            match port {
                Some(p) => format!("{s}://{target}:{p}"),
                None => format!("{s}://{target}"),
            }
        } else if let Some(p) = port {
            if target.contains(':') && !target.starts_with('[') {
                target.clone()
            } else {
                format!("{target}:{p}")
            }
        } else {
            target.clone()
        };
        // A row naming a scope entry verbatim (e.g. the
        // `*.example.com` wildcard itself) matches that entry;
        // the host matcher alone cannot parse a wildcard target.
        let verdict = if scope
            .exclusions_raw()
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&target))
        {
            ScopeVerdict::Excluded
        } else if scope
            .allowlist_raw()
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&target))
        {
            ScopeVerdict::InScope
        } else {
            scope.verdict(&check)
        };
        match verdict {
            ScopeVerdict::InScope => {
                let key = check.to_ascii_lowercase();
                if seen.contains(&key) {
                    duplicates.push(format!("line {line_no}: {target}"));
                    continue;
                }
                seen.push(key);
                accepted.push(CsvAsset {
                    line: line_no,
                    target,
                    port,
                    scheme,
                    priority: get(&["priority", "prioritas"]),
                    notes: get(&["notes", "note", "catatan"]),
                    auth_label: get(&["auth_label", "auth"]),
                });
            }
            verdict => rejected.push(CsvRejection {
                line: line_no,
                target,
                reason: match verdict {
                    ScopeVerdict::Excluded => {
                        "excluded by scope exclusions (exclusions always win)".into()
                    }
                    _ => "out of scope: not matched by the compiled allowlist; CSV rows never widen scope".into(),
                },
            }),
        }
    }
    Ok((accepted, rejected, duplicates))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD: &str = "\
# Scope — example-program
Platform: hackerone
Type: bug-bounty

## In scope
- *.example.com
- https://example.com/app/
- 192.0.2.0/24
- admin.example.com

## Out of scope
- admin.example.com
- legacy.example.com

## Rules
- Rate limit: 30 requests/minute per target
- Risk classes: network-passive, network-active
- Header: X-HackerOne-Research: researcher-97
- User-Agent: researcher-agent
- Dilarang: DoS, social engineering
- Semua subdomain boleh diuji
- Wajib memakai header riset pada setiap request
";

    #[test]
    fn markdown_compiles_explicit_and_reports_prose() {
        let import = import_scope(MD, None).unwrap();
        assert!(import.errors.is_empty(), "{:?}", import.errors);
        assert_eq!(import.draft.name.as_deref(), Some("example-program"));
        assert_eq!(
            import.draft.allowlist,
            vec!["*.example.com", "https://example.com/app/", "192.0.2.0/24"]
        );
        assert_eq!(
            import.draft.exclusions,
            vec!["admin.example.com", "legacy.example.com"]
        );
        assert_eq!(import.conflicts.len(), 1);
        assert_eq!(import.draft.rate_limit_per_target_per_minute, Some(30));
        assert_eq!(
            import.draft.allowed_risk_classes,
            vec!["network-passive", "network-active"]
        );
        let program = import.draft.program.as_ref().unwrap();
        assert_eq!(program.platform.as_deref(), Some("hackerone"));
        assert_eq!(program.required_headers[0].name, "X-HackerOne-Research");
        assert_eq!(program.required_headers[0].value, "researcher-97");
        assert_eq!(
            program.required_user_agent.as_deref(),
            Some("researcher-agent")
        );
        // Prose: unenforced + confirmation items, never compiled.
        assert!(import.unenforced.iter().any(|l| l.contains("Dilarang")));
        assert_eq!(
            import.confirmation_items.len(),
            2,
            "{:?}",
            import.confirmation_items
        );
        let report = import.render_report();
        assert!(report.contains("provenance scope.md sha256="));
        assert!(report.contains("X-HackerOne-Research"));
        assert!(!report.contains("researcher-97"), "value leaked: {report}");
        // Round-trip through the Phase A writer.
        let scope = import.draft.to_network_scope().unwrap();
        assert_eq!(scope.verdict("api.example.com"), ScopeVerdict::InScope);
        assert_eq!(scope.verdict("example.com"), ScopeVerdict::OutOfScope);
        assert_eq!(scope.verdict("admin.example.com"), ScopeVerdict::Excluded);
    }

    #[test]
    fn indonesian_sections_and_lines() {
        let md = "\
# program-contoh
Platform: bugcrowd
Jenis: bug bounty
Diizinkan: *.contoh.example, contoh.example
Dikecualikan: admin.contoh.example

## Dalam cakupan
- api.contoh.example

## Di luar cakupan
| target | catatan |
|---|---|
| lama.contoh.example | legacy |

## Aturan
- Batas permintaan: 20 per menit
- Header wajib: X-Research: peneliti-1
- Jangan ganggu server produksi
";
        let import = import_scope(md, None).unwrap();
        assert!(import.errors.is_empty(), "{:?}", import.errors);
        assert_eq!(import.draft.name.as_deref(), Some("program-contoh"));
        assert_eq!(import.draft.engagement_type.as_deref(), Some("bug-bounty"));
        assert!(
            import
                .draft
                .allowlist
                .contains(&"api.contoh.example".to_string())
        );
        assert!(
            import
                .draft
                .allowlist
                .contains(&"*.contoh.example".to_string())
        );
        assert!(
            import
                .draft
                .exclusions
                .contains(&"lama.contoh.example".to_string())
        );
        assert_eq!(import.draft.rate_limit_per_target_per_minute, Some(20));
        assert_eq!(
            import.draft.program.as_ref().unwrap().required_headers[0].name,
            "X-Research"
        );
        assert!(import.unenforced.iter().any(|l| l.contains("produksi")));
    }

    #[test]
    fn invalid_explicit_entry_and_broad_entry() {
        let import = import_scope("## In scope\n- not a host at all here ok\n- *\n", None).unwrap();
        // Prose-looking line is unenforced; `*` compiles so the
        // writer validation refuses it (SS-13).
        assert_eq!(import.draft.allowlist, vec!["*"]);
        let v = import
            .draft
            .validate(crate::scope_writer::ValidateOptions::default());
        assert!(v.errors.iter().any(|e| e.contains("allow-all")), "{v:?}");
        let import = import_scope("Allow: bad_host!.example\n", None).unwrap();
        assert_eq!(import.errors.len(), 1, "{:?}", import.errors);
    }

    #[test]
    fn csv_flexible_in_scope_only_with_reasons() {
        let csv = "\
target;port;scheme;priority;notes
api.example.com;443;https;high;login flow
api.example.com;443;https;high;dup
other.example.net;;;normal;
admin.example.com;;;normal;
example.com;;;normal;apex not wildcard
bad.example.com;99999;;;
";
        // Note: *.example.com covers api/bad but not apex/admin-excluded.
        let import = import_scope(MD, Some(csv)).unwrap();
        assert_eq!(import.csv_accepted.len(), 1, "{:?}", import.csv_rejected);
        assert_eq!(import.csv_accepted[0].target, "api.example.com");
        assert_eq!(import.csv_duplicates.len(), 1);
        assert_eq!(import.csv_rejected.len(), 4, "{:?}", import.csv_rejected);
        assert!(
            import
                .csv_rejected
                .iter()
                .any(|r| r.target == "admin.example.com" && r.reason.contains("excluded"))
        );
        assert!(
            import
                .csv_rejected
                .iter()
                .any(|r| r.target == "other.example.net" && r.reason.contains("out of scope"))
        );
        assert!(import.targets_csv_sha256.is_some());
        let report = import.render_report();
        assert!(report.contains("provenance target.csv sha256="));
        assert!(report.contains("1 in-scope asset(s), 4 rejected, 1 duplicate(s)"));
    }

    #[test]
    fn csv_no_header_and_secret_rejection() {
        let import = import_scope(MD, Some("api.example.com\nnope.example.net\n")).unwrap();
        assert_eq!(import.csv_accepted.len(), 1);
        assert_eq!(import.csv_rejected.len(), 1);
        let err = import_scope(MD, Some("target,password\napi.example.com,hunter2\n")).unwrap_err();
        assert!(err.contains("credential column"), "{err}");
        let err =
            import_scope(MD, Some("target,notes\napi.example.com,token=abc123\n")).unwrap_err();
        assert!(err.contains("credential-looking"), "{err}");
    }

    #[test]
    fn size_limits_fail_explicitly() {
        let big = "x".repeat(MAX_SCOPE_MD_BYTES + 1);
        assert!(import_scope(&big, None).unwrap_err().contains("256 KiB"));
        let scope = import_scope(MD, None)
            .unwrap()
            .draft
            .to_network_scope()
            .unwrap();
        let mut csv = String::from("target\n");
        for _ in 0..=MAX_TARGETS_CSV_ROWS {
            csv.push_str("api.example.com\n");
        }
        assert!(
            parse_targets_csv(&csv, &scope)
                .unwrap_err()
                .contains("10000")
        );
    }
    /// Synthetic/masked equivalent of a real HackerOne program
    /// export + policy prose: no explicit in-scope lines in the
    /// Markdown, placeholder research header, quoted multiline
    /// instruction fields, app-ID assets, wildcard + exclusions.
    #[test]
    fn hackerone_csv_and_placeholder_prose() {
        let md = "\
# Example — HackerOne Program Policy

# Program Rules
* Use only your own accounts.

# Testing Plan
* Add the following headers to requests: `X-HackerOne-Research: [H1 username]`. Reports resulting in testing without headers can result in the forfeiture of the eligible bounty.

# Out of scope
* Social engineering, DoS.
";
        let csv = "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity,created_at,updated_at\r\n\
api.example.com,URL,\"Keywords: auth, JWT\nUsed by: regular users, employees.\nSays \"\"hello, world\"\" here.\",true,true,critical,2026-01-01,2026-01-02\r\n\
example.com,URL,\"Main site, everybody.\",true,true,critical,2026-01-01,2026-01-02\r\n\
*.example.com,WILDCARD,\"Anything else under .example.com, with exceptions.\",true,true,critical,2026-01-01,2026-01-02\r\n\
press.example.com,URL,\"Third-party SaaS, not authorized.\",false,false,none,2026-01-01,2026-01-02\r\n\
*.partner.example.net,WILDCARD,\"Partner forms are out.\",false,false,critical,2026-01-01,2026-01-02\r\n\
https://example.com/contact-sales,URL,\"Do not POST here, third party.\",false,false,none,2026-01-01,2026-01-02\r\n\
https://forms.example.net,URL,\"Forms are out.\",false,false,none,2026-01-01,2026-01-02\r\n\
com.example.android,GOOGLE_PLAY_APP_ID,\"Customer app: https://play.example.com/app?id=com.example.android\",true,true,critical,2026-01-01,2026-01-02\r\n\
123456789,APPLE_STORE_APP_ID,\"iOS app, notable use-cases: login.\",true,true,critical,2026-01-01,2026-01-02\r\n\
api.example.com,URL,\"duplicate row\",true,true,critical,2026-01-01,2026-01-02\r\n";
        let mut import = import_scope(md, Some(csv)).unwrap();
        assert!(import.errors.is_empty(), "{:?}", import.errors);
        assert!(import.hackerone_csv);
        assert_eq!(
            import.draft.allowlist,
            vec!["api.example.com", "example.com", "*.example.com"]
        );
        assert_eq!(
            import.draft.exclusions,
            vec![
                "press.example.com",
                "*.partner.example.net",
                "https://example.com/contact-sales",
                // scheme+host-only exclusion widens to bare host
                "forms.example.net",
            ]
        );
        assert_eq!(import.csv_accepted.len(), 3);
        assert_eq!(import.csv_excluded.len(), 4);
        assert_eq!(import.csv_duplicates.len(), 1);
        assert!(import.csv_rejected.is_empty(), "{:?}", import.csv_rejected);
        // App IDs reported, never network-scoped.
        assert_eq!(import.non_network_assets.len(), 2);
        assert!(
            !import
                .draft
                .allowlist
                .contains(&"com.example.android".to_string())
        );
        let program = import.draft.program.as_ref().unwrap();
        assert_eq!(program.platform.as_deref(), Some("hackerone"));
        assert_eq!(import.draft.engagement_type.as_deref(), Some("bug-bounty"));
        // Placeholder: not guessed, explicit input required.
        assert!(program.required_headers.is_empty());
        assert_eq!(import.header_placeholders.len(), 1);
        assert_eq!(import.header_placeholders[0].name, "X-HackerOne-Research");
        assert_eq!(import.header_placeholders[0].placeholder, "[H1 username]");
        assert!(
            import
                .confirmation_items
                .iter()
                .any(|i| i.contains("--hackerone-username")),
            "{:?}",
            import.confirmation_items
        );
        let report = import.render_report();
        assert!(
            report.contains("target.csv (HackerOne): 3 eligible"),
            "{report}"
        );
        assert!(report.contains("non-network"), "{report}");
        assert!(report.contains("com.example.android"), "{report}");

        // Matcher semantics: wildcard covers subdomains (not via
        // the apex entry's absence), exclusions win under it.
        let scope = import.draft.to_network_scope().unwrap();
        assert_eq!(scope.verdict("api.example.com"), ScopeVerdict::InScope);
        assert_eq!(scope.verdict("deep.sub.example.com"), ScopeVerdict::InScope);
        assert_eq!(scope.verdict("example.com"), ScopeVerdict::InScope);
        assert_eq!(scope.verdict("press.example.com"), ScopeVerdict::Excluded);
        assert_eq!(
            scope.verdict("https://example.com/contact-sales"),
            ScopeVerdict::Excluded
        );
        assert_eq!(
            scope.verdict("x.partner.example.net"),
            ScopeVerdict::Excluded
        );
        assert_eq!(scope.verdict("forms.example.net"), ScopeVerdict::Excluded);
        assert_eq!(
            scope.verdict("com.example.android"),
            ScopeVerdict::OutOfScope
        );

        // Explicit username resolves the placeholder; a
        // placeholder/space value is refused.
        assert!(
            import
                .resolve_header_placeholder("X-HackerOne-Research", "[H1 username]")
                .is_err()
        );
        assert!(
            import
                .resolve_header_placeholder("X-HackerOne-Research", "two words")
                .is_err()
        );
        import
            .resolve_header_placeholder("X-HackerOne-Research", "researcher-97")
            .unwrap();
        assert!(import.header_placeholders.is_empty());
        assert_eq!(
            import.draft.program.as_ref().unwrap().required_headers[0].value,
            "researcher-97"
        );
        assert!(!import.render_report().contains("researcher-97"));
    }

    #[test]
    fn hackerone_partial_header_and_bad_eligibility_fail_closed() {
        let partial = "identifier,asset_type,instruction\nexample.com,URL,x\n";
        let err = import_scope("# p\n", Some(partial)).unwrap_err();
        assert!(err.contains("eligible_for_submission"), "{err}");

        let bad = "identifier,asset_type,eligible_for_submission\nexample.com,URL,maybe\nbad_host!.example,URL,false\n";
        let import = import_scope("# p\n", Some(bad)).unwrap();
        assert_eq!(import.errors.len(), 2, "{:?}", import.errors);
        assert!(import.draft.allowlist.is_empty());
        assert!(import.draft.exclusions.is_empty());
    }

    #[test]
    fn csv_multiline_quotes_and_wildcard_row() {
        // Generic CSV: quoted notes with comma+newline stay one
        // record; a row naming the wildcard entry itself matches.
        let csv = "target,notes\n*.example.com,\"wildcard, itself\nsecond line\"\napi.example.com,\"say \"\"hi, there\"\"\"\n";
        let import = import_scope(MD, Some(csv)).unwrap();
        assert_eq!(import.csv_accepted.len(), 2, "{:?}", import.csv_rejected);
        assert_eq!(import.csv_accepted[0].target, "*.example.com");
        assert_eq!(import.csv_accepted[0].line, 2);
        assert_eq!(import.csv_accepted[1].line, 4);
        // Unterminated quote fails explicitly.
        let err = import_scope(MD, Some("target,notes\napi.example.com,\"oops\n")).unwrap_err();
        assert!(err.contains("unterminated"), "{err}");
    }
}
