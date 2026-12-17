//! Scope Setup Phase A (SS-1..SS-5, SS-13, SS-14, SS-17): the one
//! shared scope writer every input path (TUI form, CLI wizard,
//! md/csv importer — Phases B/C/D) must go through. Deterministic,
//! zero LLM: a [`ScopeDraft`] is validated fail-closed per entry,
//! rendered to commented TOML with fixed field order, previewed
//! with a semantic diff (header *names* only, never values), and
//! written only after explicit confirmation with a `.toml.bak`
//! backup and an atomic 0600 replace (Provider Setup pattern).
//!
//! Round-trip contract (SS-2): for a normalized draft,
//! `NetworkScope::parse(render(draft))` is semantically identical
//! and hash-identical to `draft.to_network_scope()`. Allowlist /
//! exclusions / risk classes render sorted + deduplicated (the
//! audit hash already sorts them, so sorting cannot change it);
//! program lists keep operator order because the program JSON is
//! part of the hash. Existing scope files without Wave A fields
//! keep their legacy hash (SS-17) — the hash function is untouched.

use crate::scope::{NetworkScope, ScopeFile, parse_entry};
use rustysec_core::RiskClass;
use rustysec_core::methodology::{EngagementType, ProgramRules};
use std::path::{Path, PathBuf};

/// Operator-facing scope model shared by all setup paths (SS-1).
/// Mirrors the scope-file schema exactly; no path writes TOML by
/// any other route.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScopeDraft {
    pub name: Option<String>,
    pub allowlist: Vec<String>,
    pub exclusions: Vec<String>,
    pub allowed_risk_classes: Vec<String>,
    pub rate_limit_per_target_per_minute: Option<u64>,
    pub engagement_type: Option<String>,
    pub program: Option<ProgramRules>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ValidateOptions {
    /// SS-13: broad entries (`*`, `0.0.0.0/0`, `::/0`) are refused
    /// unless the operator explicitly selected a lab mode. There is
    /// no "allow all" shortcut in normal setup.
    pub allow_broad_lab_entries: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScopeValidation {
    /// Per-entry errors with reasons; non-empty = cannot save.
    pub errors: Vec<String>,
    /// Non-blocking disclosures (in+out conflicts: exclusion wins).
    pub warnings: Vec<String>,
}

impl ScopeValidation {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

const BROAD_ENTRIES: &[&str] = &["*", "0.0.0.0/0", "::/0"];

impl ScopeDraft {
    pub fn from_scope(scope: &NetworkScope) -> Self {
        Self {
            name: scope.name.clone(),
            allowlist: scope.allowlist_raw().to_vec(),
            exclusions: scope.exclusions_raw().to_vec(),
            allowed_risk_classes: scope
                .allowed_risk_classes
                .iter()
                .map(|r| r.as_str().to_string())
                .collect(),
            rate_limit_per_target_per_minute: scope.rate_limit_per_target_per_minute,
            engagement_type: scope.engagement_type.clone(),
            program: scope.program.clone(),
        }
    }

    /// Parse an existing scope file into a draft (edit path).
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let file: ScopeFile =
            toml::from_str(text).map_err(|e| format!("invalid scope file: {e}"))?;
        Ok(Self {
            name: file.name,
            allowlist: file.allowlist,
            exclusions: file.exclusions,
            allowed_risk_classes: file.allowed_risk_classes,
            rate_limit_per_target_per_minute: file.rate_limit_per_target_per_minute,
            engagement_type: file.engagement_type,
            program: file.program,
        })
    }

    /// Sorted/deduplicated form that rendering uses. Hash equality
    /// is stated against the normalized draft (SS-2).
    pub fn normalized(&self) -> Self {
        fn sort_dedupe(items: &[String]) -> Vec<String> {
            let mut out: Vec<String> = items
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            out.sort();
            out.dedup();
            out
        }
        Self {
            name: self
                .name
                .as_ref()
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty()),
            allowlist: sort_dedupe(&self.allowlist),
            exclusions: sort_dedupe(&self.exclusions),
            allowed_risk_classes: sort_dedupe(&self.allowed_risk_classes),
            rate_limit_per_target_per_minute: self.rate_limit_per_target_per_minute,
            engagement_type: self
                .engagement_type
                .as_ref()
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty()),
            program: self.program.clone(),
        }
    }

    /// SS-4/SS-13 fail-closed validation with per-entry reasons,
    /// using the same entry parser as the gate.
    pub fn validate(&self, options: ValidateOptions) -> ScopeValidation {
        let draft = self.normalized();
        let mut v = ScopeValidation::default();
        if draft.allowlist.is_empty() {
            v.errors.push(
                "allowlist is empty: a scope with no allowlist entries blocks all network work and cannot be saved as a network scope"
                    .into(),
            );
        }
        for (kind, entries) in [
            ("allowlist", &draft.allowlist),
            ("exclusions", &draft.exclusions),
        ] {
            for entry in entries {
                if BROAD_ENTRIES.contains(&entry.as_str()) {
                    if !options.allow_broad_lab_entries {
                        v.errors.push(format!(
                            "{kind} entry '{entry}' is an allow-all entry and is refused outside explicit lab mode (SS-13)"
                        ));
                    }
                    continue;
                }
                if let Err(e) = parse_entry(entry) {
                    v.errors.push(format!("{kind} entry '{entry}': {e}"));
                }
            }
        }
        for raw in &draft.allowed_risk_classes {
            if let Err(e) = raw.parse::<RiskClass>() {
                v.errors.push(format!("allowed_risk_classes: {e}"));
            }
        }
        if draft.rate_limit_per_target_per_minute == Some(0) {
            v.errors
                .push("rate_limit_per_target_per_minute must be at least 1".into());
        }
        if let Some(raw) = &draft.engagement_type
            && let Err(e) = raw.parse::<EngagementType>()
        {
            v.errors.push(format!("engagement_type: {e}"));
        }
        if let Some(program) = &draft.program {
            if let Err(e) = program.validate() {
                v.errors.push(format!("program: {e}"));
            }
            // Duplicate required-header names are ambiguous: the
            // engine injects exactly one value per name.
            let mut seen: Vec<String> = Vec::new();
            for h in &program.required_headers {
                let lower = h.name.to_ascii_lowercase();
                if seen.contains(&lower) {
                    v.errors.push(format!(
                        "program.required_headers: duplicate header name '{}'",
                        h.name
                    ));
                }
                seen.push(lower);
            }
            if let Some(ua) = &program.required_user_agent
                && let Some(h) = program
                    .required_headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("user-agent"))
                && h.value != *ua
            {
                v.errors.push(
                    "program: required_user_agent conflicts with a User-Agent required header; keep one"
                        .into(),
                );
            }
        }
        // In+out conflict: exclusion wins, disclosed (SS-4/SC-4).
        for entry in &draft.allowlist {
            if draft.exclusions.contains(entry) {
                v.warnings.push(format!(
                    "entry '{entry}' is in both allowlist and exclusions; the exclusion wins"
                ));
            }
        }
        v
    }

    /// Deterministic commented TOML (SS-2). Renders the normalized
    /// draft; callers validate first (`write_scope` enforces it).
    pub fn render(&self) -> String {
        let draft = self.normalized();
        let mut out = String::new();
        out.push_str(
            "# RustySec network scope file (Scope Setup). Exclusions always win\n\
             # over the allowlist; unparseable targets fail closed. Scope is\n\
             # technical enforcement, not legal permission — only test systems\n\
             # the program authorizes you to test.\n\n",
        );
        if let Some(name) = &draft.name {
            out.push_str(&format!("name = {}\n\n", toml_string(name)));
        }
        out.push_str(&render_string_list("allowlist", &draft.allowlist));
        out.push_str(&render_string_list("exclusions", &draft.exclusions));
        if !draft.allowed_risk_classes.is_empty() {
            out.push_str(&format!(
                "# Risk classes allowed against this scope (empty/absent = all;\n\
                 # approvals still apply, intrusive always prompts).\n\
                 allowed_risk_classes = [{}]\n\n",
                draft
                    .allowed_risk_classes
                    .iter()
                    .map(|s| toml_string(s))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if let Some(rate) = draft.rate_limit_per_target_per_minute {
            out.push_str(&format!(
                "# Per-target rate ceiling (requests/minute); scope can only\n\
                 # lower the configured rate, never raise it.\n\
                 rate_limit_per_target_per_minute = {rate}\n\n"
            ));
        }
        if let Some(kind) = &draft.engagement_type {
            out.push_str(&format!("engagement_type = {}\n\n", toml_string(kind)));
        }
        if let Some(program) = &draft.program {
            out.push_str("[program]\n");
            if let Some(platform) = &program.platform {
                out.push_str(&format!("platform = {}\n", toml_string(platform)));
            }
            if !program.ineligible_classes.is_empty() {
                out.push_str(&format!(
                    "ineligible_classes = [{}]\n",
                    string_list_inline(&program.ineligible_classes)
                ));
            }
            if !program.prohibited_techniques.is_empty() {
                out.push_str(&format!(
                    "prohibited_techniques = [{}]\n",
                    string_list_inline(&program.prohibited_techniques)
                ));
            }
            if let Some(ua) = &program.required_user_agent {
                out.push_str(&format!(
                    "# Required research User-Agent: engine-injected on every\n\
                     # in-scope request; the model cannot override it.\n\
                     required_user_agent = {}\n",
                    toml_string(ua)
                ));
            }
            for (key, value) in [
                ("test_account_rules", &program.test_account_rules),
                ("severity_reward", &program.severity_reward),
                ("disclosure_notes", &program.disclosure_notes),
                ("testing_window_start", &program.testing_window_start),
                ("testing_window_end", &program.testing_window_end),
                ("roe_notes", &program.roe_notes),
            ] {
                if let Some(value) = value {
                    out.push_str(&format!("{key} = {}\n", toml_string(value)));
                }
            }
            for header in &program.required_headers {
                out.push_str(&format!(
                    "\n# Required research header: engine-injected on every in-scope\n\
                     # request; values never enter the model prompt, envelope, or audit.\n\
                     [[program.required_headers]]\nname = {}\nvalue = {}\n",
                    toml_string(&header.name),
                    toml_string(&header.value)
                ));
            }
        }
        out
    }

    /// The enforced scope this draft produces, via the one
    /// render→parse path (round-trip by construction).
    pub fn to_network_scope(&self) -> Result<NetworkScope, String> {
        NetworkScope::parse(&self.render())
    }

    pub fn hash(&self) -> Result<String, String> {
        Ok(self.to_network_scope()?.hash)
    }
}

fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

fn string_list_inline(items: &[String]) -> String {
    items
        .iter()
        .map(|s| toml_string(s))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_string_list(key: &str, items: &[String]) -> String {
    if items.is_empty() {
        return format!("{key} = []\n\n");
    }
    let mut out = format!("{key} = [\n");
    for item in items {
        out.push_str(&format!("  {},\n", toml_string(item)));
    }
    out.push_str("]\n\n");
    out
}

// ------------------------------------------------------------- diff/preview

/// Semantic diff between an existing scope (if any) and a draft.
/// Header values never appear — names and changed-name lists only.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScopeDiff {
    pub old_hash: Option<String>,
    pub new_hash: String,
    pub added_allowlist: Vec<String>,
    pub removed_allowlist: Vec<String>,
    pub added_exclusions: Vec<String>,
    pub removed_exclusions: Vec<String>,
    pub rate_change: Option<(Option<u64>, Option<u64>)>,
    pub added_header_names: Vec<String>,
    pub removed_header_names: Vec<String>,
    /// Names whose value changed (value itself never shown).
    pub changed_header_names: Vec<String>,
    pub warnings: Vec<String>,
}

impl ScopeDiff {
    pub fn is_empty(&self) -> bool {
        self.old_hash.as_deref() == Some(self.new_hash.as_str())
    }

    pub fn render_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "scope hash: {} -> {}",
            self.old_hash
                .as_deref()
                .map(|h| &h[..12.min(h.len())])
                .unwrap_or("(new file)"),
            &self.new_hash[..12.min(self.new_hash.len())]
        ));
        fn section(lines: &mut Vec<String>, label: &str, items: &[String]) {
            for item in items {
                lines.push(format!("{label} {item}"));
            }
        }
        section(&mut lines, "+ allowlist", &self.added_allowlist);
        section(&mut lines, "- allowlist", &self.removed_allowlist);
        section(&mut lines, "+ exclusions", &self.added_exclusions);
        section(&mut lines, "- exclusions", &self.removed_exclusions);
        if let Some((old, new)) = self.rate_change {
            lines.push(format!(
                "rate_limit_per_target_per_minute: {} -> {}",
                old.map(|v| v.to_string()).unwrap_or_else(|| "unset".into()),
                new.map(|v| v.to_string()).unwrap_or_else(|| "unset".into())
            ));
        }
        section(&mut lines, "+ required header", &self.added_header_names);
        section(&mut lines, "- required header", &self.removed_header_names);
        section(
            &mut lines,
            "~ required header value changed:",
            &self.changed_header_names,
        );
        for warning in &self.warnings {
            lines.push(format!("warning: {warning}"));
        }
        if self.is_empty() {
            lines.push("no semantic change".into());
        }
        lines.join("\n")
    }
}

fn set_diff(new: &[String], old: &[String]) -> Vec<String> {
    new.iter().filter(|x| !old.contains(x)).cloned().collect()
}

pub fn diff_scope(old: Option<&NetworkScope>, draft: &ScopeDraft) -> Result<ScopeDiff, String> {
    let normalized = draft.normalized();
    let new_hash = normalized.hash()?;
    let old_draft = old.map(ScopeDraft::from_scope);
    let old_norm = old_draft.as_ref().map(|d| d.normalized());
    let (old_allow, old_excl) = match &old_norm {
        Some(d) => (d.allowlist.clone(), d.exclusions.clone()),
        None => (Vec::new(), Vec::new()),
    };
    let header_map = |d: Option<&ScopeDraft>| -> Vec<(String, String)> {
        d.and_then(|d| d.program.as_ref())
            .map(|p| {
                p.required_header_pairs()
                    .into_iter()
                    .map(|h| (h.name.to_ascii_lowercase(), h.value))
                    .collect()
            })
            .unwrap_or_default()
    };
    let old_headers = header_map(old_norm.as_ref());
    let new_headers = header_map(Some(&normalized));
    let display_name = |lower: &str, pairs: &[(String, String)]| {
        // Names are shown in their canonical lowercased form here;
        // the rendered TOML keeps operator casing.
        let _ = pairs;
        lower.to_string()
    };
    let added_header_names = new_headers
        .iter()
        .filter(|(n, _)| !old_headers.iter().any(|(o, _)| o == n))
        .map(|(n, _)| display_name(n, &new_headers))
        .collect();
    let removed_header_names = old_headers
        .iter()
        .filter(|(n, _)| !new_headers.iter().any(|(o, _)| o == n))
        .map(|(n, _)| display_name(n, &old_headers))
        .collect();
    let changed_header_names = new_headers
        .iter()
        .filter(|(n, v)| old_headers.iter().any(|(o, ov)| o == n && ov != v))
        .map(|(n, _)| display_name(n, &new_headers))
        .collect();
    let old_rate = old_norm
        .as_ref()
        .and_then(|d| d.rate_limit_per_target_per_minute);
    Ok(ScopeDiff {
        old_hash: old.map(|s| s.hash.clone()),
        new_hash,
        added_allowlist: set_diff(&normalized.allowlist, &old_allow),
        removed_allowlist: set_diff(&old_allow, &normalized.allowlist),
        added_exclusions: set_diff(&normalized.exclusions, &old_excl),
        removed_exclusions: set_diff(&old_excl, &normalized.exclusions),
        rate_change: if old_rate != normalized.rate_limit_per_target_per_minute {
            Some((old_rate, normalized.rate_limit_per_target_per_minute))
        } else {
            None
        },
        added_header_names,
        removed_header_names,
        changed_header_names,
        warnings: Vec::new(),
    })
}

/// Preview for a target path: rendered TOML + semantic diff against
/// the existing file (SS-3). Existing operator comments are not
/// spliced in Phase A; their loss is disclosed in the diff and the
/// `.toml.bak` backup preserves them.
#[derive(Debug, Clone)]
pub struct ScopePreview {
    pub rendered: String,
    pub hash: String,
    pub diff: ScopeDiff,
    pub validation: ScopeValidation,
    pub existing_bytes: Option<Vec<u8>>,
}

pub fn preview_scope(
    path: &Path,
    draft: &ScopeDraft,
    options: ValidateOptions,
) -> Result<ScopePreview, String> {
    let validation = draft.validate(options);
    let rendered = draft.render();
    let hash = draft.hash()?;
    let existing_bytes = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let old_scope = match &existing_bytes {
        Some(bytes) => {
            let text = String::from_utf8_lossy(bytes);
            Some(NetworkScope::parse(&text).map_err(|e| {
                format!(
                    "existing scope file {} is invalid ({e}); fix or remove it before setup overwrites it",
                    path.display()
                )
            })?)
        }
        None => None,
    };
    let mut diff = diff_scope(old_scope.as_ref(), draft)?;
    if let Some(bytes) = &existing_bytes {
        let comments = String::from_utf8_lossy(bytes)
            .lines()
            .filter(|l| l.trim_start().starts_with('#'))
            .count();
        if comments > 0 && existing_bytes.as_deref() != Some(rendered.as_bytes()) {
            diff.warnings.push(format!(
                "{comments} existing comment line(s) will not be preserved in the rendered file; the .toml.bak backup keeps the original"
            ));
        }
    }
    diff.warnings.extend(validation.warnings.clone());
    Ok(ScopePreview {
        rendered,
        hash,
        diff,
        validation,
        existing_bytes,
    })
}

// ------------------------------------------------------------------- write

#[derive(Debug, Clone, PartialEq)]
pub struct ScopeWriteOutcome {
    pub path: PathBuf,
    pub backup: Option<PathBuf>,
    pub old_hash: Option<String>,
    pub new_hash: String,
    pub changed: bool,
}

/// SS-3 write path: validate → render → (confirm) → backup →
/// atomic 0600 replace. Overwriting a semantically different file
/// without `confirmed` fails with the diff; an identical render is
/// a no-op. Cancel = file untouched byte-for-byte.
pub fn write_scope(
    path: &Path,
    draft: &ScopeDraft,
    options: ValidateOptions,
    confirmed: bool,
) -> Result<ScopeWriteOutcome, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write scope through symlink {}; replace it with a regular file first",
            path.display()
        ));
    }
    let preview = preview_scope(path, draft, options)?;
    if !preview.validation.is_ok() {
        return Err(format!(
            "scope draft is invalid:\n{}",
            preview.validation.errors.join("\n")
        ));
    }
    if preview.existing_bytes.as_deref() == Some(preview.rendered.as_bytes()) {
        return Ok(ScopeWriteOutcome {
            path: path.to_path_buf(),
            backup: None,
            old_hash: preview.diff.old_hash.clone(),
            new_hash: preview.hash,
            changed: false,
        });
    }
    if preview.existing_bytes.is_some() && !confirmed {
        return Err(format!(
            "confirmation required before overwriting {}:\n{}",
            path.display(),
            preview.diff.render_text()
        ));
    }
    let backup = match &preview.existing_bytes {
        Some(bytes) => {
            let backup = path.with_extension("toml.bak");
            atomic_write_private(&backup, bytes)?;
            Some(backup)
        }
        None => None,
    };
    atomic_write_private(path, preview.rendered.as_bytes())?;
    Ok(ScopeWriteOutcome {
        path: path.to_path_buf(),
        backup,
        old_hash: preview.diff.old_hash.clone(),
        new_hash: preview.hash,
        changed: true,
    })
}

/// Atomic write with 0600 from creation (Provider Setup pattern):
/// temp file in the same directory, fsync, rename.
pub fn atomic_write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&parent)
        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        use std::io::Write;
        file.write_all(contents)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustysec_core::methodology::RequiredHeader;

    fn draft() -> ScopeDraft {
        ScopeDraft {
            name: Some("example-program".into()),
            allowlist: vec![
                "www.example.com".into(),
                "example.com".into(),
                "*.example.com".into(),
                "example.com".into(), // duplicate: normalized away
            ],
            exclusions: vec!["admin.example.com".into()],
            allowed_risk_classes: vec!["network-active".into(), "network-passive".into()],
            rate_limit_per_target_per_minute: Some(30),
            engagement_type: Some("bug-bounty".into()),
            program: Some(ProgramRules {
                platform: Some("hackerone".into()),
                ineligible_classes: vec!["open-redirect".into()],
                required_headers: vec![RequiredHeader {
                    name: "X-HackerOne-Research".into(),
                    value: "researcher-97".into(),
                }],
                required_user_agent: Some("researcher-agent".into()),
                prohibited_techniques: vec!["sqlmap".into()],
                ..Default::default()
            }),
        }
    }

    #[test]
    fn render_round_trip_semantic_and_hash() {
        let draft = draft().normalized();
        let rendered = draft.render();
        // Deterministic: rendering twice is byte-identical.
        assert_eq!(rendered, draft.render());
        let parsed = NetworkScope::parse(&rendered).unwrap();
        let direct = draft.to_network_scope().unwrap();
        assert_eq!(parsed.hash, direct.hash);
        assert_eq!(parsed.hash, draft.hash().unwrap());
        assert_eq!(parsed.allowlist_raw(), draft.allowlist.as_slice());
        assert_eq!(parsed.exclusions_raw(), draft.exclusions.as_slice());
        let program = parsed.program.as_ref().unwrap();
        assert_eq!(program.required_header_pairs().len(), 2);
        // Re-drafting the parsed scope renders the same bytes.
        assert_eq!(ScopeDraft::from_scope(&parsed).render(), rendered);
    }

    #[test]
    fn legacy_scope_hash_unchanged_by_writer() {
        // SS-17: a pre-Wave-A scope file keeps its hash; rendering
        // the same draft (no program) parses to the same hash.
        let legacy = NetworkScope::parse(
            "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\"]\n\
             exclusions=[\"admin.example.com\"]\nrate_limit_per_target_per_minute=30\n",
        )
        .unwrap();
        let draft = ScopeDraft::from_scope(&legacy);
        assert_eq!(draft.hash().unwrap(), legacy.hash);
        assert!(!draft.render().contains("[program]"));
    }

    #[test]
    fn validation_fail_closed() {
        let mut d = draft();
        d.allowlist = vec![];
        assert!(!d.validate(ValidateOptions::default()).is_ok());
        d.allowlist = vec!["*".into()];
        let v = d.validate(ValidateOptions::default());
        assert!(v.errors.iter().any(|e| e.contains("allow-all")), "{v:?}");
        assert!(
            d.validate(ValidateOptions {
                allow_broad_lab_entries: true
            })
            .errors
            .iter()
            .all(|e| !e.contains("allow-all"))
        );
        d.allowlist = vec![
            "0.0.0.0/0".into(),
            "not a host".into(),
            "example.com".into(),
        ];
        let v = d.validate(ValidateOptions::default());
        assert_eq!(v.errors.len(), 2, "{v:?}");
        // In+out conflict is a warning, exclusion wins.
        d.allowlist = vec!["example.com".into()];
        d.exclusions = vec!["example.com".into()];
        let v = d.validate(ValidateOptions::default());
        assert!(v.is_ok() && v.warnings.iter().any(|w| w.contains("exclusion wins")));
        // Duplicate header names + UA conflict fail closed.
        let mut d = draft();
        d.program
            .as_mut()
            .unwrap()
            .required_headers
            .push(RequiredHeader {
                name: "x-hackerone-research".into(),
                value: "other".into(),
            });
        assert!(!d.validate(ValidateOptions::default()).is_ok());
    }

    #[test]
    fn preview_diff_names_only_and_write_backup_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scope.toml");
        let original = "# operator comment\nallowlist = [\"example.com\"]\n";
        std::fs::write(&path, original).unwrap();

        let preview = preview_scope(&path, &draft(), ValidateOptions::default()).unwrap();
        let diff_text = preview.diff.render_text();
        assert!(
            diff_text.contains("+ required header x-hackerone-research"),
            "{diff_text}"
        );
        assert!(
            !diff_text.contains("researcher-97"),
            "value leaked: {diff_text}"
        );
        assert!(diff_text.contains("comment line(s) will not be preserved"));

        // Unconfirmed overwrite refuses and leaves the file intact.
        let err = write_scope(&path, &draft(), ValidateOptions::default(), false).unwrap_err();
        assert!(err.contains("confirmation required"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        // Confirmed: backup + atomic 0600 + round-trip hash.
        let outcome = write_scope(&path, &draft(), ValidateOptions::default(), true).unwrap();
        assert!(outcome.changed);
        let backup = outcome.backup.unwrap();
        assert_eq!(backup.file_name().unwrap(), "scope.toml.bak");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            NetworkScope::parse(&written).unwrap().hash,
            outcome.new_hash
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let bmode = std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
            assert_eq!(bmode, 0o600);
        }
        // Identical re-write is a no-op without confirmation.
        let again = write_scope(&path, &draft(), ValidateOptions::default(), false).unwrap();
        assert!(!again.changed && again.backup.is_none());
    }
}
