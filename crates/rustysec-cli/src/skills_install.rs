//! `skills install|remove` and installed-collection registry.
//!
//! Installing is an explicit operator action: the collection is
//! registered as trusted in the user config (`skills.dirs` for native
//! collections, `skills.compat_dirs` for Claude-style collections), so
//! no manual config editing is needed. Skill files themselves are
//! never modified. Git is invoked argv-only (no shell) with a
//! validated remote URL; local paths are registered in place and are
//! never deleted by `skills remove`.

use crate::config_load::expand_home;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CollectionMode {
    Native,
    Compat,
}

impl CollectionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Compat => "compat",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledCollection {
    pub name: String,
    /// Git URL or local path exactly as supplied at install time.
    pub source: String,
    /// Registered skill root (may be `<clone>/skills`).
    pub path: PathBuf,
    /// Managed clone directory, when RustySec cloned it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_path: Option<PathBuf>,
    pub mode: CollectionMode,
    pub managed: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Registry {
    #[serde(default)]
    collections: Vec<InstalledCollection>,
}

#[derive(Debug, Clone)]
pub struct InstallContext {
    pub config_path: PathBuf,
    pub registry_path: PathBuf,
    pub managed_root: PathBuf,
    pub available_tools: HashSet<String>,
}

impl InstallContext {
    pub fn new(config_path: PathBuf, available_tools: HashSet<String>) -> Self {
        let parent = config_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            registry_path: parent.join("skills-installed.toml"),
            managed_root: parent.join("skills"),
            config_path,
            available_tools,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub source: String,
    pub name: Option<String>,
    pub mode: Option<CollectionMode>,
    pub force: bool,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct SkillCounts {
    pub valid: usize,
    pub compat: usize,
    pub unavailable: usize,
    pub invalid: usize,
    pub untrusted: usize,
    pub shadowed: usize,
}

impl SkillCounts {
    fn from_index(index: &rustysec_skills::SkillIndex) -> Self {
        let (valid, compat, unavailable, invalid, untrusted, shadowed) = index.counts();
        Self {
            valid,
            compat,
            unavailable,
            invalid,
            untrusted,
            shadowed,
        }
    }
    fn recognized(self) -> usize {
        self.valid + self.compat + self.unavailable
    }
}

#[derive(Debug)]
pub struct InstallOutcome {
    pub collection: InstalledCollection,
    pub counts: SkillCounts,
    /// installed | updated | already-registered
    pub action: &'static str,
    pub config_backup: Option<PathBuf>,
}

#[derive(Debug)]
pub struct RemoveOutcome {
    pub collection: InstalledCollection,
    pub files_deleted: bool,
    pub config_backup: Option<PathBuf>,
}

fn err(message: impl Into<String>) -> String {
    message.into()
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !name.contains("..");
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid collection name `{name}` (use 1-64 chars: letters, digits, '.', '_', '-'; must start alphanumeric)"
        ))
    }
}

fn derive_name(source: &str) -> String {
    let trimmed = source.trim_end_matches('/');
    let base = trimmed
        .rsplit(['/', ':'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(".git");
    let mut out = String::new();
    for c in base.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches(['.', '-', '_']).to_string();
    if out.is_empty() {
        "skills".to_string()
    } else {
        out
    }
}

/// Validate a git remote URL. Only https://, ssh://, and scp-like
/// git@host:path are accepted; embedded https credentials, query
/// strings, whitespace/control characters, and option-like values are
/// rejected. The value is only ever passed as one argv element.
pub fn validate_git_url(source: &str) -> Result<(), String> {
    let bad = |why: &str| {
        Err(format!(
            "invalid git URL `{source}`: {why} (expected https://host/owner/repo[.git], ssh://git@host/owner/repo[.git], git@host:owner/repo[.git], or an existing local path)"
        ))
    };
    if source.is_empty()
        || source.starts_with('-')
        || source
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || source.contains(['?', '#'])
    {
        return bad("contains whitespace/control characters or a query/fragment");
    }
    let host_ok = |host: &str| {
        !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            && !host.starts_with(['.', '-'])
    };
    if let Some(rest) = source.strip_prefix("https://") {
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        if host.contains('@') {
            return bad("embedded credentials are not accepted; use a credential helper or ssh");
        }
        if !host_ok(host) || path.trim_matches('/').is_empty() {
            return bad("missing host or repository path");
        }
        return Ok(());
    }
    if let Some(rest) = source.strip_prefix("ssh://") {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host = host_port.split(':').next().unwrap_or(host_port);
        if !host_ok(host) || path.trim_matches('/').is_empty() {
            return bad("missing host or repository path");
        }
        return Ok(());
    }
    if let Some(rest) = source.strip_prefix("git@") {
        let Some((host, path)) = rest.split_once(':') else {
            return bad("scp-like form must be git@host:owner/repo");
        };
        if !host_ok(host) || path.trim_matches('/').is_empty() || path.starts_with('-') {
            return bad("missing host or repository path");
        }
        return Ok(());
    }
    bad("unsupported scheme")
}

fn normalize_path(path: &Path, base: &Path) -> PathBuf {
    let expanded = expand_home(&path.to_string_lossy());
    let absolute = if expanded.is_absolute() {
        expanded
    } else {
        base.join(expanded)
    };
    if let Ok(canon) = absolute.canonicalize() {
        return canon;
    }
    let mut out = PathBuf::new();
    for part in absolute.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn atomic_write(path: &Path, contents: &[u8], mode: Option<u32>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| err(format!("cannot create {}: {e}", parent.display())))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, contents)
        .map_err(|e| err(format!("cannot write {}: {e}", tmp.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = mode.unwrap_or(0o600);
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        err(format!("cannot replace {}: {e}", path.display()))
    })
}

fn existing_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).ok().map(|m| m.permissions().mode())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn load_registry(path: &Path) -> Result<Registry, String> {
    if !path.exists() {
        return Ok(Registry::default());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| err(format!("cannot read {}: {e}", path.display())))?;
    toml::from_str(&text).map_err(|e| {
        err(format!(
            "invalid installed-skills registry {}: {e}",
            path.display()
        ))
    })
}

fn save_registry(path: &Path, registry: &Registry) -> Result<(), String> {
    let text = toml::to_string_pretty(registry)
        .map_err(|e| err(format!("cannot serialize registry: {e}")))?;
    atomic_write(path, text.as_bytes(), Some(0o600))
}

// ---------------------------------------------------------------------------
// User-config editing: only `skills.dirs` / `skills.compat_dirs` array
// assignments are rewritten; every other byte (comments, ordering,
// unrelated sections) is preserved. A `.bak` copy is written first.
// ---------------------------------------------------------------------------

fn config_arrays(text: &str, config_path: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    if text.trim().is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let table: toml::Table = text.parse().map_err(|e| {
        err(format!(
            "invalid TOML in {}: {e}; fix it before installing skills",
            config_path.display()
        ))
    })?;
    let Some(skills) = table.get("skills") else {
        return Ok((Vec::new(), Vec::new()));
    };
    let Some(skills) = skills.as_table() else {
        return Err(err(format!(
            "[skills] in {} is not a table; convert it to a [skills] section before installing skills",
            config_path.display()
        )));
    };
    let read = |key: &str| -> Result<Vec<String>, String> {
        match skills.get(key) {
            None => Ok(Vec::new()),
            Some(toml::Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_string).ok_or_else(|| {
                        err(format!(
                            "skills.{key} in {} must be an array of path strings",
                            config_path.display()
                        ))
                    })
                })
                .collect(),
            Some(_) => Err(err(format!(
                "skills.{key} in {} must be an array of path strings",
                config_path.display()
            ))),
        }
    };
    Ok((read("dirs")?, read("compat_dirs")?))
}

struct Assignment {
    start: usize,
    end: usize, // byte offset just past the closing ']'
    indent: String,
    trailing_comment: String,
}

fn find_assignment(text: &str, key: &str) -> Option<Assignment> {
    let mut in_skills = false;
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.contains(']') {
            let header = trimmed
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .trim();
            in_skills = header == "skills";
            continue;
        }
        let candidate = if in_skills {
            trimmed.strip_prefix(key)
        } else {
            trimmed
                .strip_prefix("skills.")
                .and_then(|rest| rest.strip_prefix(key))
        };
        let Some(rest) = candidate else { continue };
        let rest = rest.trim_start();
        if !rest.starts_with('=') {
            continue;
        }
        // Locate the array value in the original text from this line.
        let eq = line.find('=').unwrap_or(0);
        let value_start = line_start + eq + 1;
        let bytes = text.as_bytes();
        let mut i = value_start;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'[' {
            return None; // non-array value; config_arrays already errors
        }
        let mut depth = 0i32;
        let mut in_str: Option<u8> = None;
        let mut escaped = false;
        let mut end = None;
        while i < bytes.len() {
            let b = bytes[i];
            match in_str {
                Some(q) => {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' && q == b'"' {
                        escaped = true;
                    } else if b == q {
                        in_str = None;
                    }
                }
                None => match b {
                    b'"' | b'\'' => in_str = Some(b),
                    b'#' => {
                        while i < bytes.len() && bytes[i] != b'\n' {
                            i += 1;
                        }
                        continue;
                    }
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i + 1);
                            break;
                        }
                    }
                    _ => {}
                },
            }
            i += 1;
        }
        let end = end?;
        let line_end = text[end..]
            .find('\n')
            .map(|n| end + n)
            .unwrap_or(text.len());
        let trailing = text[end..line_end].trim();
        let indent_len = line.len() - line.trim_start().len();
        return Some(Assignment {
            start: line_start,
            end,
            indent: line[..indent_len].to_string(),
            trailing_comment: if trailing.starts_with('#') {
                format!(" {trailing}")
            } else {
                String::new()
            },
        });
    }
    None
}

fn toml_string_array(values: &[String]) -> String {
    let items: Vec<String> = values
        .iter()
        .map(|v| format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    format!("[{}]", items.join(", "))
}

/// Add `add` (mode, path) and/or remove `remove_paths` from the user
/// config skill arrays. Returns the backup path when the file changed.
fn update_config(
    config_path: &Path,
    add: Option<(CollectionMode, &Path)>,
    remove_paths: &[PathBuf],
) -> Result<Option<PathBuf>, String> {
    let parent = config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let original = if config_path.exists() {
        std::fs::read_to_string(config_path)
            .map_err(|e| err(format!("cannot read {}: {e}", config_path.display())))?
    } else {
        String::new()
    };
    let (mut dirs, mut compat_dirs) = config_arrays(&original, config_path)?;
    let removed: Vec<PathBuf> = remove_paths
        .iter()
        .map(|p| normalize_path(p, &parent))
        .collect();
    let retain = |values: &mut Vec<String>| {
        values.retain(|v| !removed.contains(&normalize_path(Path::new(v), &parent)));
    };
    retain(&mut dirs);
    retain(&mut compat_dirs);
    if let Some((mode, path)) = add {
        let normalized = normalize_path(path, &parent);
        // A root lives in exactly one array.
        let other = match mode {
            CollectionMode::Native => &mut compat_dirs,
            CollectionMode::Compat => &mut dirs,
        };
        other.retain(|v| normalize_path(Path::new(v), &parent) != normalized);
        let target = match mode {
            CollectionMode::Native => &mut dirs,
            CollectionMode::Compat => &mut compat_dirs,
        };
        if !target
            .iter()
            .any(|v| normalize_path(Path::new(v), &parent) == normalized)
        {
            target.push(path.display().to_string());
        }
    }

    // Splice the two assignments, bottom-up so offsets stay valid.
    let mut text = original.clone();
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut missing: Vec<(&str, &Vec<String>)> = Vec::new();
    for (key, values) in [("dirs", &dirs), ("compat_dirs", &compat_dirs)] {
        match find_assignment(&text, key) {
            Some(a) => {
                let dotted = !text[a.start..a.end].trim_start().starts_with(key);
                let rendered_key = if dotted {
                    format!("skills.{key}")
                } else {
                    key.to_string()
                };
                edits.push((
                    a.start,
                    a.end,
                    format!(
                        "{}{} = {}{}",
                        a.indent,
                        rendered_key,
                        toml_string_array(values),
                        a.trailing_comment
                    ),
                ));
            }
            None => missing.push((key, values)),
        }
    }
    edits.sort_by_key(|(start, _, _)| std::cmp::Reverse(*start));
    for (start, end, replacement) in edits {
        text.replace_range(start..end, &replacement);
    }
    if !missing.is_empty() {
        // Insert under an existing [skills] header, else append one.
        let mut insert_at = None;
        let mut offset = 0usize;
        for line in text.split_inclusive('\n') {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.contains(']') {
                let header = trimmed
                    .trim_start_matches('[')
                    .split(']')
                    .next()
                    .unwrap_or("")
                    .trim();
                if header == "skills" {
                    insert_at = Some(offset + line.len());
                    break;
                }
            }
            offset += line.len();
        }
        let rendered: String = missing
            .iter()
            .map(|(key, values)| format!("{key} = {}\n", toml_string_array(values)))
            .collect();
        match insert_at {
            Some(at) => text.insert_str(at, &rendered),
            None => {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str("[skills]\n");
                text.push_str(&rendered);
            }
        }
    }

    // The rewritten config must parse and hold exactly these arrays.
    let (check_dirs, check_compat) = config_arrays(&text, config_path)?;
    if check_dirs != dirs || check_compat != compat_dirs {
        return Err(err(format!(
            "refusing to write {}: rewritten [skills] arrays did not verify; edit the config manually",
            config_path.display()
        )));
    }
    if text == original {
        return Ok(None);
    }
    let backup = if config_path.exists() {
        let backup = config_path.with_extension("toml.bak");
        std::fs::copy(config_path, &backup)
            .map_err(|e| err(format!("cannot back up {}: {e}", config_path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600));
        }
        Some(backup)
    } else {
        None
    };
    atomic_write(config_path, text.as_bytes(), existing_mode(config_path))?;
    Ok(backup)
}

// ---------------------------------------------------------------------------
// Collection detection + validation (read-only; skill files untouched)
// ---------------------------------------------------------------------------

fn collect_skill_files(root: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 3 {
        return;
    }
    if root.join("SKILL.md").is_file() {
        out.push(root.join("SKILL.md"));
        if depth == 0 {
            // Still look below: a collection root may also group skills.
        }
    }
    let Ok(read) = std::fs::read_dir(root) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = read
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let name = dir
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.starts_with('.') || name == "_template" || name == "references" {
            continue;
        }
        collect_skill_files(&dir, depth + 1, out);
    }
}

fn detect_mode(root: &Path) -> Option<CollectionMode> {
    let mut files = Vec::new();
    collect_skill_files(root, 0, &mut files);
    let mut native = 0usize;
    let mut foreign = 0usize;
    for file in files.iter().take(512) {
        let Ok(mut handle) = std::fs::File::open(file) else {
            continue;
        };
        let mut buf = vec![0u8; 16 * 1024];
        let Ok(n) = handle.read(&mut buf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        let (parsed, _) = rustysec_skills::frontmatter::parse_frontmatter(&text);
        if let Some(parsed) = parsed {
            if rustysec_skills::compat::is_native_shaped(&parsed) {
                native += 1;
            } else if rustysec_skills::compat::is_foreign_shaped(&parsed) {
                foreign += 1;
            }
        }
    }
    // A compat root loads foreign files derived and native files
    // strict, so any foreign presence selects compat.
    if foreign > 0 {
        Some(CollectionMode::Compat)
    } else if native > 0 {
        Some(CollectionMode::Native)
    } else {
        None
    }
}

fn scan_collection(
    root: &Path,
    mode: CollectionMode,
    available_tools: &HashSet<String>,
) -> Result<SkillCounts, String> {
    let roots = [rustysec_skills::SkillRoot {
        path: root.to_path_buf(),
        source: rustysec_skills::Source::Config,
        trusted: true,
        explicit: true,
        compat: mode == CollectionMode::Compat,
    }];
    let index = rustysec_skills::scan_roots(&roots, available_tools)?;
    Ok(SkillCounts::from_index(&index))
}

/// Pick the skill root under `base` (itself, or `base/skills`) and the
/// mode, validating with the real discovery engine.
fn resolve_collection(
    base: &Path,
    forced_mode: Option<CollectionMode>,
    available_tools: &HashSet<String>,
) -> Result<(PathBuf, CollectionMode, SkillCounts), String> {
    let mut candidates = vec![base.to_path_buf()];
    let nested = base.join("skills");
    if nested.is_dir() {
        candidates.push(nested);
    }
    let mut best: Option<(PathBuf, CollectionMode, SkillCounts)> = None;
    for candidate in candidates {
        let Some(mode) = forced_mode.or_else(|| detect_mode(&candidate)) else {
            continue;
        };
        let counts = scan_collection(&candidate, mode, available_tools)?;
        if counts.recognized() > 0
            && best
                .as_ref()
                .is_none_or(|(_, _, c)| counts.recognized() > c.recognized())
        {
            best = Some((candidate, mode, counts));
        }
    }
    best.ok_or_else(|| {
        err(format!(
            "no recognizable skills under {} (looked for SKILL.md at the root, <category>/<skill>/SKILL.md, and skills/…; native frontmatter or Claude-style name+description). Nothing was registered.",
            base.display()
        ))
    })
}

// ---------------------------------------------------------------------------
// Git (argv-only, no shell)
// ---------------------------------------------------------------------------

fn run_git(args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| err(format!("cannot run git (is it installed?): {e}")))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(4).collect();
        Err(err(format!(
            "git {} failed: {}",
            args.first().copied().unwrap_or(""),
            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
        )))
    }
}

fn git_remote_url(dir: &Path) -> Option<String> {
    run_git(&[
        "-C",
        &dir.display().to_string(),
        "remote",
        "get-url",
        "origin",
    ])
    .ok()
}

fn clone_into(source: &str, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| err(format!("cannot create {}: {e}", parent.display())))?;
    }
    let tmp = dest.with_extension(format!("clone-tmp-{}", std::process::id()));
    if tmp.exists() {
        std::fs::remove_dir_all(&tmp)
            .map_err(|e| err(format!("cannot clear {}: {e}", tmp.display())))?;
    }
    let result = run_git(&["clone", "--", source, &tmp.display().to_string()]);
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    // Swap into place; an existing dest is moved aside first and only
    // deleted after the new clone is in place.
    let aside = dest.with_extension(format!("replaced-{}", std::process::id()));
    let had_dest = dest.exists();
    if had_dest {
        std::fs::rename(dest, &aside)
            .map_err(|e| err(format!("cannot move aside {}: {e}", dest.display())))?;
    }
    match std::fs::rename(&tmp, dest) {
        Ok(()) => {
            if had_dest {
                let _ = std::fs::remove_dir_all(&aside);
            }
            Ok(())
        }
        Err(e) => {
            if had_dest {
                let _ = std::fs::rename(&aside, dest);
            }
            let _ = std::fs::remove_dir_all(&tmp);
            Err(err(format!(
                "cannot move clone into {}: {e}",
                dest.display()
            )))
        }
    }
}

fn pull_ff_only(dir: &Path) -> Result<(), String> {
    run_git(&["-C", &dir.display().to_string(), "pull", "--ff-only"]).map(|_| ())
}

// ---------------------------------------------------------------------------
// Install / remove / list
// ---------------------------------------------------------------------------

enum SourceKind {
    Local(PathBuf),
    Git(String),
}

fn classify_source(source: &str) -> Result<SourceKind, String> {
    let expanded = expand_home(source);
    if expanded.is_dir() {
        let canon = expanded
            .canonicalize()
            .map_err(|e| err(format!("cannot resolve {}: {e}", expanded.display())))?;
        return Ok(SourceKind::Local(canon));
    }
    if expanded.exists() {
        return Err(err(format!(
            "{} exists but is not a directory",
            expanded.display()
        )));
    }
    validate_git_url(source)?;
    Ok(SourceKind::Git(source.to_string()))
}

pub fn install(ctx: &InstallContext, request: &InstallRequest) -> Result<InstallOutcome, String> {
    install_inner(ctx, request, None)
}

/// `git_source_override` lets tests clone from a local fixture repo
/// through the same code path; the public entry point only accepts
/// validated remote URLs or existing local paths.
fn install_inner(
    ctx: &InstallContext,
    request: &InstallRequest,
    git_source_override: Option<String>,
) -> Result<InstallOutcome, String> {
    let kind = match git_source_override {
        Some(source) => SourceKind::Git(source),
        None => classify_source(&request.source)?,
    };
    let name = match &request.name {
        Some(name) => {
            validate_name(name)?;
            name.clone()
        }
        None => derive_name(&request.source),
    };
    validate_name(&name)?;

    let mut registry = load_registry(&ctx.registry_path)?;
    let existing = registry
        .collections
        .iter()
        .find(|c| c.name == name)
        .cloned();
    if let Some(existing) = &existing
        && existing.source != request.source
        && !request.force
    {
        return Err(err(format!(
            "collection `{name}` is already installed from {} ({}); use --name <other> or --force to replace it",
            existing.source,
            existing.path.display()
        )));
    }

    let (base, clone_path, managed, action) = match &kind {
        SourceKind::Local(path) => (path.clone(), None, false, "installed"),
        SourceKind::Git(url) => {
            let dest = ctx.managed_root.join(&name);
            let same_remote =
                dest.is_dir() && git_remote_url(&dest).is_some_and(|remote| &remote == url);
            if same_remote {
                pull_ff_only(&dest).map_err(|e| {
                    err(format!(
                        "updating managed clone {} failed ({e}); resolve it manually or reinstall with --force",
                        dest.display()
                    ))
                })?;
                (dest.clone(), Some(dest), true, "updated")
            } else if dest.exists() && !request.force {
                return Err(err(format!(
                    "{} already exists and is not a clone of {url}; use --name <other> or --force to replace it",
                    dest.display()
                )));
            } else {
                clone_into(url, &dest)?;
                (dest.clone(), Some(dest), true, "installed")
            }
        }
    };

    let (root, mode, counts) = match resolve_collection(&base, request.mode, &ctx.available_tools) {
        Ok(resolved) => resolved,
        Err(e) => {
            // Roll back a fresh clone that contains no usable skills;
            // never touch a pre-existing/local directory.
            if managed && action == "installed" && existing.is_none() {
                let _ = std::fs::remove_dir_all(&base);
            }
            return Err(e);
        }
    };

    let collection = InstalledCollection {
        name: name.clone(),
        source: request.source.clone(),
        path: root,
        clone_path,
        mode,
        managed,
    };

    // Replace any previous registration under this name (config path
    // may move, e.g. local -> git or mode flip).
    let mut remove_paths: Vec<PathBuf> = Vec::new();
    if let Some(existing) = &existing
        && existing.path != collection.path
    {
        remove_paths.push(existing.path.clone());
    }
    let backup = update_config(
        &ctx.config_path,
        Some((mode, &collection.path)),
        &remove_paths,
    )?;

    registry.collections.retain(|c| c.name != name);
    registry.collections.push(collection.clone());
    registry.collections.sort_by(|a, b| a.name.cmp(&b.name));
    save_registry(&ctx.registry_path, &registry)?;

    let action = if existing.is_some() && action == "installed" {
        "already-registered"
    } else {
        action
    };
    Ok(InstallOutcome {
        collection,
        counts,
        action,
        config_backup: backup,
    })
}

pub fn installed_collections(
    ctx: &InstallContext,
    config_dirs: &[String],
    config_compat_dirs: &[String],
) -> Result<Vec<InstalledCollection>, String> {
    let registry = load_registry(&ctx.registry_path)?;
    let mut out = registry.collections;
    let parent = ctx
        .config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let known: HashSet<PathBuf> = out
        .iter()
        .map(|c| normalize_path(&c.path, &parent))
        .collect();
    // Manually configured roots are shown too (managed=false), so
    // `skills list` reflects everything that will be loaded.
    for (values, mode) in [
        (config_dirs, CollectionMode::Native),
        (config_compat_dirs, CollectionMode::Compat),
    ] {
        for value in values {
            let path = normalize_path(Path::new(value), &parent);
            if known.contains(&path) {
                continue;
            }
            out.push(InstalledCollection {
                name: derive_name(&path.display().to_string()),
                source: value.clone(),
                path,
                clone_path: None,
                mode,
                managed: false,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn remove(
    ctx: &InstallContext,
    name: &str,
    yes: bool,
    keep_files: bool,
) -> Result<RemoveOutcome, String> {
    validate_name(name)?;
    let mut registry = load_registry(&ctx.registry_path)?;
    let Some(position) = registry.collections.iter().position(|c| c.name == name) else {
        return Err(err(format!(
            "no installed collection named `{name}` (see `rustysec skills list`); manually configured dirs are removed by editing the config"
        )));
    };
    let collection = registry.collections[position].clone();

    // Decide file deletion before mutating anything.
    let mut delete_clone: Option<PathBuf> = None;
    if collection.managed
        && !keep_files
        && let Some(clone) = &collection.clone_path
        && clone.exists()
    {
        // Only ever delete a direct child of the managed root.
        let managed_root = normalize_path(&ctx.managed_root, Path::new("."));
        let clone_norm = normalize_path(clone, Path::new("."));
        if clone_norm.parent() != Some(managed_root.as_path()) || clone.is_symlink() {
            return Err(err(format!(
                "refusing to delete {}: not a direct child of the managed skills directory {}",
                clone.display(),
                ctx.managed_root.display()
            )));
        }
        if yes {
            delete_clone = Some(clone.clone());
        } else if std::io::stdin().is_terminal() {
            print!("Delete managed clone {} as well? [y/N] ", clone.display());
            let _ = std::io::stdout().flush();
            let mut answer = String::new();
            let _ = std::io::stdin().read_line(&mut answer);
            if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                delete_clone = Some(clone.clone());
            }
        } else {
            return Err(err(format!(
                "`{name}` is a managed clone at {}; pass --yes to delete its files or --keep-files to only unregister it",
                clone.display()
            )));
        }
    }

    let backup = update_config(
        &ctx.config_path,
        None,
        std::slice::from_ref(&collection.path),
    )?;
    registry.collections.remove(position);
    save_registry(&ctx.registry_path, &registry)?;

    let mut files_deleted = false;
    if let Some(clone) = delete_clone {
        std::fs::remove_dir_all(&clone)
            .map_err(|e| err(format!("cannot delete {}: {e}", clone.display())))?;
        files_deleted = true;
    }
    Ok(RemoveOutcome {
        collection,
        files_deleted,
        config_backup: backup,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(dir: &Path) -> InstallContext {
        InstallContext::new(dir.join("config.toml"), HashSet::new())
    }

    fn write_compat_skill(root: &Path, name: &str) {
        let dir = root.join("playbooks").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!(
                "---\nname: {name}\ndescription: Test compat skill {name} for SSRF hunting.\n---\n\n# {name}\n\nProcedure.\n"
            ),
        )
        .unwrap();
    }

    fn write_native_skill(root: &Path, name: &str) {
        let dir = root.join("reconnaissance").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!(
                "---\nname: {name}\nversion: 0.1.0\ncategory: reconnaissance\ndescription: Native test skill for install validation.\nmodes: [lab]\nrequired_tools: []\nrisk_class: read-only\nestimated_context_tokens: 100\nsafety:\n  requires_scope: false\n  approval: none\noutput_format: findings-v1\n---\n\n# {name}\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn git_url_validation() {
        for ok in [
            "https://github.com/rizkyriann/bug-bounty-skill.git",
            "ssh://git@github.com/rizkyriann/bug-bounty-skill.git",
            "git@github.com:rizkyriann/bug-bounty-skill.git",
        ] {
            assert!(validate_git_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://user:pass@github.com/a/b.git",
            "file:///etc/passwd",
            "--upload-pack=touch /tmp/x",
            "https://github.com/a/b.git?x=1",
            "git@github.com:",
            "ext::sh -c id",
            "https://github.com/a b",
        ] {
            assert!(validate_git_url(bad).is_err(), "{bad}");
        }
        assert_eq!(
            derive_name("https://github.com/rizkyriann/bug-bounty-skill.git"),
            "bug-bounty-skill"
        );
    }

    #[test]
    fn install_local_compat_registers_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let collection = dir.path().join("bug-bounty-skill");
        write_compat_skill(&collection, "hunt-ssrf");
        write_compat_skill(&collection, "hunt-xss");
        // Existing config with comments + unrelated keys must survive.
        std::fs::write(
            dir.path().join("config.toml"),
            "# my config\n[provider]\nbase_url = \"https://example.com/v1\" # keep me\n\n[skills]\ncompat_dirs = [] # managed below\n",
        )
        .unwrap();
        let ctx = ctx(dir.path());
        let request = InstallRequest {
            source: collection.display().to_string(),
            name: None,
            mode: None,
            force: false,
        };
        let outcome = install(&ctx, &request).unwrap();
        assert_eq!(outcome.collection.name, "bug-bounty-skill");
        assert_eq!(outcome.collection.mode, CollectionMode::Compat);
        assert!(!outcome.collection.managed);
        assert_eq!(outcome.counts.compat, 2);
        let config = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
        assert!(config.contains("# my config"));
        assert!(config.contains("# keep me"));
        assert!(config.contains("compat_dirs = [\""));
        assert!(config.contains("bug-bounty-skill"));
        assert!(dir.path().join("config.toml.bak").exists());

        // Reinstall: no duplicate config entry, no error.
        let again = install(&ctx, &request).unwrap();
        assert_eq!(again.action, "already-registered");
        let config = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
        assert_eq!(config.matches("bug-bounty-skill").count(), 1);

        // Remove unregisters but never deletes a local collection.
        let removed = remove(&ctx, "bug-bounty-skill", true, false).unwrap();
        assert!(!removed.files_deleted);
        assert!(collection.join("playbooks/hunt-ssrf/SKILL.md").exists());
        let config = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
        assert!(!config.contains("bug-bounty-skill"));
    }

    #[test]
    fn install_local_native_uses_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let collection = dir.path().join("native-skills");
        write_native_skill(&collection, "demo-native");
        let ctx = ctx(dir.path());
        let outcome = install(
            &ctx,
            &InstallRequest {
                source: collection.display().to_string(),
                name: Some("mine".into()),
                mode: None,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(outcome.collection.mode, CollectionMode::Native);
        assert_eq!(outcome.counts.valid, 1);
        let config = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
        assert!(config.contains("dirs = [\""));
        let listed = installed_collections(&ctx, &[], &[]).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "mine");
    }

    #[test]
    fn name_conflict_requires_force() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a-skills");
        let b = dir.path().join("b-skills");
        write_compat_skill(&a, "one");
        write_compat_skill(&b, "two");
        let ctx = ctx(dir.path());
        let req = |source: &Path, force: bool| InstallRequest {
            source: source.display().to_string(),
            name: Some("shared".into()),
            mode: None,
            force,
        };
        install(&ctx, &req(&a, false)).unwrap();
        assert!(install(&ctx, &req(&b, false)).is_err());
        let replaced = install(&ctx, &req(&b, true)).unwrap();
        assert_eq!(replaced.collection.path, b.canonicalize().unwrap());
    }

    fn git(args: &[&str], cwd: &Path) {
        let status = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    #[test]
    fn install_git_clone_then_reinstall_pulls_update() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("remote-skills");
        std::fs::create_dir_all(&repo).unwrap();
        write_compat_skill(&repo, "first-skill");
        git(&["init", "-q"], &repo);
        git(&["add", "-A"], &repo);
        git(&["commit", "-qm", "one"], &repo);

        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let ctx = ctx(&home);
        let request = InstallRequest {
            source: "https://example.com/remote-skills.git".into(),
            name: None,
            mode: None,
            force: false,
        };
        // Clone from the local fixture through the same code path.
        let outcome = install_inner(&ctx, &request, Some(repo.display().to_string())).unwrap();
        assert!(outcome.collection.managed);
        assert_eq!(outcome.counts.compat, 1);
        let clone = home.join("skills/remote-skills");
        assert!(clone.join("playbooks/first-skill/SKILL.md").exists());
        let config = std::fs::read_to_string(home.join("config.toml")).unwrap();
        assert!(config.contains("remote-skills"));

        // Upstream gains a skill; reinstall pulls ff-only.
        write_compat_skill(&repo, "second-skill");
        git(&["add", "-A"], &repo);
        git(&["commit", "-qm", "two"], &repo);
        let updated = install_inner(&ctx, &request, Some(repo.display().to_string())).unwrap();
        assert_eq!(updated.action, "updated");
        assert_eq!(updated.counts.compat, 2);

        // Remove with --yes deletes only the managed clone.
        let removed = remove(&ctx, "remote-skills", true, false).unwrap();
        assert!(removed.files_deleted);
        assert!(!clone.exists());
        assert!(repo.exists());
    }

    #[test]
    fn install_without_skills_registers_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let ctx = ctx(dir.path());
        let result = install(
            &ctx,
            &InstallRequest {
                source: empty.display().to_string(),
                name: None,
                mode: None,
                force: false,
            },
        );
        assert!(result.is_err());
        assert!(!dir.path().join("config.toml").exists());
    }
}
