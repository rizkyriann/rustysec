//! Dashboard Provider Setup: endpoint/model persistence plus the
//! separate 0600 credential file (never config.toml).
//!
//! Resolution order for the provider API key, everywhere:
//! 1. the environment variable named by `provider.api_key_env`
//!    (operator override, wins over the file),
//! 2. `credentials.toml` beside the user config (0600, dir 0700),
//! 3. no key (error points at Dashboard Provider Setup).
//!
//! The key is never written to config.toml, SQLite, logs, audit,
//! transcripts, argv, or child-tool environments, and never appears
//! in Debug output or status rendering (masked only).

use crate::config_load::Loaded;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeySource {
    Env,
    File,
    None,
}

impl KeySource {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            KeySource::Env => "env",
            KeySource::File => "file",
            KeySource::None => "none",
        }
    }
}

/// Masked display: fixed width, no key characters at all.
pub(crate) const MASKED: &str = "••••••••";

/// A known OpenAI-compatible provider preset: endpoint only, never
/// a key. Beginners copy `base_url` into Dashboard Provider Setup
/// (press p) or config, then enter their own key there / via env.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ProviderPreset {
    pub(crate) name: &'static str,
    pub(crate) base_url: &'static str,
    pub(crate) note: &'static str,
}

pub(crate) const PROVIDER_PRESETS: &[ProviderPreset] = &[
    ProviderPreset {
        name: "groq",
        base_url: "https://api.groq.com/openai/v1",
        note: "fast hosted models; key from the Groq console",
    },
    ProviderPreset {
        name: "openai",
        base_url: "https://api.openai.com/v1",
        note: "OpenAI API; key from the OpenAI platform",
    },
    ProviderPreset {
        name: "openrouter",
        base_url: "https://openrouter.ai/api/v1",
        note: "many providers behind one key; model names are namespaced",
    },
    ProviderPreset {
        name: "ollama (local)",
        base_url: "http://localhost:11434/v1",
        note: "local models, no key needed; any non-empty key value works",
    },
    ProviderPreset {
        name: "lm-studio (local)",
        base_url: "http://localhost:1234/v1",
        note: "local models via LM Studio server; no key needed",
    },
    ProviderPreset {
        name: "custom",
        base_url: "https://your-provider.example/v1",
        note: "any OpenAI-compatible endpoint with GET /models + chat completions",
    },
];

#[derive(Debug, Clone)]
pub(crate) struct ProviderStatus {
    pub base_url: String,
    pub cheap: String,
    pub standard: String,
    pub strong: String,
    pub api_key_env: String,
    pub key_source: KeySource,
    pub config_path: PathBuf,
    pub credential_path: PathBuf,
    /// Credential-file problem (permissions/symlink/parse), if any.
    pub credential_error: Option<String>,
}

impl ProviderStatus {
    pub(crate) fn key_set(&self) -> bool {
        self.key_source != KeySource::None
    }
    pub(crate) fn placeholder(&self) -> bool {
        self.base_url.contains("api.example.com")
            || [&self.cheap, &self.standard, &self.strong]
                .iter()
                .any(|m| m.ends_with("-model-name"))
    }
    pub(crate) fn needs_setup(&self) -> bool {
        !self.key_set() || self.placeholder() || self.credential_error.is_some()
    }
}

/// The config file Provider Setup writes: the explicit `--config`
/// file when given, else the user config. Project config is never
/// written (it is opt-in/untrusted for secrets-adjacent state).
pub(crate) fn setup_config_path(cli_config: Option<&Path>, loaded: &Loaded) -> PathBuf {
    cli_config
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| loaded.paths.user_config.clone())
}

pub(crate) fn credential_path_for(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|dir| dir.join("credentials.toml"))
        .unwrap_or_else(|| PathBuf::from("credentials.toml"))
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot set 0700 on {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Atomic write with 0600 from creation (no world-readable window):
/// temp file in the same directory, fsync, rename.
fn atomic_write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    ensure_private_dir(&parent)?;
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

fn check_credential_file(path: &Path) -> Result<Option<String>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to use {}: it is a symlink; remove it and save the key again from Dashboard Provider Setup",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "refusing to use {}: permissions {mode:04o} are too open; chmod 600 it or save the key again from Dashboard Provider Setup",
                path.display()
            ));
        }
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let table: toml::Table = text.parse().map_err(|_| {
        format!(
            "invalid credential file {} (contents not shown); remove it and save the key again",
            path.display()
        )
    })?;
    let key = table
        .get("provider")
        .and_then(|p| p.as_table())
        .and_then(|p| p.get("api_key"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(key)
}

/// Resolve with an injectable environment (tests). Env wins; a
/// broken credential file is an error, never silently ignored.
pub(crate) fn resolve_with_env(
    api_key_env: &str,
    credential_path: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<(String, KeySource)>, String> {
    if let Some(value) = env(api_key_env)
        && !value.trim().is_empty()
    {
        return Ok(Some((value.trim().to_string(), KeySource::Env)));
    }
    match check_credential_file(credential_path)? {
        Some(key) => Ok(Some((key, KeySource::File))),
        None => Ok(None),
    }
}

pub(crate) fn resolve(
    loaded: &Loaded,
    config_path: &Path,
) -> Result<Option<(String, KeySource)>, String> {
    resolve_with_env(
        &loaded.config.provider.api_key_env,
        &credential_path_for(config_path),
        &|name| std::env::var(name).ok(),
    )
}

/// Convenience for call sites that already have a `Loaded` and the
/// CLI `--config` value: the key string, or a setup-pointing error.
pub(crate) fn require_key(loaded: &Loaded, cli_config: Option<&Path>) -> Result<String, String> {
    let config_path = setup_config_path(cli_config, loaded);
    match resolve(loaded, &config_path)? {
        Some((key, _)) => Ok(key),
        None => Err(format!(
            "no API key: open `rustysec tui` Dashboard Provider Setup (press p) to enter endpoint + key, or set the {} environment variable (keys are never read from config.toml)",
            loaded.config.provider.api_key_env
        )),
    }
}

pub(crate) fn status(loaded: &Loaded, cli_config: Option<&Path>) -> ProviderStatus {
    let config_path = setup_config_path(cli_config, loaded);
    let credential_path = credential_path_for(&config_path);
    let (key_source, credential_error) = match resolve(loaded, &config_path) {
        Ok(Some((_, source))) => (source, None),
        Ok(None) => (KeySource::None, None),
        Err(e) => (KeySource::None, Some(e)),
    };
    ProviderStatus {
        base_url: loaded.config.provider.base_url.clone(),
        cheap: loaded.config.models.cheap.clone(),
        standard: loaded.config.models.standard.clone(),
        strong: loaded.config.models.strong.clone(),
        api_key_env: loaded.config.provider.api_key_env.clone(),
        key_source,
        config_path,
        credential_path,
        credential_error,
    }
}

fn toml_basic_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

pub(crate) fn save_credential(credential_path: &Path, key: &str) -> Result<(), String> {
    let key = key.trim();
    if key.is_empty() || key.chars().any(|c| c.is_control()) {
        return Err("API key must be non-empty without control characters".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(credential_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write {}: it is a symlink",
            credential_path.display()
        ));
    }
    let text = format!(
        "# RustySec provider credential. Written by Dashboard Provider Setup.\n\
         # Keep 0600; never commit or share. The {} environment variable overrides this file.\n\
         [provider]\napi_key = {}\n",
        "provider.api_key_env",
        toml_basic_string(key)
    );
    atomic_write_private(credential_path, text.as_bytes())
}

pub(crate) fn remove_credential(credential_path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(credential_path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to remove {}: it is a symlink; remove it manually",
            credential_path.display()
        )),
        Ok(_) => std::fs::remove_file(credential_path)
            .map(|_| true)
            .map_err(|e| format!("cannot remove {}: {e}", credential_path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot stat {}: {e}", credential_path.display())),
    }
}

// ---------------------------------------------------------------------------
// config.toml writer: splice only provider.base_url + models.* string
// assignments; comments, ordering, and unrelated sections preserved.
// ---------------------------------------------------------------------------

fn validate_model(name: &str, value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.chars().any(|c| c.is_control()) {
        return Err(format!("models.{name} must be a non-empty model name"));
    }
    Ok(value.to_string())
}

struct Assignment {
    /// Byte range of the value token only.
    value_start: usize,
    value_end: usize,
}

fn section_header(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.starts_with('[') && !trimmed.starts_with("[[") && trimmed.contains(']') {
        Some(
            trimmed
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .trim()
                .to_string(),
        )
    } else {
        None
    }
}

/// Find `key = "value"` inside `[section]`, or dotted
/// `section.key = "value"` anywhere. Value must be a single-line
/// quoted string; anything else is refused (manual edit) rather
/// than guessed at.
fn find_string_assignment(
    text: &str,
    section: &str,
    key: &str,
) -> Result<Option<Assignment>, String> {
    let mut current_section = String::new();
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        if let Some(header) = section_header(line) {
            current_section = header;
            continue;
        }
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        let candidate = if current_section == section {
            trimmed.strip_prefix(key)
        } else {
            trimmed
                .strip_prefix(section)
                .and_then(|rest| rest.strip_prefix('.'))
                .and_then(|rest| rest.strip_prefix(key))
        };
        let Some(rest) = candidate else { continue };
        // Key boundary: next char must not extend the key name.
        if rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            continue;
        }
        let rest = rest.trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        let value_offset_in_line = line.len() - after_eq.trim_start().len();
        let value = after_eq.trim_start();
        let quote = value.chars().next().unwrap_or(' ');
        if quote != '"' && quote != '\'' {
            return Err(format!(
                "{section}.{key} in config is not a quoted string; edit it manually"
            ));
        }
        // Scan to the closing quote on this line.
        let bytes = value.as_bytes();
        let mut i = 1usize;
        let mut closed = None;
        while i < bytes.len() {
            if quote == '"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == quote as u8 {
                closed = Some(i + 1);
                break;
            }
            i += 1;
        }
        let Some(value_len) = closed else {
            return Err(format!(
                "{section}.{key} in config spans multiple lines; edit it manually"
            ));
        };
        let _ = indent;
        return Ok(Some(Assignment {
            value_start: line_start + value_offset_in_line,
            value_end: line_start + value_offset_in_line + value_len,
        }));
    }
    Ok(None)
}

fn render_config_update(
    original: &str,
    base_url: &str,
    cheap: &str,
    standard: &str,
    strong: &str,
) -> Result<String, String> {
    if !original.trim().is_empty() {
        let table: toml::Table = original
            .parse()
            .map_err(|e| format!("invalid TOML in config: {e}; fix it before saving"))?;
        for section in ["provider", "models"] {
            if let Some(value) = table.get(section)
                && !value.is_table()
            {
                return Err(format!(
                    "[{section}] in config is not a table; convert it to a [{section}] section before saving"
                ));
            }
        }
    }
    let fields: [(&str, &str, &str); 4] = [
        ("provider", "base_url", base_url),
        ("models", "cheap", cheap),
        ("models", "standard", standard),
        ("models", "strong", strong),
    ];
    let mut text = original.to_string();
    let mut missing: Vec<(&str, &str, &str)> = Vec::new();
    // Splice bottom-up so offsets stay valid.
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for (section, key, value) in fields {
        match find_string_assignment(&text, section, key)? {
            Some(a) => edits.push((a.value_start, a.value_end, toml_basic_string(value))),
            None => missing.push((section, key, value)),
        }
    }
    edits.sort_by_key(|(start, _, _)| std::cmp::Reverse(*start));
    for (start, end, replacement) in edits {
        text.replace_range(start..end, &replacement);
    }
    for section in ["provider", "models"] {
        let section_missing: Vec<_> = missing.iter().filter(|(s, _, _)| *s == section).collect();
        if section_missing.is_empty() {
            continue;
        }
        let rendered: String = section_missing
            .iter()
            .map(|(_, key, value)| format!("{key} = {}\n", toml_basic_string(value)))
            .collect();
        // Insert under an existing [section] header, else append.
        let mut insert_at = None;
        let mut offset = 0usize;
        for line in text.split_inclusive('\n') {
            if section_header(line).as_deref() == Some(section) {
                insert_at = Some(offset + line.len());
                break;
            }
            offset += line.len();
        }
        match insert_at {
            Some(at) => text.insert_str(at, &rendered),
            None => {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&format!("[{section}]\n{rendered}"));
            }
        }
    }
    // Verify: reparse and check exactly the intended values landed.
    let table: toml::Table = text
        .parse()
        .map_err(|e| format!("refusing to write config: rewritten TOML does not parse: {e}"))?;
    for (section, key, value) in fields {
        let got = table
            .get(section)
            .and_then(|s| s.as_table())
            .and_then(|s| s.get(key))
            .and_then(|v| v.as_str());
        if got != Some(value) {
            return Err(format!(
                "refusing to write config: {section}.{key} did not verify after rewrite; edit the config manually"
            ));
        }
    }
    Ok(text)
}

#[derive(Debug)]
pub(crate) struct SaveOutcome {
    pub backup: Option<PathBuf>,
    pub key_saved: bool,
}

/// Save endpoint+models to config (backup + atomic 0600) and, when
/// `api_key` is `Some`, the key to the separate credential file.
/// The config render is validated before anything is written.
pub(crate) fn save_setup(
    config_path: &Path,
    base_url: &str,
    cheap: &str,
    standard: &str,
    strong: &str,
    api_key: Option<&str>,
) -> Result<SaveOutcome, String> {
    let base_url = base_url.trim().trim_end_matches('/');
    rustysec_core::config::validate_provider_base_url(base_url)?;
    let cheap = validate_model("cheap", cheap)?;
    let standard = validate_model("standard", standard)?;
    let strong = validate_model("strong", strong)?;
    if let Some(key) = api_key
        && (key.trim().is_empty() || key.chars().any(|c| c.is_control()))
    {
        return Err("API key must be non-empty without control characters".into());
    }
    let original = if config_path.exists() {
        std::fs::read_to_string(config_path)
            .map_err(|e| format!("cannot read {}: {e}", config_path.display()))?
    } else {
        String::new()
    };
    let rendered = render_config_update(&original, base_url, &cheap, &standard, &strong)?;
    if let Some(key) = api_key
        && rendered.contains(key.trim())
    {
        return Err("refusing to save: API key would land in config.toml".into());
    }
    // Credential first: a config failure then leaves only an orphan
    // key file (harmless), never a new endpoint without its key.
    let mut key_saved = false;
    if let Some(key) = api_key {
        save_credential(&credential_path_for(config_path), key)?;
        key_saved = true;
    }
    let backup = if rendered != original && config_path.exists() {
        let backup = config_path.with_extension("toml.bak");
        let bytes = std::fs::read(config_path)
            .map_err(|e| format!("cannot back up {}: {e}", config_path.display()))?;
        atomic_write_private(&backup, &bytes)?;
        Some(backup)
    } else {
        None
    };
    if rendered != original || !config_path.exists() {
        atomic_write_private(config_path, rendered.as_bytes())?;
    }
    Ok(SaveOutcome { backup, key_saved })
}

fn entered_or_saved_key(
    loaded: &Loaded,
    config_path: &Path,
    entered_key: Option<&str>,
) -> Result<String, String> {
    Ok(
        match entered_key.map(|k| k.trim()).filter(|k| !k.is_empty()) {
            Some(key) => key.to_string(),
            None => resolve(loaded, config_path)?
                .map(|(key, _)| key)
                .unwrap_or_default(),
        },
    )
}

fn block_on_provider<F>(future: F) -> Result<F::Output, String>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    // The TUI backend action runs inside the UI runtime, where a
    // nested block_on panics; drive the probe on its own thread.
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("cannot start async runtime ({e})"))?;
        Ok(runtime.block_on(future))
    })
    .join()
    .map_err(|_| "provider probe thread panicked".to_string())?
}

/// Test-connection with entered-or-saved key selection. Bounded
/// 10 s; success returns the model count. CLI `provider status
/// --test` path, unchanged by the two-step Dashboard flow.
pub(crate) fn test_setup(
    loaded: &Loaded,
    config_path: &Path,
    base_url: &str,
    entered_key: Option<&str>,
) -> Result<usize, String> {
    let base_url = base_url.trim().trim_end_matches('/');
    rustysec_core::config::validate_provider_base_url(base_url)?;
    let key = entered_or_saved_key(loaded, config_path, entered_key)?;
    let base_url = base_url.to_string();
    block_on_provider(async move {
        rustysec_providers::test_connection(&base_url, &key, Duration::from_secs(10)).await
    })?
}

/// Provider Setup step 1 -> 2: fetch the provider model list with
/// the entered-or-saved key. Bounded 10 s, redirects never
/// followed, errors redacted against the key (provider crate).
pub(crate) fn fetch_models_setup(
    loaded: &Loaded,
    config_path: &Path,
    base_url: &str,
    entered_key: Option<&str>,
) -> Result<rustysec_providers::ModelList, String> {
    let base_url = base_url.trim().trim_end_matches('/');
    rustysec_core::config::validate_provider_base_url(base_url)?;
    let key = entered_or_saved_key(loaded, config_path, entered_key)?;
    let base_url = base_url.to_string();
    block_on_provider(async move {
        rustysec_providers::fetch_models(&base_url, &key, Duration::from_secs(10)).await
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn credential_save_perms_resolve_remove() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("rustysec/config.toml");
        let cred = credential_path_for(&config);
        save_credential(&cred, "synthetic-key-123").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&cred).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(cred.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        let (key, source) = resolve_with_env("RUSTYSEC_API_KEY", &cred, &no_env)
            .unwrap()
            .unwrap();
        assert_eq!(key, "synthetic-key-123");
        assert_eq!(source, KeySource::File);
        // Env wins over file.
        let env = |_: &str| Some("env-key-456".to_string());
        let (key, source) = resolve_with_env("RUSTYSEC_API_KEY", &cred, &env)
            .unwrap()
            .unwrap();
        assert_eq!((key.as_str(), source), ("env-key-456", KeySource::Env));
        // Empty env falls through to file.
        let env = |_: &str| Some("  ".to_string());
        assert_eq!(
            resolve_with_env("RUSTYSEC_API_KEY", &cred, &env)
                .unwrap()
                .unwrap()
                .1,
            KeySource::File
        );
        assert!(remove_credential(&cred).unwrap());
        assert!(!remove_credential(&cred).unwrap());
        assert!(
            resolve_with_env("RUSTYSEC_API_KEY", &cred, &no_env)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn loose_permissions_and_symlink_refused() {
        let dir = tempfile::tempdir().unwrap();
        let cred = dir.path().join("credentials.toml");
        std::fs::write(&cred, "[provider]\napi_key = \"synthetic\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = resolve_with_env("RUSTYSEC_API_KEY", &cred, &no_env).unwrap_err();
            assert!(err.contains("too open"), "{err}");
            assert!(!err.contains("synthetic"), "{err}");
            std::fs::remove_file(&cred).unwrap();
            std::os::unix::fs::symlink("/etc/hostname", &cred).unwrap();
            let err = resolve_with_env("RUSTYSEC_API_KEY", &cred, &no_env).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
            assert!(save_credential(&cred, "synthetic-key").is_err());
            assert!(remove_credential(&cred).is_err());
        }
    }

    #[test]
    fn save_setup_preserves_config_and_keeps_key_out() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            "# my config\n[provider]\nbase_url = \"https://old.example/v1\" # keep me\napi_key_env = \"RUSTYSEC_API_KEY\"\n\n[models]\nstandard = \"old-standard\"\n\n[budgets]\ntask_tokens = 12345 # untouched\n",
        )
        .unwrap();
        let outcome = save_setup(
            &config,
            "https://api.groq.com/openai/v1/",
            "cheap-m",
            "standard-m",
            "strong-m",
            Some("synthetic-secret-key-789"),
        )
        .unwrap();
        assert!(outcome.key_saved);
        assert!(outcome.backup.is_some());
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(text.contains("# my config"), "{text}");
        assert!(text.contains("# keep me"), "{text}");
        assert!(text.contains("task_tokens = 12345 # untouched"), "{text}");
        assert!(
            text.contains("base_url = \"https://api.groq.com/openai/v1\""),
            "{text}"
        );
        assert!(text.contains("cheap = \"cheap-m\""), "{text}");
        assert!(text.contains("strong = \"strong-m\""), "{text}");
        assert!(!text.contains("synthetic-secret-key-789"), "{text}");
        let cred_text = std::fs::read_to_string(credential_path_for(&config)).unwrap();
        assert!(cred_text.contains("synthetic-secret-key-789"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&config).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // Re-save without a key keeps the stored credential.
        save_setup(
            &config,
            "https://api.groq.com/openai/v1",
            "cheap-m2",
            "standard-m",
            "strong-m",
            None,
        )
        .unwrap();
        assert_eq!(
            check_credential_file(&credential_path_for(&config))
                .unwrap()
                .as_deref(),
            Some("synthetic-secret-key-789")
        );
    }

    #[test]
    fn save_setup_one_model_written_to_all_tiers() {
        // Provider Setup v2: the single chosen model lands in
        // cheap/standard/strong alike; other sections preserved.
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            "[provider]\nbase_url = \"https://old.example/v1\"\n\n[models]\ncheap = \"old-c\"\nstandard = \"old-s\"\nstrong = \"old-t\"\n\n[budgets]\ntask_tokens = 999\n",
        )
        .unwrap();
        save_setup(
            &config,
            "https://api.example.org/v1",
            "chosen-model",
            "chosen-model",
            "chosen-model",
            Some("synthetic-v2-key"),
        )
        .unwrap();
        let text = std::fs::read_to_string(&config).unwrap();
        for tier in ["cheap", "standard", "strong"] {
            assert!(
                text.contains(&format!("{tier} = \"chosen-model\"")),
                "{tier}: {text}"
            );
        }
        assert!(text.contains("task_tokens = 999"), "{text}");
        assert!(!text.contains("synthetic-v2-key"), "{text}");
        assert!(
            std::fs::read_to_string(credential_path_for(&config))
                .unwrap()
                .contains("synthetic-v2-key")
        );
    }

    #[test]
    fn save_setup_creates_config_and_validates() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("sub/config.toml");
        save_setup(&config, "http://127.0.0.1:11434/v1", "a", "b", "c", None).unwrap();
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(
            text.contains("[provider]") && text.contains("[models]"),
            "{text}"
        );
        // Plain HTTP non-loopback, embedded credentials, empty model refused.
        assert!(save_setup(&config, "http://api.example.com/v1", "a", "b", "c", None).is_err());
        assert!(
            save_setup(
                &config,
                "https://user:pass@api.example.com/v1",
                "a",
                "b",
                "c",
                None
            )
            .is_err()
        );
        assert!(save_setup(&config, "https://api.example.com/v1", "", "b", "c", None).is_err());
    }

    #[test]
    fn dotted_keys_and_missing_section() {
        let text = "provider.base_url = \"https://old.example/v1\"\n[agent]\nmode = \"learn\"\n";
        let out = render_config_update(text, "https://new.example/v1", "a", "b", "c").unwrap();
        assert!(
            out.contains("provider.base_url = \"https://new.example/v1\""),
            "{out}"
        );
        assert!(out.contains("[models]"), "{out}");
        assert!(out.contains("mode = \"learn\""), "{out}");
    }
}
