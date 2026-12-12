//! Operator output documents: a human-readable copy of external
//! tool output saved next to the engagement, as a user document.
//!
//! This is a side copy only. The evidence store remains the
//! system of record (findings, proof, cache, and envelopes all
//! reference evidence IDs; nothing reads these files back), and
//! the compact envelope / token flow is unchanged.
//!
//! Safety defaults: secrets are redacted before writing unless
//! the operator explicitly opted into raw export for the run;
//! files are 0600 in 0700 directories, written atomically, never
//! overwritten; a `manifest.json` index maps each file to its
//! evidence ID, tool, target, time, and cache status.

use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Tools whose output is exported: the external/deep-recon/
/// validation adapters. Internal filesystem, shell-template, and
/// evidence-slice tools are not documents and never export.
pub fn is_exportable_tool(tool: &str) -> bool {
    matches!(
        tool,
        "gitleaks_scan"
            | "semgrep_scan"
            | "subfinder_enum"
            | "httpx_probe"
            | "nuclei_scan"
            | "nmap_scan"
            | "katana_crawl"
            | "ffuf_discover"
            | "whatweb_fingerprint"
            | "trivy_scan"
            | "dalfox_xss"
            | "archive_urls"
            | "cert_mining"
            | "dns_resolve"
            | "js_analyze"
            | "param_discover"
            | "ssrf_probe"
            | "ssti_probe"
            | "sqlmap_detect"
            | "idor_probe"
            | "race_probe"
            | "cache_probe"
            | "smuggling_probe"
            | "timing_probe"
            | "bypass_probe"
            | "naabu_ports"
            | "wafw00f_fingerprint"
            | "reflection_triage"
            | "url_dedup"
            | "interactsh_oob"
            | "waymore_archive"
            | "arjun_params"
            | "nomore403_bypass"
            | "amass_enum"
            | "puredns_resolve"
            | "s3scanner_buckets"
            | "trufflehog_scan"
    )
}

#[derive(Debug, Clone)]
pub struct OutputExportConfig {
    /// Operator-chosen base directory (`--save-output` flag wins
    /// over `tools.save_output_dir` config).
    pub dir: PathBuf,
    /// Explicit per-run opt-in (`--save-output-raw`): write bytes
    /// unredacted. Never settable from config, prompt, or skill.
    pub raw: bool,
    /// Subdirectory label: engagement name when bound, else the
    /// export date. Sanitized before use.
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutputExportEntry {
    pub file: String,
    pub tool: String,
    pub target: Option<String>,
    pub execution_id: String,
    pub evidence_id: Option<String>,
    pub exported_at: String,
    pub cached: bool,
    pub redacted: bool,
    pub truncated: bool,
    pub contains_secret_patterns: bool,
    pub bytes: u64,
}

/// Shared exporter: hunt workers each hold an `Arc` clone; the
/// manifest append is serialized here.
pub struct OutputExporter {
    config: OutputExportConfig,
    manifest_lock: Mutex<()>,
}

impl OutputExporter {
    pub fn new(config: OutputExportConfig) -> Self {
        Self {
            config,
            manifest_lock: Mutex::new(()),
        }
    }

    pub fn raw(&self) -> bool {
        self.config.raw
    }

    pub fn dir(&self) -> &Path {
        &self.config.dir
    }

    /// Write one execution's output document + manifest entry.
    /// Returns the written path. Errors are the caller's to
    /// disclose; export failure never blocks the execution whose
    /// evidence is already stored.
    #[allow(clippy::too_many_arguments)]
    pub fn export(
        &self,
        tool: &str,
        target: Option<&str>,
        execution_id: &str,
        evidence_id: Option<&str>,
        raw_output: &[u8],
        cached: bool,
        truncated: bool,
        contains_secret_patterns: bool,
    ) -> Result<PathBuf, String> {
        let now = rustysec_core::now_rfc3339();
        let subdir_name = self
            .config
            .label
            .as_deref()
            .map(sanitize_slug)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| now.get(..10).unwrap_or("undated").to_string());
        let subdir = self.config.dir.join(&subdir_name);
        create_dir_0700(&self.config.dir)?;
        create_dir_0700(&subdir)?;
        // A pre-planted symlink must not redirect documents
        // outside the operator-chosen tree.
        for p in [&self.config.dir, &subdir] {
            let meta = std::fs::symlink_metadata(p)
                .map_err(|e| format!("output dir {}: {e}", p.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "output dir {} is not a real directory; refusing export",
                    p.display()
                ));
            }
        }

        let json = looks_like_json(raw_output);
        let ext = if json { "json" } else { "txt" };
        let stamp: String = now
            .chars()
            .filter(|c| c.is_ascii_digit())
            .take(14)
            .collect();
        let stamp = if stamp.len() == 14 {
            format!("{}-{}", &stamp[..8], &stamp[8..])
        } else {
            "undated".to_string()
        };
        let target_slug = sanitize_slug(target.unwrap_or("no-target"));
        let exec_suffix: String = execution_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .rev()
            .take(8)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        let base = format!(
            "{}-{}-{}-{}",
            sanitize_slug(tool),
            if target_slug.is_empty() {
                "no-target".to_string()
            } else {
                target_slug
            },
            stamp,
            exec_suffix
        );
        // No overwrite: same-second same-tool repeats get -2, -3…
        let mut path = subdir.join(format!("{base}.{ext}"));
        let mut n = 2u32;
        while path.exists() {
            path = subdir.join(format!("{base}-{n}.{ext}"));
            n += 1;
        }

        let redacted = !self.config.raw;
        let mut content: Vec<u8> = Vec::new();
        if !json {
            // Disclosure header (text only; JSON keeps its native
            // shape and carries disclosure in the manifest).
            let header = format!(
                "# RustySec tool output document\n\
                 # tool: {tool}\n\
                 # target: {}\n\
                 # exported_at: {now}\n\
                 # evidence_id: {}\n\
                 # cached: {cached}\n\
                 # truncated_at_capture_cap: {truncated}\n\
                 # {}\n\
                 # The evidence store remains the system of record; this file is a user copy.\n\n",
                target.unwrap_or("-"),
                evidence_id.unwrap_or("-"),
                if redacted {
                    "secrets redacted (default; --save-output-raw opts into unredacted bytes)"
                } else {
                    "WARNING: RAW unredacted output (--save-output-raw); may contain secrets"
                },
            );
            content.extend_from_slice(header.as_bytes());
        }
        if redacted {
            let text = String::from_utf8_lossy(raw_output);
            content.extend_from_slice(rustysec_core::redact::redact(&text).as_bytes());
        } else {
            content.extend_from_slice(raw_output);
        }
        if content.is_empty() || !content.ends_with(b"\n") {
            content.push(b'\n');
        }
        write_atomic_0600(&path, &content)?;

        let entry = OutputExportEntry {
            file: format!(
                "{subdir_name}/{}",
                path.file_name().unwrap_or_default().to_string_lossy()
            ),
            tool: tool.to_string(),
            target: target.map(str::to_string),
            execution_id: execution_id.to_string(),
            evidence_id: evidence_id.map(str::to_string),
            exported_at: now,
            cached,
            redacted,
            truncated,
            contains_secret_patterns,
            bytes: content.len() as u64,
        };
        self.append_manifest(&subdir, &entry)?;
        Ok(path)
    }

    fn append_manifest(&self, subdir: &Path, entry: &OutputExportEntry) -> Result<(), String> {
        let _guard = self
            .manifest_lock
            .lock()
            .map_err(|_| "output manifest lock poisoned".to_string())?;
        let manifest_path = subdir.join("manifest.json");
        let mut entries: Vec<serde_json::Value> = match std::fs::read(&manifest_path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        entries.push(serde_json::to_value(entry).map_err(|e| format!("manifest entry: {e}"))?);
        let mut text = serde_json::to_string_pretty(&entries)
            .map_err(|e| format!("manifest serialize: {e}"))?;
        text.push('\n');
        write_atomic_0600(&manifest_path, text.as_bytes())
    }
}

/// Native-format hint: JSON/JSONL tool output (httpx, nuclei,
/// katana, ffuf…) starts with `{` or `[`; everything else is text.
fn looks_like_json(raw: &[u8]) -> bool {
    raw.iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| *b == b'{' || *b == b'[')
}

/// Filesystem-safe slug: alphanumerics, `-`, `_`, `.` kept; every
/// other run collapses to `-`; leading/trailing separators and
/// `..` traversal are impossible in the result. Capped length.
pub fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true; // suppress leading separators
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 60 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn create_dir_0700(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| format!("output dir {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Write via a same-directory temp file (0600) + rename, so a
/// crash never leaves a partial document under its final name.
fn write_atomic_0600(path: &Path, content: &[u8]) -> Result<(), String> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        rustysec_core::new_id("out")
    ));
    let result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("output file {}: {e}", tmp.display()))?;
        file.write_all(content)
            .map_err(|e| format!("output file {}: {e}", tmp.display()))?;
        file.sync_all().ok();
        drop(file);
        std::fs::rename(&tmp, path).map_err(|e| format!("output file {}: {e}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exporter(dir: &Path, raw: bool) -> OutputExporter {
        OutputExporter::new(OutputExportConfig {
            dir: dir.to_path_buf(),
            raw,
            label: Some("lab-engagement".into()),
        })
    }

    #[test]
    fn export_redacts_by_default_and_writes_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let ex = exporter(dir.path(), false);
        let path = ex
            .export(
                "httpx_probe",
                Some("https://example.com:8080/admin"),
                "exec_01ABC",
                Some("ev_01XYZ"),
                b"host ok\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789\n",
                false,
                false,
                true,
            )
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("secrets redacted"), "{text}");
        assert!(!text.contains("abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(text.contains("evidence_id: ev_01XYZ"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let manifest =
            std::fs::read_to_string(dir.path().join("lab-engagement/manifest.json")).unwrap();
        let entries: Vec<serde_json::Value> = serde_json::from_str(&manifest).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["tool"], "httpx_probe");
        assert_eq!(entries[0]["evidence_id"], "ev_01XYZ");
        assert_eq!(entries[0]["cached"], false);
        assert_eq!(entries[0]["redacted"], true);
    }

    #[test]
    fn export_raw_opt_in_keeps_bytes_and_warns() {
        let dir = tempfile::tempdir().unwrap();
        let ex = exporter(dir.path(), true);
        let path = ex
            .export(
                "subfinder_enum",
                Some("example.com"),
                "exec_02",
                None,
                b"a.example.com\n",
                true,
                false,
                false,
            )
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("WARNING: RAW"), "{text}");
        assert!(text.contains("cached: true"));
        assert!(text.ends_with("a.example.com\n"));
    }

    #[test]
    fn export_json_keeps_native_shape_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let ex = exporter(dir.path(), false);
        let raw = br#"{"host":"example.com","status":200}"#;
        let p1 = ex
            .export(
                "httpx_probe",
                Some("example.com"),
                "exec_same",
                None,
                raw,
                false,
                false,
                false,
            )
            .unwrap();
        let p2 = ex
            .export(
                "httpx_probe",
                Some("example.com"),
                "exec_same",
                None,
                raw,
                false,
                false,
                false,
            )
            .unwrap();
        assert_ne!(p1, p2);
        assert_eq!(p1.extension().unwrap(), "json");
        let text = std::fs::read_to_string(&p1).unwrap();
        assert!(text.starts_with('{'), "{text}");
        let manifest =
            std::fs::read_to_string(dir.path().join("lab-engagement/manifest.json")).unwrap();
        let entries: Vec<serde_json::Value> = serde_json::from_str(&manifest).unwrap();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn slug_sanitizes_traversal_and_separators() {
        assert_eq!(sanitize_slug("../../etc/passwd"), "etc-passwd");
        assert_eq!(
            sanitize_slug("https://Example.COM:8080/a b?x=1"),
            "https-example-com-8080-a-b-x-1"
        );
        assert_eq!(sanitize_slug("///"), "");
        assert!(!is_exportable_tool("fs_read"));
        assert!(!is_exportable_tool("evidence_slice"));
        assert!(is_exportable_tool("ffuf_discover"));
    }
}
