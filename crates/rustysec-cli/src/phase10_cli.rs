//! Phase 10 Wave A CLI: `rustysec auth add|list|show|forget`
//! (expansion plan §5.1, DX-12). Offline; header material is read
//! from stdin or `--from-file` only — never from a CLI argument
//! (shell history, `ps`), never from chat/model. Output and audit
//! events carry label/kind/hosts/expiry/hash-prefix only.

use crate::config_load;
use crate::{Cli, CliError, CliResult, load_config, require_valid};
use clap::Subcommand;
use rustysec_storage::{AuditEventRow, Store};
use rustysec_tools::auth::{AuthProfileMeta, AuthVault, expiry_phrase};
use rustysec_tools::cache::now_epoch_seconds;
use rustysec_tools::scope::NetworkScope;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum AuthAction {
    /// Add a profile: cookie/header material from stdin or
    /// --from-file (never an argument), bound to --scope + hosts
    Add {
        /// Profile label, e.g. dvwa-lab
        label: String,
        /// File containing cookie/header lines (0600 recommended);
        /// omit to read from stdin
        #[arg(long = "from-file")]
        from_file: Option<PathBuf>,
        /// Allowlisted host (repeatable; default: scope allowlist hosts)
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Expiry in hours (mandatory, 1..=168)
        #[arg(long = "ttl-hours", default_value_t = 12)]
        ttl_hours: u64,
        /// Overwrite an existing profile with this label
        #[arg(long)]
        replace: bool,
    },
    /// List profiles (label/kind/hosts/expiry only)
    List,
    /// Show one profile's metadata (never header names/values)
    Show { label: String },
    /// Delete a profile's material
    Forget {
        label: String,
        /// Confirm deletion (required when stdin is not a terminal)
        #[arg(long)]
        yes: bool,
    },
}

fn meta_json(meta: &AuthProfileMeta, now: u64) -> serde_json::Value {
    serde_json::json!({
        "label": meta.label,
        "kind": meta.kind.as_str(),
        "hosts": meta.hosts,
        "scope_hash_prefix": &meta.scope_hash[..12.min(meta.scope_hash.len())],
        "hash_prefix": meta.hash_prefix,
        "header_count": meta.header_count,
        "created_at": rustysec_tools::cache::format_rfc3339(meta.created_at_epoch),
        "expires_at": rustysec_tools::cache::format_rfc3339(meta.expires_at_epoch),
        "expiry": expiry_phrase(meta.expires_at_epoch, now),
        "expired": meta.expired(now),
    })
}

fn print_meta(meta: &AuthProfileMeta, now: u64) {
    println!(
        "{:<20} kind={:<13} hosts={} {} (hash {}…, scope {}…)",
        meta.label,
        meta.kind.as_str(),
        meta.hosts.join(","),
        expiry_phrase(meta.expires_at_epoch, now),
        meta.hash_prefix,
        &meta.scope_hash[..12.min(meta.scope_hash.len())],
    );
}

/// Audit an auth-vault event (label/hash only). Failure is an error:
/// credential handling is consequential (SEC-8).
fn audit_auth(
    loaded: &config_load::Loaded,
    event_type: &str,
    meta: &AuthProfileMeta,
) -> CliResult<()> {
    let store = Store::open(&loaded.paths.db_path)
        .map_err(|e| CliError::new(1, format!("cannot open database for audit: {e}")))?;
    store
        .insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: None,
            task_id: None,
            event_type: event_type.to_string(),
            detail_redacted_json: serde_json::json!({
                "auth_profile": meta.label,
                "auth_kind": meta.kind.as_str(),
                "auth_hash_prefix": meta.hash_prefix,
                "hosts": meta.hosts,
                "expires_at_epoch": meta.expires_at_epoch,
            })
            .to_string(),
            created_at: rustysec_core::now_rfc3339(),
        })
        .map_err(|e| CliError::new(1, format!("cannot audit auth event: {e}")))?;
    Ok(())
}

/// Resolve the scope for `auth add`: --scope > [scope] scope_file >
/// security.default_scope_path (same precedence as scan/chat).
pub(crate) fn resolve_scope(
    cli: &Cli,
    loaded: &config_load::Loaded,
) -> CliResult<Option<NetworkScope>> {
    let cfg = &loaded.config;
    let scope_path = cli
        .scope
        .clone()
        .or_else(|| {
            cfg.scope
                .scope_file
                .as_ref()
                .map(|p| config_load::expand_home(p))
        })
        .or_else(|| {
            cfg.security
                .default_scope_path
                .as_ref()
                .map(|p| config_load::expand_home(p))
        });
    match scope_path {
        Some(path) => {
            let text = std::fs::read_to_string(&path).map_err(|e| {
                CliError::new(2, format!("cannot read scope file {}: {e}", path.display()))
            })?;
            Ok(Some(NetworkScope::parse(&text).map_err(|e| {
                CliError::new(2, format!("invalid scope file {}: {e}", path.display()))
            })?))
        }
        None => Ok(None),
    }
}

/// Host allowlist derived from scope allowlist entries: exact hosts
/// and wildcards; CIDR/URL-path entries contribute their host when
/// concrete. Empty result means the operator must pass --host.
fn hosts_from_scope(scope: &NetworkScope) -> Vec<String> {
    let mut hosts = Vec::new();
    for entry in scope.allowlist_raw() {
        let candidate = if let Some(rest) = entry.strip_prefix("*.") {
            let host = rest.split(':').next().unwrap_or("");
            format!("*.{host}")
        } else if entry.contains('/') && !entry.contains("://") {
            continue; // CIDR or path prefix: no concrete host binding
        } else {
            match rustysec_tools::scope::target_host(entry) {
                Some(host) => host,
                None => continue,
            }
        };
        if rustysec_tools::auth::validate_host_entry(&candidate).is_ok()
            && !hosts.contains(&candidate)
        {
            hosts.push(candidate);
        }
    }
    hosts
}

pub fn auth_command(cli: &Cli, action: &AuthAction) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    let vault = AuthVault::new(&loaded.paths.data_dir);
    let now = now_epoch_seconds();
    match action {
        AuthAction::Add {
            label,
            from_file,
            hosts,
            ttl_hours,
            replace,
        } => {
            let scope = resolve_scope(cli, &loaded)?.ok_or_else(|| {
                CliError::new(
                    3,
                    "auth add requires a scope file (--scope scope.toml): profiles are bound to a scope hash",
                )
            })?;
            let hosts = if hosts.is_empty() {
                let derived = hosts_from_scope(&scope);
                if derived.is_empty() {
                    return Err(CliError::new(
                        2,
                        "scope allowlist has no concrete hosts to bind; pass --host <host> (repeatable)",
                    ));
                }
                derived
            } else {
                hosts.clone()
            };
            // Material from file or stdin only — never argv.
            let material = match from_file {
                Some(path) => std::fs::read_to_string(path).map_err(|e| {
                    CliError::new(2, format!("cannot read {}: {e}", path.display()))
                })?,
                None => {
                    if std::io::stdin().is_terminal() {
                        eprintln!(
                            "rustysec: paste cookie/header lines for profile '{label}', then Ctrl-D (input is not echoed to logs or stored outside the 0600 vault file)"
                        );
                    }
                    let mut buf = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(|e| CliError::new(1, format!("cannot read stdin: {e}")))?;
                    buf
                }
            };
            let meta = vault
                .add(
                    label,
                    &material,
                    &scope.hash,
                    &hosts,
                    *ttl_hours,
                    *replace,
                    now,
                )
                .map_err(|e| CliError::new(2, e))?;
            if let Err(e) = audit_auth(&loaded, "auth_profile_added", &meta) {
                // Fail closed: no unaudited credential storage.
                let _ = vault.forget(label);
                return Err(e);
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&meta_json(&meta, now)).unwrap()
                );
            } else {
                print_meta(&meta, now);
                eprintln!(
                    "rustysec: stored in {} (0600); use with scan/chat --auth {}",
                    vault.dir().join(format!("{label}.toml")).display(),
                    label
                );
            }
            Ok(0)
        }
        AuthAction::List => {
            let metas = vault.list().map_err(|e| CliError::new(2, e))?;
            if cli.json {
                let items: Vec<_> = metas.iter().map(|m| meta_json(m, now)).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({"auth_profiles": items}))
                        .unwrap()
                );
            } else if metas.is_empty() {
                println!(
                    "no auth profiles (add one with `rustysec --scope scope.toml auth add <label>`)"
                );
            } else {
                for meta in &metas {
                    print_meta(meta, now);
                }
            }
            Ok(0)
        }
        AuthAction::Show { label } => {
            let meta = vault.meta(label).map_err(|e| CliError::new(2, e))?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&meta_json(&meta, now)).unwrap()
                );
            } else {
                print_meta(&meta, now);
                println!(
                    "created {} · expires {} · {} header(s), values never shown",
                    rustysec_tools::cache::format_rfc3339(meta.created_at_epoch),
                    rustysec_tools::cache::format_rfc3339(meta.expires_at_epoch),
                    meta.header_count
                );
            }
            Ok(0)
        }
        AuthAction::Forget { label, yes } => {
            let meta = vault.meta(label).map_err(|e| CliError::new(2, e))?;
            if !yes {
                if !std::io::stdin().is_terminal() {
                    return Err(CliError::new(
                        2,
                        format!(
                            "forgetting auth profile '{label}' deletes its material; pass --yes to confirm"
                        ),
                    ));
                }
                eprint!("rustysec: delete auth profile '{label}' material? [y/N] ");
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                if !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    eprintln!("rustysec: cancelled");
                    return Ok(0);
                }
            }
            vault.forget(label).map_err(|e| CliError::new(1, e))?;
            audit_auth(&loaded, "auth_profile_forgotten", &meta)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({"forgotten": label, "hash_prefix": meta.hash_prefix})
                );
            } else {
                println!("forgotten auth profile '{label}' (material deleted)");
            }
            Ok(0)
        }
    }
}
