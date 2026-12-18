//! Scope Setup Phase B + D (SS-9..SS-14): `rustysec scope init`
//! wizard/flags, `rustysec scope import` (deterministic md/csv,
//! zero LLM), and the SS-12 deterministic chat guidance that
//! replaces the generic model refusal when a network task arrives
//! without a scope or with an out-of-scope target. All writes go
//! through the Phase A scope writer (preview/diff/confirm/backup/
//! atomic 0600); project config is written only on explicit flag
//! or interactive confirmation (SS-11).

use crate::{Cli, CliError, CliResult};
use clap::{Args, Subcommand};
use rustysec_core::Mode;
use rustysec_core::methodology::{ProgramRules, RequiredHeader};
use rustysec_tools::scope::{NetworkScope, ScopeVerdict};
use rustysec_tools::scope_import::import_scope;
use rustysec_tools::scope_writer::{
    ScopeDraft, ValidateOptions, atomic_write_private, preview_scope, write_scope,
};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

pub(crate) const SCOPE_NOT_PERMISSION: &str = "Scope is technical enforcement, not legal permission — only test systems the program authorizes you to test.";

#[derive(Subcommand, Debug)]
pub(crate) enum ScopeAction {
    /// Create a scope.toml via wizard prompts or flags (offline,
    /// zero LLM; preview + diff + confirmation before writing)
    Init(InitArgs),
    /// Compile scope.md (+ optional target.csv) into scope.toml
    /// deterministically (zero LLM; prose reported unenforced)
    Import(ImportArgs),
}

#[derive(Args, Debug, Clone, Default)]
pub(crate) struct InitArgs {
    /// Output scope file
    #[arg(long, default_value = "./scope.toml")]
    pub(crate) out: PathBuf,
    /// Program/engagement name
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Allowlist entry (repeatable, comma-separated ok)
    #[arg(long = "allow")]
    pub(crate) allow: Vec<String>,
    /// Exclusion entry (repeatable, comma-separated ok)
    #[arg(long = "exclude")]
    pub(crate) exclude: Vec<String>,
    /// Per-target rate ceiling (requests/minute)
    #[arg(long)]
    pub(crate) rate: Option<u64>,
    /// Required research header "Name: value" (repeatable;
    /// engine-injected, value never enters model context)
    #[arg(long = "header")]
    pub(crate) header: Vec<String>,
    /// Required research User-Agent
    #[arg(long = "ua")]
    pub(crate) ua: Option<String>,
    /// Platform (hackerone|bugcrowd|intigriti|yeswehack|private|...)
    #[arg(long)]
    pub(crate) platform: Option<String>,
    /// Engagement type (bug-bounty|red-team|pentest|internal-audit|lab|learn)
    #[arg(long = "type")]
    pub(crate) engagement_type: Option<String>,
    /// Allowed risk class (repeatable, comma-separated ok)
    #[arg(long = "risk")]
    pub(crate) risk: Vec<String>,
    /// Explicit lab mode: permits broad entries (*, 0.0.0.0/0)
    #[arg(long)]
    pub(crate) lab: bool,
    /// Print preview/diff/TOML without writing
    #[arg(long = "dry-run")]
    pub(crate) dry_run: bool,
    /// Confirm the previewed write non-interactively
    #[arg(long)]
    pub(crate) yes: bool,
    /// Refuse unless the compiled scope hash equals this value
    /// (scripting guard: --yes only for a previously approved hash)
    #[arg(long = "expect-hash")]
    pub(crate) expect_hash: Option<String>,
    /// Also write scope_file into .rustysec/config.toml
    #[arg(long = "write-project-config")]
    pub(crate) write_project_config: bool,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct ImportArgs {
    /// Operator scope.md to compile
    pub(crate) scope_md: PathBuf,
    /// Optional target.csv validated against the compiled scope
    #[arg(long)]
    pub(crate) targets: Option<PathBuf>,
    /// Output scope file
    #[arg(long, default_value = "./scope.toml")]
    pub(crate) out: PathBuf,
    /// Override the program name from scope.md
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Your HackerOne username for a placeholder
    /// `X-HackerOne-Research: [H1 username]` header in scope.md
    /// (explicit input, never guessed; interactive runs prompt)
    #[arg(long = "hackerone-username")]
    pub(crate) hackerone_username: Option<String>,
    /// Explicit lab mode: permits broad entries (*, 0.0.0.0/0)
    #[arg(long)]
    pub(crate) lab: bool,
    /// Print import report + preview/diff/TOML without writing
    #[arg(long = "dry-run")]
    pub(crate) dry_run: bool,
    /// Confirm the previewed write non-interactively
    #[arg(long)]
    pub(crate) yes: bool,
    /// Refuse unless the compiled scope hash equals this value
    #[arg(long = "expect-hash")]
    pub(crate) expect_hash: Option<String>,
    /// Also write scope_file into .rustysec/config.toml
    #[arg(long = "write-project-config")]
    pub(crate) write_project_config: bool,
}

pub(crate) fn scope_command(cli: &Cli, action: &ScopeAction) -> CliResult<u8> {
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut output = std::io::stdout().lock();
    match action {
        ScopeAction::Init(args) => run_init(
            args,
            &mut input,
            &mut output,
            interactive,
            Path::new(".rustysec/config.toml"),
            Some(cli),
        ),
        ScopeAction::Import(args) => run_import(
            args,
            &mut input,
            &mut output,
            interactive,
            Path::new(".rustysec/config.toml"),
            Some(cli),
        ),
    }
}

fn split_csv_flags(values: &[String]) -> Vec<String> {
    values
        .iter()
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

fn parse_header_flag(raw: &str) -> CliResult<RequiredHeader> {
    match raw.split_once(':') {
        Some((name, value)) if !name.trim().is_empty() && !value.trim().is_empty() => {
            Ok(RequiredHeader {
                name: name.trim().to_string(),
                value: value.trim().to_string(),
            })
        }
        _ => Err(CliError::new(
            2,
            format!("invalid --header '{raw}': expected \"Name: value\""),
        )),
    }
}

fn prompt_line(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    label: &str,
) -> CliResult<Option<String>> {
    write!(output, "{label}").map_err(|e| CliError::new(1, e.to_string()))?;
    output
        .flush()
        .map_err(|e| CliError::new(1, e.to_string()))?;
    let mut line = String::new();
    let read = input
        .read_line(&mut line)
        .map_err(|e| CliError::new(1, e.to_string()))?;
    if read == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

fn prompt_optional(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    label: &str,
) -> CliResult<Option<String>> {
    Ok(prompt_line(input, output, label)?.filter(|v| !v.is_empty()))
}

fn prompt_list(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    label: &str,
) -> CliResult<Vec<String>> {
    let mut items = Vec::new();
    while let Some(value) = prompt_optional(input, output, label)? {
        items.extend(split_csv_flags(&[value]));
    }
    Ok(items)
}

pub(crate) fn run_init(
    args: &InitArgs,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    interactive: bool,
    project_config: &Path,
    audit_cli: Option<&Cli>,
) -> CliResult<u8> {
    let mut draft = ScopeDraft {
        name: args.name.clone(),
        allowlist: split_csv_flags(&args.allow),
        exclusions: split_csv_flags(&args.exclude),
        allowed_risk_classes: split_csv_flags(&args.risk),
        rate_limit_per_target_per_minute: args.rate,
        engagement_type: args
            .engagement_type
            .clone()
            .or_else(|| args.lab.then(|| "lab".to_string())),
        program: None,
    };
    let mut headers = Vec::new();
    for raw in &args.header {
        headers.push(parse_header_flag(raw)?);
    }
    let mut platform = args.platform.clone();
    let mut ua = args.ua.clone();

    if interactive {
        writeln!(output, "RustySec scope setup — {SCOPE_NOT_PERMISSION}")
            .map_err(|e| CliError::new(1, e.to_string()))?;
        if draft.name.is_none() {
            draft.name = prompt_optional(input, output, "Program name (optional): ")?;
        }
        if platform.is_none() {
            platform = prompt_optional(
                input,
                output,
                "Platform (hackerone|bugcrowd|intigriti|yeswehack|private, optional): ",
            )?;
        }
        if draft.engagement_type.is_none() {
            draft.engagement_type = Some(
                prompt_optional(
                    input,
                    output,
                    "Engagement type [bug-bounty] (bug-bounty|red-team|pentest|internal-audit|lab|learn): ",
                )?
                .unwrap_or_else(|| "bug-bounty".to_string()),
            );
        }
        if draft.allowlist.is_empty() {
            draft.allowlist = prompt_list(
                input,
                output,
                "Allowlist entry (host, *.domain, URL, CIDR; blank to finish): ",
            )?;
        }
        if draft.exclusions.is_empty() {
            draft.exclusions = prompt_list(input, output, "Exclusion entry (blank to finish): ")?;
        }
        if draft.rate_limit_per_target_per_minute.is_none()
            && let Some(raw) =
                prompt_optional(input, output, "Rate limit per target/minute (optional): ")?
        {
            draft.rate_limit_per_target_per_minute = Some(raw.parse::<u64>().map_err(|_| {
                CliError::new(
                    2,
                    format!("invalid rate '{raw}': expected a positive integer"),
                )
            })?);
        }
        if headers.is_empty() {
            for raw in prompt_list(
                input,
                output,
                "Required research header \"Name: value\" (blank to finish): ",
            )? {
                headers.push(parse_header_flag(&raw)?);
            }
        }
        if ua.is_none() {
            ua = prompt_optional(input, output, "Required User-Agent (optional): ")?;
        }
    } else if draft.allowlist.is_empty() {
        // SS-9: non-interactive without complete flags fails
        // closed instead of guessing.
        return Err(CliError::new(
            2,
            "scope init is non-interactive and incomplete: --allow is required (e.g. `rustysec scope init --name my-program --allow '*.example.com' --exclude admin.example.com --rate 30 --dry-run`); run in a terminal for the wizard",
        ));
    }

    if platform.is_some() || !headers.is_empty() || ua.is_some() {
        draft.program = Some(ProgramRules {
            platform: platform.map(|p| p.to_ascii_lowercase().replace(' ', "-")),
            required_headers: headers,
            required_user_agent: ua,
            ..Default::default()
        });
    }
    preview_confirm_write(
        &draft,
        &args.out,
        WriteFlow {
            dry_run: args.dry_run,
            yes: args.yes,
            expect_hash: args.expect_hash.as_deref(),
            interactive,
            write_project_config: args.write_project_config,
            project_config,
            lab: args.lab,
            source: "scope-init",
            provenance: None,
        },
        input,
        output,
        audit_cli,
    )
}

fn read_source(path: &Path, label: &str) -> CliResult<String> {
    let bytes = std::fs::read(path)
        .map_err(|e| CliError::new(2, format!("cannot read {label} {}: {e}", path.display())))?;
    String::from_utf8(bytes)
        .map_err(|_| CliError::new(2, format!("{label} {} is not valid UTF-8", path.display())))
}

pub(crate) fn run_import(
    args: &ImportArgs,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    interactive: bool,
    project_config: &Path,
    audit_cli: Option<&Cli>,
) -> CliResult<u8> {
    let md = read_source(&args.scope_md, "scope.md")?;
    let csv = match &args.targets {
        Some(path) => Some(read_source(path, "target.csv")?),
        None => None,
    };
    let mut import = import_scope(&md, csv.as_deref()).map_err(|e| CliError::new(2, e))?;
    if let Some(name) = &args.name {
        import.draft.name = Some(name.clone());
    }
    // Placeholder research header (e.g. X-HackerOne-Research:
    // [H1 username]): explicit operator input only. Flag wins;
    // interactive runs prompt; a dry-run may preview unresolved
    // (disclosed), but writing without the header fails closed —
    // testing without it can forfeit bounty.
    if !import.header_placeholders.is_empty() {
        let placeholders = import.header_placeholders.clone();
        for placeholder in &placeholders {
            let supplied = if placeholder
                .name
                .eq_ignore_ascii_case("x-hackerone-research")
            {
                args.hackerone_username.clone()
            } else {
                None
            };
            let supplied = match supplied {
                Some(value) => Some(value),
                None if interactive => prompt_optional(
                    input,
                    output,
                    &format!(
                        "Enter your HackerOne username for the {} header (placeholder '{}' in scope.md; required, never guessed): ",
                        placeholder.name, placeholder.placeholder
                    ),
                )?,
                None => None,
            };
            match supplied {
                Some(value) => import
                    .resolve_header_placeholder(&placeholder.name, &value)
                    .map_err(|e| CliError::new(2, e))?,
                None if !args.dry_run => {
                    return Err(CliError::new(
                        3,
                        format!(
                            "confirmation required: scope.md has placeholder '{}' for {}; re-run with --hackerone-username <your-username> (or interactively) so the header is enforced; nothing written",
                            placeholder.placeholder, placeholder.name
                        ),
                    ));
                }
                None => {}
            }
        }
    } else if let Some(username) = &args.hackerone_username {
        // Flag supplied without a placeholder in the source:
        // honor it as an explicit required header.
        import
            .resolve_header_placeholder("X-HackerOne-Research", username)
            .map_err(|e| CliError::new(2, e))?;
    }
    writeln!(output, "{}", import.render_report()).map_err(|e| CliError::new(1, e.to_string()))?;
    if args.dry_run && !import.header_placeholders.is_empty() {
        writeln!(
            output,
            "note: dry-run preview only — writing requires --hackerone-username <your-username> for the placeholder header above"
        )
        .map_err(|e| CliError::new(1, e.to_string()))?;
    }
    if !import.errors.is_empty() {
        return Err(CliError::new(
            2,
            format!(
                "scope import failed closed; nothing written:\n  - {}",
                import.errors.join("\n  - ")
            ),
        ));
    }
    let provenance = serde_json::json!({
        "scope_md_sha256": import.scope_md_sha256,
        "targets_csv_sha256": import.targets_csv_sha256,
        "csv_accepted": import.csv_accepted.len(),
        "csv_rejected": import.csv_rejected.len(),
        "unenforced_lines": import.unenforced.len(),
        "confirmation_items": import.confirmation_items.len(),
        "hackerone_csv": import.hackerone_csv,
        "csv_excluded": import.csv_excluded.len(),
        "non_network_assets": import.non_network_assets.len(),
    });
    preview_confirm_write(
        &import.draft,
        &args.out,
        WriteFlow {
            dry_run: args.dry_run,
            yes: args.yes,
            expect_hash: args.expect_hash.as_deref(),
            interactive,
            write_project_config: args.write_project_config,
            project_config,
            lab: args.lab,
            source: "scope-import",
            provenance: Some(provenance),
        },
        input,
        output,
        audit_cli,
    )
}

struct WriteFlow<'a> {
    dry_run: bool,
    yes: bool,
    expect_hash: Option<&'a str>,
    interactive: bool,
    write_project_config: bool,
    project_config: &'a Path,
    lab: bool,
    source: &'a str,
    provenance: Option<serde_json::Value>,
}

/// SS-3 shared flow: validate → preview/diff → confirm → Phase A
/// write (backup + atomic 0600) → optional project config (SS-11)
/// → audit record with header names only (SS-14).
fn preview_confirm_write(
    draft: &ScopeDraft,
    out: &Path,
    flow: WriteFlow<'_>,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    audit_cli: Option<&Cli>,
) -> CliResult<u8> {
    let options = ValidateOptions {
        allow_broad_lab_entries: flow.lab,
    };
    let validation = draft.validate(options);
    if !validation.is_ok() {
        return Err(CliError::new(
            2,
            format!(
                "scope draft is invalid; nothing written:\n  - {}",
                validation.errors.join("\n  - ")
            ),
        ));
    }
    let preview = preview_scope(out, draft, options).map_err(|e| CliError::new(2, e))?;
    writeln!(output, "--- preview {} ---", out.display())
        .and_then(|_| writeln!(output, "{}", preview.diff.render_text()))
        .and_then(|_| writeln!(output, "{SCOPE_NOT_PERMISSION}"))
        .and_then(|_| writeln!(output, "{}", preview.rendered))
        .map_err(|e| CliError::new(1, e.to_string()))?;
    if let Some(expected) = flow.expect_hash
        && expected != preview.hash
    {
        return Err(CliError::new(
            3,
            format!(
                "compiled scope hash {} does not match --expect-hash {expected}; nothing written",
                preview.hash
            ),
        ));
    }
    if flow.dry_run {
        writeln!(
            output,
            "dry-run: nothing written (scope hash {})",
            preview.hash
        )
        .map_err(|e| CliError::new(1, e.to_string()))?;
        return Ok(0);
    }
    if !flow.yes {
        if !flow.interactive {
            return Err(CliError::new(
                3,
                format!(
                    "confirmation required: re-run interactively or with --yes --expect-hash {} ; nothing written",
                    preview.hash
                ),
            ));
        }
        let verb = if preview.existing_bytes.is_some() {
            "Overwrite"
        } else {
            "Write"
        };
        let answer = prompt_line(input, output, &format!("{verb} {}? [y/N] ", out.display()))?;
        if !matches!(answer.as_deref(), Some("y" | "Y" | "yes" | "YES")) {
            writeln!(output, "cancelled; {} untouched", out.display())
                .map_err(|e| CliError::new(1, e.to_string()))?;
            return Ok(3);
        }
    }
    let outcome = write_scope(out, draft, options, true).map_err(|e| CliError::new(2, e))?;
    writeln!(
        output,
        "{} {} (scope hash {} -> {}){}",
        if outcome.changed {
            "wrote"
        } else {
            "unchanged"
        },
        outcome.path.display(),
        outcome
            .old_hash
            .as_deref()
            .map(|h| &h[..12.min(h.len())])
            .unwrap_or("(new)"),
        &outcome.new_hash[..12.min(outcome.new_hash.len())],
        outcome
            .backup
            .as_ref()
            .map(|b| format!("; backup {}", b.display()))
            .unwrap_or_default()
    )
    .map_err(|e| CliError::new(1, e.to_string()))?;

    // SS-11: project config only on explicit flag or confirm.
    let mut write_config = flow.write_project_config;
    if !write_config && flow.interactive {
        let answer = prompt_line(
            input,
            output,
            &format!(
                "Write scope_file to {} so chat/hunt load it automatically? [y/N] ",
                flow.project_config.display()
            ),
        )?;
        write_config = matches!(answer.as_deref(), Some("y" | "Y" | "yes" | "YES"));
    }
    if write_config {
        write_project_scope_file(flow.project_config, out)?;
        writeln!(
            output,
            "wrote scope_file = {:?} to {}",
            out.display().to_string(),
            flow.project_config.display()
        )
        .map_err(|e| CliError::new(1, e.to_string()))?;
    } else if !flow.interactive {
        writeln!(
            output,
            "hint: pass --scope {} or re-run with --write-project-config to load it automatically",
            out.display()
        )
        .map_err(|e| CliError::new(1, e.to_string()))?;
    }

    if let Some(cli) = audit_cli {
        let header_names: Vec<String> = draft
            .program
            .as_ref()
            .map(|p| {
                let mut names: Vec<String> =
                    p.required_headers.iter().map(|h| h.name.clone()).collect();
                if p.required_user_agent.is_some() {
                    names.push("User-Agent".to_string());
                }
                names
            })
            .unwrap_or_default();
        if let Err(e) = audit_scope_write(
            cli,
            flow.source,
            out,
            outcome.old_hash.as_deref(),
            &outcome.new_hash,
            &header_names,
            flow.provenance,
        ) {
            writeln!(output, "warning: scope write audit record failed: {e}")
                .map_err(|e| CliError::new(1, e.to_string()))?;
        }
    }
    Ok(0)
}

/// Splice `[scope] scope_file` into project config, preserving
/// other content/comments; backup + atomic 0600 like Provider Setup.
pub(crate) fn splice_scope_file(existing: &str, scope_path: &str) -> Result<String, String> {
    if !existing.trim().is_empty() {
        existing
            .parse::<toml::Table>()
            .map_err(|e| format!("existing project config is invalid TOML: {e}"))?;
    }
    let rendered_value = toml::Value::String(scope_path.to_string()).to_string();
    let mut lines: Vec<String> = existing.lines().map(|l| l.to_string()).collect();
    let mut in_scope = false;
    let mut scope_header: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_scope = trimmed == "[scope]";
            if in_scope {
                scope_header = Some(i);
            }
            continue;
        }
        if in_scope
            && !trimmed.starts_with('#')
            && trimmed
                .split('=')
                .next()
                .is_some_and(|k| k.trim() == "scope_file")
        {
            let indent_len = line.len() - line.trim_start().len();
            lines[i] = format!("{}scope_file = {rendered_value}", &line[..indent_len]);
            return Ok(format!("{}\n", lines.join("\n")));
        }
    }
    if let Some(header) = scope_header {
        lines.insert(header + 1, format!("scope_file = {rendered_value}"));
        return Ok(format!("{}\n", lines.join("\n")));
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!("[scope]\nscope_file = {rendered_value}\n"));
    Ok(out)
}

fn write_project_scope_file(config_path: &Path, scope_path: &Path) -> CliResult<()> {
    if let Ok(meta) = std::fs::symlink_metadata(config_path)
        && meta.file_type().is_symlink()
    {
        return Err(CliError::new(
            2,
            format!(
                "refusing to write project config through symlink {}",
                config_path.display()
            ),
        ));
    }
    let existing = match std::fs::read(config_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(CliError::new(
                2,
                format!("cannot read {}: {e}", config_path.display()),
            ));
        }
    };
    let existing_text = existing
        .as_ref()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let rendered = splice_scope_file(&existing_text, &scope_path.display().to_string())
        .map_err(|e| CliError::new(2, e))?;
    if let Some(bytes) = &existing
        && bytes != rendered.as_bytes()
    {
        atomic_write_private(&config_path.with_extension("toml.bak"), bytes)
            .map_err(|e| CliError::new(1, e))?;
    }
    atomic_write_private(config_path, rendered.as_bytes()).map_err(|e| CliError::new(1, e))
}

fn audit_scope_write(
    cli: &Cli,
    source: &str,
    path: &Path,
    old_hash: Option<&str>,
    new_hash: &str,
    header_names: &[String],
    provenance: Option<serde_json::Value>,
) -> Result<(), String> {
    let db_path = crate::config_load::load(&crate::overrides(cli))
        .map(|loaded| loaded.paths.db_path)
        .unwrap_or_else(|_| {
            crate::config_load::resolve_paths(&rustysec_core::Config::default()).db_path
        });
    let store = rustysec_storage::Store::open(&db_path).map_err(|e| e.to_string())?;
    store
        .insert_audit_event(&rustysec_storage::AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: None,
            task_id: None,
            event_type: "scope_setup_write".to_string(),
            detail_redacted_json: serde_json::json!({
                "source": source,
                "path": path.display().to_string(),
                "old_hash": old_hash,
                "new_hash": new_hash,
                "required_header_names": header_names,
                "provenance": provenance,
            })
            .to_string(),
            created_at: rustysec_core::now_rfc3339(),
        })
        .map_err(|e| e.to_string())
}

// ------------------------------------------------- Phase C TUI Scope Setup

/// Where TUI Scope Setup saves (SS-8/SS-11): the scope the TUI
/// loaded (`--scope` > `[scope] scope_file` >
/// `security.default_scope_path`), else `./scope.toml` in the
/// engagement folder.
pub(crate) fn tui_scope_path(cli: &Cli) -> Result<PathBuf, String> {
    if let Some(path) = &cli.scope {
        return Ok(path.clone());
    }
    let loaded = crate::config_load::load(&crate::overrides(cli))?;
    let cfg = &loaded.config;
    Ok(cfg
        .scope
        .scope_file
        .as_ref()
        .map(|p| crate::config_load::expand_home(p))
        .or_else(|| {
            cfg.security
                .default_scope_path
                .as_ref()
                .map(|p| crate::config_load::expand_home(p))
        })
        .unwrap_or_else(|| PathBuf::from("./scope.toml")))
}

/// Read + parse a scope file (the same validation the gate uses).
/// Error text never includes file contents (required-header values
/// stay out of messages).
pub(crate) fn load_scope_file(path: &Path) -> Result<NetworkScope, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read scope file {}: {e}", path.display()))?;
    NetworkScope::parse(&text).map_err(|e| format!("invalid scope file {}: {e}", path.display()))
}

/// Junior first-run: when no scope is active, detect a valid
/// `./scope.toml` in the working directory and offer it as
/// *inactive* (detected, not yet registered — activation is the
/// operator's explicit TUI action, never silent). An invalid file
/// is not offered; Scope Setup remains the fix path.
pub(crate) fn detect_inactive_scope(has_active_scope: bool, cwd: &Path) -> Option<PathBuf> {
    if has_active_scope {
        return None;
    }
    let path = cwd.join("scope.toml");
    load_scope_file(&path).ok().map(|_| path)
}

/// Merge a TUI form draft onto the existing file's draft:
/// program fields the form does not expose (ineligible classes,
/// prohibited techniques, RoE/window notes) are preserved, never
/// silently dropped by an edit.
fn merge_tui_draft(path: &Path, draft: &ScopeDraft) -> Result<ScopeDraft, String> {
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => Some(ScopeDraft::from_toml(&text).map_err(|e| {
            format!(
                "existing scope file {} is invalid ({e}); fix or remove it before setup overwrites it",
                path.display()
            )
        })?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut merged = draft.clone();
    if let Some(existing_program) = existing.and_then(|d| d.program) {
        let mut program = existing_program;
        let form_program = draft.program.clone().unwrap_or_default();
        program.platform = form_program.platform;
        program.required_headers = form_program.required_headers;
        program.required_user_agent = form_program.required_user_agent;
        merged.program = (program != ProgramRules::default()).then_some(program);
    }
    Ok(merged)
}

fn tui_validate_options(draft: &ScopeDraft) -> ValidateOptions {
    ValidateOptions {
        // SS-13: broad entries only when the operator explicitly
        // chose the lab engagement type in the form.
        allow_broad_lab_entries: draft.engagement_type.as_deref() == Some("lab"),
    }
}

/// Phase C preview: merged draft through the Phase A preview
/// (rendered TOML + semantic diff, header names only in diff).
pub(crate) fn tui_scope_preview(
    cli: &Cli,
    draft: &ScopeDraft,
) -> Result<(PathBuf, rustysec_tools::scope_writer::ScopePreview), String> {
    let path = tui_scope_path(cli)?;
    let merged = merge_tui_draft(&path, draft)?;
    let preview = preview_scope(&path, &merged, tui_validate_options(&merged))?;
    if !preview.validation.is_ok() {
        return Err(format!(
            "scope draft is invalid; nothing written:\n{}",
            preview.validation.errors.join("\n")
        ));
    }
    Ok((path, preview))
}

pub(crate) struct TuiScopeSave {
    pub(crate) path: PathBuf,
    pub(crate) backup: Option<PathBuf>,
    pub(crate) old_hash: Option<String>,
    pub(crate) new_hash: String,
    pub(crate) changed: bool,
    pub(crate) scope: NetworkScope,
    pub(crate) audit_warning: Option<String>,
}

/// Phase C save: Enter on the preview is the explicit
/// confirmation (SS-3); the Phase A writer backs up + atomically
/// replaces (0600). Audit records header names only (SS-14).
pub(crate) fn tui_scope_save(cli: &Cli, draft: &ScopeDraft) -> Result<TuiScopeSave, String> {
    let path = tui_scope_path(cli)?;
    let merged = merge_tui_draft(&path, draft)?;
    let outcome = write_scope(&path, &merged, tui_validate_options(&merged), true)?;
    let scope = merged.to_network_scope()?;
    let header_names: Vec<String> = merged
        .program
        .as_ref()
        .map(|p| {
            let mut names: Vec<String> =
                p.required_headers.iter().map(|h| h.name.clone()).collect();
            if p.required_user_agent.is_some() {
                names.push("User-Agent".to_string());
            }
            names
        })
        .unwrap_or_default();
    let audit_warning = audit_scope_write(
        cli,
        "tui-scope-setup",
        &path,
        outcome.old_hash.as_deref(),
        &outcome.new_hash,
        &header_names,
        None,
    )
    .err()
    .map(|e| format!("scope write audit record failed: {e}"));
    Ok(TuiScopeSave {
        path: outcome.path,
        backup: outcome.backup,
        old_hash: outcome.old_hash,
        new_hash: outcome.new_hash,
        changed: outcome.changed,
        scope,
        audit_warning,
    })
}

// ------------------------------------------------------------ SS-12 guidance

const FILE_EXTENSIONS: &[&str] = &[
    "md", "toml", "rs", "py", "json", "txt", "csv", "log", "sh", "yaml", "yml", "html", "js", "ts",
    "lock",
];

pub(crate) fn extract_targets(prompt: &str) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    for token in prompt.split_whitespace() {
        let token = token.trim_matches(|c| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | ',' | ';' | '<' | '>' | '[' | ']' | '{' | '}'
            )
        });
        let token = token.trim_end_matches(['.', '!', '?']);
        if token.is_empty() {
            continue;
        }
        let candidate = if token.contains("://") {
            Some(token.to_string())
        } else {
            let host_part = token.split('/').next().unwrap_or(token);
            let (host, _port) = match host_part.rsplit_once(':') {
                Some((h, p)) if p.parse::<u16>().is_ok() && !h.is_empty() => (h, Some(p)),
                _ => (host_part, None),
            };
            let host = host.strip_prefix("*.").unwrap_or(host);
            let is_ip = host.parse::<std::net::IpAddr>().is_ok();
            let labels: Vec<&str> = host.split('.').collect();
            let is_hostname = labels.len() >= 2
                && labels.iter().all(|l| {
                    !l.is_empty()
                        && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                })
                && labels.last().is_some_and(|tld| {
                    tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
                })
                && !FILE_EXTENSIONS.contains(&labels.last().unwrap().to_ascii_lowercase().as_str());
            if is_ip || is_hostname {
                Some(host_part.to_string())
            } else {
                None
            }
        };
        if let Some(candidate) = candidate
            && !targets.contains(&candidate)
        {
            targets.push(candidate);
        }
    }
    targets
}

fn network_intent(prompt: &str, targets: &[String]) -> bool {
    let lower = prompt.to_ascii_lowercase();
    let learn_or_plan = [
        "explain",
        "jelaskan",
        "apa itu",
        "what is",
        "what does",
        "how does",
        "how do i",
        "bagaimana cara",
        "rencana",
        "plan for",
        "planning",
        "difference between",
        "perbedaan",
    ]
    .iter()
    .any(|m| lower.contains(m));
    let explicit_execute = [
        "lakukan",
        "jalankan",
        "execute",
        "run ",
        "sekarang",
        "right now",
        "mulai scan",
        "start scanning",
    ]
    .iter()
    .any(|m| lower.contains(m));
    if learn_or_plan && !explicit_execute {
        return false;
    }
    let strong_markers = [
        "recon",
        "subdomain",
        "enumerate",
        "enumeration",
        "port scan",
        "portscan",
        "fuzz",
        "hunting",
        "bug bounty",
        "bug-bounty",
        "crawl",
        "brute force",
        "bruteforce",
        "vulnerability scan",
        "vuln scan",
        "scan target",
        "scan ",
        "scanning",
        "probe ",
        "probing",
        "exploit ",
        "serang",
        "uji target",
        "test target",
        "cek target",
        "check target",
        "pentest",
        "penetration test",
    ];
    if strong_markers.iter().any(|m| lower.contains(m)) {
        return true;
    }
    if targets.is_empty() {
        return false;
    }
    [
        "test", "uji", "cek", "check", "attack", "hunt", "scan", "recon", "probe", "fuzz",
        "exploit", "serang", "coba",
    ]
    .iter()
    .any(|verb| {
        lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == *verb)
    })
}

/// SS-12: deterministic, zero-LLM guidance. `Some(text)` means the
/// engine answers instead of the model: no network tool runs and
/// no provider token is spent on the refusal.
pub(crate) fn scope_guidance(prompt: &str, scope: Option<&NetworkScope>) -> Option<String> {
    let targets = extract_targets(prompt);
    if !network_intent(prompt, &targets) {
        return None;
    }
    let lower = prompt.to_ascii_lowercase();
    let header_note = if lower.contains("hackerone") {
        "\nIf the program requires a research header (e.g. X-HackerOne-Research), add it during setup with --header \"X-HackerOne-Research: <your-value>\"; the engine injects it on every in-scope request."
    } else if lower.contains("bugcrowd") || lower.contains("header") || lower.contains("program") {
        "\nIf the program requires a research header/User-Agent, add it during setup with --header \"Name: value\" / --ua \"...\"; the engine injects it on every in-scope request."
    } else {
        ""
    };
    match scope {
        None => {
            let target_text = if targets.is_empty() {
                "the requested network target".to_string()
            } else {
                targets.join(", ")
            };
            let allow_hint = targets
                .first()
                .map(|t| format!(" --allow '{t}'"))
                .unwrap_or_default();
            Some(format!(
                "Network work on {target_text} needs an enforced scope file first — this session has none, so no network tools are available and nothing was sent to the target.\n\nSet one up (zero LLM tokens):\n  1. CLI wizard/flags:  rustysec scope init --out ./scope.toml --name <program>{allow_hint}\n     or import existing files:  rustysec scope import scope.md --targets target.csv --out ./scope.toml\n  2. In the TUI, open the Dashboard and press s (Scope Setup).\n  3. Then start chat with the scope:  rustysec --scope ./scope.toml chat \"...\"\n{header_note}\n{SCOPE_NOT_PERMISSION}"
            ))
        }
        Some(scope) => {
            let out: Vec<(&String, ScopeVerdict)> = targets
                .iter()
                .map(|t| (t, scope.verdict(t)))
                .filter(|(_, verdict)| *verdict != ScopeVerdict::InScope)
                .collect();
            if out.is_empty() {
                return None;
            }
            let listing = out
                .iter()
                .map(|(t, verdict)| format!("{t} ({})", verdict.as_str()))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!(
                "Target {listing} is not in the configured scope '{}', so no network request was made. Exclusions always win and scope is never widened automatically.\n\nIf the program really authorizes this target, update the scope deliberately:\n  1. rustysec scope init --out ./scope.toml --name <program> --allow '<target>'   (preview + diff + confirmation)\n     or: rustysec scope import scope.md --targets target.csv --out ./scope.toml\n  2. In the TUI, open the Dashboard and press s (Scope Setup).\n  3. Restart chat with the updated file:  rustysec --scope ./scope.toml chat \"...\"\n{header_note}\n{SCOPE_NOT_PERMISSION}",
                scope.name.as_deref().unwrap_or("unnamed")
            ))
        }
    }
}

/// Resolve config + scope exactly like chat does and evaluate
/// guidance before any provider construction (one-shot CLI / TUI
/// first submit), so the refusal costs zero LLM tokens and works
/// even without an API key.
pub(crate) fn early_scope_guidance(
    cli: &Cli,
    mode_override: Option<Mode>,
    prompt: &str,
) -> CliResult<Option<String>> {
    let loaded =
        crate::config_load::load(&crate::overrides(cli)).map_err(|e| CliError::new(2, e))?;
    let _mode = match mode_override {
        Some(mode) => mode,
        None => loaded
            .config
            .agent
            .mode
            .parse::<Mode>()
            .map_err(|e: String| CliError::new(2, e))?,
    };
    let cfg = &loaded.config;
    let scope_path = cli
        .scope
        .clone()
        .or_else(|| {
            cfg.scope
                .scope_file
                .as_ref()
                .map(|p| crate::config_load::expand_home(p))
        })
        .or_else(|| {
            cfg.security
                .default_scope_path
                .as_ref()
                .map(|p| crate::config_load::expand_home(p))
        });
    let scope = match &scope_path {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                CliError::new(2, format!("cannot read scope file {}: {e}", path.display()))
            })?;
            Some(NetworkScope::parse(&text).map_err(|e| {
                CliError::new(2, format!("invalid scope file {}: {e}", path.display()))
            })?)
        }
        None => None,
    };
    Ok(scope_guidance(prompt, scope.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn init_args(out: PathBuf) -> InitArgs {
        InitArgs {
            out,
            name: Some("example-program".into()),
            allow: vec!["*.example.com".into(), "example.com".into()],
            exclude: vec!["admin.example.com".into()],
            rate: Some(30),
            header: vec!["X-HackerOne-Research: researcher-97".into()],
            ua: Some("researcher-agent".into()),
            platform: Some("hackerone".into()),
            engagement_type: Some("bug-bounty".into()),
            ..Default::default()
        }
    }

    #[test]
    fn init_flags_dry_run_then_yes_write() {
        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("scope.toml");
        let config_path = dir.path().join(".rustysec/config.toml");
        let mut args = init_args(out_path.clone());
        args.dry_run = true;
        let mut input = Cursor::new(Vec::new());
        let mut output = Vec::new();
        let code = run_init(&args, &mut input, &mut output, false, &config_path, None).unwrap();
        assert_eq!(code, 0);
        assert!(!out_path.exists());
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("dry-run: nothing written"), "{text}");
        assert!(text.contains("allowlist = ["), "{text}");
        assert!(text.contains("not legal permission"), "{text}");

        // Non-interactive without --yes: confirmation required.
        args.dry_run = false;
        let mut output = Vec::new();
        let err = run_init(&args, &mut input, &mut output, false, &config_path, None).unwrap_err();
        assert_eq!(err.code, 3);
        assert!(!out_path.exists());

        args.yes = true;
        args.write_project_config = true;
        let mut output = Vec::new();
        let code = run_init(&args, &mut input, &mut output, false, &config_path, None).unwrap();
        assert_eq!(code, 0);
        let scope = NetworkScope::parse(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        assert_eq!(scope.verdict("api.example.com"), ScopeVerdict::InScope);
        assert_eq!(scope.verdict("admin.example.com"), ScopeVerdict::Excluded);
        let config = std::fs::read_to_string(&config_path).unwrap();
        assert!(config.contains("[scope]"), "{config}");
        assert!(config.contains("scope_file ="), "{config}");
    }

    #[test]
    fn init_noninteractive_incomplete_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let args = InitArgs {
            out: dir.path().join("scope.toml"),
            ..Default::default()
        };
        let mut input = Cursor::new(Vec::new());
        let mut output = Vec::new();
        let err = run_init(
            &args,
            &mut input,
            &mut output,
            false,
            &dir.path().join("config.toml"),
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, 2);
        assert!(
            err.message.contains("--allow is required"),
            "{}",
            err.message
        );
    }

    #[test]
    fn init_wizard_prompts_and_cancel_keeps_file() {
        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("scope.toml");
        std::fs::write(&out_path, "allowlist = [\"old.example.com\"]\n").unwrap();
        let args = InitArgs {
            out: out_path.clone(),
            ..Default::default()
        };
        // name, platform, type, allow, blank, exclude blank, rate,
        // header blank, ua blank, confirm n
        let answers = "my-program\n\n\n*.example.com\n\n\n30\n\n\nn\n";
        let mut input = Cursor::new(answers.as_bytes().to_vec());
        let mut output = Vec::new();
        let code = run_init(
            &args,
            &mut input,
            &mut output,
            true,
            &dir.path().join("config.toml"),
            None,
        )
        .unwrap();
        assert_eq!(code, 3);
        assert_eq!(
            std::fs::read_to_string(&out_path).unwrap(),
            "allowlist = [\"old.example.com\"]\n"
        );
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("cancelled"), "{text}");
        assert!(text.contains("- allowlist old.example.com"), "{text}");
    }

    #[test]
    fn import_command_writes_with_report() {
        let dir = tempfile::tempdir().unwrap();
        let md_path = dir.path().join("scope.md");
        let csv_path = dir.path().join("target.csv");
        std::fs::write(
            &md_path,
            "# Scope — example-program\n## In scope\n- *.example.com\n## Out of scope\n- admin.example.com\n## Rules\n- Header: X-Research: peneliti-1\n- Jangan DoS\n",
        )
        .unwrap();
        std::fs::write(
            &csv_path,
            "target,notes\napi.example.com,ok\nother.example.net,out\n",
        )
        .unwrap();
        let out_path = dir.path().join("scope.toml");
        let args = ImportArgs {
            scope_md: md_path,
            targets: Some(csv_path),
            out: out_path.clone(),
            name: None,
            hackerone_username: None,
            lab: false,
            dry_run: false,
            yes: true,
            expect_hash: None,
            write_project_config: false,
        };
        let mut input = Cursor::new(Vec::new());
        let mut output = Vec::new();
        let code = run_import(
            &args,
            &mut input,
            &mut output,
            false,
            &dir.path().join("config.toml"),
            None,
        )
        .unwrap();
        assert_eq!(code, 0);
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("1 in-scope asset(s), 1 rejected"), "{text}");
        assert!(text.contains("unenforced prose"), "{text}");
        assert!(text.contains("provenance scope.md sha256="), "{text}");
        let scope = NetworkScope::parse(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        assert_eq!(scope.verdict("api.example.com"), ScopeVerdict::InScope);
    }

    #[test]
    fn import_hackerone_placeholder_needs_explicit_username() {
        let dir = tempfile::tempdir().unwrap();
        let md_path = dir.path().join("scope.md");
        let csv_path = dir.path().join("target.csv");
        std::fs::write(
            &md_path,
            "# Example — HackerOne Program Policy\n# Testing Plan\n* Add the following headers to requests: `X-HackerOne-Research: [H1 username]`. Testing without headers can forfeit bounty.\n# Out of scope\n* Network DoS/DDoS attacks\n* Brute force attacks\n",
        )
        .unwrap();
        std::fs::write(
            &csv_path,
            "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission\nexample.com,URL,\"Main, everybody.\",true,true\n*.example.com,WILDCARD,\"Anything else, with exceptions.\",true,true\npress.example.com,URL,\"Third-party, not authorized.\",false,false\ncom.example.android,GOOGLE_PLAY_APP_ID,\"App, see store.\",true,true\n",
        )
        .unwrap();
        let out_path = dir.path().join("scope.toml");
        let base = ImportArgs {
            scope_md: md_path,
            targets: Some(csv_path),
            out: out_path.clone(),
            name: Some("example-hackerone".into()),
            hackerone_username: None,
            lab: false,
            dry_run: true,
            yes: false,
            expect_hash: None,
            write_project_config: false,
        };
        // Dry-run previews unresolved, writes nothing.
        let mut input = Cursor::new(Vec::new());
        let mut output = Vec::new();
        let code = run_import(
            &base,
            &mut input,
            &mut output,
            false,
            &dir.path().join("config.toml"),
            None,
        )
        .unwrap();
        assert_eq!(code, 0);
        assert!(!out_path.exists());
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.contains("target.csv (HackerOne): 2 eligible"),
            "{text}"
        );
        assert!(text.contains("1 ineligible -> exclusions"), "{text}");
        assert!(text.contains("non-network"), "{text}");
        assert!(text.contains("--hackerone-username"), "{text}");
        assert!(text.contains("\"*.example.com\""), "{text}");
        assert!(
            !text.contains("\"Network\""),
            "prose exclusion leaked: {text}"
        );

        // Writing without the username fails closed.
        let mut args = base.clone();
        args.dry_run = false;
        args.yes = true;
        let mut output = Vec::new();
        let err = run_import(
            &args,
            &mut input,
            &mut output,
            false,
            &dir.path().join("config.toml"),
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, 3);
        assert!(
            err.message.contains("--hackerone-username"),
            "{}",
            err.message
        );
        assert!(!out_path.exists());

        // Explicit username writes; value in file, never in report.
        args.hackerone_username = Some("researcher-97".into());
        let mut output = Vec::new();
        let code = run_import(
            &args,
            &mut input,
            &mut output,
            false,
            &dir.path().join("config.toml"),
            None,
        )
        .unwrap();
        assert_eq!(code, 0);
        let text = String::from_utf8(output).unwrap();
        // Import report (before the operator's own TOML preview)
        // names the header only, never its value.
        let report = text.split("--- preview").next().unwrap();
        assert!(
            !report.contains("researcher-97"),
            "header value in report: {report}"
        );
        let scope = NetworkScope::parse(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        assert_eq!(scope.verdict("api.example.com"), ScopeVerdict::InScope);
        assert_eq!(scope.verdict("press.example.com"), ScopeVerdict::Excluded);
        assert_eq!(
            scope.program.as_ref().unwrap().required_headers[0].value,
            "researcher-97"
        );
    }

    #[test]
    fn splice_scope_file_preserves_config() {
        let existing = "# keep me\n[provider]\nbase_url = \"https://example.com\"\n\n[scope]\nroots = [\".\"]\n";
        let out = splice_scope_file(existing, "./scope.toml").unwrap();
        assert!(out.contains("# keep me"));
        assert!(out.contains("scope_file = \"./scope.toml\""));
        let out2 = splice_scope_file(&out, "./other.toml").unwrap();
        assert!(out2.contains("scope_file = \"./other.toml\""));
        assert!(!out2.contains("./scope.toml\""));
        assert!(splice_scope_file("not [valid", "./scope.toml").is_err());
    }

    #[test]
    fn detect_inactive_scope_only_valid_and_only_without_active() {
        let dir = tempfile::tempdir().unwrap();
        assert!(detect_inactive_scope(false, dir.path()).is_none());
        std::fs::write(
            dir.path().join("scope.toml"),
            "name=\"lab\"\nallowlist=[\"example.com\"]\n",
        )
        .unwrap();
        assert_eq!(
            detect_inactive_scope(false, dir.path()),
            Some(dir.path().join("scope.toml"))
        );
        assert!(detect_inactive_scope(true, dir.path()).is_none());
        std::fs::write(dir.path().join("scope.toml"), "bogus_key = 1\n").unwrap();
        assert!(detect_inactive_scope(false, dir.path()).is_none());
    }

    #[test]
    fn guidance_no_scope_out_of_scope_and_learn() {
        let text = scope_guidance("recon wolt.example.com sekarang", None).unwrap();
        assert!(text.contains("rustysec scope init"), "{text}");
        assert!(text.contains("press s"), "{text}");
        assert!(text.contains("--scope ./scope.toml"), "{text}");
        assert!(text.contains("not legal permission"), "{text}");
        assert!(text.contains("wolt.example.com"), "{text}");

        let text = scope_guidance("scan target hackerone example.com", None).unwrap();
        assert!(text.contains("X-HackerOne-Research"), "{text}");

        let scope = NetworkScope::parse(
            "name=\"example\"\nallowlist=[\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\n",
        )
        .unwrap();
        assert!(scope_guidance("recon api.example.com", Some(&scope)).is_none());
        let text = scope_guidance("recon admin.example.com", Some(&scope)).unwrap();
        assert!(text.contains("excluded"), "{text}");
        let text = scope_guidance("scan other.example.net", Some(&scope)).unwrap();
        assert!(text.contains("out-of-scope"), "{text}");

        // Learn/plan and local work are not blocked.
        assert!(scope_guidance("jelaskan apa itu recon subdomain", None).is_none());
        assert!(scope_guidance("buat rencana pengujian SSRF", None).is_none());
        assert!(scope_guidance("list files in this repo", None).is_none());
        assert!(scope_guidance("explain scope.toml format", None).is_none());
    }
}
