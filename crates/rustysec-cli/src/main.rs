//! RustySec CLI (Phase 3): agent chat with policy-gated typed tools,
//! instruction-file context, skills engine (discovery/validation/routing),
//! basic guided audit, config, usage. scan/session are planned-phase stubs.
//! No raw shell path exists here; tools run only through the policy gate.

mod config_load;

use clap::{Parser, Subcommand};
use config_load::{Loaded, Overrides, flatten, load};
use rustysec_agent::{
    Agent, AgentConfig, AgentEvent, EventHandler, RecordedUsage, SkillEngineConfig, UsageEvent,
    UsageRecorder,
};
use rustysec_core::{Autonomy, Mode, RiskClass, Tier};
use rustysec_providers::{
    CompletionRequest, LlmProvider, Message, OpenAiCompatibleProvider, ProviderSettings,
};
use rustysec_storage::{ApprovalRow, AuditEventRow, Store, ToolExecutionRow, Totals, UsageRow};
use rustysec_token::{RecordParams, build_record, estimate_messages_tokens, estimate_tokens};
use rustysec_tools::policy::{
    ApprovalDecision, ApprovalHandler, ApprovalRecord, ApprovalRequest, AuditRecord, AuditSink,
    EvidenceSink, ExecutionRecord, GateConfig,
};
use rustysec_tools::registry::phase2_registry;
use rustysec_tools::scope::{NetworkScope, canonicalize_roots};
use rustysec_tools::{PolicyGate, sha256_hex};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const EXAMPLE_CONFIG: &str = include_str!("../../../examples/config.toml");

const DEFAULT_AUDIT_PROMPT: &str = "Audit this local path read-only: summarize its structure, flag secret-pattern matches (never print secret values), risky configuration, and obvious security issues. Cite evidence IDs for observations. This is a basic guided review, not a findings report.";

#[derive(Debug, Default, Clone)]
struct ChatOptions {
    no_tools: bool,
    roots: Vec<PathBuf>,
    approve_class: Vec<String>,
    audit_path: Option<PathBuf>,
    mode_override: Option<Mode>,
    pinned_skills: Vec<String>,
    no_skills: bool,
    skills_dirs: Vec<PathBuf>,
    trust_project_skills: bool,
    allow_missing_tools: bool,
    forced_references: Vec<String>,
}

#[derive(Parser, Debug)]
#[command(
    name = "rustysec",
    version,
    about = "RustySec — CLI-first, token-efficient AI cybersecurity agent (Phase 3: agent chat, skills, audit, config, usage)",
    long_about = "RustySec Phase 3 provides a bounded agent loop with policy-gated typed tools \
(read-only filesystem tools and Git read-only shell templates), instruction-file context \
(instructions/*.md), a skills engine that discovers/validates/routes your existing SKILL.md \
skills (no catalog is shipped), approval prompts, scope enforcement, a basic guided audit \
command, configuration management, and token/cost usage reporting. scan/session are planned \
for later phases and currently exit 2.\n\n\
Exit codes: 0 success · 1 general error · 2 usage/config error (incl. stubs and reserved flags) · \
3 policy/scope block · 5 provider error · 6 tool/no-progress/limit · 130 user interrupt. \
Code 4 (budget) is reserved for Phase 4 and is never emitted in Phase 3.\n\n\
Prompts and compact tool-result envelopes are sent to the provider endpoint you configure; \
raw tool output stays in the local evidence store. API keys are read only from the \
environment variable named by provider.api_key_env."
)]
struct Cli {
    /// Use this config file instead of user/project config
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Model name override (keeps the selected tier's pricing)
    #[arg(long, global = true)]
    model: Option<String>,
    /// Model tier: cheap|standard|strong
    #[arg(long, global = true)]
    tier: Option<String>,
    /// Operation mode: learn|lab|bug-bounty|audit
    #[arg(long, global = true)]
    mode: Option<String>,
    /// Autonomy: manual|assisted|autonomous
    #[arg(long, global = true)]
    autonomy: Option<String>,
    /// Machine-readable JSON output (one-shot chat, usage, config show)
    #[arg(long, global = true)]
    json: bool,
    /// Verbose (debug) logging to stderr
    #[arg(long, global = true)]
    verbose: bool,
    /// Suppress status and usage lines
    #[arg(long, global = true)]
    quiet: bool,
    /// Reserved for Phase 4 (token budgets); errors in Phase 3
    #[arg(long = "budget-tokens", global = true, hide = true)]
    budget_tokens: Option<u64>,
    /// Network scope file (allowlist/exclusions TOML)
    #[arg(long, global = true)]
    scope: Option<PathBuf>,
    /// Reserved for Phase 4 (cache); errors in Phase 3
    #[arg(long = "no-cache", global = true, hide = true)]
    no_cache: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Chat with the agent (REPL, one-shot, or piped stdin)
    Chat {
        /// Prompt for one-shot mode; omit for interactive REPL
        prompt: Vec<String>,
        /// Plain Phase 1 chat: no tools advertised or executed
        #[arg(long = "no-tools")]
        no_tools: bool,
        /// Additional filesystem scope root (repeatable)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Pre-approve a risk class for this run (repeatable; intrusive and
        /// filesystem-write can never be pre-approved)
        #[arg(long = "approve-class")]
        approve_class: Vec<String>,
        /// Pin a skill by name (repeatable; wins over routing)
        #[arg(long = "skill")]
        skills: Vec<String>,
        /// Disable skill routing/loading for this run
        #[arg(long = "no-skills")]
        no_skills: bool,
        /// Additional skills directory (repeatable, highest precedence)
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        /// Trust project .rustysec/skills (default: untrusted, non-routable)
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
        /// Allow pinning skills whose required tools are not implemented yet
        #[arg(long = "allow-missing-tools")]
        allow_missing_tools: bool,
        /// Force a reference slice: <skill>:<file> (repeatable, debugging)
        #[arg(long = "reference")]
        references: Vec<String>,
    },
    /// Inspect and manage configuration (offline, no API key needed)
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Token/cost usage report (offline, no API key needed)
    Usage {
        /// Only this session id
        #[arg(long)]
        session: Option<String>,
        /// From this local date (YYYY-MM-DD)
        #[arg(long)]
        since: Option<String>,
    },
    /// Planned: Phase 5 external-tool scanning (not implemented yet)
    Scan {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Basic guided read-only audit of a local path
    Audit {
        /// Directory (or file) to audit; becomes a filesystem scope root
        path: PathBuf,
        /// Custom audit prompt (default: structure + secret-pattern review)
        #[arg(long)]
        prompt: Option<String>,
        /// Plain chat about the path: no tools advertised or executed
        #[arg(long = "no-tools")]
        no_tools: bool,
        /// Additional filesystem scope root (repeatable)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Pre-approve a risk class for this run (repeatable)
        #[arg(long = "approve-class")]
        approve_class: Vec<String>,
        /// Pin a skill by name (repeatable; wins over routing)
        #[arg(long = "skill")]
        skills: Vec<String>,
        /// Disable skill routing/loading for this run
        #[arg(long = "no-skills")]
        no_skills: bool,
        /// Additional skills directory (repeatable, highest precedence)
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        /// Trust project .rustysec/skills (default: untrusted, non-routable)
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
        /// Allow pinning skills whose required tools are not implemented yet
        #[arg(long = "allow-missing-tools")]
        allow_missing_tools: bool,
        /// Force a reference slice: <skill>:<file> (repeatable, debugging)
        #[arg(long = "reference")]
        references: Vec<String>,
    },
    /// Skills engine: list/show/validate/lint/explain (offline)
    Skills {
        #[command(subcommand)]
        action: SkillsAction,
    },
    /// Planned: Phase 6 session management (not implemented yet)
    Session {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum SkillsAction {
    /// List discovered skills with verdicts (metadata only)
    List {
        /// Include shadowed copies
        #[arg(long)]
        all: bool,
        /// Additional skills directory (repeatable, highest precedence)
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        /// Trust project .rustysec/skills for this listing
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Show one skill's metadata and issues
    Show {
        name: String,
        /// Also print the (redacted) body
        #[arg(long)]
        body: bool,
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Compatibility report for a skill collection (never modifies files)
    Validate {
        /// Unavailable skills also fail validation
        #[arg(long)]
        strict: bool,
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Body/size/escalation lint (never modifies files)
    Lint {
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Explain deterministic routing for a task (no model call by default)
    Explain {
        /// Task text to route
        task: Vec<String>,
        /// Pin a skill by name (repeatable)
        #[arg(long = "skill")]
        skills: Vec<String>,
        #[arg(long = "allow-missing-tools")]
        allow_missing_tools: bool,
        /// Also run the capped cheap-model fallback when ambiguous (needs API key)
        #[arg(long = "with-model")]
        with_model: bool,
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Show effective config with sources, secrets masked
    Show,
    /// Print resolved config/data paths
    Path,
    /// Validate config; unknown keys warn, invalid values error
    Validate,
    /// Scaffold the example config (refuses to overwrite)
    Init,
}

struct CliError {
    code: u8,
    message: String,
}
impl CliError {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
type CliResult<T> = Result<T, CliError>;

fn main() {
    let cli = Cli::parse();
    let code = match run(&cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rustysec: {}", rustysec_core::redact::redact(&e.message));
            e.code
        }
    };
    std::process::exit(code as i32);
}

fn overrides(cli: &Cli) -> Overrides {
    Overrides {
        config_path: cli.config.clone(),
        model: cli.model.clone(),
        tier: cli.tier.clone(),
        mode: cli.mode.clone(),
        autonomy: cli.autonomy.clone(),
    }
}

fn load_config(cli: &Cli) -> CliResult<Loaded> {
    let loaded = load(&overrides(cli)).map_err(|e| CliError::new(2, e))?;
    if !cli.quiet {
        for w in &loaded.warnings {
            eprintln!("rustysec: {w}");
        }
    }
    Ok(loaded)
}

/// Fatal validation for commands that act on config (chat, usage, validate).
fn require_valid(loaded: &Loaded) -> CliResult<()> {
    let (errors, warnings) = loaded.config.validate();
    let mut all_errors = errors;
    for v in &loaded.secret_violations {
        all_errors.push(format!(
            "{v} contains a secret value in a config file; remove it and use the environment variable named by provider.api_key_env"
        ));
    }
    for w in &warnings {
        eprintln!("rustysec: warning: {w}");
    }
    for k in &loaded.unknown_keys {
        eprintln!("rustysec: warning: unknown config key: {k}");
    }
    if all_errors.is_empty() {
        Ok(())
    } else {
        Err(CliError::new(
            2,
            format!("invalid config:\n  - {}", all_errors.join("\n  - ")),
        ))
    }
}

fn init_logging(cli: &Cli, loaded: &Loaded) {
    let level = if cli.verbose {
        "debug"
    } else if cli.quiet {
        "error"
    } else {
        loaded.config.logging.level.as_str()
    };
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false);
    if loaded.config.logging.format == "json" {
        let _ = builder.json().try_init();
    } else {
        let _ = builder.try_init();
    }
}

fn run(cli: &Cli) -> CliResult<u8> {
    // Reserved flags: never silently ignored (plan §5).
    if cli.budget_tokens.is_some() {
        return Err(CliError::new(
            2,
            "--budget-tokens is not available in Phase 3 (budgets are enforced in Phase 4; configured budgets are displayed only, loop caps bound cost)",
        ));
    }
    if cli.no_cache {
        return Err(CliError::new(
            2,
            "--no-cache is not available in Phase 3 (caching arrives in Phase 4)",
        ));
    }
    match &cli.command {
        Some(Command::Scan { .. }) => stub("scan", "Phase 5"),
        Some(Command::Skills { action }) => skills_command(cli, action),
        Some(Command::Session { .. }) => stub("session", "Phase 6"),
        Some(Command::Config { action }) => config_command(cli, action),
        Some(Command::Usage { session, since }) => usage_command(cli, session, since),
        Some(Command::Chat {
            prompt,
            no_tools,
            roots,
            approve_class,
            skills,
            no_skills,
            skills_dirs,
            trust_project_skills,
            allow_missing_tools,
            references,
        }) => chat_command(
            cli,
            prompt,
            &ChatOptions {
                no_tools: *no_tools,
                roots: roots.clone(),
                approve_class: approve_class.clone(),
                audit_path: None,
                mode_override: None,
                pinned_skills: skills.clone(),
                no_skills: *no_skills,
                skills_dirs: skills_dirs.clone(),
                trust_project_skills: *trust_project_skills,
                allow_missing_tools: *allow_missing_tools,
                forced_references: references.clone(),
            },
        ),
        Some(Command::Audit {
            path,
            prompt,
            no_tools,
            roots,
            approve_class,
            skills,
            no_skills,
            skills_dirs,
            trust_project_skills,
            allow_missing_tools,
            references,
        }) => {
            let words: Vec<String> = prompt
                .clone()
                .unwrap_or_else(|| DEFAULT_AUDIT_PROMPT.to_string())
                .split_whitespace()
                .map(|w| w.to_string())
                .collect();
            chat_command(
                cli,
                &words,
                &ChatOptions {
                    no_tools: *no_tools,
                    roots: roots.clone(),
                    approve_class: approve_class.clone(),
                    audit_path: Some(path.clone()),
                    mode_override: if cli.mode.is_none() {
                        Some(Mode::Audit)
                    } else {
                        None
                    },
                    pinned_skills: skills.clone(),
                    no_skills: *no_skills,
                    skills_dirs: skills_dirs.clone(),
                    trust_project_skills: *trust_project_skills,
                    allow_missing_tools: *allow_missing_tools,
                    forced_references: references.clone(),
                },
            )
        }
        None => chat_command(cli, &[], &ChatOptions::default()),
    }
}

fn stub(name: &str, phase: &str) -> CliResult<u8> {
    eprintln!(
        "rustysec {name}: not implemented yet (planned: {phase}). Phase 3 provides chat, skills, audit, config, and usage."
    );
    Ok(2)
}

// ---------------------------------------------------------------- skills ---

fn available_tool_names() -> std::collections::HashSet<String> {
    phase2_registry()
        .names()
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Discovery roots in precedence order (D3-2): --skills-dir flags →
/// [skills] dirs → user dir → project .rustysec/skills (untrusted unless
/// explicitly trusted, D3-3) → bundled paths.skills_dir.
fn skill_roots(
    loaded: &Loaded,
    flag_dirs: &[PathBuf],
    trust_project_flag: bool,
) -> Vec<rustysec_skills::SkillRoot> {
    use rustysec_skills::{SkillRoot, Source};
    let cfg = &loaded.config;
    let mut roots = Vec::new();
    for dir in flag_dirs {
        roots.push(SkillRoot {
            path: dir.clone(),
            source: Source::Flag,
            trusted: true,
            explicit: true,
        });
    }
    for dir in &cfg.skills.dirs {
        roots.push(SkillRoot {
            path: config_load::expand_home(dir),
            source: Source::Config,
            trusted: true,
            explicit: true,
        });
    }
    match &cfg.paths.user_skills_dir {
        Some(dir) => roots.push(SkillRoot {
            path: config_load::expand_home(dir),
            source: Source::User,
            trusted: true,
            explicit: true,
        }),
        None => roots.push(SkillRoot {
            path: config_load::home_dir().join(".config/rustysec/skills"),
            source: Source::User,
            trusted: true,
            explicit: false,
        }),
    }
    roots.push(SkillRoot {
        path: PathBuf::from(".rustysec/skills"),
        source: Source::Project,
        trusted: trust_project_flag || cfg.skills.trust_project,
        explicit: false,
    });
    roots.push(SkillRoot {
        path: config_load::expand_home(&cfg.paths.skills_dir),
        source: Source::Bundled,
        trusted: true,
        explicit: false,
    });
    roots
}

fn scan_skills(
    loaded: &Loaded,
    flag_dirs: &[PathBuf],
    trust_project_flag: bool,
) -> CliResult<rustysec_skills::SkillIndex> {
    let roots = skill_roots(loaded, flag_dirs, trust_project_flag);
    rustysec_skills::scan_roots(&roots, &available_tool_names()).map_err(|e| CliError::new(2, e))
}

/// Resolve + load instructions/*.md. Explicitly configured dir must exist;
/// the default searches cwd, executable-relative repo locations, and the
/// user config dir. No silent built-in fallback (plan §5.4).
fn resolve_instructions(loaded: &Loaded) -> CliResult<rustysec_skills::InstructionSet> {
    let configured = &loaded.config.paths.instructions_dir;
    let explicit = loaded
        .sources
        .get("paths.instructions_dir")
        .map(|s| s != "default")
        .unwrap_or(false);
    if explicit {
        let dir = config_load::expand_home(configured);
        return rustysec_skills::load_instructions(&dir).map_err(|e| CliError::new(2, e));
    }
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from(configured)];
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..5 {
            if let Some(d) = &dir {
                candidates.push(d.join("instructions"));
                dir = d.parent().map(|p| p.to_path_buf());
            }
        }
    }
    candidates.push(config_load::home_dir().join(".config/rustysec/instructions"));
    let mut searched: Vec<String> = Vec::new();
    for candidate in &candidates {
        searched.push(candidate.display().to_string());
        if candidate.join("system.md").is_file() {
            return rustysec_skills::load_instructions(candidate).map_err(|e| CliError::new(2, e));
        }
    }
    Err(CliError::new(
        2,
        format!(
            "instructions directory not found (searched: {}); set paths.instructions_dir to the directory containing system.md, security-policy.md, scope-policy.md, token-policy.md, tool-policy.md, reporting-policy.md",
            searched.join(", ")
        ),
    ))
}

fn skills_command(cli: &Cli, action: &SkillsAction) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    match action {
        SkillsAction::List {
            all,
            skills_dirs,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, *trust_project_skills)?;
            if cli.json {
                let skills: Vec<serde_json::Value> = index
                    .entries
                    .iter()
                    .filter(|e| *all || e.verdict.as_str() != "shadowed")
                    .map(|e| {
                        serde_json::json!({
                            "name": e.name,
                            "version": e.version(),
                            "category": e.category(),
                            "source": e.source.as_str(),
                            "trust": e.trust.as_str(),
                            "verdict": e.verdict.as_str(),
                            "missing_tools": e.missing_tools,
                            "path": e.path.display().to_string(),
                            "description": e.metadata.as_ref().map(|m| m.description.clone()),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "skills": skills,
                        "dirs": index.roots_scanned.iter().map(|(p, s, t)| serde_json::json!({
                            "path": p.display().to_string(), "source": s.as_str(), "trust": t.as_str()
                        })).collect::<Vec<_>>(),
                    }))
                    .unwrap()
                );
                return Ok(0);
            }
            if index.entries.is_empty() {
                println!("no skills found");
                for (path, source, trust) in &index.roots_scanned {
                    println!(
                        "  searched {} ({}, {})",
                        path.display(),
                        source.as_str(),
                        trust.as_str()
                    );
                }
                println!(
                    "Add your SKILL.md skills to ~/.config/rustysec/skills/<category>/<name>/ or pass --skills-dir <path>. See skills/README.md for the contract."
                );
                return Ok(0);
            }
            println!(
                "{:<28} {:<8} {:<24} {:<9} {:<10} VERDICT",
                "NAME", "VERSION", "CATEGORY", "SOURCE", "TRUST"
            );
            for entry in &index.entries {
                if !all && entry.verdict.as_str() == "shadowed" {
                    continue;
                }
                let verdict = if entry.missing_tools.is_empty() {
                    entry.verdict.as_str().to_string()
                } else {
                    format!(
                        "{} (missing: {})",
                        entry.verdict.as_str(),
                        entry.missing_tools.join(", ")
                    )
                };
                println!(
                    "{:<28} {:<8} {:<24} {:<9} {:<10} {}",
                    entry.name,
                    entry.version(),
                    entry.category(),
                    entry.source.as_str(),
                    entry.trust.as_str(),
                    verdict
                );
            }
            let (valid, unavailable, invalid, untrusted, shadowed) = index.counts();
            println!(
                "\n{} skill(s): {valid} valid, {unavailable} unavailable, {invalid} invalid, {untrusted} untrusted, {shadowed} shadowed",
                index.entries.len()
            );
            Ok(0)
        }
        SkillsAction::Show {
            name,
            body,
            skills_dirs,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, *trust_project_skills)?;
            let Some(entry) = index.get(name) else {
                return Err(CliError::new(
                    2,
                    format!("skill `{name}` not found (see `rustysec skills list --all`)"),
                ));
            };
            let issues = rustysec_skills::discovery::full_validate(entry);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "name": entry.name,
                        "path": entry.path.display().to_string(),
                        "source": entry.source.as_str(),
                        "trust": entry.trust.as_str(),
                        "verdict": entry.verdict.as_str(),
                        "missing_tools": entry.missing_tools,
                        "metadata": entry.metadata,
                        "issues": issues,
                    }))
                    .unwrap()
                );
                return Ok(0);
            }
            println!("{} ({})", entry.name, entry.path.display());
            println!(
                "source={} trust={} verdict={}",
                entry.source.as_str(),
                entry.trust.as_str(),
                entry.verdict.as_str()
            );
            if let Some(meta) = &entry.metadata {
                println!("version: {}", meta.version);
                println!("category: {}", meta.category);
                println!("description: {}", meta.description);
                println!("modes: {}", meta.modes.join(", "));
                println!(
                    "required_tools: {}",
                    if meta.required_tools.is_empty() {
                        "(none — knowledge-only)".to_string()
                    } else {
                        meta.required_tools.join(", ")
                    }
                );
                if !meta.optional_tools.is_empty() {
                    println!("optional_tools: {}", meta.optional_tools.join(", "));
                }
                if !meta.dependencies.is_empty() {
                    println!("dependencies: {}", meta.dependencies.join(", "));
                }
                println!("risk_class: {}", meta.risk_class);
                println!(
                    "estimated_context_tokens: {} (body ~{} est.)",
                    meta.estimated_context_tokens, entry.body_est_tokens
                );
                println!(
                    "safety: requires_scope={} approval={}",
                    meta.safety.requires_scope, meta.safety.approval
                );
                println!("output_format: {}", meta.output_format);
                if !meta.references.is_empty() {
                    println!("references: {}", meta.references.join(", "));
                }
            }
            if !entry.missing_tools.is_empty() {
                println!("missing tools: {}", entry.missing_tools.join(", "));
            }
            for issue in &issues {
                println!("  {}", issue.render());
            }
            if *body {
                match rustysec_skills::discovery::load_skill_body(entry) {
                    Ok(segment) => println!("\n{}", segment.render()),
                    Err(load_issues) => {
                        for issue in &load_issues {
                            eprintln!("rustysec: {}", issue.render());
                        }
                        return Ok(2);
                    }
                }
            }
            Ok(0)
        }
        SkillsAction::Validate {
            strict,
            skills_dirs,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, *trust_project_skills)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rustysec_skills::report::report_json(
                        &index,
                        rustysec_skills::report::ReportKind::Validate,
                    ))
                    .unwrap()
                );
            } else {
                print!(
                    "{}",
                    rustysec_skills::report::render_report(
                        &index,
                        rustysec_skills::report::ReportKind::Validate,
                    )
                );
            }
            Ok(rustysec_skills::report::report_exit_code(
                &index,
                rustysec_skills::report::ReportKind::Validate,
                *strict,
            ))
        }
        SkillsAction::Lint {
            skills_dirs,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, *trust_project_skills)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rustysec_skills::report::report_json(
                        &index,
                        rustysec_skills::report::ReportKind::Lint,
                    ))
                    .unwrap()
                );
            } else {
                print!(
                    "{}",
                    rustysec_skills::report::render_report(
                        &index,
                        rustysec_skills::report::ReportKind::Lint,
                    )
                );
            }
            Ok(rustysec_skills::report::report_exit_code(
                &index,
                rustysec_skills::report::ReportKind::Lint,
                false,
            ))
        }
        SkillsAction::Explain {
            task,
            skills,
            allow_missing_tools,
            with_model,
            skills_dirs,
            trust_project_skills,
        } => {
            let prompt = task.join(" ");
            if prompt.trim().is_empty() {
                return Err(CliError::new(
                    2,
                    "usage: rustysec skills explain \"<task>\" [--mode <mode>] [--skill <name>]",
                ));
            }
            let index = scan_skills(&loaded, skills_dirs, *trust_project_skills)?;
            let mode: Mode = loaded
                .config
                .agent
                .mode
                .parse()
                .map_err(|e: String| CliError::new(2, e))?;
            let autonomy: Autonomy = loaded
                .config
                .agent
                .autonomy
                .parse()
                .map_err(|e: String| CliError::new(2, e))?;
            let classification = rustysec_agent::classify::classify_rules(&prompt, mode);
            let mut decision = rustysec_skills::route(
                &index,
                &rustysec_skills::RoutingInput {
                    prompt: prompt.clone(),
                    mode,
                    autonomy,
                    classification: classification.category.clone(),
                    needs_tools: classification.needs_tools,
                    pinned: skills.clone(),
                    allow_missing_tools: *allow_missing_tools,
                    max_skills: loaded.config.context.max_skills_per_task as usize,
                    has_scope: cli.scope.is_some() || loaded.config.scope.scope_file.is_some(),
                },
            );
            if *with_model && decision.ambiguous && decision.error.is_none() {
                let cfg = &loaded.config;
                let key = std::env::var(&cfg.provider.api_key_env)
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .ok_or_else(|| {
                        CliError::new(
                            2,
                            format!(
                                "--with-model needs an API key in {} (environment only)",
                                cfg.provider.api_key_env
                            ),
                        )
                    })?;
                let provider = OpenAiCompatibleProvider::new(ProviderSettings {
                    base_url: cfg.provider.base_url.clone(),
                    api_key: key,
                    connect_timeout: Duration::from_secs(cfg.provider.connect_timeout_seconds),
                    first_token_timeout: Duration::from_secs(
                        cfg.provider.first_token_timeout_seconds,
                    ),
                    request_timeout: Duration::from_secs(cfg.provider.request_timeout_seconds),
                    max_retries: cfg.provider.max_retries,
                    include_usage_in_stream: cfg.provider.include_usage_in_stream,
                    tool_calling: cfg.provider.tool_calling,
                })
                .map_err(|f| CliError::new(5, f.error.to_string()))?;
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| CliError::new(1, format!("cannot start async runtime: {e}")))?;
                let request = CompletionRequest {
                    model: cfg.models.model_for(Tier::Cheap).to_string(),
                    messages: vec![Message::user(rustysec_skills::routing::fallback_prompt(
                        &decision, &index, &prompt,
                    ))],
                    tools: Vec::new(),
                    temperature: Some(0.0),
                    max_output_tokens: Some(200),
                };
                if let Ok(outcome) = runtime.block_on(provider.complete(&request)) {
                    if let Some(applied) = rustysec_skills::routing::apply_fallback(
                        &decision,
                        &index,
                        &outcome.content,
                        loaded.config.context.max_skills_per_task as usize,
                    ) {
                        decision = applied;
                    }
                }
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "task": prompt,
                        "mode": mode.as_str(),
                        "classification": classification.category,
                        "decision": decision,
                    }))
                    .unwrap()
                );
            } else {
                println!("task: {prompt}");
                println!(
                    "mode={mode} classification={} needs_tools={}",
                    classification.category, classification.needs_tools
                );
                if let Some(error) = &decision.error {
                    println!("routing error: {error}");
                }
                if decision.selected.is_empty() {
                    println!("selected: (none — no skill above threshold)");
                } else {
                    println!("selected: {}", decision.selected.join(", "));
                }
                if decision.ambiguous {
                    println!(
                        "ambiguous: top candidates within margin (cheap-model fallback would run in chat when skills.routing=auto)"
                    );
                }
                if decision.fallback_used {
                    println!("fallback: cheap-model metadata routing used");
                }
                for cand in &decision.candidates {
                    let mark = if cand.selected { "*" } else { " " };
                    println!(
                        "{mark} {:<28} score={:<5} {}{}",
                        cand.name,
                        cand.score,
                        cand.reasons.join("; "),
                        cand.excluded
                            .as_ref()
                            .map(|e| format!(" [excluded: {e}]"))
                            .unwrap_or_default()
                    );
                }
            }
            Ok(if decision.error.is_some() { 2 } else { 0 })
        }
    }
}

// ---------------------------------------------------------------- config ---

fn config_command(cli: &Cli, action: &ConfigAction) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    match action {
        ConfigAction::Path => {
            println!("user config:    {}", loaded.paths.user_config.display());
            println!(
                "project config: {} ({})",
                loaded.paths.project_config.display(),
                if loaded.paths.project_config.exists() {
                    "present"
                } else {
                    "absent"
                }
            );
            println!("data dir:       {}", loaded.paths.data_dir.display());
            println!("database:       {}", loaded.paths.db_path.display());
            for f in &loaded.files_used {
                println!("loaded:         {}", f.display());
            }
            Ok(0)
        }
        ConfigAction::Show => {
            let (errors, warnings) = loaded.config.validate();
            if cli.json {
                let mut map = BTreeMap::new();
                for (path, value) in flatten(&loaded.config) {
                    map.insert(
                        path.clone(),
                        serde_json::json!({
                            "value": value.trim_matches('"'),
                            "source": loaded.sources.get(&path).cloned().unwrap_or_else(|| "default".into()),
                        }),
                    );
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "config": map,
                        "unknown_keys": loaded.unknown_keys,
                        "secret_violations": loaded.secret_violations,
                        "errors": errors,
                        "warnings": warnings,
                    }))
                    .unwrap()
                );
                return Ok(0);
            }
            for (path, value) in flatten(&loaded.config) {
                let source = loaded
                    .sources
                    .get(&path)
                    .map(|s| s.as_str())
                    .unwrap_or("default");
                let inert = if path.starts_with("cache.") {
                    " (inert in Phase 3; cache arrives in Phase 4)"
                } else if path.starts_with("reporting.") {
                    " (inert in Phase 3; reporting arrives in a later phase)"
                } else if path.starts_with("budgets.") {
                    " (display only in Phase 3; enforced in Phase 4)"
                } else {
                    ""
                };
                println!("{path} = {value}  [{source}]{inert}");
            }
            let key_env = &loaded.config.provider.api_key_env;
            let key_state = match std::env::var(key_env) {
                Ok(v) if !v.is_empty() => format!("[set via {key_env}]"),
                _ => format!("[not set; export {key_env} to chat]"),
            };
            println!("provider.api_key = {key_state}");
            for k in &loaded.unknown_keys {
                eprintln!("rustysec: warning: unknown config key: {k}");
            }
            for v in &loaded.secret_violations {
                eprintln!(
                    "rustysec: warning: {v} contains a secret value in a config file (masked above); remove it and use {key_env}"
                );
            }
            for w in &warnings {
                eprintln!("rustysec: warning: {w}");
            }
            for e in &errors {
                eprintln!("rustysec: error: {e}");
            }
            Ok(0)
        }
        ConfigAction::Validate => {
            require_valid(&loaded)?;
            println!("config is valid");
            Ok(0)
        }
        ConfigAction::Init => {
            let target = cli
                .config
                .clone()
                .unwrap_or_else(|| loaded.paths.user_config.clone());
            if target.exists() {
                return Err(CliError::new(
                    2,
                    format!(
                        "refusing to overwrite existing config: {}",
                        target.display()
                    ),
                ));
            }
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    CliError::new(1, format!("cannot create {}: {e}", parent.display()))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
            std::fs::write(&target, EXAMPLE_CONFIG)
                .map_err(|e| CliError::new(1, format!("cannot write {}: {e}", target.display())))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
            }
            println!("wrote example config to {}", target.display());
            println!("Next: set provider.base_url and model names, then export your API key:");
            println!(
                "  export {}=\"<your key>\"",
                loaded.config.provider.api_key_env
            );
            println!("Note: chat content is sent to the provider endpoint you configure.");
            Ok(0)
        }
    }
}

// ----------------------------------------------------------------- usage ---

fn fmt_cost(cost: f64, priced: bool) -> String {
    if !priced {
        return "cost n/a (pricing not configured)".to_string();
    }
    if cost >= 0.0001 {
        format!("est. cost ${cost:.4}")
    } else {
        format!("est. cost ${cost:.6}")
    }
}

fn any_pricing(loaded: &Loaded) -> bool {
    let p = &loaded.config.models.pricing;
    p.cheap_input > 0.0
        || p.cheap_output > 0.0
        || p.standard_input > 0.0
        || p.standard_output > 0.0
        || p.strong_input > 0.0
        || p.strong_output > 0.0
}

fn totals_json(t: &Totals) -> serde_json::Value {
    serde_json::json!({
        "calls": t.calls,
        "records": t.records,
        "input_tokens": t.input_tokens,
        "output_tokens": t.output_tokens,
        "cached_tokens": t.cached_tokens,
        "estimated_cost_usd": t.estimated_cost_usd,
        "estimated_records": t.estimated_records,
    })
}

fn usage_command(cli: &Cli, session: &Option<String>, since: &Option<String>) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    if let Some(s) = since {
        rustysec_core::validate_date(s).map_err(|e| CliError::new(2, e))?;
    }
    let priced = any_pricing(&loaded);
    let rows: Vec<UsageRow> = if loaded.paths.db_path.exists() {
        let store =
            Store::open(&loaded.paths.db_path).map_err(|e| CliError::new(1, e.to_string()))?;
        let mut rows = store
            .usage_rows(session.as_deref())
            .map_err(|e| CliError::new(1, e.to_string()))?;
        if let Some(s) = since {
            rows.retain(|r| rustysec_core::local_date_of(&r.created_at) >= *s);
        }
        rows
    } else {
        Vec::new()
    };
    let totals = rustysec_storage::totals_of(&rows);
    if cli.json {
        let mut by_model: BTreeMap<String, Vec<UsageRow>> = BTreeMap::new();
        let mut by_day: BTreeMap<String, Vec<UsageRow>> = BTreeMap::new();
        for r in &rows {
            by_model
                .entry(format!("{} ({})", r.model, r.tier))
                .or_default()
                .push(r.clone());
            by_day
                .entry(rustysec_core::local_date_of(&r.created_at))
                .or_default()
                .push(r.clone());
        }
        let records: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "schema_version": "usage-record/v1",
                    "id": r.id,
                    "session_id": r.session_id,
                    "task_id": r.task_id,
                    "agent_id": "main",
                    "provider": r.provider,
                    "model": r.model,
                    "tier": r.tier,
                    "phase": r.phase,
                    "input_tokens": r.input_tokens,
                    "output_tokens": r.output_tokens,
                    "cached_tokens": r.cached_tokens,
                    "estimated_cost_usd": r.estimated_cost_usd,
                    "estimated": r.estimated,
                    "api_calls": r.api_calls,
                    "latency_ms": r.latency_ms,
                    "routing_reason": r.routing_reason,
                    "created_at": r.created_at,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "totals": totals_json(&totals),
                "by_model": by_model.iter().map(|(k, v)| {
                    let mut t = totals_json(&rustysec_storage::totals_of(v));
                    t["model_tier"] = serde_json::json!(k);
                    t
                }).collect::<Vec<_>>(),
                "by_day": by_day.iter().map(|(k, v)| {
                    let mut t = totals_json(&rustysec_storage::totals_of(v));
                    t["day"] = serde_json::json!(k);
                    t
                }).collect::<Vec<_>>(),
                "records": records,
            }))
            .unwrap()
        );
        return Ok(0);
    }
    if rows.is_empty() {
        println!("no usage recorded yet");
        return Ok(0);
    }
    println!(
        "calls={} records={} in={} out={} cached={} {}",
        totals.calls,
        totals.records,
        totals.input_tokens,
        totals.output_tokens,
        totals.cached_tokens,
        fmt_cost(totals.estimated_cost_usd, priced)
    );
    let mut by_model: BTreeMap<String, Vec<UsageRow>> = BTreeMap::new();
    let mut by_day: BTreeMap<String, Vec<UsageRow>> = BTreeMap::new();
    for r in &rows {
        by_model
            .entry(format!("{} ({})", r.model, r.tier))
            .or_default()
            .push(r.clone());
        by_day
            .entry(rustysec_core::local_date_of(&r.created_at))
            .or_default()
            .push(r.clone());
    }
    println!("\nby model:");
    for (k, v) in &by_model {
        let t = rustysec_storage::totals_of(v);
        println!(
            "  {k}: calls={} in={} out={} cached={} {}",
            t.calls,
            t.input_tokens,
            t.output_tokens,
            t.cached_tokens,
            fmt_cost(t.estimated_cost_usd, priced)
        );
    }
    println!("\nby day (local):");
    for (k, v) in &by_day {
        let t = rustysec_storage::totals_of(v);
        println!(
            "  {k}: calls={} in={} out={} cached={} {}",
            t.calls,
            t.input_tokens,
            t.output_tokens,
            t.cached_tokens,
            fmt_cost(t.estimated_cost_usd, priced)
        );
    }
    if totals.estimated_records > 0 {
        println!(
            "\nincludes {} estimated record(s) (provider did not report usage)",
            totals.estimated_records
        );
    }
    println!(
        "configured session budget: {} tokens (display only in Phase 3; enforced in Phase 4)",
        loaded.config.budgets.session_tokens
    );
    Ok(0)
}

// ------------------------------------------------------------------ chat ---

struct ChatContext {
    loaded: Loaded,
    tier: Tier,
    model: String,
    routing_reason: String,
    provider: OpenAiCompatibleProvider,
    store: Arc<Mutex<Store>>,
    session_id: String,
    task_id: String,
    mode: Mode,
    autonomy: Autonomy,
    tools_enabled: bool,
    gate: Option<PolicyGate>,
    roots_display: Vec<String>,
    scope_summary: String,
    agent_history: Vec<(String, String)>,
    agent_tasks_started: u64,
    instructions: rustysec_skills::InstructionSet,
    skill_index: Option<rustysec_skills::SkillIndex>,
    options: ChatOptions,
    has_scope: bool,
}

/// Storage-backed audit sink: approvals, executions, audit events (SEC-8).
struct StoreAuditSink {
    store: Arc<Mutex<Store>>,
}
impl AuditSink for StoreAuditSink {
    fn audit(&mut self, record: &AuditRecord) -> Result<(), String> {
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .insert_audit_event(&AuditEventRow {
                id: record.id.clone(),
                session_id: record.session_id.clone(),
                task_id: record.task_id.clone(),
                event_type: record.event_type.clone(),
                detail_redacted_json: record.detail_redacted_json.clone(),
                created_at: record.created_at.clone(),
            })
            .map_err(|e| e.to_string())
    }
    fn approval(&mut self, record: &ApprovalRecord) -> Result<(), String> {
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .insert_approval(&ApprovalRow {
                id: record.id.clone(),
                session_id: record.session_id.clone(),
                task_id: record.task_id.clone(),
                tool: record.tool.clone(),
                target: record.target.clone(),
                risk_class: record.risk_class.clone(),
                decision: record.decision.clone(),
                scope_hash: record.scope_hash.clone(),
                decided_at: record.decided_at.clone(),
            })
            .map_err(|e| e.to_string())
    }
    fn execution(&mut self, record: &ExecutionRecord) -> Result<(), String> {
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .insert_tool_execution(&ToolExecutionRow {
                id: record.id.clone(),
                session_id: record.session_id.clone(),
                task_id: record.task_id.clone(),
                agent_id: "main".to_string(),
                tool: record.tool.clone(),
                risk_class: record.risk_class.clone(),
                args_redacted_json: record.args_redacted_json.clone(),
                target: record.target.clone(),
                scope_verdict: record.scope_verdict.clone(),
                scope_hash: record.scope_hash.clone(),
                approval_id: record.approval_id.clone(),
                status: record.status.clone(),
                error_code: record.error_code.clone(),
                duration_ms: record.duration_ms,
                exit_status: record.exit_status,
                evidence_id: record.evidence_id.clone(),
                cached: record.cached,
                created_at: record.created_at.clone(),
            })
            .map_err(|e| e.to_string())
    }
}

/// Storage-backed evidence sink: raw output to 0700/0600 files, never context.
struct StoreEvidenceSink {
    store: Arc<Mutex<Store>>,
    session_id: String,
}
impl EvidenceSink for StoreEvidenceSink {
    fn store(
        &mut self,
        execution_id: &str,
        raw: &[u8],
        truncated: bool,
        contains_secret_patterns: bool,
    ) -> Result<String, String> {
        let evidence_id = rustysec_core::new_id("ev");
        let sha = sha256_hex(raw);
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .write_evidence(
                &self.session_id,
                Some(execution_id),
                &evidence_id,
                raw,
                &sha,
                truncated,
                contains_secret_patterns,
            )
            .map_err(|e| e.to_string())?;
        Ok(evidence_id)
    }
}

/// Usage recorder for agent model calls (planning/analysis phases).
struct CliUsageRecorder {
    store: Arc<Mutex<Store>>,
    session_id: String,
    task_id: String,
    provider_kind: String,
    pricing: rustysec_core::config::Pricing,
}
impl UsageRecorder for CliUsageRecorder {
    fn record(&mut self, event: &UsageEvent) -> Result<RecordedUsage, String> {
        let (record, outcome) = build_record(RecordParams {
            session_id: &self.session_id,
            task_id: &self.task_id,
            provider: &self.provider_kind,
            model: &event.model,
            tier: event.tier,
            phase: &event.phase,
            input_tokens: event.input_tokens,
            output_tokens: event.output_tokens,
            cached_tokens: event.cached_tokens,
            estimated: event.estimated,
            latency_ms: event.latency_ms,
            routing_reason: Some(event.routing_reason.clone()),
            pricing: &self.pricing,
        });
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .insert_usage(&UsageRow {
                id: record.id.clone(),
                session_id: record.session_id.clone(),
                task_id: record.task_id.clone(),
                provider: record.provider.clone(),
                model: record.model.clone(),
                tier: record.tier.clone(),
                phase: record.phase.clone(),
                input_tokens: record.input_tokens,
                output_tokens: record.output_tokens,
                cached_tokens: record.cached_tokens,
                estimated_cost_usd: record.estimated_cost_usd,
                estimated: record.estimated,
                api_calls: record.api_calls,
                latency_ms: record.latency_ms,
                routing_reason: record.routing_reason.clone(),
                created_at: record.created_at.clone(),
            })
            .map_err(|e| e.to_string())?;
        Ok(RecordedUsage {
            json: serde_json::to_value(&record).unwrap_or(serde_json::Value::Null),
            cost_usd: record.estimated_cost_usd,
            priced: outcome.priced,
        })
    }
}

fn parse_decision(input: &str) -> ApprovalDecision {
    match input.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => ApprovalDecision::Once,
        "s" | "session" => ApprovalDecision::Session,
        "a" | "abort" => ApprovalDecision::Abort,
        _ => ApprovalDecision::Deny,
    }
}

fn decision_name(d: ApprovalDecision) -> &'static str {
    match d {
        ApprovalDecision::Once => "approved-once",
        ApprovalDecision::Session => "approved-session",
        ApprovalDecision::Deny => "denied",
        ApprovalDecision::Abort => "aborted",
    }
}

fn render_approval_prompt(request: &ApprovalRequest) -> String {
    format!(
        "\nApproval required: {} (risk: {}, scope: {})\n  target: {}\n  args: {}\n  session tokens so far: {}\nApprove? [y] once  [s] session (this class+target)  [n] deny (default)  [a] abort task\n> ",
        request.tool,
        request.risk_class.as_str(),
        request.scope_verdict.as_str(),
        request.target.as_deref().unwrap_or("-"),
        rustysec_core::redact::redact(&request.args_redacted.to_string()),
        request.session_tokens,
    )
}

/// Interactive approval via /dev/tty when available (so piped prompts still
/// prompt on the terminal), else stdin when it is a TTY. Otherwise deny:
/// non-interactive runs fail closed (SEC-5).
struct CliApproval {
    json: bool,
}
impl ApprovalHandler for CliApproval {
    fn request(&mut self, request: &ApprovalRequest) -> ApprovalDecision {
        if self.json {
            println!(
                "{}",
                serde_json::json!({
                    "event": "approval_requested",
                    "tool": request.tool,
                    "target": request.target,
                    "risk_class": request.risk_class.as_str(),
                    "scope_verdict": request.scope_verdict.as_str(),
                    "args": request.args_redacted,
                })
            );
            let _ = std::io::stdout().flush();
        }
        let prompt = render_approval_prompt(request);
        let decision = read_approval(&prompt);
        if self.json {
            println!(
                "{}",
                serde_json::json!({
                    "event": "approval_decided",
                    "tool": request.tool,
                    "decision": decision_name(decision),
                })
            );
            let _ = std::io::stdout().flush();
        }
        decision
    }
}

fn read_approval(prompt: &str) -> ApprovalDecision {
    use std::io::BufRead;
    // Only treat /dev/tty as interactive when this process is attached to a
    // terminal; piped/CI runs must fail closed, never block on a stray tty.
    let attached = std::io::stdin().is_terminal() || std::io::stderr().is_terminal();
    if attached
        && let Ok(mut tty) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
    {
        let _ = tty.write_all(prompt.as_bytes());
        let _ = tty.flush();
        let mut line = String::new();
        let mut reader = std::io::BufReader::new(tty);
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return ApprovalDecision::Deny;
        }
        return parse_decision(&line);
    }
    if std::io::stdin().is_terminal() {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
            return ApprovalDecision::Deny;
        }
        return parse_decision(&line);
    }
    eprintln!(
        "rustysec: approval required but no interactive terminal is available; denying (fail-closed). Use --approve-class <risk-class> to pre-approve a class for this run."
    );
    ApprovalDecision::Deny
}

fn chat_command(cli: &Cli, prompt_words: &[String], options: &ChatOptions) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    init_logging(cli, &loaded);

    // Determine input mode.
    let prompt_arg = if prompt_words.is_empty() {
        None
    } else {
        Some(prompt_words.join(" "))
    };
    let stdin_is_tty = std::io::stdin().is_terminal();
    let mut piped: Option<String> = None;
    if prompt_arg.is_none() && !stdin_is_tty {
        let mut buf = String::new();
        let _ = std::io::stdin().read_to_string(&mut buf);
        if !buf.trim().is_empty() {
            piped = Some(buf.trim().to_string());
        }
    }
    let one_shot = prompt_arg.or(piped);
    if cli.json && one_shot.is_none() {
        return Err(CliError::new(
            2,
            "--json requires a one-shot prompt (argument or piped stdin), not the REPL",
        ));
    }

    // Resolve tier/model/mode/autonomy.
    let cfg = &loaded.config;
    let tier: Tier = cfg
        .models
        .default_tier
        .parse()
        .map_err(|e: String| CliError::new(2, e))?;
    let (model, routing_reason) = if let Some(m) = &cli.model {
        (m.clone(), "flag:--model".to_string())
    } else if cli.tier.is_some() {
        (
            cfg.models.model_for(tier).to_string(),
            "flag:--tier".to_string(),
        )
    } else if loaded.sources.get("models.standard").map(|s| s.as_str()) == Some("env")
        && tier == Tier::Standard
    {
        (
            cfg.models.model_for(tier).to_string(),
            "env:RUSTYSEC_MODEL".to_string(),
        )
    } else {
        (
            cfg.models.model_for(tier).to_string(),
            "default-tier".to_string(),
        )
    };
    let mode: Mode = match options.mode_override {
        Some(m) => m,
        None => cfg
            .agent
            .mode
            .parse()
            .map_err(|e: String| CliError::new(2, e))?,
    };
    let autonomy: Autonomy = cfg
        .agent
        .autonomy
        .parse()
        .map_err(|e: String| CliError::new(2, e))?;

    // Scope roots: cwd + config roots + --root + audit path. Validated
    // before any model call; invalid roots/scope exit 2.
    let mut root_paths: Vec<PathBuf> =
        vec![std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))];
    for root in &cfg.scope.roots {
        root_paths.push(config_load::expand_home(root));
    }
    for root in &options.roots {
        root_paths.push(root.clone());
    }
    if let Some(audit_path) = &options.audit_path {
        if !audit_path.exists() {
            return Err(CliError::new(
                2,
                format!("audit path does not exist: {}", audit_path.display()),
            ));
        }
        if audit_path.is_dir() {
            root_paths.push(audit_path.clone());
        } else if let Some(parent) = audit_path.parent() {
            root_paths.push(parent.to_path_buf());
        }
    }
    let roots = canonicalize_roots(&root_paths).map_err(|e| CliError::new(2, e))?;
    let roots_display: Vec<String> = roots.iter().map(|r| r.display().to_string()).collect();

    // Network scope file: --scope > [scope] scope_file > security.default_scope_path.
    let scope_path: Option<PathBuf> = cli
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
    let network_scope: Option<NetworkScope> = match &scope_path {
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
    let scope_summary = match (&scope_path, &network_scope) {
        (Some(path), Some(scope)) => format!(
            "scope file {} (hash {}…, in the configured scope; allowed risk classes: {})",
            path.display(),
            &scope.hash[..12.min(scope.hash.len())],
            if scope.allowed_risk_classes.is_empty() {
                "all".to_string()
            } else {
                scope
                    .allowed_risk_classes
                    .iter()
                    .map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            }
        ),
        _ => "no network scope file (network-active tools require one)".to_string(),
    };

    // Pre-approved classes: intrusive/filesystem-write can never be.
    let mut preapproved: Vec<RiskClass> = Vec::new();
    for raw in &options.approve_class {
        let class: RiskClass = raw.parse().map_err(|e: String| CliError::new(2, e))?;
        if class.never_preapprovable() {
            return Err(CliError::new(
                2,
                format!(
                    "risk class {} can never be pre-approved; it always requires an interactive approval",
                    class.as_str()
                ),
            ));
        }
        if !preapproved.contains(&class) {
            preapproved.push(class);
        }
    }

    let tools_enabled = !options.no_tools && cfg.provider.tool_calling;
    if !cfg.provider.tool_calling && !options.no_tools && !cli.quiet {
        eprintln!("rustysec: provider.tool_calling = false; running plain chat without tools");
    }

    // Instructions + skills (Phase 3): resolved and pin-validated before
    // any model call; missing instructions are a clear config error.
    let instructions = resolve_instructions(&loaded)?;
    let skills_enabled = cfg.skills.enabled && !options.no_skills;
    if !options.pinned_skills.is_empty() && !skills_enabled {
        return Err(CliError::new(
            2,
            "--skill cannot be combined with --no-skills or skills.enabled = false",
        ));
    }
    let skill_index = if skills_enabled {
        Some(scan_skills(
            &loaded,
            &options.skills_dirs,
            options.trust_project_skills,
        )?)
    } else {
        None
    };
    if let Some(index) = &skill_index {
        if !options.pinned_skills.is_empty() {
            // Pin precheck: bad pins are usage errors (exit 2), not task failures.
            let check = rustysec_skills::route(
                index,
                &rustysec_skills::RoutingInput {
                    prompt: String::new(),
                    mode,
                    autonomy,
                    classification: "general".into(),
                    needs_tools: true,
                    pinned: options.pinned_skills.clone(),
                    allow_missing_tools: options.allow_missing_tools,
                    max_skills: cfg.context.max_skills_per_task as usize,
                    has_scope: network_scope.is_some(),
                },
            );
            if let Some(error) = check.error {
                return Err(CliError::new(2, error));
            }
        }
    }

    // API key: environment only, checked before any network call.
    let key_env = cfg.provider.api_key_env.clone();
    let api_key = match std::env::var(&key_env) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            return Err(CliError::new(
                2,
                format!(
                    "no API key: set the {key_env} environment variable to your key (keys are read from the environment only, never from config files)"
                ),
            ));
        }
    };
    if cfg.provider.base_url.contains("api.example.com") || model.ends_with("-model-name") {
        return Err(CliError::new(
            2,
            "provider endpoint/model are still placeholders; set provider.base_url and models.* in your config (see `rustysec config init`), or pass --model",
        ));
    }

    let provider = OpenAiCompatibleProvider::new(ProviderSettings {
        base_url: cfg.provider.base_url.clone(),
        api_key,
        connect_timeout: Duration::from_secs(cfg.provider.connect_timeout_seconds),
        first_token_timeout: Duration::from_secs(cfg.provider.first_token_timeout_seconds),
        request_timeout: Duration::from_secs(cfg.provider.request_timeout_seconds),
        max_retries: cfg.provider.max_retries,
        include_usage_in_stream: cfg.provider.include_usage_in_stream,
        tool_calling: cfg.provider.tool_calling,
    })
    .map_err(|f| CliError::new(5, f.error.to_string()))?;

    let store = Arc::new(Mutex::new(
        Store::open(&loaded.paths.db_path).map_err(|e| CliError::new(1, e.to_string()))?,
    ));
    let session_id = rustysec_core::new_id("sess");
    let task_id = rustysec_core::new_id("task");
    {
        let store = store.lock().unwrap();
        store
            .create_session(&session_id, mode.as_str(), autonomy.as_str())
            .map_err(|e| CliError::new(1, e.to_string()))?;
        store
            .create_task(&task_id, &session_id)
            .map_err(|e| CliError::new(1, e.to_string()))?;
        if let Some(scope) = &network_scope {
            let _ = store.set_session_scope_hash(&session_id, Some(&scope.hash));
        }
        let _ = store.insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: Some(session_id.clone()),
            task_id: Some(task_id.clone()),
            event_type: "scope-loaded".to_string(),
            detail_redacted_json: serde_json::json!({
                "roots": roots_display,
                "scope_file": scope_path.as_ref().map(|p| p.display().to_string()),
                "scope_hash": network_scope.as_ref().map(|s| s.hash.clone()),
                "mode": mode.as_str(),
                "autonomy": autonomy.as_str(),
                "tools_enabled": tools_enabled,
                "preapproved_classes": preapproved.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
            })
            .to_string(),
            created_at: rustysec_core::now_rfc3339(),
        });
        let _ = store.insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: Some(session_id.clone()),
            task_id: Some(task_id.clone()),
            event_type: "instruction_manifest".to_string(),
            detail_redacted_json: serde_json::json!({
                "dir": instructions.dir.display().to_string(),
                "segments": instructions.segments.iter().map(|s| s.manifest_json()).collect::<Vec<_>>(),
            })
            .to_string(),
            created_at: rustysec_core::now_rfc3339(),
        });
        if let Some(index) = &skill_index {
            let (valid, unavailable, invalid, untrusted, shadowed) = index.counts();
            let _ = store.insert_audit_event(&AuditEventRow {
                id: rustysec_core::new_id("aud"),
                session_id: Some(session_id.clone()),
                task_id: Some(task_id.clone()),
                event_type: "skill_indexed".to_string(),
                detail_redacted_json: serde_json::json!({
                    "dirs": index.roots_scanned.iter().map(|(p, s, t)| serde_json::json!({
                        "path": p.display().to_string(), "source": s.as_str(), "trust": t.as_str()
                    })).collect::<Vec<_>>(),
                    "counts": {"valid": valid, "unavailable": unavailable, "invalid": invalid, "untrusted": untrusted, "shadowed": shadowed},
                    "pinned": options.pinned_skills,
                })
                .to_string(),
                created_at: rustysec_core::now_rfc3339(),
            });
        }
    }

    let gate = if tools_enabled {
        let mut gate = PolicyGate::new(
            phase2_registry(),
            GateConfig {
                mode,
                autonomy,
                permissions: cfg.tools.permissions.clone(),
                roots: roots.clone(),
                scope: network_scope,
                require_scope_for_network_active: cfg.security.require_scope_for_network_active,
                default_timeout: Duration::from_secs(cfg.tools.default_timeout_seconds),
                max_timeout: Duration::from_secs(cfg.tools.max_timeout_seconds),
                capture_cap_bytes: (cfg.tools.max_output_capture_mb as usize) * 1024 * 1024,
                rate_limit_per_target_per_minute: cfg.tools.rate_limit_per_target_per_minute,
                rate_limit_global_per_minute: cfg.tools.rate_limit_global_per_minute,
                session_id: session_id.clone(),
                preapproved_classes: preapproved,
            },
            Box::new(StoreAuditSink {
                store: store.clone(),
            }),
            Box::new(StoreEvidenceSink {
                store: store.clone(),
                session_id: session_id.clone(),
            }),
        );
        gate.set_task(&task_id);
        Some(gate)
    } else {
        None
    };

    let host = cfg
        .provider
        .base_url
        .split("://")
        .nth(1)
        .unwrap_or(&cfg.provider.base_url)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    if !cli.quiet && !cli.json {
        eprintln!(
            "rustysec: provider={host} model={model} tier={tier} mode={mode} autonomy={autonomy} session={session_id} tools={}",
            if tools_enabled { "on" } else { "off" }
        );
        eprintln!(
            "rustysec: filesystem roots: {} · {scope_summary}",
            roots_display.join(", ")
        );
        match &skill_index {
            Some(index) => {
                let (valid, unavailable, invalid, untrusted, shadowed) = index.counts();
                eprintln!(
                    "rustysec: skills indexed: {valid} valid, {unavailable} unavailable, {invalid} invalid, {untrusted} untrusted, {shadowed} shadowed (instructions: {})",
                    instructions.dir.display()
                );
            }
            None => eprintln!("rustysec: skills disabled (--no-skills or skills.enabled = false)"),
        }
        eprintln!(
            "rustysec: prompts and compact tool envelopes go to the configured provider; raw tool output stays in the local evidence store."
        );
    }

    let mut ctx = ChatContext {
        loaded,
        tier,
        model,
        routing_reason,
        provider,
        store,
        session_id,
        task_id,
        mode,
        autonomy,
        tools_enabled,
        gate,
        roots_display,
        scope_summary,
        agent_history: Vec::new(),
        agent_tasks_started: 0,
        instructions,
        skill_index,
        options: options.clone(),
        has_scope: scope_path.is_some(),
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::new(1, format!("cannot start async runtime: {e}")))?;

    let result = match one_shot {
        Some(prompt) => {
            if ctx.tools_enabled {
                run_agent_task(cli, &mut ctx, &runtime, &prompt)
            } else {
                let mut history = Vec::new();
                match runtime.block_on(send_message(cli, &mut ctx, &mut history, &prompt)) {
                    Ok(outcome) => {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "response": outcome.response,
                                    "usage": outcome.usage_json,
                                    "session_id": ctx.session_id,
                                    "context": outcome.context_json,
                                }))
                                .unwrap()
                            );
                        }
                        Ok(0)
                    }
                    Err(e) => Err(e),
                }
            }
        }
        None => repl(cli, &mut ctx, &runtime),
    };

    let (session_status, task_status, reason) = match &result {
        Ok(130) => ("interrupted", "interrupted", Some("interrupted")),
        Ok(0) => ("closed", "completed", None),
        Ok(_) => ("closed", "failed", Some("terminated")),
        Err(e) if e.code == 130 => ("interrupted", "interrupted", Some("interrupted")),
        Err(_) => ("closed", "failed", Some("error")),
    };
    if let Ok(store) = ctx.store.lock() {
        let _ = store.finish_task(&ctx.task_id, task_status, reason);
        let _ = store.finish_session(&ctx.session_id, session_status);
    }
    result
}

/// Run one bounded agent task; returns the process exit code for the task.
fn run_agent_task(
    cli: &Cli,
    ctx: &mut ChatContext,
    runtime: &tokio::runtime::Runtime,
    prompt: &str,
) -> CliResult<u8> {
    // Each REPL turn is its own task; the first reuses the setup task.
    if ctx.agent_tasks_started > 0 {
        ctx.task_id = rustysec_core::new_id("task");
        ctx.store
            .lock()
            .unwrap()
            .create_task(&ctx.task_id, &ctx.session_id)
            .map_err(|e| CliError::new(1, e.to_string()))?;
    }
    ctx.agent_tasks_started += 1;
    let task_id = ctx.task_id.clone();
    if let Some(gate) = ctx.gate.as_mut() {
        gate.set_task(&task_id);
    }
    // Stat-based index freshness (D3-12): rescan when files changed.
    if let Some(index) = &ctx.skill_index {
        if index.is_stale() {
            if !cli.quiet && !cli.json {
                eprintln!("[skills index stale; rescanning]");
            }
            ctx.skill_index = Some(scan_skills(
                &ctx.loaded,
                &ctx.options.skills_dirs,
                ctx.options.trust_project_skills,
            )?);
        }
    }
    let cfg = &ctx.loaded.config;
    let cheap_model = cfg.models.model_for(Tier::Cheap).to_string();
    let agent_config = AgentConfig {
        mode: ctx.mode,
        autonomy: ctx.autonomy,
        model: ctx.model.clone(),
        tier: ctx.tier,
        cheap_model: cheap_model.clone(),
        cheap_tier: Tier::Cheap,
        routing_reason: ctx.routing_reason.clone(),
        max_steps: cfg.agent.max_steps_per_task,
        max_tool_calls: cfg.agent.max_tool_calls_per_task,
        max_retries_per_failure: cfg.agent.max_retries_per_failure,
        task_timeout: Duration::from_secs(cfg.agent.task_timeout_seconds),
        recent_turns: cfg.context.recent_turns as usize,
        roots_display: ctx.roots_display.clone(),
        scope_summary: ctx.scope_summary.clone(),
        tools_enabled: ctx.tools_enabled,
        classification_fallback: !cheap_model.ends_with("-model-name"),
        instructions: ctx.instructions.clone(),
        skills: ctx.skill_index.as_ref().map(|index| SkillEngineConfig {
            index: index.clone(),
            pinned: ctx.options.pinned_skills.clone(),
            allow_missing_tools: ctx.options.allow_missing_tools,
            max_skills: cfg.context.max_skills_per_task as usize,
            routing_auto: cfg.skills.routing == "auto" && !cheap_model.ends_with("-model-name"),
            reference_cap_tokens: cfg.skills.reference_cap_tokens,
            forced_references: ctx.options.forced_references.clone(),
        }),
    };
    let session_tokens = ctx
        .store
        .lock()
        .unwrap()
        .session_totals(&ctx.session_id)
        .map(|t| t.input_tokens + t.output_tokens)
        .unwrap_or(0);
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "event": "task_started",
                "session_id": ctx.session_id,
                "task_id": task_id,
                "mode": ctx.mode.as_str(),
                "autonomy": ctx.autonomy.as_str(),
                "model": ctx.model,
                "tier": ctx.tier.as_str(),
                "roots": ctx.roots_display,
                "scope": ctx.scope_summary,
            })
        );
        let _ = std::io::stdout().flush();
    }
    let json = cli.json;
    let quiet = cli.quiet;
    let streamed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let streamed_cb = streamed.clone();
    let audit_store = ctx.store.clone();
    let audit_session = ctx.session_id.clone();
    let audit_task = task_id.clone();
    let events: EventHandler = Arc::new(Mutex::new(move |event: &AgentEvent| match event {
        AgentEvent::ContextAssembled { segments, routing } => {
            if let Ok(store) = audit_store.lock() {
                let _ = store.insert_audit_event(&AuditEventRow {
                    id: rustysec_core::new_id("aud"),
                    session_id: Some(audit_session.clone()),
                    task_id: Some(audit_task.clone()),
                    event_type: "instruction_manifest".to_string(),
                    detail_redacted_json: serde_json::json!({
                        "segments": segments.iter().map(|s| s.manifest_json()).collect::<Vec<_>>(),
                    })
                    .to_string(),
                    created_at: rustysec_core::now_rfc3339(),
                });
                if let Some(decision) = routing {
                    let _ = store.insert_audit_event(&AuditEventRow {
                        id: rustysec_core::new_id("aud"),
                        session_id: Some(audit_session.clone()),
                        task_id: Some(audit_task.clone()),
                        event_type: "skill_routed".to_string(),
                        detail_redacted_json: serde_json::to_string(decision).unwrap_or_default(),
                        created_at: rustysec_core::now_rfc3339(),
                    });
                    for name in &decision.selected {
                        let _ = store.insert_audit_event(&AuditEventRow {
                            id: rustysec_core::new_id("aud"),
                            session_id: Some(audit_session.clone()),
                            task_id: Some(audit_task.clone()),
                            event_type: "skill_loaded".to_string(),
                            detail_redacted_json: serde_json::json!({"skill": name}).to_string(),
                            created_at: rustysec_core::now_rfc3339(),
                        });
                    }
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "context_assembled",
                        "segments": segments.iter().map(|s| s.manifest_json()).collect::<Vec<_>>(),
                        "routing": routing,
                    })
                );
                let _ = std::io::stdout().flush();
            } else if !quiet {
                match routing {
                    Some(decision) if !decision.selected.is_empty() => {
                        eprintln!("[skills routed: {}]", decision.selected.join(", "));
                    }
                    Some(_) => eprintln!("[skills routed: none]"),
                    None => {}
                }
                let total: u64 = segments.iter().map(|s| s.est_tokens).sum();
                eprintln!(
                    "[context: {} segments, ~{total} est. tokens]",
                    segments.len()
                );
            }
        }
        AgentEvent::Classification(c) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "classification",
                        "category": c.category,
                        "needs_tools": c.needs_tools,
                        "reason": c.reason,
                    })
                );
                let _ = std::io::stdout().flush();
            } else if !quiet {
                eprintln!(
                    "[classification {} · tools={} · {}]",
                    c.category, c.needs_tools, c.reason
                );
            }
        }
        AgentEvent::AssistantDelta(text) => {
            streamed_cb.store(true, std::sync::atomic::Ordering::Relaxed);
            if !json {
                print!("{text}");
                let _ = std::io::stdout().flush();
            }
        }
        AgentEvent::ToolProposed { tool, target } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "tool_proposed",
                        "tool": tool,
                        "target": target,
                    })
                );
                let _ = std::io::stdout().flush();
            } else if !quiet {
                eprintln!("[tool proposed: {tool}]");
            }
        }
        AgentEvent::ToolResult {
            envelope,
            approval_decision,
        } => {
            if json {
                let blocked = envelope.status == rustysec_tools::Status::Blocked;
                println!(
                    "{}",
                    serde_json::json!({
                        "event": if blocked { "tool_blocked" } else { "tool_result" },
                        "envelope": envelope,
                        "approval_decision": approval_decision,
                    })
                );
                let _ = std::io::stdout().flush();
            } else if !quiet {
                eprintln!(
                    "[tool {} {}: {}{}]",
                    envelope.tool,
                    envelope.status.as_str(),
                    envelope.summary,
                    envelope
                        .evidence_id
                        .as_ref()
                        .map(|e| format!(" · evidence {e}"))
                        .unwrap_or_default()
                );
            }
        }
        AgentEvent::Usage { event, recorded } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "usage",
                        "phase": event.phase,
                        "model": event.model,
                        "tier": event.tier.as_str(),
                        "input_tokens": event.input_tokens,
                        "output_tokens": event.output_tokens,
                        "cached_tokens": event.cached_tokens,
                        "estimated": event.estimated,
                        "estimated_cost_usd": recorded.cost_usd,
                        "record": recorded.json,
                    })
                );
                let _ = std::io::stdout().flush();
            } else if !quiet {
                eprintln!(
                    "[tokens phase={} in={} out={} cached={}{} · {} · model={} tier={}]",
                    event.phase,
                    event.input_tokens,
                    event.output_tokens,
                    event.cached_tokens,
                    if event.estimated { " estimated" } else { "" },
                    fmt_cost(recorded.cost_usd, recorded.priced),
                    event.model,
                    event.tier,
                );
            }
        }
    }));
    let mut recorder = CliUsageRecorder {
        store: ctx.store.clone(),
        session_id: ctx.session_id.clone(),
        task_id: task_id.clone(),
        provider_kind: cfg.provider.kind.clone(),
        pricing: cfg.models.pricing,
    };
    let mut approval = CliApproval { json: cli.json };
    let history: Vec<Message> = ctx
        .agent_history
        .iter()
        .flat_map(|(user, assistant)| {
            [
                Message::user(user.clone()),
                Message::assistant(assistant.clone()),
            ]
        })
        .collect();
    let gate = ctx
        .gate
        .as_mut()
        .expect("agent task requires a policy gate");
    let mut agent = Agent::new(agent_config, gate);
    let outcome = runtime.block_on(agent.run_task(
        &ctx.provider,
        prompt,
        &history,
        &mut approval,
        &mut recorder,
        &events,
        session_tokens,
    ));
    let exit = outcome.termination.exit_code();
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "event": "assistant_text",
                "text": outcome.final_text,
            })
        );
        println!(
            "{}",
            serde_json::json!({
                "event": "task_terminated",
                "termination": outcome.termination.as_str(),
                "exit_code": exit,
                "summary": outcome.summary,
                "steps": outcome.steps,
                "tool_calls": outcome.tool_calls,
                "blocked_calls": outcome.blocked_calls,
                "input_tokens": outcome.input_tokens,
                "output_tokens": outcome.output_tokens,
                "session_id": ctx.session_id,
                "task_id": task_id,
            })
        );
        let _ = std::io::stdout().flush();
    } else {
        if streamed.load(std::sync::atomic::Ordering::Relaxed) {
            println!();
        } else if !outcome.final_text.is_empty() {
            println!("{}", outcome.final_text);
        }
        if !cli.quiet {
            eprintln!("[{}]", outcome.summary);
        }
    }
    ctx.agent_history
        .push((prompt.to_string(), outcome.final_text.clone()));
    let (status, reason) = if exit == 0 {
        ("completed", None)
    } else if exit == 130 {
        ("interrupted", Some("interrupted"))
    } else {
        ("failed", Some(outcome.termination.as_str()))
    };
    let _ = ctx
        .store
        .lock()
        .unwrap()
        .finish_task(&task_id, status, reason);
    Ok(exit)
}

struct SendOutcome {
    response: String,
    usage_json: serde_json::Value,
    context_json: serde_json::Value,
}

/// Plain-chat context (Phase 3): instruction segments + deterministic
/// skill routing (no tools advertised, no cheap-model fallback here).
fn plain_context(
    ctx: &ChatContext,
    prompt: &str,
) -> (
    Vec<rustysec_skills::Segment>,
    Option<rustysec_skills::RoutingDecision>,
) {
    let classification = rustysec_agent::classify::classify_rules(prompt, ctx.mode);
    let mut routing = None;
    let mut skill_segments = Vec::new();
    let mut reference_segments = Vec::new();
    if let Some(index) = &ctx.skill_index {
        let mut decision = rustysec_skills::route(
            index,
            &rustysec_skills::RoutingInput {
                prompt: prompt.to_string(),
                mode: ctx.mode,
                autonomy: ctx.autonomy,
                classification: classification.category.clone(),
                needs_tools: false,
                pinned: ctx.options.pinned_skills.clone(),
                allow_missing_tools: ctx.options.allow_missing_tools,
                max_skills: ctx.loaded.config.context.max_skills_per_task as usize,
                has_scope: ctx.has_scope,
            },
        );
        let mut loaded_entries = Vec::new();
        let mut still_selected = Vec::new();
        for name in &decision.selected {
            if let Some(entry) = index.get(name) {
                if let Ok(segment) = rustysec_skills::discovery::load_skill_body(entry) {
                    skill_segments.push(segment);
                    loaded_entries.push(entry);
                    still_selected.push(name.clone());
                }
            }
        }
        decision.selected = still_selected;
        reference_segments = rustysec_skills::references::reference_slices(
            &loaded_entries,
            prompt,
            ctx.loaded.config.skills.reference_cap_tokens,
            &ctx.options.forced_references,
        );
        routing = Some(decision);
    }
    let assembler = rustysec_agent::context::ContextAssembler {
        mode: ctx.mode,
        autonomy: ctx.autonomy,
        roots: ctx.roots_display.clone(),
        scope_summary: ctx.scope_summary.clone(),
        has_scope: ctx.has_scope,
        tool_names: Vec::new(),
        recent_turns: ctx.loaded.config.context.recent_turns as usize,
        instructions: ctx.instructions.clone(),
        skill_segments,
        reference_segments,
    };
    let segments = assembler.segments(
        &classification.category,
        "(plain chat; no tools)",
        rustysec_skills::instructions::reporting_intent(prompt),
    );
    (segments, routing)
}

fn record_usage(
    ctx: &ChatContext,
    input: u64,
    output: u64,
    cached: u64,
    estimated: bool,
    latency_ms: Option<u64>,
) -> CliResult<(serde_json::Value, bool, bool)> {
    let (record, outcome) = build_record(RecordParams {
        session_id: &ctx.session_id,
        task_id: &ctx.task_id,
        provider: &ctx.loaded.config.provider.kind,
        model: &ctx.model,
        tier: ctx.tier,
        phase: "analysis",
        input_tokens: input,
        output_tokens: output,
        cached_tokens: cached,
        estimated,
        latency_ms,
        routing_reason: Some(ctx.routing_reason.clone()),
        pricing: &ctx.loaded.config.models.pricing,
    });
    if outcome.clamped {
        tracing::warn!(
            cached,
            input,
            "provider cached_tokens exceeded input_tokens; clamped for cost estimation"
        );
    }
    ctx.store
        .lock()
        .unwrap()
        .insert_usage(&UsageRow {
            id: record.id.clone(),
            session_id: record.session_id.clone(),
            task_id: record.task_id.clone(),
            provider: record.provider.clone(),
            model: record.model.clone(),
            tier: record.tier.clone(),
            phase: record.phase.clone(),
            input_tokens: record.input_tokens,
            output_tokens: record.output_tokens,
            cached_tokens: record.cached_tokens,
            estimated_cost_usd: record.estimated_cost_usd,
            estimated: record.estimated,
            api_calls: record.api_calls,
            latency_ms: record.latency_ms,
            routing_reason: record.routing_reason.clone(),
            created_at: record.created_at.clone(),
        })
        .map_err(|e| CliError::new(1, e.to_string()))?;
    let json = serde_json::to_value(&record).unwrap_or(serde_json::Value::Null);
    Ok((json, outcome.priced, outcome.clamped))
}

struct UsageLine {
    input: u64,
    output: u64,
    cached: u64,
    estimated: bool,
    priced: bool,
    cost: f64,
    retries: u32,
    fallback: bool,
}

fn usage_line(cli: &Cli, ctx: &ChatContext, line: UsageLine) {
    let UsageLine {
        input,
        output,
        cached,
        estimated,
        priced,
        cost,
        retries,
        fallback,
    } = line;
    if cli.quiet || cli.json {
        return;
    }
    let totals = ctx
        .store
        .lock()
        .unwrap()
        .session_totals(&ctx.session_id)
        .unwrap_or_default();
    let est = if estimated { "~" } else { "" };
    let est_word = if estimated { " estimated" } else { "" };
    let retry_part = if retries > 0 {
        format!(" · retries={retries}")
    } else {
        String::new()
    };
    let fallback_part = if fallback {
        " · streaming fallback used"
    } else {
        ""
    };
    eprintln!(
        "[tokens in={est}{input} out={est}{output} cached={cached}{est_word} · {} · model={} tier={}{retry_part}{fallback_part} · session total in={} out={} {} · session budget {}/{} tokens (display only)]",
        fmt_cost(cost, priced),
        ctx.model,
        ctx.tier,
        totals.input_tokens,
        totals.output_tokens,
        fmt_cost(totals.estimated_cost_usd, priced),
        totals.input_tokens + totals.output_tokens,
        ctx.loaded.config.budgets.session_tokens,
    );
}

async fn send_message(
    cli: &Cli,
    ctx: &mut ChatContext,
    history: &mut Vec<Message>,
    prompt: &str,
) -> CliResult<SendOutcome> {
    let (segments, routing) = plain_context(ctx, prompt);
    let context_json = serde_json::json!({
        "segments": segments.iter().map(|s| s.manifest_json()).collect::<Vec<_>>(),
        "routing": routing,
    });
    if let Ok(store) = ctx.store.lock() {
        let _ = store.insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: Some(ctx.session_id.clone()),
            task_id: Some(ctx.task_id.clone()),
            event_type: "instruction_manifest".to_string(),
            detail_redacted_json: context_json.to_string(),
            created_at: rustysec_core::now_rfc3339(),
        });
        if let Some(decision) = &routing {
            let _ = store.insert_audit_event(&AuditEventRow {
                id: rustysec_core::new_id("aud"),
                session_id: Some(ctx.session_id.clone()),
                task_id: Some(ctx.task_id.clone()),
                event_type: "skill_routed".to_string(),
                detail_redacted_json: serde_json::to_string(decision).unwrap_or_default(),
                created_at: rustysec_core::now_rfc3339(),
            });
        }
    }
    if !cli.json && !cli.quiet {
        if let Some(decision) = &routing {
            if !decision.selected.is_empty() {
                eprintln!("[skills routed: {}]", decision.selected.join(", "));
            }
        }
    }
    let system = segments
        .iter()
        .map(|s| s.render())
        .collect::<Vec<_>>()
        .join("\n\n");
    history.push(Message::user(prompt));
    let mut request_messages = vec![Message::system(system)];
    request_messages.extend(history.iter().cloned());
    let request = CompletionRequest::new(ctx.model.clone(), request_messages);
    let partial = Arc::new(Mutex::new(String::new()));
    let partial_cb = partial.clone();
    let print_deltas = !cli.json;
    let mut on_delta = move |delta: &str| {
        partial_cb.lock().unwrap().push_str(delta);
        if print_deltas {
            print!("{delta}");
            let _ = std::io::stdout().flush();
        }
    };
    let start = Instant::now();
    let stream_fut = ctx.provider.stream(&request, &mut on_delta);
    tokio::pin!(stream_fut);
    let result = tokio::select! {
        biased;
        _ = tokio::signal::ctrl_c() => None,
        outcome = &mut stream_fut => Some(outcome),
    };
    match result {
        None => {
            // Cancelled: partial preserved, usage estimated, exit 130 upstream.
            let partial_text = partial.lock().unwrap().clone();
            if print_deltas && !partial_text.is_empty() {
                println!();
            }
            eprintln!("rustysec: interrupted; partial response preserved");
            let input_est = estimate_messages_tokens(history.iter().map(|m| m.content.as_str()));
            let output_est = estimate_tokens(&partial_text);
            let (usage_json, priced, _) = record_usage(
                ctx,
                input_est,
                output_est,
                0,
                true,
                Some(start.elapsed().as_millis() as u64),
            )?;
            let cost = usage_json["estimated_cost_usd"].as_f64().unwrap_or(0.0);
            usage_line(
                cli,
                ctx,
                UsageLine {
                    input: input_est,
                    output: output_est,
                    cached: 0,
                    estimated: true,
                    priced,
                    cost,
                    retries: 0,
                    fallback: false,
                },
            );
            history.push(Message::assistant(format!("{partial_text} [interrupted]")));
            Err(CliError::new(130, "interrupted by user"))
        }
        Some(Ok(outcome)) => {
            if print_deltas {
                println!();
            }
            if !outcome.tool_calls.is_empty() {
                eprintln!(
                    "rustysec: warning: provider returned {} tool call(s) although none were offered; nothing was executed (--no-tools / tool_calling off)",
                    outcome.tool_calls.len()
                );
            }
            let (input, output, cached, estimated) = match outcome.usage {
                Some(u) => (
                    u.input_tokens,
                    u.output_tokens,
                    u.cached_tokens.unwrap_or(0),
                    false,
                ),
                None => (
                    estimate_messages_tokens(history.iter().map(|m| m.content.as_str())),
                    estimate_tokens(&outcome.content),
                    0,
                    true,
                ),
            };
            let (usage_json, priced, _) = record_usage(
                ctx,
                input,
                output,
                cached,
                estimated,
                Some(outcome.latency_ms),
            )?;
            let cost = usage_json["estimated_cost_usd"].as_f64().unwrap_or(0.0);
            usage_line(
                cli,
                ctx,
                UsageLine {
                    input,
                    output,
                    cached,
                    estimated,
                    priced,
                    cost,
                    retries: outcome.retries,
                    fallback: outcome.streaming_fallback,
                },
            );
            history.push(Message::assistant(outcome.content.clone()));
            Ok(SendOutcome {
                response: outcome.content,
                usage_json,
                context_json,
            })
        }
        Some(Err(failure)) => {
            if let Some(u) = failure.usage {
                let _ = record_usage(
                    ctx,
                    u.input_tokens,
                    u.output_tokens,
                    u.cached_tokens.unwrap_or(0),
                    false,
                    Some(start.elapsed().as_millis() as u64),
                );
            }
            history.pop(); // failed turn does not enter history
            Err(CliError::new(5, failure.error.to_string()))
        }
    }
}

fn repl(cli: &Cli, ctx: &mut ChatContext, runtime: &tokio::runtime::Runtime) -> CliResult<u8> {
    if !cli.quiet {
        eprintln!(
            "Type a message, /help for local commands, /exit to quit. History is kept in memory only; usage, audit, approvals, and evidence records are persisted locally."
        );
    }
    let stdin = std::io::stdin();
    let mut history: Vec<Message> = Vec::new();
    loop {
        if !cli.quiet {
            eprint!("> ");
            let _ = std::io::stderr().flush();
        }
        let mut line = String::new();
        match stdin.read_line(&mut line) {
            Ok(0) => return Ok(0), // EOF / Ctrl-D
            Ok(_) => {}
            Err(e) => return Err(CliError::new(1, format!("cannot read stdin: {e}"))),
        }
        let input = line.trim();
        if input.is_empty() {
            continue;
        }
        match input {
            "/exit" | "/quit" => return Ok(0),
            "/help" => {
                eprintln!(
                    "/help  show this help\n/exit  quit\n/model [name]  show or switch model for subsequent messages\n/usage  session token/cost totals so far\n/tools  list advertised tools\n/skills  list indexed skills and verdicts\n/skills reload  rescan skill directories\n/skill <name>  pin a skill for subsequent messages\n/no-skills  disable skill routing for this session\n/approvals  list session approvals\n/revoke <n>  revoke session approval n\n/scope  show filesystem roots and network scope"
                );
                continue;
            }
            "/usage" => {
                let totals = ctx
                    .store
                    .lock()
                    .unwrap()
                    .session_totals(&ctx.session_id)
                    .unwrap_or_default();
                eprintln!(
                    "session {}: calls={} in={} out={} cached={} {}",
                    ctx.session_id,
                    totals.calls,
                    totals.input_tokens,
                    totals.output_tokens,
                    totals.cached_tokens,
                    fmt_cost(totals.estimated_cost_usd, any_pricing(&ctx.loaded))
                );
                continue;
            }
            "/tools" => {
                match &ctx.gate {
                    Some(gate) => {
                        let specs = gate.registry().advertised(
                            ctx.mode,
                            ctx.autonomy,
                            gate.scope().is_some(),
                        );
                        if specs.is_empty() {
                            eprintln!("no tools advertised for mode={}", ctx.mode);
                        }
                        for spec in specs {
                            eprintln!(
                                "{} [{}] {}",
                                spec.name,
                                spec.risk_class.as_str(),
                                spec.description
                            );
                        }
                    }
                    None => {
                        eprintln!("tools disabled (--no-tools or provider.tool_calling = false)")
                    }
                }
                continue;
            }
            "/skills" => {
                match &ctx.skill_index {
                    Some(index) => {
                        for entry in &index.entries {
                            if entry.verdict.as_str() == "shadowed" {
                                continue;
                            }
                            eprintln!(
                                "{} [{}] {} ({}, {})",
                                entry.name,
                                entry.category(),
                                entry.verdict.as_str(),
                                entry.source.as_str(),
                                entry.trust.as_str()
                            );
                        }
                        let (valid, unavailable, invalid, untrusted, shadowed) = index.counts();
                        eprintln!(
                            "{valid} valid, {unavailable} unavailable, {invalid} invalid, {untrusted} untrusted, {shadowed} shadowed; pinned: {}",
                            if ctx.options.pinned_skills.is_empty() {
                                "(none)".to_string()
                            } else {
                                ctx.options.pinned_skills.join(", ")
                            }
                        );
                    }
                    None => eprintln!("skills disabled for this session"),
                }
                continue;
            }
            "/skills reload" => {
                match scan_skills(
                    &ctx.loaded,
                    &ctx.options.skills_dirs,
                    ctx.options.trust_project_skills,
                ) {
                    Ok(index) => {
                        let (valid, unavailable, invalid, untrusted, shadowed) = index.counts();
                        eprintln!(
                            "skills reloaded: {valid} valid, {unavailable} unavailable, {invalid} invalid, {untrusted} untrusted, {shadowed} shadowed"
                        );
                        ctx.skill_index = Some(index);
                    }
                    Err(e) => eprintln!("rustysec: {}", e.message),
                }
                continue;
            }
            _ if input.starts_with("/skill ") => {
                let name = input["/skill ".len()..].trim().to_string();
                match &ctx.skill_index {
                    Some(index) => match index.get(&name) {
                        Some(entry) if entry.is_routable(ctx.options.allow_missing_tools) => {
                            if !ctx.options.pinned_skills.contains(&name) {
                                ctx.options.pinned_skills.push(name.clone());
                            }
                            eprintln!("pinned skill {name} for subsequent messages");
                        }
                        Some(entry) => eprintln!(
                            "skill {name} is {} and cannot be pinned{}",
                            entry.verdict.as_str(),
                            if entry.missing_tools.is_empty() {
                                String::new()
                            } else {
                                format!(" (missing: {})", entry.missing_tools.join(", "))
                            }
                        ),
                        None => eprintln!("skill {name} not found (see /skills)"),
                    },
                    None => eprintln!("skills disabled for this session"),
                }
                continue;
            }
            "/no-skills" => {
                ctx.skill_index = None;
                ctx.options.pinned_skills.clear();
                eprintln!("skill routing disabled for this session");
                continue;
            }
            "/approvals" => {
                match &ctx.gate {
                    Some(gate) if !gate.session_approvals().is_empty() => {
                        for (i, a) in gate.session_approvals().iter().enumerate() {
                            eprintln!(
                                "{i}: {} target={} granted {}",
                                a.risk_class.as_str(),
                                a.target,
                                a.granted_at
                            );
                        }
                    }
                    _ => eprintln!("no session approvals"),
                }
                continue;
            }
            _ if input.starts_with("/revoke ") => {
                let arg = input["/revoke ".len()..].trim();
                match (arg.parse::<usize>(), ctx.gate.as_mut()) {
                    (Ok(n), Some(gate)) => match gate.revoke_session_approval(n) {
                        Some(a) => eprintln!(
                            "revoked session approval {n}: {} target={}",
                            a.risk_class.as_str(),
                            a.target
                        ),
                        None => eprintln!("no session approval {n}"),
                    },
                    _ => eprintln!("usage: /revoke <n> (see /approvals)"),
                }
                continue;
            }
            "/scope" => {
                eprintln!(
                    "filesystem roots: {}\n{}",
                    ctx.roots_display.join(", "),
                    ctx.scope_summary
                );
                continue;
            }
            _ if input == "/model" => {
                eprintln!("model={} tier={}", ctx.model, ctx.tier);
                continue;
            }
            _ if input.starts_with("/model ") => {
                ctx.model = input["/model ".len()..].trim().to_string();
                ctx.routing_reason = "repl:/model".to_string();
                eprintln!("model switched to {}", ctx.model);
                continue;
            }
            _ => {}
        }
        if ctx.tools_enabled {
            match run_agent_task(cli, ctx, runtime, input) {
                Ok(_) => continue,
                Err(e) => {
                    eprintln!("rustysec: {}", rustysec_core::redact::redact(&e.message));
                    continue;
                }
            }
        }
        match runtime.block_on(send_message(cli, ctx, &mut history, input)) {
            Ok(_) => {}
            Err(e) if e.code == 130 => {
                continue;
            }
            Err(e) => {
                eprintln!("rustysec: {}", rustysec_core::redact::redact(&e.message));
                continue;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_decision_parsing_defaults_to_deny() {
        assert_eq!(parse_decision("y"), ApprovalDecision::Once);
        assert_eq!(parse_decision(" s "), ApprovalDecision::Session);
        assert_eq!(parse_decision("n"), ApprovalDecision::Deny);
        assert_eq!(parse_decision(""), ApprovalDecision::Deny);
        assert_eq!(parse_decision("whatever"), ApprovalDecision::Deny);
        assert_eq!(parse_decision("a"), ApprovalDecision::Abort);
    }

    #[test]
    fn approval_prompt_renders_redacted_args() {
        let request = ApprovalRequest {
            tool: "shell_template".into(),
            target: Some("/tmp/repo".into()),
            args_redacted: serde_json::json!({"template": "git_status"}),
            risk_class: RiskClass::ShellTemplate,
            scope_verdict: rustysec_tools::ScopeVerdict::InScope,
            cached: false,
            session_tokens: 42,
        };
        let text = render_approval_prompt(&request);
        assert!(text.contains("shell_template"));
        assert!(text.contains("[y] once"));
        assert!(text.contains("[s] session"));
        assert!(text.contains("[n] deny (default)"));
        assert!(text.contains("[a] abort"));
    }
}
