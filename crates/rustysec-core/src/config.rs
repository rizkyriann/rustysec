//! Configuration model mirroring examples/config.toml (PRD §20, plan §7).
//! Loading/merging lives in the CLI crate; this is the typed model + validation.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub provider: Provider,
    pub models: Models,
    pub agent: Agent,
    pub budgets: Budgets,
    pub context: Context,
    pub paths: Paths,
    pub tools: Tools,
    pub scope: Scope,
    pub skills: Skills,
    pub cache: Cache,
    pub storage: Storage,
    pub memory: Memory,
    pub security: Security,
    pub logging: Logging,
    pub reporting: Reporting,
    pub tui: Tui,
    pub ui: Ui,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Provider {
    pub kind: String,
    pub base_url: String,
    pub api_key_env: String,
    pub connect_timeout_seconds: u64,
    pub first_token_timeout_seconds: u64,
    pub request_timeout_seconds: u64,
    /// Retries after the first attempt (plan D-13).
    pub max_retries: u32,
    /// Send `stream_options.include_usage` when streaming. Disable for
    /// OpenAI-compatible endpoints that reject it (plan §6.3).
    pub include_usage_in_stream: bool,
    /// Advertise tool schemas to the model (Phase 2, D2-13). False = plain chat.
    pub tool_calling: bool,
}
impl Default for Provider {
    fn default() -> Self {
        Self {
            kind: "openai-compatible".into(),
            base_url: "https://api.example.com/v1".into(),
            api_key_env: "RUSTYSEC_API_KEY".into(),
            connect_timeout_seconds: 10,
            first_token_timeout_seconds: 60,
            request_timeout_seconds: 300,
            max_retries: 3,
            include_usage_in_stream: true,
            tool_calling: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Models {
    pub cheap: String,
    pub standard: String,
    pub strong: String,
    pub default_tier: String,
    pub pricing: Pricing,
}
impl Default for Models {
    fn default() -> Self {
        Self {
            cheap: "cheap-model-name".into(),
            standard: "standard-model-name".into(),
            strong: "strong-model-name".into(),
            default_tier: "standard".into(),
            pricing: Pricing::default(),
        }
    }
}
impl Models {
    pub fn model_for(&self, tier: crate::Tier) -> &str {
        match tier {
            crate::Tier::Cheap => &self.cheap,
            crate::Tier::Standard => &self.standard,
            crate::Tier::Strong => &self.strong,
        }
    }
}

/// USD per 1M tokens, user-maintained estimates (PRD A-8).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pricing {
    pub cheap_input: f64,
    pub cheap_output: f64,
    pub standard_input: f64,
    pub standard_output: f64,
    pub strong_input: f64,
    pub strong_output: f64,
    pub cached_input_multiplier: f64,
}
impl Pricing {
    /// True when any tier has a non-zero price configured. UI cost
    /// labels use this to distinguish "cost n/a (pricing not
    /// configured)" from a genuinely zero estimated cost; a single
    /// configured tier counts, even if the active tier is unpriced.
    pub fn any_configured(&self) -> bool {
        [
            self.cheap_input,
            self.cheap_output,
            self.standard_input,
            self.standard_output,
            self.strong_input,
            self.strong_output,
        ]
        .iter()
        .any(|p| *p > 0.0)
    }

    pub fn for_tier(&self, tier: crate::Tier) -> (f64, f64) {
        match tier {
            crate::Tier::Cheap => (self.cheap_input, self.cheap_output),
            crate::Tier::Standard => (self.standard_input, self.standard_output),
            crate::Tier::Strong => (self.strong_input, self.strong_output),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Agent {
    pub mode: String,
    pub autonomy: String,
    pub max_steps_per_task: u64,
    pub max_tool_calls_per_task: u64,
    pub max_retries_per_failure: u64,
    pub task_timeout_seconds: u64,
}
impl Default for Agent {
    fn default() -> Self {
        Self {
            mode: "learn".into(),
            autonomy: "assisted".into(),
            max_steps_per_task: 24,
            max_tool_calls_per_task: 32,
            max_retries_per_failure: 1,
            task_timeout_seconds: 1800,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Budgets {
    pub session_tokens: u64,
    pub task_tokens: u64,
    pub planning_tokens: u64,
    pub analysis_tokens: u64,
    pub validation_tokens: u64,
    pub reporting_tokens: u64,
    pub soft_warning_fraction: f64,
    /// Pre-flight output reserve (Phase 4, D4-2): a call is refused when
    /// estimated input (with safety margin) + this reserve would breach a
    /// hard budget.
    pub output_reserve_tokens: u64,
}
impl Default for Budgets {
    fn default() -> Self {
        Self {
            session_tokens: 200_000,
            task_tokens: 40_000,
            planning_tokens: 4_000,
            analysis_tokens: 20_000,
            validation_tokens: 8_000,
            reporting_tokens: 8_000,
            soft_warning_fraction: 0.8,
            output_reserve_tokens: 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Context {
    pub max_skills_per_task: u64,
    pub compression_trigger_fraction: f64,
    pub recent_turns: u64,
    /// Assembly cap in estimated tokens (Phase 4). `None` = derive from
    /// the task budget at the call site; no cap is invented here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_context_tokens: Option<u64>,
}
impl Default for Context {
    fn default() -> Self {
        Self {
            max_skills_per_task: 2,
            compression_trigger_fraction: 0.75,
            recent_turns: 8,
            max_context_tokens: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Paths {
    pub instructions_dir: String,
    pub skills_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_skills_dir: Option<String>,
}
impl Default for Paths {
    fn default() -> Self {
        Self {
            instructions_dir: String::new(), // empty = auto-discover (exe/config/user dirs)
            skills_dir: "skills".into(),
            user_skills_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Tools {
    pub default_timeout_seconds: u64,
    pub max_timeout_seconds: u64,
    pub max_concurrency: u64,
    pub rate_limit_per_target_per_minute: u64,
    pub rate_limit_global_per_minute: u64,
    pub max_output_capture_mb: u64,
    pub permissions: BTreeMap<String, String>,
    // Phase 5 external adapters (D5-3/D5-9/D5-10): user-installed
    // binaries only; paths are operator config, never model input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gitleaks_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semgrep_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subfinder_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub httpx_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nuclei_path: Option<String>,
    // Phase 10 Wave A adapters (DX-2/DX-5/DX-6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nmap_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub katana_path: Option<String>,
    /// System Chrome for katana headless opt-in (DX-6); never downloaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chrome_path: Option<String>,
    // Phase 10 Wave B adapters (DX-7..DX-10).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ffuf_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub whatweb_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trivy_path: Option<String>,
    /// Operator-supplied local ffuf wordlist (DX-7). The model can
    /// never set or override it; RustySec never downloads wordlists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ffuf_wordlist: Option<String>,
    /// ffuf wordlist entry cap; config may only lower the 100k
    /// ceiling (DX-7).
    pub ffuf_max_wordlist_entries: u64,
    /// Hybrid ffuf wordlist: deterministic target-derived additions
    /// plus capped AI suggestions merged over the SecLists/config
    /// base. Operator can disable globally here or per call.
    #[serde(default = "default_true")]
    pub ffuf_hybrid_wordlist: bool,
    /// Operator-provisioned trivy cache dir holding the offline DB
    /// (DX-10). Unset = trivy's own ~/.cache/trivy, passed explicitly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trivy_cache_dir: Option<String>,
    // Phase 10 Wave C adapter (DX-11): dalfox v3 only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dalfox_path: Option<String>,
    // Phase 11 Wave D deep recon (DH-11..DH-13): gau/dnsx are
    // user-installed; jsluice optional offline; param wordlist is
    // an operator-supplied local file, never downloaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gau_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnsx_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jsluice_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub param_wordlist: Option<String>,
    /// Hybrid param wordlist additions over the built-in/operator
    /// base; operator can disable globally or per call.
    #[serde(default = "default_true")]
    pub param_hybrid_wordlist: bool,
    // Phase 11 Wave E active validation (DH-14..DH-17): sqlmap is
    // a user-installed GPL subprocess (never bundled/linked); the
    // SSRF callback base is operator-owned infrastructure only —
    // public OAST services are denied in validation below.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sqlmap_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssrf_callback_url: Option<String>,

    // bb-methodology Wave E tool routing (BM-19..BM-21): adopted
    // naabu/wafw00f, constrained interactsh/waymore/arjun/
    // nomore403/amass/puredns/s3scanner/trufflehog. All external,
    // user-installed; GPL/AGPL never bundled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub naabu_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wafw00f_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interactsh_path: Option<String>,
    /// Self-hosted interactsh server base (preferred over public
    /// OAST, which needs per-call acknowledgement).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interactsh_server: Option<String>,
    /// Env var NAME holding the interactsh token (never the token).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interactsh_token_env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interactsh_session_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waymore_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arjun_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nomore403_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amass_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub puredns_path: Option<String>,
    /// Operator puredns wordlist/resolver provenance (local files).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub puredns_wordlist: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub puredns_resolvers: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub puredns_resolvers_trusted: Option<String>,
    /// Hybrid subdomain additions over the operator puredns base.
    #[serde(default = "default_true")]
    pub puredns_hybrid_wordlist: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3scanner_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trufflehog_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gitleaks_config: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semgrep_rules_dir: Option<String>,
    pub semgrep_registry_opt_in: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nuclei_templates_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nuclei_custom_templates_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subfinder_provider_config: Option<String>,
    /// Injected tool rate cap (requests/sec, D5-7). Scope rate may
    /// only lower it further at runtime.
    pub external_rate_per_second: u64,
    /// Adapter tool names disabled by the operator.
    pub disabled_tools: Vec<String>,
    /// Operator output documents: directory receiving a
    /// redacted-by-default copy of each external tool output
    /// (`--save-output` flag overrides). Evidence store remains
    /// the system of record; raw export is CLI-flag-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_output_dir: Option<String>,
}
fn default_true() -> bool {
    true
}

impl Default for Tools {
    fn default() -> Self {
        let mut permissions = BTreeMap::new();
        for (k, v) in [
            ("read-only", "auto"),
            ("network-passive", "approval"),
            ("network-active", "approval"),
            ("intrusive", "approval"),
            ("filesystem-write", "approval"),
            ("shell-template", "approval"),
        ] {
            permissions.insert(k.to_string(), v.to_string());
        }
        Self {
            default_timeout_seconds: 120,
            max_timeout_seconds: 900,
            max_concurrency: 4,
            rate_limit_per_target_per_minute: 60,
            rate_limit_global_per_minute: 240,
            max_output_capture_mb: 16,
            permissions,
            gitleaks_path: None,
            semgrep_path: None,
            subfinder_path: None,
            httpx_path: None,
            nuclei_path: None,
            nmap_path: None,
            katana_path: None,
            chrome_path: None,
            ffuf_path: None,
            whatweb_path: None,
            trivy_path: None,
            ffuf_wordlist: None,
            ffuf_max_wordlist_entries: 100_000,
            ffuf_hybrid_wordlist: true,
            trivy_cache_dir: None,
            dalfox_path: None,
            gau_path: None,
            dnsx_path: None,
            jsluice_path: None,
            param_wordlist: None,
            param_hybrid_wordlist: true,
            sqlmap_path: None,
            ssrf_callback_url: None,
            naabu_path: None,
            wafw00f_path: None,
            interactsh_path: None,
            interactsh_server: None,
            interactsh_token_env: None,
            interactsh_session_file: None,
            waymore_path: None,
            arjun_path: None,
            nomore403_path: None,
            amass_path: None,
            puredns_path: None,
            puredns_wordlist: None,
            puredns_resolvers: None,
            puredns_resolvers_trusted: None,
            puredns_hybrid_wordlist: true,
            s3scanner_path: None,
            trufflehog_path: None,
            gitleaks_config: None,
            semgrep_rules_dir: None,
            semgrep_registry_opt_in: false,
            nuclei_templates_dir: None,
            nuclei_custom_templates_dir: None,
            subfinder_provider_config: None,
            external_rate_per_second: 10,
            disabled_tools: Vec::new(),
            save_output_dir: None,
        }
    }
}

/// Filesystem roots + optional scope file (Phase 2, D2-6). cwd is always a
/// root at runtime; these are additional roots.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Scope {
    pub roots: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_file: Option<String>,
}

/// Skills engine settings (Phase 3, D3-2/D3-3/D3-5/D3-9).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Skills {
    pub enabled: bool,
    /// Extra skill roots, precedence after --skills-dir flags.
    pub dirs: Vec<String>,
    /// Opt-in compat roots (DC-2): foreign Claude-style collections
    /// loaded with derived metadata; never auto-detected.
    pub compat_dirs: Vec<String>,
    /// Project .rustysec/skills trusted only when true (D3-3).
    pub trust_project: bool,
    /// auto | deterministic (D3-5)
    pub routing: String,
    pub reference_cap_tokens: u64,
}
impl Default for Skills {
    fn default() -> Self {
        Self {
            enabled: true,
            dirs: Vec::new(),
            compat_dirs: Vec::new(),
            trust_project: false,
            routing: "auto".into(),
            reference_cap_tokens: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Cache {
    pub enabled: bool,
    /// Tool-output cache switch (Phase 4, D4-9); master `enabled` still
    /// governs every cache kind.
    pub tool_output_enabled: bool,
    pub max_size_mb: u64,
    pub passive_ttl_hours: u64,
    pub active_ttl_hours: u64,
    pub analysis_ttl_hours: u64,
}
impl Default for Cache {
    fn default() -> Self {
        Self {
            enabled: true,
            tool_output_enabled: true,
            max_size_mb: 512,
            passive_ttl_hours: 24,
            active_ttl_hours: 2,
            analysis_ttl_hours: 168,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Storage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    pub evidence_retention_days: u64,
    pub audit_retention_days: u64,
    pub session_retention_days: u64,
    /// summary | full | off (Phase 6, D6-2). Summary stores redacted,
    /// capped prompt/final-answer text; off stores metadata + working
    /// memory only. Unredacted text is never stored in any mode.
    pub transcript_mode: String,
    /// Soft size-warning thresholds in MiB (Phase 6 plan §7.5);
    /// operator data is warned about, never truncated.
    pub warn_db_mb: u64,
    pub warn_evidence_mb: u64,
}
impl Default for Storage {
    fn default() -> Self {
        Self {
            data_dir: None,
            evidence_retention_days: 90,
            audit_retention_days: 365,
            session_retention_days: 0,
            transcript_mode: "summary".into(),
            warn_db_mb: 1024,
            warn_evidence_mb: 4096,
        }
    }
}

/// Long-term memory retrieval caps (Phase 6, D6-10/D6-11). Injected
/// memory is a low-priority, droppable context segment; below
/// `min_relevance_score` nothing is injected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Memory {
    pub enabled: bool,
    pub max_injected_items: u64,
    pub max_injected_tokens: u64,
    pub min_relevance_score: f64,
}
impl Default for Memory {
    fn default() -> Self {
        Self {
            enabled: true,
            max_injected_items: 8,
            max_injected_tokens: 600,
            min_relevance_score: 0.35,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Security {
    pub require_scope_for_network_active: bool,
    pub redact_secrets: bool,
    pub audit_log: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_scope_path: Option<String>,
}
impl Default for Security {
    fn default() -> Self {
        Self {
            require_scope_for_network_active: true,
            redact_secrets: true,
            audit_log: true,
            default_scope_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Logging {
    pub level: String,
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}
impl Default for Logging {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: "text".into(),
            file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Reporting {
    pub format: String,
    pub include_unverified: bool,
    pub warn_on_redaction_patterns: bool,
    // Phase 8 (plan §9): report defaults; CLI flags win.
    pub default_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_path: Option<String>,
    pub narrative_tier: String,
}
impl Default for Reporting {
    fn default() -> Self {
        Self {
            format: "markdown".into(),
            include_unverified: true,
            warn_on_redaction_patterns: true,
            default_type: "findings".into(),
            author: None,
            template_path: None,
            narrative_tier: "standard".into(),
        }
    }
}

/// Terminal UI settings (Phase 9, D9-7..D9-9). Presentation only:
/// nothing here can widen scope, approvals, or budgets. Approval
/// keys (y/s/n/a, Esc) are fixed in code and cannot be rebound.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Tui {
    /// UI language: en | id | auto (auto = locale, English
    /// fallback). `[ui] language` wins when both are set to a
    /// non-auto value; see `Config::ui_language`.
    pub language: String,
    /// default | high-contrast | mono (NO_COLOR / TERM=dumb force mono)
    pub theme: String,
    /// Mouse capture; off by default so terminal text selection works.
    pub mouse: bool,
    /// Seconds before an unanswered approval auto-denies; 0 = wait
    /// indefinitely (CLI prompt parity). Timeout never approves.
    pub approval_timeout_secs: u64,
    /// In-memory agent scrollback cap in lines (not a transcript store).
    pub scrollback_lines: u64,
    /// Navigation key overrides: action -> single character.
    /// Allowed actions: quit, help, refresh, filter, down, up,
    /// page_down, page_up, top, bottom. Approval actions are rejected.
    pub keys: BTreeMap<String, String>,
}
impl Default for Tui {
    fn default() -> Self {
        let mut keys = BTreeMap::new();
        for (k, v) in [
            ("quit", "q"),
            ("help", "?"),
            ("refresh", "r"),
            ("filter", "/"),
            ("down", "j"),
            ("up", "k"),
            ("page_down", "d"),
            ("page_up", "u"),
            ("top", "g"),
            ("bottom", "G"),
        ] {
            keys.insert(k.to_string(), v.to_string());
        }
        Self {
            language: "auto".into(),
            theme: "default".into(),
            mouse: false,
            approval_timeout_secs: 0,
            scrollback_lines: 2000,
            keys,
        }
    }
}

/// UI presentation settings. `language` localizes human-facing
/// TUI labels (en | id | auto; auto follows LC_ALL/LANG with an
/// English fallback). It never changes commands, config keys,
/// tool names, or any policy/scope/approval behavior. The
/// `--lang` flag and `RUSTYSEC_LANG` env var override this;
/// `tui.language` is accepted as an alias when this stays auto.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Ui {
    pub language: String,
}
impl Default for Ui {
    fn default() -> Self {
        Self {
            language: "auto".into(),
        }
    }
}

fn is_loopback(url: &str) -> bool {
    let authority = url
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Validate a provider base URL (Dashboard Provider Setup + config
/// validation share this). Returns a warning for loopback HTTP.
/// Embedded credentials, query strings, and fragments are refused:
/// the API key travels in the Authorization header only.
pub fn validate_provider_base_url(url: &str) -> Result<Option<String>, String> {
    let url = url.trim();
    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("provider.base_url must be a non-empty URL without whitespace".into());
    }
    if url.contains('?') || url.contains('#') {
        return Err("provider.base_url must not contain a query string or fragment".into());
    }
    let authority = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("");
    if authority.is_empty() {
        return Err("provider.base_url must include a host".into());
    }
    if authority.contains('@') {
        return Err(
            "provider.base_url must not embed credentials; use the API key field instead".into(),
        );
    }
    if url.starts_with("https://") {
        Ok(None)
    } else if url.starts_with("http://") && is_loopback(url) {
        Ok(Some(
            "provider.base_url uses plain HTTP on loopback; acceptable for local development only"
                .into(),
        ))
    } else {
        Err(
            "provider.base_url must be https:// (plain http:// allowed only for localhost/127.0.0.1)"
                .into(),
        )
    }
}

impl Config {
    /// Resolved UI language: `[ui] language` wins over the
    /// `tui.language` alias when set to a non-auto value; `auto`
    /// (the default for both) follows `locale` (LC_ALL/LANG)
    /// with an English fallback. Flag/env overrides are merged
    /// into `ui.language` by the CLI config loader before this.
    pub fn ui_language(&self, locale: Option<&str>) -> crate::UiLanguage {
        let setting = if self.ui.language.trim().eq_ignore_ascii_case("auto") {
            self.tui.language.as_str()
        } else {
            self.ui.language.as_str()
        };
        crate::UiLanguage::resolve(setting, locale)
    }

    /// Returns (errors, warnings). Errors are fatal (exit 2), warnings are not.
    pub fn validate(&self) -> (Vec<String>, Vec<String>) {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let p = &self.provider;
        match p.kind.as_str() {
            "openai-compatible" => {}
            "anthropic" | "openrouter" | "ollama" => errors.push(format!(
                "provider.kind = \"{}\" is reserved for a later phase; only \"openai-compatible\" is supported",
                p.kind
            )),
            other => errors.push(format!(
                "provider.kind = \"{other}\" is invalid (expected openai-compatible; anthropic/openrouter/ollama are reserved)"
            )),
        }
        match validate_provider_base_url(&p.base_url) {
            Ok(Some(warning)) => warnings.push(warning),
            Ok(None) => {}
            Err(e) => errors.push(e),
        }
        if p.api_key_env.trim().is_empty()
            || !p
                .api_key_env
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            errors.push("provider.api_key_env must be a valid environment variable name".into());
        }
        if p.connect_timeout_seconds == 0
            || p.first_token_timeout_seconds == 0
            || p.request_timeout_seconds == 0
        {
            errors.push("provider timeouts must be > 0 seconds".into());
        }
        if p.first_token_timeout_seconds > p.request_timeout_seconds {
            errors.push(
                "provider.first_token_timeout_seconds must be <= request_timeout_seconds".into(),
            );
        }
        if self.models.default_tier.parse::<crate::Tier>().is_err() {
            errors.push("models.default_tier must be cheap|standard|strong".into());
        }
        for (name, v) in [
            ("cheap", &self.models.cheap),
            ("standard", &self.models.standard),
            ("strong", &self.models.strong),
        ] {
            if v.trim().is_empty() {
                errors.push(format!("models.{name} must not be empty"));
            }
        }
        let pr = &self.models.pricing;
        for (name, v) in [
            ("cheap_input", pr.cheap_input),
            ("cheap_output", pr.cheap_output),
            ("standard_input", pr.standard_input),
            ("standard_output", pr.standard_output),
            ("strong_input", pr.strong_input),
            ("strong_output", pr.strong_output),
        ] {
            if v < 0.0 || !v.is_finite() {
                errors.push(format!("models.pricing.{name} must be >= 0"));
            }
        }
        if !(0.0..=1.0).contains(&pr.cached_input_multiplier) {
            errors.push("models.pricing.cached_input_multiplier must be in 0.0..=1.0".into());
        }
        if self.agent.mode.parse::<crate::Mode>().is_err() {
            errors.push("agent.mode must be learn|lab|bug-bounty|audit".into());
        }
        if self.agent.autonomy.parse::<crate::Autonomy>().is_err() {
            errors.push("agent.autonomy must be manual|assisted|autonomous".into());
        }
        if self.budgets.session_tokens == 0 || self.budgets.task_tokens == 0 {
            errors.push("budgets.session_tokens and budgets.task_tokens must be > 0".into());
        }
        // Phase budgets are enforced sub-caps in Phase 4 (D4-3): zero
        // would hard-stop every call in that phase, so it is an error,
        // not a way to disable a phase.
        for (name, v) in [
            ("planning_tokens", self.budgets.planning_tokens),
            ("analysis_tokens", self.budgets.analysis_tokens),
            ("validation_tokens", self.budgets.validation_tokens),
            ("reporting_tokens", self.budgets.reporting_tokens),
        ] {
            if v == 0 {
                errors.push(format!("budgets.{name} must be > 0"));
            }
        }
        if !(0.0..=1.0).contains(&self.budgets.soft_warning_fraction) {
            errors.push("budgets.soft_warning_fraction must be in 0.0..=1.0".into());
        } else if self.budgets.soft_warning_fraction == 1.0 {
            warnings.push(
                "budgets.soft_warning_fraction = 1.0 means the soft warning fires only at the hard limit; use a value < 1.0 for an early warning"
                    .into(),
            );
        }
        if self.budgets.output_reserve_tokens == 0 || self.budgets.output_reserve_tokens > 131_072 {
            errors.push("budgets.output_reserve_tokens must be in 1..=131072".into());
        }
        if !(self.context.compression_trigger_fraction > 0.0
            && self.context.compression_trigger_fraction <= 1.0)
        {
            errors.push("context.compression_trigger_fraction must be in (0.0, 1.0]".into());
        }
        if self.context.max_context_tokens == Some(0) {
            errors.push("context.max_context_tokens must be > 0 when set".into());
        }
        for (k, v) in &self.tools.permissions {
            if k.parse::<crate::RiskClass>().is_err() {
                errors.push(format!(
                    "tools.permissions.{k} is not a known risk class (read-only|network-passive|network-active|intrusive|filesystem-write|shell-template)"
                ));
            }
            if !matches!(v.as_str(), "auto" | "approval" | "deny") {
                errors.push(format!("tools.permissions.{k} must be auto|approval|deny"));
            }
        }
        if !self.security.redact_secrets {
            errors.push(
                "security.redact_secrets = false is not allowed (redaction cannot be disabled)"
                    .into(),
            );
        }

        // Phase 2 loop caps (D2-12): live bounds, typo ceilings.
        let a = &self.agent;
        if a.max_steps_per_task == 0 || a.max_steps_per_task > 200 {
            errors.push("agent.max_steps_per_task must be in 1..=200".into());
        }
        if a.max_tool_calls_per_task == 0 || a.max_tool_calls_per_task > 500 {
            errors.push("agent.max_tool_calls_per_task must be in 1..=500".into());
        }
        if a.task_timeout_seconds == 0 {
            errors.push("agent.task_timeout_seconds must be > 0".into());
        }
        if self.tools.default_timeout_seconds == 0 || self.tools.max_timeout_seconds == 0 {
            errors.push("tools timeouts must be > 0 seconds".into());
        }
        if self.tools.default_timeout_seconds > self.tools.max_timeout_seconds {
            errors
                .push("tools.default_timeout_seconds must be <= tools.max_timeout_seconds".into());
        }
        if self.tools.max_output_capture_mb == 0 {
            errors.push("tools.max_output_capture_mb must be > 0".into());
        }
        if !(1..=100).contains(&self.tools.external_rate_per_second) {
            errors.push(
                "tools.external_rate_per_second must be in 1..=100 (conservative injected cap)"
                    .into(),
            );
        }
        for name in &self.tools.disabled_tools {
            if !matches!(
                name.as_str(),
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
            ) {
                errors.push(format!(
                    "tools.disabled_tools entry '{name}' is not a known external adapter"
                ));
            }
        }
        for (name, path) in [
            ("gitleaks_path", &self.tools.gitleaks_path),
            ("semgrep_path", &self.tools.semgrep_path),
            ("subfinder_path", &self.tools.subfinder_path),
            ("httpx_path", &self.tools.httpx_path),
            ("nuclei_path", &self.tools.nuclei_path),
            ("nmap_path", &self.tools.nmap_path),
            ("katana_path", &self.tools.katana_path),
            ("chrome_path", &self.tools.chrome_path),
            ("ffuf_path", &self.tools.ffuf_path),
            ("whatweb_path", &self.tools.whatweb_path),
            ("trivy_path", &self.tools.trivy_path),
            ("ffuf_wordlist", &self.tools.ffuf_wordlist),
            ("trivy_cache_dir", &self.tools.trivy_cache_dir),
            ("dalfox_path", &self.tools.dalfox_path),
            ("gau_path", &self.tools.gau_path),
            ("dnsx_path", &self.tools.dnsx_path),
            ("jsluice_path", &self.tools.jsluice_path),
            ("param_wordlist", &self.tools.param_wordlist),
            ("sqlmap_path", &self.tools.sqlmap_path),
            ("naabu_path", &self.tools.naabu_path),
            ("wafw00f_path", &self.tools.wafw00f_path),
            ("interactsh_path", &self.tools.interactsh_path),
            (
                "interactsh_session_file",
                &self.tools.interactsh_session_file,
            ),
            ("waymore_path", &self.tools.waymore_path),
            ("arjun_path", &self.tools.arjun_path),
            ("nomore403_path", &self.tools.nomore403_path),
            ("amass_path", &self.tools.amass_path),
            ("puredns_path", &self.tools.puredns_path),
            ("puredns_wordlist", &self.tools.puredns_wordlist),
            ("puredns_resolvers", &self.tools.puredns_resolvers),
            (
                "puredns_resolvers_trusted",
                &self.tools.puredns_resolvers_trusted,
            ),
            ("s3scanner_path", &self.tools.s3scanner_path),
            ("trufflehog_path", &self.tools.trufflehog_path),
            ("gitleaks_config", &self.tools.gitleaks_config),
            ("semgrep_rules_dir", &self.tools.semgrep_rules_dir),
            ("nuclei_templates_dir", &self.tools.nuclei_templates_dir),
            (
                "nuclei_custom_templates_dir",
                &self.tools.nuclei_custom_templates_dir,
            ),
            (
                "subfinder_provider_config",
                &self.tools.subfinder_provider_config,
            ),
            ("save_output_dir", &self.tools.save_output_dir),
        ] {
            if let Some(p) = path
                && (p.trim().is_empty() || p.contains('\0'))
            {
                errors.push(format!("tools.{name} must be a non-empty path when set"));
            }
        }
        if !(1..=100_000).contains(&self.tools.ffuf_max_wordlist_entries) {
            errors.push(
                "tools.ffuf_max_wordlist_entries must be in 1..=100000 (config may only lower the DX-7 ceiling)"
                    .into(),
            );
        }
        if let Some(wordlist) = &self.tools.ffuf_wordlist
            && wordlist.contains("://")
        {
            errors.push(
                "tools.ffuf_wordlist must be a local operator-supplied file path, never a URL (no wordlist downloads, DX-7)"
                    .into(),
            );
        }
        if let Some(wordlist) = &self.tools.param_wordlist
            && wordlist.contains("://")
        {
            errors.push(
                "tools.param_wordlist must be a local operator-supplied file path, never a URL (no wordlist downloads, DH-13)"
                    .into(),
            );
        }
        if let Some(callback) = &self.tools.ssrf_callback_url
            && let Err(e) = validate_ssrf_callback_url(callback)
        {
            errors.push(format!("tools.ssrf_callback_url {e}"));
        }
        if let Some(server) = &self.tools.interactsh_server
            && (server.trim().is_empty()
                || server.contains(char::is_whitespace)
                || server.contains('@'))
        {
            errors.push(
                "tools.interactsh_server must be a bare host or https URL without userinfo (self-hosted preferred)"
                    .into(),
            );
        }
        if let Some(env_name) = &self.tools.interactsh_token_env
            && (env_name.is_empty()
                || !env_name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
        {
            errors.push(
                "tools.interactsh_token_env must be an environment variable NAME (uppercase/digits/underscore), never the token itself"
                    .into(),
            );
        }
        for (name, path) in [
            ("puredns_wordlist", &self.tools.puredns_wordlist),
            ("puredns_resolvers", &self.tools.puredns_resolvers),
            (
                "puredns_resolvers_trusted",
                &self.tools.puredns_resolvers_trusted,
            ),
        ] {
            if let Some(path) = path
                && path.contains("://")
            {
                errors.push(format!(
                    "tools.{name} must be a local operator-supplied file path, never a URL (no downloads)"
                ));
            }
        }
        for root in &self.scope.roots {
            if root.trim().is_empty() || root.contains('\0') {
                errors.push("scope.roots entries must be non-empty paths".into());
            }
        }
        if !self.security.audit_log {
            errors.push(
                "security.audit_log = false is not allowed in Phase 2 (audit cannot be disabled)"
                    .into(),
            );
        }
        if !matches!(self.skills.routing.as_str(), "auto" | "deterministic") {
            errors.push("skills.routing must be auto|deterministic".into());
        }
        if self.skills.reference_cap_tokens == 0 || self.skills.reference_cap_tokens > 10000 {
            errors.push("skills.reference_cap_tokens must be in 1..=10000".into());
        }
        if self.context.max_skills_per_task == 0 || self.context.max_skills_per_task > 8 {
            errors.push("context.max_skills_per_task must be in 1..=8".into());
        }
        for d in &self.skills.dirs {
            if d.trim().is_empty() || d.contains('\0') {
                errors.push("skills.dirs entries must be non-empty paths".into());
            }
        }
        for d in &self.skills.compat_dirs {
            if d.trim().is_empty() || d.contains('\0') {
                errors.push("skills.compat_dirs entries must be non-empty paths".into());
            }
        }
        if !matches!(
            self.logging.level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ) {
            errors.push("logging.level must be error|warn|info|debug|trace".into());
        }
        if !matches!(self.logging.format.as_str(), "text" | "json") {
            errors.push("logging.format must be text|json".into());
        }
        // Phase 6 storage/memory (D6-2/D6-10/D6-12): invalid enum or
        // absurd retention is a config error; 0 days = keep forever
        // where documented, never delete-everything.
        if !matches!(
            self.storage.transcript_mode.as_str(),
            "summary" | "full" | "off"
        ) {
            errors.push("storage.transcript_mode must be summary|full|off".into());
        }
        for (name, v) in [
            (
                "evidence_retention_days",
                self.storage.evidence_retention_days,
            ),
            ("audit_retention_days", self.storage.audit_retention_days),
            (
                "session_retention_days",
                self.storage.session_retention_days,
            ),
        ] {
            if v > 36_500 {
                errors.push(format!(
                    "storage.{name} must be <= 36500 days (0 = keep forever)"
                ));
            }
        }
        for (name, v) in [
            ("warn_db_mb", self.storage.warn_db_mb),
            ("warn_evidence_mb", self.storage.warn_evidence_mb),
        ] {
            if v == 0 || v > 1_048_576 {
                errors.push(format!("storage.{name} must be in 1..=1048576"));
            }
        }
        if self.memory.max_injected_items == 0 || self.memory.max_injected_items > 64 {
            errors.push("memory.max_injected_items must be in 1..=64".into());
        }
        if self.memory.max_injected_tokens == 0 || self.memory.max_injected_tokens > 100_000 {
            errors.push("memory.max_injected_tokens must be in 1..=100000".into());
        }
        if !(0.0..=1.0).contains(&self.memory.min_relevance_score)
            || !self.memory.min_relevance_score.is_finite()
        {
            errors.push("memory.min_relevance_score must be in 0.0..=1.0".into());
        }

        // Phase 9 TUI (D9-7..D9-9): theme enum, sane caps, and key
        // overrides that can never touch approval keys.
        if !crate::language::is_valid_setting(&self.ui.language) {
            errors.push("ui.language must be en|id|auto".into());
        }
        if !crate::language::is_valid_setting(&self.tui.language) {
            errors.push("tui.language must be en|id|auto".into());
        }
        if !matches!(
            self.tui.theme.as_str(),
            "default" | "high-contrast" | "mono"
        ) {
            errors.push("tui.theme must be default|high-contrast|mono".into());
        }
        if self.tui.approval_timeout_secs > 86_400 {
            errors.push("tui.approval_timeout_secs must be <= 86400 (0 = wait)".into());
        }
        if !(100..=20_000).contains(&self.tui.scrollback_lines) {
            errors.push("tui.scrollback_lines must be in 100..=20000".into());
        }
        {
            const NAV_ACTIONS: [&str; 10] = [
                "quit",
                "help",
                "refresh",
                "filter",
                "down",
                "up",
                "page_down",
                "page_up",
                "top",
                "bottom",
            ];
            let mut bound: BTreeMap<char, &str> = BTreeMap::new();
            for (action, key) in &self.tui.keys {
                if matches!(
                    action.as_str(),
                    "approve" | "approve_once" | "approve_session" | "deny" | "abort"
                ) {
                    errors.push(format!(
                        "tui.keys.{action} cannot be rebound: approval keys (y/s/n/a, Esc) are fixed (D9-9)"
                    ));
                    continue;
                }
                if !NAV_ACTIONS.contains(&action.as_str()) {
                    errors.push(format!(
                        "tui.keys.{action} is not a known navigation action ({})",
                        NAV_ACTIONS.join("|")
                    ));
                    continue;
                }
                let mut chars = key.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) if !c.is_control() => {
                        if matches!(c, 'y' | 's' | 'n' | 'a') {
                            errors.push(format!(
                                "tui.keys.{action} = \"{c}\" conflicts with a fixed approval key (y/s/n/a)"
                            ));
                        } else if c.is_ascii_digit() {
                            errors.push(format!(
                                "tui.keys.{action} = \"{c}\" conflicts with number-key screen switching"
                            ));
                        } else if let Some(prev) = bound.insert(c, action) {
                            errors.push(format!(
                                "tui.keys.{action} and tui.keys.{prev} both bind \"{c}\""
                            ));
                        }
                    }
                    _ => errors.push(format!(
                        "tui.keys.{action} must be a single printable character"
                    )),
                }
            }
        }
        (errors, warnings)
    }
}

/// Public OAST / collaborator services denied as SSRF callback
/// destinations (DH-14): callbacks go only to operator-owned
/// infrastructure (loopback lab listener or operator VPS).
pub const PUBLIC_OAST_SUFFIXES: &[&str] = &[
    "oast.fun",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.pro",
    "interact.sh",
    "burpcollaborator.net",
    "canarytokens.com",
    "canarytokens.org",
    "requestbin.com",
    "webhook.site",
    "pipedream.net",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
];

/// Validate an operator SSRF callback base URL (DH-14): https, or
/// http only to a loopback literal; no userinfo/query/fragment;
/// known public OAST suffixes denied. The per-probe unique token
/// path is appended by Rust at execution time.
pub fn validate_ssrf_callback_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim().trim_end_matches('/');
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("must be an https URL (http only for loopback)".into());
    };
    if rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains(char::is_whitespace)
    {
        return Err("must not contain userinfo, query, fragment, or whitespace".into());
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority
        .rsplit_once(':')
        .filter(|(_, p)| p.parse::<u16>().is_ok())
        .map(|(h, _)| h)
        .unwrap_or(authority)
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err("host is empty".into());
    }
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !https && !loopback {
        return Err(
            "http is allowed only for a loopback callback listener; use https for an operator VPS"
                .into(),
        );
    }
    if PUBLIC_OAST_SUFFIXES
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    {
        return Err(format!(
            "host '{host}' is a public OAST/collaborator service; public OAST is denied (DH-14) — use an operator-owned listener"
        ));
    }
    Ok(raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_language_resolution_and_validation() {
        // Default auto follows locale, English fallback.
        let c = Config::default();
        assert_eq!(c.ui_language(Some("id_ID.UTF-8")), crate::UiLanguage::Id);
        assert_eq!(c.ui_language(Some("en_US.UTF-8")), crate::UiLanguage::En);
        assert_eq!(c.ui_language(None), crate::UiLanguage::En);
        // tui.language alias works while ui.language stays auto.
        let mut c = Config::default();
        c.tui.language = "id".into();
        assert_eq!(c.ui_language(Some("en_US.UTF-8")), crate::UiLanguage::Id);
        // ui.language wins over the alias.
        c.ui.language = "en".into();
        assert_eq!(c.ui_language(Some("id_ID.UTF-8")), crate::UiLanguage::En);
        // Invalid values are config errors, not silent fallback.
        let mut c = Config::default();
        c.ui.language = "fr".into();
        c.tui.language = "xx".into();
        let (e, _) = c.validate();
        assert!(e.iter().any(|m| m.contains("ui.language")), "{e:?}");
        assert!(e.iter().any(|m| m.contains("tui.language")), "{e:?}");
    }

    #[test]
    fn defaults_validate_clean() {
        let (e, w) = Config::default().validate();
        assert!(e.is_empty(), "{e:?}");
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn validation_catches_problems() {
        let mut c = Config::default();
        c.provider.kind = "anthropic".into();
        c.provider.base_url = "http://api.example.com/v1".into();
        c.provider.first_token_timeout_seconds = 999;
        c.security.redact_secrets = false;
        c.models.pricing.cached_input_multiplier = 2.0;
        let (e, _) = c.validate();
        assert!(e.len() >= 5, "{e:?}");
    }

    #[test]
    fn phase2_validation() {
        let mut c = Config::default();
        assert!(c.provider.tool_calling);
        c.agent.max_steps_per_task = 0;
        c.agent.max_tool_calls_per_task = 9999;
        c.security.audit_log = false;
        c.tools.permissions.insert("shell".into(), "auto".into());
        c.scope.roots = vec!["".into()];
        let (e, _) = c.validate();
        assert!(e.len() >= 5, "{e:?}");
    }

    #[test]
    fn phase4_config_defaults_and_validation() {
        let c = Config::default();
        assert_eq!(c.budgets.output_reserve_tokens, 1024);
        assert_eq!(c.context.max_context_tokens, None);
        assert!(c.cache.tool_output_enabled);

        let mut c = Config::default();
        c.budgets.planning_tokens = 0;
        c.budgets.analysis_tokens = 0;
        c.budgets.output_reserve_tokens = 0;
        c.context.max_context_tokens = Some(0);
        c.context.compression_trigger_fraction = 0.0;
        let (e, _) = c.validate();
        assert!(e.iter().any(|m| m.contains("planning_tokens")), "{e:?}");
        assert!(e.iter().any(|m| m.contains("analysis_tokens")), "{e:?}");
        assert!(
            e.iter().any(|m| m.contains("output_reserve_tokens")),
            "{e:?}"
        );
        assert!(e.iter().any(|m| m.contains("max_context_tokens")), "{e:?}");
        assert!(
            e.iter().any(|m| m.contains("compression_trigger_fraction")),
            "{e:?}"
        );

        // soft = 1.0 is legal but warned: no early warning remains.
        let mut c = Config::default();
        c.budgets.soft_warning_fraction = 1.0;
        c.context.compression_trigger_fraction = 1.0; // (0, 1] upper edge
        c.context.max_context_tokens = Some(40_000);
        let (e, w) = c.validate();
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("soft_warning_fraction"));
    }

    #[test]
    fn phase6_config_defaults_and_validation() {
        let c = Config::default();
        assert_eq!(c.storage.transcript_mode, "summary");
        assert_eq!(c.storage.warn_db_mb, 1024);
        assert_eq!(c.storage.warn_evidence_mb, 4096);
        assert!(c.memory.enabled);
        assert_eq!(c.memory.max_injected_items, 8);
        assert_eq!(c.memory.max_injected_tokens, 600);
        assert_eq!(c.memory.min_relevance_score, 0.35);

        let mut c = Config::default();
        c.storage.transcript_mode = "everything".into();
        c.storage.evidence_retention_days = 999_999;
        c.storage.warn_db_mb = 0;
        c.memory.max_injected_items = 0;
        c.memory.max_injected_tokens = 0;
        c.memory.min_relevance_score = 1.5;
        let (e, _) = c.validate();
        for needle in [
            "transcript_mode",
            "evidence_retention_days",
            "warn_db_mb",
            "max_injected_items",
            "max_injected_tokens",
            "min_relevance_score",
        ] {
            assert!(e.iter().any(|m| m.contains(needle)), "{needle}: {e:?}");
        }
        // 0 retention days = keep forever, legal.
        let mut c = Config::default();
        c.storage.evidence_retention_days = 0;
        c.storage.audit_retention_days = 0;
        assert!(c.validate().0.is_empty());
    }

    #[test]
    fn phase9_tui_config_defaults_and_validation() {
        let c = Config::default();
        assert_eq!(c.tui.theme, "default");
        assert!(!c.tui.mouse);
        assert_eq!(c.tui.approval_timeout_secs, 0);
        assert_eq!(c.tui.scrollback_lines, 2000);
        assert_eq!(c.tui.keys.get("quit").map(String::as_str), Some("q"));

        let mut c = Config::default();
        c.tui.theme = "neon".into();
        c.tui.scrollback_lines = 5;
        c.tui.approval_timeout_secs = 999_999;
        // Approval keys are not rebindable (D9-9), by action or by key.
        c.tui.keys.insert("approve_once".into(), "x".into());
        c.tui.keys.insert("quit".into(), "y".into());
        c.tui.keys.insert("help".into(), "qq".into());
        c.tui.keys.insert("down".into(), "k".into()); // duplicates up
        c.tui.keys.insert("filter".into(), "1".into());
        let (e, _) = c.validate();
        for needle in [
            "tui.theme",
            "scrollback_lines",
            "approval_timeout_secs",
            "approve_once",
            "fixed approval key",
            "single printable",
            "both bind",
            "number-key",
        ] {
            assert!(e.iter().any(|m| m.contains(needle)), "{needle}: {e:?}");
        }
    }

    #[test]
    fn phase10_wave_b_config_defaults_and_validation() {
        let c = Config::default();
        assert_eq!(c.tools.ffuf_max_wordlist_entries, 100_000);
        assert!(c.tools.ffuf_wordlist.is_none());
        assert!(c.validate().0.is_empty(), "{:?}", c.validate().0);

        let mut c = Config::default();
        c.tools.ffuf_max_wordlist_entries = 100_001;
        c.tools.ffuf_wordlist = Some("https://example.com/words.txt".into());
        c.tools.disabled_tools = vec!["ffuf_discover".into(), "bogus_scan".into()];
        let (e, _) = c.validate();
        for needle in ["ffuf_max_wordlist_entries", "ffuf_wordlist", "bogus_scan"] {
            assert!(e.iter().any(|m| m.contains(needle)), "{needle}: {e:?}");
        }
        // Wave B adapter names are valid disabled_tools entries.
        let mut c = Config::default();
        c.tools.disabled_tools = vec![
            "ffuf_discover".into(),
            "whatweb_fingerprint".into(),
            "trivy_scan".into(),
        ];
        assert!(c.validate().0.is_empty(), "{:?}", c.validate().0);
    }

    #[test]
    fn pricing_any_configured_counts_a_single_tier() {
        assert!(!Pricing::default().any_configured());
        let p = Pricing {
            strong_output: 0.5,
            ..Default::default()
        };
        assert!(p.any_configured());
    }

    #[test]
    fn loopback_http_warns_not_errors() {
        let mut c = Config::default();
        c.provider.base_url = "http://127.0.0.1:11434/v1".into();
        let (e, w) = c.validate();
        assert!(e.is_empty());
        assert_eq!(w.len(), 1);
    }
}
