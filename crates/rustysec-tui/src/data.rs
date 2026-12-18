//! Read models + loader (Phase 9 §5.5, §6.1). Every screen reads
//! through the same storage/tools/report APIs the CLI uses; the TUI
//! adds no policy logic and browsing spends zero tokens (no provider
//! is ever constructed here). Loads happen on entry/refresh only —
//! no polling (D9-11).

use rustysec_core::Config;
use rustysec_report::knowledge::{CoverageInputs, CoverageReport, PrioritizedFinding};
use rustysec_report::model::{
    EvidenceMeta, ReportData, ReportFormat, ReportOptions, ReportType, assemble,
};
use rustysec_report::render::{redaction_gate, render};
use rustysec_report::synthesis::EngagementSynthesis;
use rustysec_storage::{FindingFilter, FindingRow, SessionRow, Store, TaskRow, TaskSummaryRow};
use rustysec_tools::external::{ExternalSettings, adapter_presence, descriptors};
use rustysec_tools::registry::phase2_registry;
use rustysec_tools::scope::NetworkScope;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Caps disclosed in the UI when hit (same spirit as CLI list caps).
pub const SESSION_CAP: u64 = 200;
pub const FINDING_CAP: u64 = 500;

/// Provider Setup status for the Dashboard panel. Masked only:
/// the key value never enters the TUI snapshot.
#[derive(Debug, Clone)]
pub struct ProviderSetupData {
    pub base_url: String,
    pub cheap: String,
    pub standard: String,
    pub strong: String,
    pub default_tier: String,
    pub api_key_env: String,
    /// env | file | none
    pub key_source: String,
    pub config_path: String,
    pub credential_path: String,
    pub credential_error: Option<String>,
}

impl Default for ProviderSetupData {
    fn default() -> Self {
        ProviderSetupData {
            base_url: "https://api.example.com/v1".into(),
            cheap: "cheap-model-name".into(),
            standard: "standard-model-name".into(),
            strong: "strong-model-name".into(),
            default_tier: "standard".into(),
            api_key_env: "RUSTYSEC_API_KEY".into(),
            key_source: "none".into(),
            config_path: "~/.config/rustysec/config.toml".into(),
            credential_path: "~/.config/rustysec/credentials.toml".into(),
            credential_error: None,
        }
    }
}

/// Models fetched from the provider for Provider Setup step 2.
/// `error` set means the fetch failed and the form must offer
/// manual model entry instead of a picker.
#[derive(Debug, Clone, Default)]
pub struct ProviderModelList {
    pub models: Vec<String>,
    pub total: usize,
    pub truncated: bool,
    pub error: Option<String>,
}

impl ProviderSetupData {
    pub fn key_set(&self) -> bool {
        self.key_source != "none"
    }
    pub fn needs_setup(&self) -> bool {
        !self.key_set()
            || self.base_url.contains("api.example.com")
            || [&self.cheap, &self.standard, &self.strong]
                .iter()
                .any(|m| m.ends_with("-model-name"))
            || self.credential_error.is_some()
    }
    pub fn model_label(&self) -> String {
        let model = match self.default_tier.as_str() {
            "cheap" => &self.cheap,
            "strong" => &self.strong,
            _ => &self.standard,
        };
        format!("{} ({})", model, self.default_tier)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DashboardData {
    pub provider: ProviderSetupData,
    pub latest_session_id: Option<String>,
    pub latest_session_used: u64,
    pub latest_task_id: Option<String>,
    pub latest_task_used: u64,
    /// All-time totals, never compared to per-session/task caps
    /// (Phase 4 labeling discipline).
    pub all_time_calls: u64,
    pub all_time_input: u64,
    pub all_time_output: u64,
    pub all_time_cached: u64,
    pub all_time_cost_usd: f64,
    /// False means no model pricing is configured: every cost
    /// surface must say `cost n/a`, never `$0`.
    pub pricing_configured: bool,
    /// (phase, used tokens in latest task, calls all-time)
    pub by_phase: Vec<(String, u64, u64)>,
    pub cache_entries: u64,
    pub cache_hits: u64,
    pub cache_bytes: u64,
    pub recent_sessions: Vec<SessionRow>,
    pub db_present: bool,
}

#[derive(Debug, Clone)]
pub struct ToolRow {
    pub tool: String,
    pub binary: String,
    pub risk_class: String,
    pub cache_class: String,
    pub availability: String,
    pub available: bool,
    pub install_hint: String,
}

/// Auth profile row (labels/expiry only; values never rendered).
#[derive(Debug, Clone)]
pub struct AuthRow {
    pub label: String,
    pub kind: String,
    pub expiry: String,
    pub hosts: Vec<String>,
}

/// One bound proof row for the proof viewer (Wave F): redacted
/// quote/source/capture only, never raw traffic.
#[derive(Debug, Clone)]
pub struct ProofView {
    pub finding_id: String,
    pub proof_id: String,
    pub source: String,
    pub capture_id: Option<String>,
    pub verbatim_quote: Option<String>,
    pub captured_at: String,
    pub retest_verdict: Option<String>,
}

/// Wave F engagement view data: engagement list + deterministic
/// synthesis (coverage/proof/chains/prioritized intents) + proof rows.
#[derive(Debug, Clone, Default)]
pub struct EngagementData {
    /// (name, status) in store order.
    pub engagements: Vec<(String, String)>,
    pub selected: Option<String>,
    pub synthesis: Option<EngagementSynthesis>,
    pub proof: Vec<ProofView>,
    /// bb-methodology Wave A Engage header (BM-1/BM-4): first line
    /// of hunt notes + Define/Select/route of the latest session.
    pub engagement_type: Option<String>,
    pub platform: Option<String>,
    pub definition_line: Option<String>,
    /// bb-methodology Wave B Engage state (BM-6..BM-8).
    pub phase: Option<String>,
    pub phase_reason: Option<String>,
    pub effort_line: Option<String>,
    pub asset_phase_counts: Vec<(String, u64)>,
    /// Pending interest pause: (asset_id, asset, score, reasons).
    pub pending_pause: Option<(String, String, i64, String)>,
    pub rotation_prompts_due: Vec<String>,
    pub negative_results: u64,
    /// bb-methodology Wave F Engage state (BM-22/BM-23): latest
    /// pushback plan/report + deep-coverage state lines.
    pub pushback_line: Option<String>,
    pub deep_line: Option<String>,
    /// Wave D triage gate view: latest gate verdicts for this
    /// engagement's findings (kind=verdict lines).
    pub triage_lines: Vec<String>,
    /// Honest manual/gap coverage classes with open cells.
    pub gap_support_line: Option<String>,
}

/// One not-yet-a-finding candidate for the Findings screen.
/// Candidates are hypotheses/signals needing proof; rendering one
/// must never imply a validated finding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CandidateView {
    pub id: String,
    pub title: String,
    pub state: String,
    pub class: String,
    pub signal: String,
    pub next_step: String,
}

/// Honest cost label shared by Dashboard/Agent/detail surfaces.
pub fn cost_label(pricing_configured: bool, cost_usd: f64, decimals: usize) -> String {
    if pricing_configured {
        format!("est. cost ${cost_usd:.decimals$}")
    } else {
        "cost n/a (pricing not configured)".to_string()
    }
}

/// Findings + Wave D knowledge bundle (prioritization/coverage).
#[derive(Debug, Clone, Default)]
pub struct FindingsBundle {
    pub findings: Vec<FindingRow>,
    pub candidates: Vec<CandidateView>,
    pub prioritized: Vec<PrioritizedFinding>,
    pub coverage: CoverageReport,
    /// Wave F proof rows by finding id (proof viewer).
    pub proof: BTreeMap<String, Vec<ProofView>>,
}

#[derive(Debug, Clone)]
pub struct ScopeData {
    pub name: Option<String>,
    pub source: Option<String>,
    pub allowlist: Vec<String>,
    pub exclusions: Vec<String>,
    pub allowed_risk_classes: Vec<String>,
    pub rate_limit_per_target_per_minute: Option<u64>,
    pub engagement_type: Option<String>,
    pub platform: Option<String>,
    /// Required research headers (name, value). Values are the
    /// operator's own research identity, needed to prefill the
    /// Scope Setup form; panels render names only.
    pub required_headers: Vec<(String, String)>,
    pub required_user_agent: Option<String>,
    pub hash: String,
    /// The matcher itself: the scope-test input calls
    /// `NetworkScope::verdict`, the same code the gate uses.
    pub scope: NetworkScope,
}

impl ScopeData {
    pub fn from_scope(scope: &NetworkScope, source: Option<String>) -> ScopeData {
        let program = scope.program.as_ref();
        ScopeData {
            name: scope.name.clone(),
            source,
            allowlist: scope.allowlist_raw().to_vec(),
            exclusions: scope.exclusions_raw().to_vec(),
            allowed_risk_classes: scope
                .allowed_risk_classes
                .iter()
                .map(|c| c.as_str().to_string())
                .collect(),
            rate_limit_per_target_per_minute: scope.rate_limit_per_target_per_minute,
            engagement_type: scope.engagement_type.clone(),
            platform: program.and_then(|p| p.platform.clone()),
            required_headers: program
                .map(|p| {
                    p.required_headers
                        .iter()
                        .map(|h| (h.name.clone(), h.value.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            required_user_agent: program.and_then(|p| p.required_user_agent.clone()),
            hash: scope.hash.clone(),
            scope: scope.clone(),
        }
    }
}

/// Scope Setup step-5 preview from the backend (Phase A
/// `preview_scope`): rendered TOML + semantic diff (header names
/// only in the diff). The rendered TOML is the operator's own
/// file content, shown for explicit confirmation before save.
#[derive(Clone, PartialEq, Eq)]
pub struct ScopePreviewData {
    pub path: String,
    pub rendered: String,
    pub diff_text: String,
    pub hash: String,
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for ScopePreviewData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Rendered TOML may carry required-header values.
        f.debug_struct("ScopePreviewData")
            .field("path", &self.path)
            .field("rendered", &"[redacted]")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReportPreview {
    pub report_type: String,
    pub format: String,
    pub text: String,
    pub size_bytes: usize,
    pub findings_total: u64,
    pub truncated: bool,
    pub total_matching: u64,
    pub completeness_errors: Vec<String>,
    pub completeness_warnings: Vec<String>,
    /// Secret-pattern class that would block export, if any (D8-12).
    pub redaction_gate: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SessionDetail {
    pub session_id: String,
    pub tasks: Vec<TaskRow>,
    pub summaries: Vec<TaskSummaryRow>,
}

/// Everything the read-only screens render. `tools` is `None` until
/// the Tools screen is first entered (version probes can take
/// seconds; they must not delay the first frame).
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub dashboard: DashboardData,
    pub sessions: Vec<SessionRow>,
    pub findings: Vec<FindingRow>,
    pub tools: Option<Vec<ToolRow>>,
    /// Fuzzing wordlist readiness line (source + SecLists guidance).
    pub tools_wordlist: Option<String>,
    pub prioritized: Vec<PrioritizedFinding>,
    pub coverage: CoverageReport,
    pub proof: BTreeMap<String, Vec<ProofView>>,
    pub engagement: EngagementData,
    pub auth_profiles: Vec<AuthRow>,
    pub scope: Option<ScopeData>,
    /// A scope file the CLI found nearby but did not activate.
    /// It is not enforced until the operator explicitly activates
    /// it (Dashboard Enter/e); `s` still means Scope Setup.
    pub inactive_scope_path: Option<String>,
    pub candidates: Vec<CandidateView>,
    pub report: ReportPreview,
}

/// A partial reload produced by a refresh effect.
#[derive(Debug, Clone)]
pub enum DataPatch {
    Dashboard(Box<DashboardData>),
    Sessions(Vec<SessionRow>),
    Findings(FindingsBundle),
    Engagement(Box<EngagementData>),
    Auth(Vec<AuthRow>),
    Tools(Vec<ToolRow>, Option<String>),
    Report(ReportPreview),
    SessionDetail(SessionDetail),
    /// Reload failed; message shown in the footer, old data kept.
    Error(String),
    /// Informational footer message, data unchanged.
    Notice(String),
}

/// Loader handles assembled by the CLI (config already validated,
/// scope already parsed, budget limits already resolved from global
/// flags). The TUI crate never re-derives policy from raw flags.
pub struct Loader {
    pub config: Config,
    pub provider: ProviderSetupData,
    pub db_path: PathBuf,
    pub external: ExternalSettings,
    pub scope: Option<NetworkScope>,
    pub scope_source: Option<String>,
    pub inactive_scope_path: Option<String>,
    pub pricing_configured: bool,
    pub mode: String,
}

fn proof_views<'a>(
    store: &Store,
    finding_ids: impl Iterator<Item = &'a str>,
) -> BTreeMap<String, Vec<ProofView>> {
    let mut out: BTreeMap<String, Vec<ProofView>> = BTreeMap::new();
    for finding_id in finding_ids {
        let retest = store
            .list_retests(finding_id)
            .unwrap_or_default()
            .last()
            .map(|r| r.verdict.clone());
        let rows: Vec<ProofView> = store
            .list_proof(finding_id)
            .unwrap_or_default()
            .into_iter()
            .map(|p| ProofView {
                finding_id: finding_id.to_string(),
                proof_id: p.id,
                source: p.source,
                capture_id: p.capture_id,
                verbatim_quote: p.verbatim_quote,
                captured_at: p.captured_at,
                retest_verdict: retest.clone(),
            })
            .collect();
        if !rows.is_empty() {
            out.insert(finding_id.to_string(), rows);
        }
    }
    out
}

impl Loader {
    fn open_store(&self) -> Result<Option<Store>, String> {
        // Like `rustysec usage`: browsing a fresh install must not
        // create a database as a side effect.
        if !self.db_path.exists() {
            return Ok(None);
        }
        Store::open(&self.db_path)
            .map(Some)
            .map_err(|e| e.to_string())
    }

    pub fn scope_data(&self) -> Option<ScopeData> {
        self.scope
            .as_ref()
            .map(|scope| ScopeData::from_scope(scope, self.scope_source.clone()))
    }

    pub fn load_dashboard(&self) -> Result<DashboardData, String> {
        let Some(store) = self.open_store()? else {
            return Ok(DashboardData {
                provider: self.provider.clone(),
                pricing_configured: self.pricing_configured,
                ..Default::default()
            });
        };
        let rows = store.usage_rows(None).map_err(|e| e.to_string())?;
        let totals = rustysec_storage::totals_of(&rows);
        // Latest session/task by usage recency, exactly as `usage`
        // labels them; all-time stays separate from caps.
        let latest_session_id = rows
            .iter()
            .max_by(|a, b| a.created_at.cmp(&b.created_at))
            .map(|r| r.session_id.clone());
        let latest_task_id = rows
            .iter()
            .filter(|r| Some(&r.session_id) == latest_session_id.as_ref())
            .max_by(|a, b| a.created_at.cmp(&b.created_at))
            .map(|r| r.task_id.clone());
        let sum = |pred: &dyn Fn(&rustysec_storage::UsageRow) -> bool| -> u64 {
            rows.iter()
                .filter(|r| pred(r))
                .map(|r| r.input_tokens + r.output_tokens)
                .sum()
        };
        let latest_session_used = sum(&|r| Some(&r.session_id) == latest_session_id.as_ref());
        let latest_task_used = sum(&|r| {
            Some(&r.session_id) == latest_session_id.as_ref()
                && Some(&r.task_id) == latest_task_id.as_ref()
        });
        let mut by_phase: Vec<(String, u64, u64)> = Vec::new();
        for group in store.usage_by_phase(None).map_err(|e| e.to_string())? {
            let latest_task_phase_used = sum(&|r| {
                r.phase == group.key
                    && Some(&r.session_id) == latest_session_id.as_ref()
                    && Some(&r.task_id) == latest_task_id.as_ref()
            });
            by_phase.push((group.key, latest_task_phase_used, group.totals.calls));
        }
        let cache = store
            .cache_stats(&rustysec_core::now_rfc3339())
            .unwrap_or_default();
        Ok(DashboardData {
            provider: self.provider.clone(),
            latest_session_id,
            latest_session_used,
            latest_task_id,
            latest_task_used,
            all_time_calls: totals.calls,
            all_time_input: totals.input_tokens,
            all_time_output: totals.output_tokens,
            all_time_cached: totals.cached_tokens,
            all_time_cost_usd: totals.estimated_cost_usd,
            pricing_configured: self.pricing_configured,
            by_phase,
            cache_entries: cache.entries,
            cache_hits: cache.hits,
            cache_bytes: cache.total_bytes,
            recent_sessions: store
                .list_sessions(true, None, 5)
                .map_err(|e| e.to_string())?,
            db_present: true,
        })
    }

    pub fn load_sessions(&self) -> Result<Vec<SessionRow>, String> {
        match self.open_store()? {
            Some(store) => store
                .list_sessions(true, None, SESSION_CAP)
                .map_err(|e| e.to_string()),
            None => Ok(Vec::new()),
        }
    }

    /// Auth profiles from the vault beside the database
    /// (label/kind/expiry/hosts only; material never read here).
    pub fn load_auth_profiles(&self) -> Vec<AuthRow> {
        let Some(data_dir) = self.db_path.parent() else {
            return Vec::new();
        };
        let now = rustysec_tools::cache::now_epoch_seconds();
        rustysec_tools::auth::AuthVault::new(data_dir)
            .list()
            .unwrap_or_default()
            .iter()
            .map(|m| AuthRow {
                label: m.label.clone(),
                kind: m.kind.as_str().to_string(),
                expiry: rustysec_tools::auth::expiry_phrase(m.expires_at_epoch, now),
                hosts: m.hosts.clone(),
            })
            .collect()
    }

    fn coverage_inputs(&self, store: Option<&Store>) -> (CoverageInputs, Vec<String>) {
        let executions = store
            .and_then(|s| s.tool_executions_for_sessions(&[]).ok())
            .unwrap_or_default();
        let mut executed_tools: Vec<String> = executions.iter().map(|e| e.tool.clone()).collect();
        executed_tools.sort(); // duplicates preserved: coverage renders run counts
        let auth_used = executions
            .iter()
            .any(|e| e.args_redacted_json.contains("auth_profile"));
        let presence = adapter_presence(&self.external);
        let db = rustysec_tools::wave_b::trivy_db_status(&self.external);
        let memory_texts: Vec<String> = store
            .and_then(|s| s.list_memory(None, false, 100).ok())
            .unwrap_or_default()
            .iter()
            .map(|m| format!("{} {}", m.title, m.body_redacted))
            .collect();
        (
            CoverageInputs {
                executed_tools,
                available_tools: presence
                    .iter()
                    .filter(|(_, present)| *present)
                    .map(|(tool, _)| (*tool).to_string())
                    .collect(),
                missing_tools: presence
                    .iter()
                    .filter(|(_, present)| !*present)
                    .map(|(tool, _)| (*tool).to_string())
                    .collect(),
                routed_skills: Vec::new(),
                auth_used,
                report_generated: false,
                trivy_freshness: Some(if db["present"].as_bool() == Some(true) {
                    format!(
                        "operator-provisioned trivy DB present, age {} day(s){}",
                        db["age_days"]
                            .as_u64()
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "unknown".into()),
                        if db["stale"].as_bool() == Some(true) {
                            ", STALE"
                        } else {
                            ""
                        }
                    )
                } else {
                    "trivy DB not provisioned".to_string()
                }),
            },
            memory_texts,
        )
    }

    pub fn load_findings_bundle(&self) -> Result<FindingsBundle, String> {
        let store = self.open_store()?;
        let findings = match &store {
            Some(store) => store
                .list_findings(&FindingFilter {
                    limit: Some(FINDING_CAP),
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        let (inputs, memory_texts) = self.coverage_inputs(store.as_ref());
        let proof = match &store {
            Some(store) => proof_views(store, findings.iter().map(|f| f.id.as_str())),
            None => BTreeMap::new(),
        };
        let candidates = match &store {
            Some(store) => store
                .list_candidates(None, None)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|row| {
                    let stored_next = row
                        .original_signal
                        .as_deref()
                        .and_then(|signal| {
                            signal.split("next:").nth(1).map(|n| n.trim().to_string())
                        })
                        .filter(|n| !n.is_empty());
                    let next_step = match row.state.as_str() {
                        "hypothesis" => "collect a safe signal or reject",
                        "signal" => "reproduce safely; do not report yet",
                        "reproduced" => "prove chain / minimum impact",
                        "chain-proven" => "run the 7-question gate",
                        "7q-passed" => "finish report-ready checks",
                        "report-ready" => "review and report",
                        "rejected" | "retracted" => "closed; history only",
                        _ => "review candidate state",
                    };
                    let signal = match (row.original_signal, row.asset) {
                        (Some(signal), Some(asset)) => format!("{signal} @ {asset}"),
                        (Some(signal), None) => signal,
                        (None, Some(asset)) => asset,
                        (None, None) => "no signal recorded".to_string(),
                    };
                    CandidateView {
                        id: row.id,
                        title: row.title,
                        state: row.state,
                        class: row.vuln_class.unwrap_or_else(|| "unclassified".to_string()),
                        signal,
                        next_step: stored_next.unwrap_or_else(|| next_step.to_string()),
                    }
                })
                .collect(),
            None => Vec::new(),
        };
        Ok(FindingsBundle {
            candidates,
            prioritized: rustysec_report::knowledge::prioritize(&findings, &memory_texts, 10),
            coverage: rustysec_report::knowledge::coverage(&findings, &inputs),
            findings,
            proof,
        })
    }

    pub fn load_findings(&self) -> Result<Vec<FindingRow>, String> {
        match self.open_store()? {
            Some(store) => store
                .list_findings(&FindingFilter {
                    limit: Some(FINDING_CAP),
                    ..Default::default()
                })
                .map_err(|e| e.to_string()),
            None => Ok(Vec::new()),
        }
    }

    pub fn load_session_detail(&self, session_id: &str) -> Result<SessionDetail, String> {
        let store = self
            .open_store()?
            .ok_or_else(|| "no database yet".to_string())?;
        Ok(SessionDetail {
            session_id: session_id.to_string(),
            tasks: store.session_tasks(session_id).map_err(|e| e.to_string())?,
            summaries: store
                .list_task_summaries(session_id, 100)
                .map_err(|e| e.to_string())?,
        })
    }

    /// Tools doctor: five external adapters (detection + version
    /// probes, same as `tools doctor`) plus built-in fs/git tools.
    pub fn load_tools(&self) -> (Vec<ToolRow>, Option<String>) {
        let mut rows: Vec<ToolRow> = descriptors(&self.external)
            .into_iter()
            .map(|d| ToolRow {
                tool: d.tool.to_string(),
                binary: d.binary.to_string(),
                risk_class: d.risk_class.as_str().to_string(),
                cache_class: d.cache_class.to_string(),
                availability: d.availability.label(),
                available: d.availability.is_available(),
                install_hint: d.install_hint.to_string(),
            })
            .collect();
        let registry = phase2_registry();
        for name in registry.names() {
            if let Some(spec) = registry.spec(name) {
                rows.push(ToolRow {
                    tool: spec.name.to_string(),
                    binary: "built-in".to_string(),
                    risk_class: spec.risk_class.as_str().to_string(),
                    cache_class: "local".to_string(),
                    availability: "built-in".to_string(),
                    available: true,
                    install_hint: String::new(),
                });
            }
        }
        let status = rustysec_tools::wave_b::ffuf_wordlist_status(&self.external);
        let guidance = status["install_guidance"].as_str().unwrap_or("");
        let wordlist_line = if status["ok"].as_bool() == Some(true) {
            let filtered = status["wordlist"]["filtered_entries"].as_u64().unwrap_or(0);
            let filtered_note = if filtered > 0 {
                format!(
                    " Filtered {filtered} invalid entr{} per-line (sample: {}); never executed.",
                    if filtered == 1 { "y" } else { "ies" },
                    status["wordlist"]["filtered_sample"]
                        .as_array()
                        .map(|items| items
                            .iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(", "))
                        .unwrap_or_default()
                )
            } else {
                String::new()
            };
            format!(
                "Fuzzing wordlist: READY — {} ({} usable entries, source: {}). ffuf + SecLists/custom wordlist are required for fuzzing.{}",
                status["wordlist"]["name"].as_str().unwrap_or("?"),
                status["wordlist"]["entries"].as_u64().unwrap_or(0),
                status["source_label"].as_str().unwrap_or("unknown"),
                filtered_note
            )
        } else if status["configured"].as_bool() == Some(true) {
            format!(
                "Fuzzing wordlist: NOT READY — {} invalid. {}",
                status["source_label"].as_str().unwrap_or("configured"),
                guidance
            )
        } else {
            format!(
                "Fuzzing wordlist: NOT READY — SecLists is required for fuzzing (no bundled fallback). {}",
                guidance
            )
        };
        (rows, Some(wordlist_line))
    }

    /// Report preview via rustysec-report assembly + renderer
    /// (deterministic, offline, zero LLM calls; D8-2). Export is a
    /// part-2 action through the Phase 8 CLI path.
    pub fn load_report(&self, report_type: &str, format: &str) -> Result<ReportPreview, String> {
        let report_type = ReportType::parse(report_type).unwrap_or(ReportType::Findings);
        let format = ReportFormat::parse(format).unwrap_or(ReportFormat::Markdown);
        let (findings, sessions, usage, evidence_meta) = match self.open_store()? {
            Some(store) => {
                let findings = store
                    .list_findings(&FindingFilter {
                        limit: Some(FINDING_CAP),
                        ..Default::default()
                    })
                    .map_err(|e| e.to_string())?;
                let mut evidence_meta: BTreeMap<String, EvidenceMeta> = BTreeMap::new();
                for f in &findings {
                    for ev_id in &f.evidence_ids {
                        if evidence_meta.contains_key(ev_id) {
                            continue;
                        }
                        let meta = match store.evidence_by_id(ev_id) {
                            Ok(Some(row)) => EvidenceMeta {
                                id: ev_id.clone(),
                                captured_at: Some(row.created_at),
                                ..Default::default()
                            },
                            _ => EvidenceMeta {
                                id: ev_id.clone(),
                                dangling: true,
                                ..Default::default()
                            },
                        };
                        evidence_meta.insert(ev_id.clone(), meta);
                    }
                }
                (
                    findings,
                    store
                        .list_sessions(true, None, 50)
                        .map_err(|e| e.to_string())?,
                    store.usage_rows(None).map_err(|e| e.to_string())?,
                    evidence_meta,
                )
            }
            None => (Vec::new(), Vec::new(), Vec::new(), BTreeMap::new()),
        };
        let opts = ReportOptions {
            report_type,
            author: self.config.reporting.author.clone(),
            scope_label: self.scope.as_ref().and_then(|s| s.name.clone()),
            scope_hash: self.scope.as_ref().map(|s| s.hash.clone()),
            mode: Some(self.mode.clone()),
            limit: FINDING_CAP as usize,
            generated_at: rustysec_core::now_rfc3339(),
            ..Default::default()
        };
        let (coverage_inputs, memory_texts) = match self.open_store()? {
            Some(store) => self.coverage_inputs(Some(&store)),
            None => self.coverage_inputs(None),
        };
        let report = assemble(
            ReportData {
                findings,
                sessions,
                usage,
                evidence_meta,
                coverage_inputs,
                memory_texts,
                ..Default::default()
            },
            &opts,
        );
        let text = render(&report, format);
        Ok(ReportPreview {
            report_type: report_type.as_str().to_string(),
            format: format.as_str().to_string(),
            size_bytes: text.len(),
            redaction_gate: redaction_gate(&text).map(|s| s.to_string()),
            findings_total: report.summary.findings_total,
            truncated: report.truncated,
            total_matching: report.total_matching,
            completeness_errors: report.completeness.errors.clone(),
            completeness_warnings: report.completeness.warnings.clone(),
            text,
        })
    }

    /// Wave F engagement view: list + synthesis + proof rows for
    /// the selected (or first active) engagement. Offline, zero
    /// tokens; browsing never creates a database.
    pub fn load_engagement(&self, selected: Option<&str>) -> Result<EngagementData, String> {
        let Some(store) = self.open_store()? else {
            return Ok(EngagementData::default());
        };
        let rows = store.list_engagements(true).map_err(|e| e.to_string())?;
        let engagements: Vec<(String, String)> = rows
            .iter()
            .map(|e| (e.name.clone(), e.status.clone()))
            .collect();
        let chosen = selected
            .filter(|name| rows.iter().any(|e| &e.name == name))
            .map(|name| name.to_string())
            .or_else(|| {
                rows.iter()
                    .find(|e| e.status == "active")
                    .or_else(|| rows.first())
                    .map(|e| e.name.clone())
            });
        let (synthesis, proof) = match &chosen {
            Some(name) => {
                let syn = rustysec_report::synthesis::from_store(&store, name)
                    .map_err(|e| e.to_string())?;
                let finding_ids: Vec<String> = store
                    .list_engagement_findings(&syn.engagement_id, None, 200)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|f| f.id)
                    .collect();
                let proof = proof_views(&store, finding_ids.iter().map(|id| id.as_str()))
                    .into_values()
                    .flatten()
                    .collect();
                (Some(syn), proof)
            }
            None => (None, Vec::new()),
        };
        let mut wave_b = (None, None, None, Vec::new(), None, Vec::new(), 0u64);
        let mut wave_f: (Option<String>, Option<String>, Vec<String>) = (None, None, Vec::new());
        let (engagement_type, platform, definition_line) = match &chosen {
            Some(name) => match store.get_engagement(name) {
                Ok(eng) => {
                    let definition_line = store
                        .latest_hunt_session(&eng.id)
                        .ok()
                        .flatten()
                        .map(|row| row.definition.summary_line());
                    let effort_line = eng
                        .engagement_type
                        .as_deref()
                        .and_then(|t| t.parse::<rustysec_core::methodology::EngagementType>().ok())
                        .map(|t| rustysec_core::methodology::effort_guidance(t).summary_line());
                    let mut counts: std::collections::BTreeMap<String, u64> =
                        std::collections::BTreeMap::new();
                    if let Ok(phases) = store.asset_phases(&eng.id) {
                        for phase in phases.values() {
                            *counts.entry(phase.clone()).or_default() += 1;
                        }
                    }
                    let pending_pause = store
                        .list_interest_pauses(&eng.id)
                        .unwrap_or_default()
                        .into_iter()
                        .find(|p| p.decision == "pending")
                        .map(|p| (p.asset_id, p.asset, p.score, p.reasons.join("; ")));
                    let timers = store.list_rotation_timers(&eng.id).unwrap_or_default();
                    let due = rustysec_core::methodology::due_rotation_prompts(
                        &timers
                            .iter()
                            .filter_map(|t| t.to_core())
                            .collect::<Vec<_>>(),
                        rustysec_tools::cache::now_epoch_seconds() as i64,
                    )
                    .iter()
                    .map(|d| d.summary_line())
                    .collect();
                    let negatives = store
                        .engagement_counts(&eng.id)
                        .map(|c| c.negative_results)
                        .unwrap_or(0);
                    wave_f = {
                        let pushback = store
                            .latest_wave_f_record(&eng.id, "pushback-report")
                            .ok()
                            .flatten()
                            .map(|r| format!("pushback reported: {}", r.summary))
                            .or_else(|| {
                                store
                                    .latest_wave_f_record(&eng.id, "pushback-plan")
                                    .ok()
                                    .flatten()
                                    .map(|r| format!("pushback planned: {}", r.summary))
                            });
                        let deep = store.deep_coverage_state(&eng.id).ok().map(|state| {
                            format!("deep-coverage: {state} (D offer/accept, X decline)")
                        });
                        let finding_ids: std::collections::BTreeSet<String> = store
                            .list_engagement_findings(&eng.id, None, 500)
                            .unwrap_or_default()
                            .into_iter()
                            .map(|f| f.id)
                            .collect();
                        let triage = store
                            .list_triage_records(None, None, None)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|r| {
                                r.finding_id
                                    .as_ref()
                                    .is_some_and(|id| finding_ids.contains(id))
                            })
                            .rev()
                            .take(4)
                            .map(|r| format!("triage {}={} {}", r.kind, r.verdict, r.summary))
                            .collect();
                        (pushback, deep, triage)
                    };
                    wave_b = (
                        Some(eng.phase.clone()),
                        Some(eng.phase_reason.clone()),
                        effort_line,
                        counts.into_iter().collect(),
                        pending_pause,
                        due,
                        negatives,
                    );
                    (eng.engagement_type, eng.program.platform, definition_line)
                }
                Err(_) => (None, None, None),
            },
            None => (None, None, None),
        };
        let (
            phase,
            phase_reason,
            effort_line,
            asset_phase_counts,
            pending_pause,
            rotation_prompts_due,
            negative_results,
        ) = wave_b;
        let gap_support_line = synthesis.as_ref().and_then(|syn| {
            let parts: Vec<String> = syn
                .coverage
                .by_class
                .iter()
                .filter(|(class, (tested, applicable))| {
                    applicable > tested && !rustysec_core::coverage::class_has_adapter(class)
                })
                .map(|(class, (tested, applicable))| {
                    format!(
                        "{class} [{}, {} gap]",
                        rustysec_core::coverage::class_support(class)
                            .status
                            .as_str(),
                        applicable - tested
                    )
                })
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(format!(
                    "manual/gap coverage (never fake-tested): {}",
                    parts.join(", ")
                ))
            }
        });
        let (pushback_line, deep_line, triage_lines) = wave_f;
        Ok(EngagementData {
            engagements,
            selected: chosen,
            synthesis,
            proof,
            engagement_type,
            platform,
            definition_line,
            phase,
            phase_reason,
            effort_line,
            asset_phase_counts,
            pending_pause,
            rotation_prompts_due,
            negative_results,
            pushback_line,
            deep_line,
            triage_lines,
            gap_support_line,
        })
    }

    /// Initial snapshot for the first frame. Tools stay unloaded
    /// (lazy) so version probes never delay startup.
    pub fn load_initial(&self, report_type: &str, report_format: &str) -> Snapshot {
        let bundle = self.load_findings_bundle().unwrap_or_default();
        Snapshot {
            dashboard: self.load_dashboard().unwrap_or_default(),
            sessions: self.load_sessions().unwrap_or_default(),
            findings: bundle.findings,
            prioritized: bundle.prioritized,
            coverage: bundle.coverage,
            proof: bundle.proof,
            engagement: self.load_engagement(None).unwrap_or_default(),
            auth_profiles: self.load_auth_profiles(),
            tools: None,
            tools_wordlist: None,
            scope: self.scope_data(),
            inactive_scope_path: self.inactive_scope_path.clone(),
            candidates: bundle.candidates,
            report: self
                .load_report(report_type, report_format)
                .unwrap_or_default(),
        }
    }
}
