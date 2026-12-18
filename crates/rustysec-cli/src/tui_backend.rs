//! Phase 9 TUI backend (CLI-owned): implements
//! `rustysec_tui::Backend` over the exact CLI machinery —
//! `prepare_chat` + `run_agent_task`/`plain_turn` for the agent
//! screen (chat + guided scan/audit forms, decision 0007),
//! phase6/phase8 action helpers for sessions/findings/report.
//! No TUI-only logic (parity §6.3); provider construction happens
//! only on submit, so browsing spends zero tokens.
//!
//! Threading: one backend thread per task holds the `ChatContext`
//! (session/history/gate persist across submits, like the REPL).
//! Events flow over the bounded/coalescing `EventBridge`; approvals
//! block on the modal bridge exactly like the CLI prompt blocks.

use crate::phase6_cli;
use crate::{
    ChatContext, ChatOptions, Cli, UiHooks, finish_chat_session, guided_audit_plan,
    guided_scan_plan_auth, plain_turn, prepare_chat, run_agent_task,
};
use rustysec_agent::{AgentEvent, CancelToken};
use rustysec_core::Mode;
use rustysec_tui::{
    ActionOutcome, ActionRequest, AgentUiEvent, ApprovalBridge, Backend, EventBridge,
    ProviderModelList, Screen, SubmitRequest,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Profile {
    Chat,
    Scan(Option<String>),
    Audit(std::path::PathBuf),
}

#[derive(Default)]
struct BackendState {
    ctx: Option<ChatContext>,
    profile: Option<Profile>,
    pending_session: Option<String>,
    current_session: Option<String>,
    track: Option<Arc<Mutex<UsageTrack>>>,
}

pub(crate) struct CliBackend {
    /// Mutex so Scope Setup save can bind the saved scope path
    /// for subsequent submits without restarting the TUI (SS-8).
    cli: Arc<Mutex<Cli>>,
    state: Arc<Mutex<BackendState>>,
    cancel: CancelToken,
    gate_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    running: Arc<AtomicBool>,
}

impl CliBackend {
    pub(crate) fn new(cli: Cli) -> Self {
        CliBackend {
            cli: Arc::new(Mutex::new(cli)),
            state: Arc::new(Mutex::new(BackendState::default())),
            cancel: CancelToken::new(),
            gate_cancel: Arc::new(Mutex::new(None)),
            running: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Default)]
struct UsageTrack {
    task_used: u64,
    session_prior: u64,
    task_limit: u64,
    /// Any pricing configured in config (cost-label honesty).
    pricing_configured: bool,
}

fn map_event(
    event: &AgentEvent,
    sink: &EventBridge,
    approvals: &ApprovalBridge,
    track: &Mutex<UsageTrack>,
) {
    match event {
        AgentEvent::Classification(c) => sink.send(AgentUiEvent::Classification(format!(
            "{} · tools={} · {}",
            c.category, c.needs_tools, c.reason
        ))),
        AgentEvent::ContextAssembled { segments, routing } => {
            if let Some(decision) = routing {
                sink.send(AgentUiEvent::Routing(if decision.selected.is_empty() {
                    "none".to_string()
                } else {
                    decision.selected.join(", ")
                }));
            }
            sink.send(AgentUiEvent::Context {
                segments: segments.len(),
                est_tokens: segments.iter().map(|s| s.est_tokens).sum(),
            });
        }
        AgentEvent::AssistantDelta(text) => sink.send_delta(text),
        AgentEvent::ToolProposed { tool, target } => sink.send(AgentUiEvent::ToolProposed {
            tool: tool.clone(),
            target: target.clone(),
        }),
        AgentEvent::ToolResult {
            envelope,
            approval_decision,
        } => {
            let mut summary = envelope.summary.clone();
            if envelope.counts.total > 0 {
                summary.push_str(&format!(
                    " ({} item(s), {} shown)",
                    envelope.counts.total, envelope.counts.shown
                ));
            }
            if let Some(age) = envelope.cache_age_seconds {
                summary.push_str(&format!(" · cache age {age}s"));
            }
            sink.send(AgentUiEvent::Envelope {
                tool: envelope.tool.clone(),
                status: envelope.status.as_str().to_string(),
                summary,
                target: envelope.target.clone(),
                evidence_id: envelope.evidence_id.clone(),
                cached: envelope.cached,
                approval_decision: approval_decision.clone(),
            });
        }
        AgentEvent::Usage { event, recorded } => {
            let (task_used, session_used, remaining, pricing_configured) = {
                let mut track = track.lock().unwrap();
                track.task_used += event.input_tokens + event.output_tokens;
                (
                    track.task_used,
                    track.session_prior + track.task_used,
                    track.task_limit.saturating_sub(track.task_used),
                    track.pricing_configured || recorded.priced,
                )
            };
            approvals.set_budget_remaining(Some(remaining));
            sink.send(AgentUiEvent::Usage {
                phase: event.phase.clone(),
                input_tokens: event.input_tokens,
                output_tokens: event.output_tokens,
                cached_tokens: event.cached_tokens,
                estimated: event.estimated,
                cost_usd: recorded.cost_usd,
                pricing_configured,
                task_used,
                session_used,
            });
        }
        AgentEvent::Budget(budget_event) => {
            use rustysec_token::BudgetEvent;
            let line = match budget_event {
                BudgetEvent::SoftWarning {
                    which,
                    limit,
                    used,
                    fraction,
                } => format!(
                    "warning: {} {used}/{limit} tokens ({:.0}%)",
                    which.as_str(),
                    fraction * 100.0
                ),
                BudgetEvent::HardExceeded { which, limit, used } => {
                    format!("exhausted: {} {used}/{limit} tokens", which.as_str())
                }
            };
            sink.send(AgentUiEvent::Budget(line));
        }
    }
}

impl Backend for CliBackend {
    fn submit(
        &mut self,
        request: SubmitRequest,
        sink: EventBridge,
        approvals: ApprovalBridge,
    ) -> Result<(), String> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err("a task is already running".to_string());
        }
        self.cancel.reset();
        let cli = self.cli.clone();
        let state = self.state.clone();
        let cancel = self.cancel.clone();
        let gate_cancel = self.gate_cancel.clone();
        let running = self.running.clone();
        std::thread::spawn(move || {
            crate::SUPPRESS_STDERR_NOTICES.with(|q| q.set(true));
            // Snapshot the CLI flags (incl. any scope saved via
            // Scope Setup) for this submit.
            let cli = cli.lock().unwrap().for_tui_backend();
            let result = run_submit(
                &cli,
                &state,
                &cancel,
                &gate_cancel,
                request,
                &sink,
                &approvals,
            );
            if let Err(message) = result {
                sink.send(AgentUiEvent::Failed(message));
            }
            running.store(false, Ordering::SeqCst);
        });
        Ok(())
    }

    fn cancel(&mut self) {
        self.cancel.cancel();
        if let Some(flag) = self.gate_cancel.lock().unwrap().as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }

    fn action(&mut self, action: ActionRequest) -> Result<ActionOutcome, String> {
        crate::SUPPRESS_STDERR_NOTICES.with(|q| q.set(true));
        phase6_cli::WRITE_OUT_QUIET.with(|q| q.set(true));
        let result = self.action_inner(action);
        phase6_cli::WRITE_OUT_QUIET.with(|q| q.set(false));
        crate::SUPPRESS_STDERR_NOTICES.with(|q| q.set(false));
        result
    }

    fn shutdown(&mut self) {
        self.cancel();
        if let Ok(mut state) = self.state.try_lock()
            && let Some(ctx) = state.ctx.take()
        {
            finish_chat_session(&ctx, &Ok(0));
        }
    }
}

impl CliBackend {
    fn action_inner(&mut self, action: ActionRequest) -> Result<ActionOutcome, String> {
        if self.running.load(Ordering::SeqCst) {
            return Err("task running; actions are available when it finishes".to_string());
        }
        let mut cli_guard = self.cli.lock().unwrap();
        let cli = &mut *cli_guard;
        let err = |e: crate::CliError| format!("{} (exit {})", e.message, e.code);
        match action {
            ActionRequest::SessionResume { id } => {
                // Offline pre-checks now; full resume validation
                // repeats in prepare_chat on submit, before any
                // provider call (D6-3/D6-4).
                let (_loaded, store) = phase6_cli::open_store(cli).map_err(err)?;
                let session = store
                    .get_session(&id)
                    .map_err(|e| err(phase6_cli::storage_err(e)))?;
                let prior = store
                    .session_totals(&session.id)
                    .map(|t| t.input_tokens + t.output_tokens)
                    .unwrap_or(0);
                let scope_note = match (&session.scope_hash, &cli.scope) {
                    (Some(_), Some(path)) => {
                        let text = std::fs::read_to_string(path)
                            .map_err(|e| format!("cannot read scope file: {e}"))?;
                        let scope = rustysec_tools::scope::NetworkScope::parse(&text)
                            .map_err(|e| format!("invalid scope file: {e}"))?;
                        if Some(&scope.hash) != session.scope_hash.as_ref() {
                            return Err(format!(
                                "resume blocked: supplied scope hash does not match session {} stored scope hash (D6-3); zero provider calls made",
                                session.id
                            ));
                        }
                        "scope hash matches"
                    }
                    (Some(_), None) => {
                        "LOCAL-ONLY resume: no scope re-supplied, network-active tools blocked"
                    }
                    _ => "unscoped session",
                };
                let mut state = self.state.lock().unwrap();
                if let Some(ctx) = state.ctx.take() {
                    finish_chat_session(&ctx, &Ok(0));
                }
                state.profile = None;
                state.pending_session = Some(session.id.clone());
                state.current_session = Some(session.id.clone());
                Ok(ActionOutcome {
                    notice: format!(
                        "resuming session {} ({} task(s), prior tokens={prior}, {scope_note}; approvals not carried) — type a prompt to continue",
                        session.id, session.task_count
                    ),
                    refresh: Some(Screen::Sessions),
                    session_id: Some(session.id),
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::SessionRename { id, title } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::session_rename(&store, &id, &title).map_err(err)?,
                    refresh: Some(Screen::Sessions),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::SessionArchive { id, archived } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::session_archive(&store, &id, archived).map_err(err)?,
                    refresh: Some(Screen::Sessions),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::SessionDelete { id, with_findings } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let (notice, _report) =
                    phase6_cli::session_delete(&store, &id, with_findings).map_err(err)?;
                let mut state = self.state.lock().unwrap();
                if state.current_session.as_deref() == Some(id.as_str())
                    || state.pending_session.as_deref() == Some(id.as_str())
                {
                    if let Some(ctx) = state.ctx.take() {
                        finish_chat_session(&ctx, &Ok(0));
                    }
                    state.profile = None;
                    state.current_session = None;
                    state.pending_session = None;
                }
                Ok(ActionOutcome {
                    notice,
                    refresh: Some(Screen::Sessions),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::SessionExport { id, out } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::session_export(&store, &id, &out, false).map_err(err)?,
                    refresh: None,
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::FindingStatus {
                id,
                status,
                evidence,
                notes,
            } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::finding_status(
                        &store,
                        &id,
                        &status,
                        evidence.as_deref(),
                        notes.as_deref(),
                    )
                    .map_err(err)?,
                    refresh: Some(Screen::Findings),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::FindingExport { format, out } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::findings_export(&store, &format, &out).map_err(err)?,
                    refresh: None,
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::FindingValidate { id } => {
                let (loaded, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: crate::phase10_cli::findings_validate_capture(
                        cli, &loaded, &store, &id,
                    )
                    .map_err(err)?,
                    refresh: Some(Screen::Findings),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::AuthForget { label } => {
                let loaded = crate::load_config(cli).map_err(err)?;
                crate::require_valid(&loaded).map_err(err)?;
                rustysec_tools::auth::AuthVault::new(&loaded.paths.data_dir).forget(&label)?;
                Ok(ActionOutcome {
                    notice: format!("auth profile '{label}' forgotten (material deleted)"),
                    refresh: Some(Screen::Auth),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::IntentApprove { id } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let row = store
                    .approve_intent(&id)
                    .map_err(|e| err(phase6_cli::storage_err(e)))?;
                Ok(ActionOutcome {
                    notice: format!(
                        "intent {} approved (queue state only; intrusive tool calls still approve-each at the gate)",
                        row.id
                    ),
                    refresh: Some(Screen::Engagement),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::IntentSkip { id } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let row = store
                    .skip_intent(&id)
                    .map_err(|e| err(phase6_cli::storage_err(e)))?;
                Ok(ActionOutcome {
                    notice: format!("intent {} skipped", row.id),
                    refresh: Some(Screen::Engagement),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::InterestPauseDecision {
                engagement,
                asset_id,
                decision,
            } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let parsed: rustysec_core::methodology::InterestDecision = decision
                    .parse()
                    .map_err(|e: String| err(crate::CliError::new(2, e)))?;
                let row = store
                    .decide_interest_pause(&engagement, &asset_id, parsed)
                    .map_err(|e| err(phase6_cli::storage_err(e)))?;
                Ok(ActionOutcome {
                    notice: format!(
                        "interest pause {} [{}] -> {} (resume: rustysec hunt resume {})",
                        row.asset, row.score, row.decision, engagement
                    ),
                    refresh: Some(Screen::Engagement),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::PushbackPlan { engagement } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let outcome =
                    crate::wave_f_cli::run_pushback(&store, &engagement, "find more", &[], None)
                        .map_err(err)?;
                Ok(ActionOutcome {
                    notice: format!(
                        "pushback plan: skills [{}], {} re-attack intent(s) proposed{}; report via `engagement pushback {engagement} --report` after negatives",
                        outcome.plan.skills.join(", "),
                        outcome.intents_proposed.len(),
                        if outcome.intent_refusals.is_empty() {
                            String::new()
                        } else {
                            format!("; refusals: {}", outcome.intent_refusals.join("; "))
                        }
                    ),
                    refresh: Some(Screen::Engagement),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::DeepCoverage {
                engagement,
                decision,
            } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let action = match decision.as_str() {
                    "offer" => crate::wave_f_cli::DeepAction::Offer {
                        material_change: false,
                    },
                    "accept" => crate::wave_f_cli::DeepAction::Accept,
                    "decline" => crate::wave_f_cli::DeepAction::Decline,
                    other => {
                        return Err(err(crate::CliError::new(
                            2,
                            format!("unknown deep-coverage decision '{other}'"),
                        )));
                    }
                };
                let notice = crate::wave_f_cli::run_deep(&store, &engagement, &action, false)
                    .map_err(err)?;
                Ok(ActionOutcome {
                    notice,
                    refresh: Some(Screen::Engagement),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::ProviderSave {
                base_url,
                model,
                api_key,
            } => {
                let loaded = crate::load_config(cli).map_err(err)?;
                let config_path =
                    crate::provider_setup::setup_config_path(cli.config.as_deref(), &loaded);
                // One chosen model for every tier (approved flow).
                let outcome = crate::provider_setup::save_setup(
                    &config_path,
                    &base_url,
                    &model,
                    &model,
                    &model,
                    api_key.as_deref(),
                )?;
                // Reload so the panel shows effective values
                // (env/project overrides disclosed via status).
                let reloaded = crate::load_config(cli).map_err(err)?;
                let status = crate::provider_setup::status(&reloaded, cli.config.as_deref());
                Ok(ActionOutcome {
                    notice: format!(
                        "provider saved: {} · model {} (cheap/standard/strong) · api key {} (source: {}){}{}",
                        status.base_url,
                        model,
                        if status.key_set() {
                            crate::provider_setup::MASKED
                        } else {
                            "not set"
                        },
                        status.key_source.as_str(),
                        if outcome.key_saved {
                            " · key written to credential file (0600)"
                        } else {
                            ""
                        },
                        outcome
                            .backup
                            .as_ref()
                            .map(|b| format!(" · config backup {}", b.display()))
                            .unwrap_or_default()
                    ),
                    refresh: None,
                    session_id: None,
                    provider: Some(crate::provider_setup_data(&status, &reloaded)),
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::ProviderFetchModels { base_url, api_key } => {
                let loaded = crate::load_config(cli).map_err(err)?;
                let config_path =
                    crate::provider_setup::setup_config_path(cli.config.as_deref(), &loaded);
                let status = crate::provider_setup::status(&loaded, cli.config.as_deref());
                // Fetch failure is not a dead end: it folds into
                // step 2 as manual model entry, error disclosed.
                let (notice, provider_models) = match crate::provider_setup::fetch_models_setup(
                    &loaded,
                    &config_path,
                    &base_url,
                    api_key.as_deref(),
                ) {
                    Ok(list) => (
                        format!(
                            "provider models fetched: {} listed{} · choose one for all tiers",
                            list.total,
                            if list.truncated {
                                format!(" (showing first {})", list.models.len())
                            } else {
                                String::new()
                            }
                        ),
                        ProviderModelList {
                            models: list.models,
                            total: list.total,
                            truncated: list.truncated,
                            error: None,
                        },
                    ),
                    Err(e) => (
                        format!("provider model fetch failed: {e} · manual entry"),
                        ProviderModelList {
                            models: Vec::new(),
                            total: 0,
                            truncated: false,
                            error: Some(e),
                        },
                    ),
                };
                Ok(ActionOutcome {
                    notice,
                    refresh: None,
                    session_id: None,
                    provider: Some(crate::provider_setup_data(&status, &loaded)),
                    provider_models: Some(provider_models),
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::ProviderRemoveKey => {
                let loaded = crate::load_config(cli).map_err(err)?;
                let config_path =
                    crate::provider_setup::setup_config_path(cli.config.as_deref(), &loaded);
                let credential_path = crate::provider_setup::credential_path_for(&config_path);
                let removed = crate::provider_setup::remove_credential(&credential_path)?;
                let status = crate::provider_setup::status(&loaded, cli.config.as_deref());
                Ok(ActionOutcome {
                    notice: format!(
                        "{} · api key source now: {}",
                        if removed {
                            format!("saved API key removed ({})", credential_path.display())
                        } else {
                            "no saved API key file to remove".to_string()
                        },
                        status.key_source.as_str()
                    ),
                    refresh: None,
                    session_id: None,
                    provider: Some(crate::provider_setup_data(&status, &loaded)),
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::ScopeActivate { path } => {
                // Operator explicitly activates a detected-but-inactive
                // scope file: validate/parse it now, bind it for
                // subsequent submits (fresh session, like ScopeSave),
                // and return the fresh ScopeData so the snapshot and
                // safety header refresh without a restart.
                let path_buf = std::path::PathBuf::from(&path);
                let scope = crate::scope_cli::load_scope_file(&path_buf)?;
                cli.scope = Some(path_buf.clone());
                {
                    let mut state = self.state.lock().unwrap();
                    if let Some(ctx) = state.ctx.take() {
                        finish_chat_session(&ctx, &Ok(0));
                    }
                    state.profile = None;
                    state.pending_session = None;
                    state.current_session = None;
                }
                Ok(ActionOutcome {
                    notice: format!(
                        "scope activated: {} ({} allowlist, {} exclusion(s), hash {}) · active for the next submit (new session, no restart) · scope is enforcement, not legal permission",
                        path_buf.display(),
                        scope.allowlist_raw().len(),
                        scope.exclusions_raw().len(),
                        &scope.hash[..12.min(scope.hash.len())]
                    ),
                    refresh: None,
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: Some(Box::new(rustysec_tui::ScopeData::from_scope(
                        &scope,
                        Some(path_buf.display().to_string()),
                    ))),
                })
            }
            ActionRequest::ScopePreview { draft } => {
                let draft = draft.to_scope_draft();
                let (path, preview) = crate::scope_cli::tui_scope_preview(cli, &draft)?;
                Ok(ActionOutcome {
                    notice: format!(
                        "scope preview ready for {} (hash {}) · Enter saves",
                        path.display(),
                        &preview.hash[..12.min(preview.hash.len())]
                    ),
                    refresh: None,
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: Some(Box::new(rustysec_tui::ScopePreviewData {
                        path: path.display().to_string(),
                        rendered: preview.rendered,
                        diff_text: preview.diff.render_text(),
                        hash: preview.hash,
                        warnings: preview.diff.warnings,
                    })),
                    scope: None,
                })
            }
            ActionRequest::ScopeSave { draft } => {
                let draft = draft.to_scope_draft();
                let saved = crate::scope_cli::tui_scope_save(cli, &draft)?;
                // Active for subsequent submits without restart:
                // bind the path and drop the prepared context so
                // the next submit re-prepares under the new scope
                // (fresh session; the old one stays in storage and
                // its scope-hash binding is untouched, SS-14).
                cli.scope = Some(saved.path.clone());
                {
                    let mut state = self.state.lock().unwrap();
                    if let Some(ctx) = state.ctx.take() {
                        finish_chat_session(&ctx, &Ok(0));
                    }
                    state.profile = None;
                    state.pending_session = None;
                    state.current_session = None;
                }
                Ok(ActionOutcome {
                    notice: format!(
                        "scope {} {} (hash {} -> {}){} · active for the next submit (new session, no restart){}",
                        if saved.changed { "saved" } else { "unchanged" },
                        saved.path.display(),
                        saved
                            .old_hash
                            .as_deref()
                            .map(|h| &h[..12.min(h.len())])
                            .unwrap_or("(new)"),
                        &saved.new_hash[..12.min(saved.new_hash.len())],
                        saved
                            .backup
                            .as_ref()
                            .map(|b| format!(" · backup {}", b.display()))
                            .unwrap_or_default(),
                        saved
                            .audit_warning
                            .as_ref()
                            .map(|w| format!(" · warning: {w}"))
                            .unwrap_or_default()
                    ),
                    refresh: None,
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: Some(Box::new(rustysec_tui::ScopeData::from_scope(
                        &saved.scope,
                        Some(saved.path.display().to_string()),
                    ))),
                })
            }
            ActionRequest::EngagementCreate {
                name,
                engagement_type,
                budget_tokens,
            } => {
                // Engage wizard: bind to the *active* scope only —
                // the same precedence the TUI loaded at startup
                // (--scope > [scope] scope_file >
                // security.default_scope_path), where --scope also
                // covers a scope saved/activated in this TUI
                // session. Deliberately no `./scope.toml` fallback:
                // a found-but-inactive file must be activated by
                // the operator first, never used implicitly.
                let (loaded, store) = phase6_cli::open_store(cli).map_err(err)?;
                let scope_path = cli
                    .scope
                    .clone()
                    .or_else(|| {
                        loaded
                            .config
                            .scope
                            .scope_file
                            .as_ref()
                            .map(|p| crate::config_load::expand_home(p))
                    })
                    .or_else(|| {
                        loaded
                            .config
                            .security
                            .default_scope_path
                            .as_ref()
                            .map(|p| crate::config_load::expand_home(p))
                    })
                    .ok_or_else(|| {
                        "no active scope: press s for Scope Setup (or e to activate a found scope), then create the engagement with n".to_string()
                    })?;
                let scope = crate::scope_cli::load_scope_file(&scope_path)?;
                // Type from the wizard, else the scope declaration
                // (same rule as CLI engagement new); mode follows
                // the type, autonomy follows CLI/config.
                let declared_type = engagement_type.or_else(|| scope.engagement_type.clone());
                let parsed_type = match &declared_type {
                    Some(raw) => Some(
                        raw.parse::<rustysec_core::methodology::EngagementType>()
                            .map_err(|e| err(crate::CliError::new(2, e)))?,
                    ),
                    None => None,
                };
                let mode = parsed_type
                    .map(|kind| kind.mode_str().to_string())
                    .unwrap_or_else(|| {
                        cli.mode
                            .clone()
                            .unwrap_or_else(|| loaded.config.agent.mode.clone())
                    });
                let autonomy = cli
                    .autonomy
                    .clone()
                    .unwrap_or_else(|| loaded.config.agent.autonomy.clone());
                let program = scope.program.clone().unwrap_or_default();
                let eng = store
                    .create_engagement_typed(
                        &name,
                        &scope.hash,
                        scope.name.as_deref(),
                        &mode,
                        &autonomy,
                        budget_tokens,
                        parsed_type.map(|kind| kind.as_str()),
                        &program,
                    )
                    .map_err(|e| err(phase6_cli::storage_err(e)))?;
                Ok(ActionOutcome {
                    notice: format!(
                        "engagement '{}' created from active scope {} (hash {}…, type {}, mode {}, autonomy {}{}) · next: Agent (2) for a first target, or stay here for coverage/intents as work is recorded · zero tokens spent",
                        eng.name,
                        scope_path.display(),
                        &eng.scope_hash[..12.min(eng.scope_hash.len())],
                        eng.engagement_type.as_deref().unwrap_or("unset"),
                        eng.mode,
                        eng.autonomy,
                        eng.budget_tokens
                            .map(|b| format!(", budget {b} tokens"))
                            .unwrap_or_default()
                    ),
                    refresh: Some(Screen::Engagement),
                    session_id: None,
                    provider: None,
                    provider_models: None,
                    scope_preview: None,
                    scope: None,
                })
            }
            ActionRequest::ReportExport {
                report_type,
                format,
                out,
            } => Ok(ActionOutcome {
                notice: crate::phase8_cli::report_export(cli, &report_type, &format, &out)
                    .map_err(err)?,
                refresh: Some(Screen::Report),
                session_id: None,
                provider: None,
                provider_models: None,
                scope_preview: None,
                scope: None,
            }),
        }
    }
}

fn run_submit(
    cli: &Cli,
    state: &Arc<Mutex<BackendState>>,
    cancel: &CancelToken,
    gate_cancel: &Arc<Mutex<Option<Arc<AtomicBool>>>>,
    request: SubmitRequest,
    sink: &EventBridge,
    approvals: &ApprovalBridge,
) -> Result<(), String> {
    let (profile, prompt, guided) = match &request {
        SubmitRequest::Chat(prompt) => (Profile::Chat, prompt.clone(), None),
        SubmitRequest::GuidedScan {
            target,
            tools,
            auth,
        } => {
            let (prompt, guided) =
                guided_scan_plan_auth(cli, target, tools, true, auth.as_deref(), None)
                    .map_err(|e| format!("{} (exit {})", e.message, e.code))?;
            (Profile::Scan(auth.clone()), prompt, Some(guided))
        }
        SubmitRequest::GuidedAudit { path, tools } => {
            for tool in tools {
                if !matches!(
                    tool.as_str(),
                    "gitleaks_scan" | "semgrep_scan" | "trivy_scan"
                ) {
                    return Err(format!(
                        "unknown local scanner tool '{tool}' (gitleaks_scan|semgrep_scan|trivy_scan) (exit 2)"
                    ));
                }
            }
            let (prompt, guided) = guided_audit_plan(path, tools, None);
            (
                Profile::Audit(path.clone()),
                prompt.unwrap_or_else(|| crate::DEFAULT_AUDIT_PROMPT.to_string()),
                Some(guided),
            )
        }
    };

    let mut state = state.lock().unwrap();
    // SS-12: first-submit scope guidance before provider
    // construction (zero LLM tokens, works without an API key).
    // Once a context exists, run_agent_task applies the same
    // guidance with session checkpointing.
    if profile == Profile::Chat
        && state.ctx.is_none()
        && let Ok(Some(text)) = crate::scope_cli::early_scope_guidance(cli, None, &prompt)
    {
        let session_id = state
            .current_session
            .clone()
            .unwrap_or_else(|| "scope-guidance".to_string());
        sink.send(AgentUiEvent::Started {
            session_id: session_id.clone(),
            notice: "[deterministic scope guidance · zero LLM tokens]".to_string(),
        });
        sink.send(AgentUiEvent::AssistantDelta(text));
        sink.send(AgentUiEvent::Finished {
            summary: "deterministic scope guidance (zero LLM tokens)".to_string(),
            termination: "scope_guidance".to_string(),
            exit_code: 3,
            session_id,
            task_used: 0,
            session_used: 0,
            tool_calls: 0,
            blocked_calls: 0,
            cache_hits: 0,
        });
        return Ok(());
    }
    let need_prepare = state.ctx.is_none()
        || state.profile.as_ref() != Some(&profile)
        || state
            .pending_session
            .as_ref()
            .is_some_and(|id| state.ctx.as_ref().is_none_or(|ctx| &ctx.session_id != id));
    if need_prepare {
        if let Some(ctx) = state.ctx.take() {
            finish_chat_session(&ctx, &Ok(0));
        }
        let session = state
            .pending_session
            .clone()
            .or_else(|| state.current_session.clone());
        let mut options = ChatOptions {
            session,
            skills_compat_dirs: cli.skills_compat_dirs.clone(),
            ..Default::default()
        };
        match &profile {
            Profile::Chat => {}
            Profile::Scan(auth) => {
                options.require_scope = true;
                options.auth_profile = auth.clone();
                if cli.mode.is_none() {
                    options.mode_override = Some(Mode::BugBounty);
                }
            }
            Profile::Audit(path) => {
                options.audit_path = Some(path.clone());
                if cli.mode.is_none() {
                    options.mode_override = Some(Mode::Audit);
                }
            }
        }
        let track = Arc::new(Mutex::new(UsageTrack::default()));
        let hooks = UiHooks {
            on_event: {
                let sink = sink.clone();
                let approvals = approvals.clone();
                let track = track.clone();
                Arc::new(move |event: &AgentEvent| map_event(event, &sink, &approvals, &track))
            },
            approval: Some(Box::new(approvals.handler())),
            cancel: cancel.clone(),
        };
        // Provider construction happens here, on submit only.
        let ctx = prepare_chat(cli, &options, Some(&prompt), Some(hooks))
            .map_err(|e| format!("{} (exit {})", e.message, e.code))?;
        let prior = ctx
            .store
            .lock()
            .unwrap()
            .session_totals(&ctx.session_id)
            .map(|t| t.input_tokens + t.output_tokens)
            .unwrap_or(0);
        {
            let mut track = track.lock().unwrap();
            track.session_prior = prior;
            track.task_limit = ctx.budget_limits.task;
            track.pricing_configured = ctx.loaded.config.models.pricing.any_configured();
        }
        approvals.set_budget_remaining(Some(ctx.budget_limits.task));
        if let Some(gate) = &ctx.gate {
            *gate_cancel.lock().unwrap() = Some(gate.cancel.clone());
        }
        state.current_session = Some(ctx.session_id.clone());
        state.pending_session = None;
        state.profile = Some(profile);
        state.track = Some(track);
        state.ctx = Some(ctx);
    }
    // Reset per-task usage tracking (session prior from storage).
    if let Some(track) = &state.track {
        let prior = state
            .ctx
            .as_ref()
            .map(|ctx| {
                ctx.store
                    .lock()
                    .unwrap()
                    .session_totals(&ctx.session_id)
                    .map(|t| t.input_tokens + t.output_tokens)
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let mut track = track.lock().unwrap();
        track.task_used = 0;
        track.session_prior = prior;
        if let Some(ctx) = &state.ctx {
            track.task_limit = ctx.budget_limits.task;
            track.pricing_configured = ctx.loaded.config.models.pricing.any_configured();
        }
    }
    let ctx = state.ctx.as_mut().expect("prepared above");
    if let Some(gate) = &mut ctx.gate {
        gate.cancel.store(false, Ordering::Relaxed);
    }
    ctx.next_guided = guided;
    sink.send(AgentUiEvent::Started {
        session_id: ctx.session_id.clone(),
        notice: format!(
            "[session {} · mode={} autonomy={} model={} tools={} · {}]",
            ctx.session_id,
            ctx.mode,
            ctx.autonomy,
            ctx.model,
            if ctx.tools_enabled { "on" } else { "off" },
            ctx.scope_summary
        ),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start async runtime: {e}"))?;
    let exit = if ctx.tools_enabled {
        run_agent_task(cli, ctx, &runtime, &prompt)
            .map_err(|e| format!("{} (exit {})", e.message, e.code))?
    } else {
        let mut history = std::mem::take(&mut ctx.plain_history);
        let result = plain_turn(cli, ctx, &runtime, &mut history, &prompt);
        ctx.plain_history = history;
        match result {
            Ok(outcome) => {
                if outcome.budget_exceeded {
                    4
                } else {
                    0
                }
            }
            Err(e) if e.code == 130 => 130,
            Err(e) => return Err(format!("{} (exit {})", e.message, e.code)),
        }
    };
    let (session_used, task_used) = {
        let store = ctx.store.lock().unwrap();
        let totals = store.session_totals(&ctx.session_id).unwrap_or_default();
        let task_used = store
            .usage_rows(Some(&ctx.session_id))
            .map(|rows| {
                rows.iter()
                    .filter(|r| r.task_id == ctx.task_id)
                    .map(|r| r.input_tokens + r.output_tokens)
                    .sum()
            })
            .unwrap_or(0);
        (totals.input_tokens + totals.output_tokens, task_used)
    };
    sink.send(AgentUiEvent::Finished {
        summary: ctx.last_summary.clone(),
        termination: if ctx.last_termination.is_empty() {
            "completed".to_string()
        } else {
            ctx.last_termination.clone()
        },
        exit_code: exit,
        session_id: ctx.session_id.clone(),
        task_used,
        session_used,
        tool_calls: ctx.last_tool_calls,
        blocked_calls: ctx.last_blocked_calls,
        cache_hits: ctx.last_cache_hits,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::io::{Read as IoRead, Write as IoWrite};
    use std::time::Duration;

    fn sse_final(text: &str) -> String {
        format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{text}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
             data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":120,\"completion_tokens\":30}}}}\n\n\
             data: [DONE]\n\n"
        )
    }

    fn mock_provider(responses: Vec<String>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for body in responses {
                let Ok((mut socket, _)) = listener.accept() else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_length = 0usize;
                loop {
                    let n = socket.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(pos) = text.find("\r\n\r\n") {
                        for line in text[..pos].lines() {
                            if let Some(v) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                        if buf.len() >= pos + 4 + content_length {
                            break;
                        }
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes());
                let _ = socket.flush();
            }
        });
        format!("http://{addr}/v1")
    }

    fn write_config(dir: &std::path::Path, base_url: &str, key_env: &str) -> std::path::PathBuf {
        let cfg = dir.join("config.toml");
        std::fs::write(
            &cfg,
            format!(
                "[provider]\nbase_url = \"{base_url}\"\napi_key_env = \"{key_env}\"\n\
                 [models]\ncheap = \"mock-cheap\"\nstandard = \"mock-standard\"\nstrong = \"mock-strong\"\n\
                 [models.pricing]\nstandard_input = 1.0\nstandard_output = 2.0\ncheap_input = 0.5\ncheap_output = 1.0\n\
                 [agent]\nmode = \"audit\"\nautonomy = \"assisted\"\n\
                 [storage]\ndata_dir = \"{}\"\n\
                 [paths]\ninstructions_dir = \"{}\"\n",
                dir.join("data").display(),
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../instructions")
                    .canonicalize()
                    .unwrap()
                    .display()
            ),
        )
        .unwrap();
        cfg
    }

    fn usage_totals(db: &std::path::Path) -> (u64, u64, u64) {
        let store = rustysec_storage::Store::open(db).unwrap();
        let rows = store.usage_rows(None).unwrap();
        (
            rows.len() as u64,
            rows.iter().map(|r| r.input_tokens).sum(),
            rows.iter().map(|r| r.output_tokens).sum(),
        )
    }

    /// Usage parity (§11): same scripted mock task via CLI `chat`
    /// and via the TUI backend records identical usage.
    #[test]
    fn usage_parity_mock_cli_vs_tui_backend() {
        // SAFETY: unique env names for this test; no other test in
        // this binary reads them.
        unsafe {
            std::env::set_var("RUSTYSEC_TUI_PARITY_KEY", "synthetic-key-0000");
        }
        let script = || vec![sse_final("Parity answer.")];

        // CLI path.
        let cli_dir = tempfile::tempdir().unwrap();
        let cli_url = mock_provider(script());
        let cli_cfg = write_config(cli_dir.path(), &cli_url, "RUSTYSEC_TUI_PARITY_KEY");
        let cli = Cli::try_parse_from([
            "rustysec",
            "--config",
            cli_cfg.to_str().unwrap(),
            "chat",
            "hello parity",
        ])
        .unwrap();
        let exit = crate::chat_command(
            &cli,
            &["hello".to_string(), "parity".to_string()],
            &ChatOptions::default(),
        )
        .unwrap_or_else(|e| panic!("cli chat failed: {} (exit {})", e.message, e.code));
        assert_eq!(exit, 0);
        let cli_usage = usage_totals(&cli_dir.path().join("data/rustysec.db"));

        // TUI backend path, same script/config shape.
        let tui_dir = tempfile::tempdir().unwrap();
        let tui_url = mock_provider(script());
        let tui_cfg = write_config(tui_dir.path(), &tui_url, "RUSTYSEC_TUI_PARITY_KEY");
        let cli = Cli::try_parse_from(["rustysec", "--config", tui_cfg.to_str().unwrap(), "tui"])
            .unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());
        let (sink, rx) = EventBridge::channel();
        let (approvals, _approval_rx, _control_rx) = ApprovalBridge::channel(0);
        backend
            .submit(SubmitRequest::Chat("hello parity".into()), sink, approvals)
            .unwrap();
        let mut finished = None;
        while let Ok(event) = rx.recv_timeout(Duration::from_secs(30)) {
            match event {
                AgentUiEvent::Finished {
                    exit_code,
                    task_used,
                    ..
                } => {
                    finished = Some((exit_code, task_used));
                    break;
                }
                AgentUiEvent::Failed(message) => panic!("backend failed: {message}"),
                _ => {}
            }
        }
        let (exit, task_used) = finished.expect("finished event");
        assert_eq!(exit, 0);
        let tui_usage = usage_totals(&tui_dir.path().join("data/rustysec.db"));
        assert_eq!(cli_usage, tui_usage, "identical recorded usage");
        assert_eq!(task_used, cli_usage.1 + cli_usage.2);
        backend.shutdown();
    }

    #[test]
    fn submit_without_key_is_clean_error_zero_tokens() {
        let dir = tempfile::tempdir().unwrap();
        // api_key_env names a variable that is not set.
        let cfg = write_config(
            dir.path(),
            "http://127.0.0.1:9/v1",
            "RUSTYSEC_TUI_MISSING_KEY_XYZ",
        );
        let cli =
            Cli::try_parse_from(["rustysec", "--config", cfg.to_str().unwrap(), "tui"]).unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());
        let (sink, rx) = EventBridge::channel();
        let (approvals, _a, _c) = ApprovalBridge::channel(0);
        backend
            .submit(SubmitRequest::Chat("hello".into()), sink, approvals)
            .unwrap();
        match rx.recv_timeout(Duration::from_secs(30)).unwrap() {
            AgentUiEvent::Failed(message) => {
                assert!(message.contains("no API key"), "{message}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        // No usage recorded (db may not even exist yet).
        let db = dir.path().join("data/rustysec.db");
        if db.exists() {
            assert_eq!(usage_totals(&db), (0, 0, 0));
        }
    }

    #[test]
    fn actions_via_existing_core_apis() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = write_config(
            dir.path(),
            "http://127.0.0.1:9/v1",
            "RUSTYSEC_TUI_MISSING_KEY_XYZ",
        );
        // Seed session + finding directly in storage.
        let db = dir.path().join("data/rustysec.db");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        let (session_id, finding_id) = {
            let store = rustysec_storage::Store::open(&db).unwrap();
            store
                .create_session("sess_act", "audit", "assisted")
                .unwrap();
            let (row, _) = store
                .upsert_finding(&rustysec_storage::FindingInput {
                    source_class: "manual".into(),
                    title: "fixture finding".into(),
                    severity: "high".into(),
                    confidence: "high".into(),
                    status: "candidate".into(),
                    asset: "example.com".into(),
                    detail_json: "{\"schema_version\":\"finding/v1\"}".into(),
                    ..Default::default()
                })
                .unwrap();
            ("sess_act".to_string(), row.id)
        };
        let cli =
            Cli::try_parse_from(["rustysec", "--config", cfg.to_str().unwrap(), "tui"]).unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());

        let out = backend
            .action(ActionRequest::SessionRename {
                id: session_id.clone(),
                title: "renamed".into(),
            })
            .unwrap();
        assert!(out.notice.contains("renamed"), "{}", out.notice);
        let out = backend
            .action(ActionRequest::SessionArchive {
                id: session_id.clone(),
                archived: true,
            })
            .unwrap();
        assert!(out.notice.contains("archived"), "{}", out.notice);
        // Resume pre-check (archived reactivates on submit).
        let out = backend
            .action(ActionRequest::SessionResume {
                id: session_id.clone(),
            })
            .unwrap();
        assert_eq!(out.session_id.as_deref(), Some(session_id.as_str()));
        // Finding status: storage rules surfaced (validated needs
        // bound proof, DH-10 — bare evidence does not promote).
        let err = backend
            .action(ActionRequest::FindingStatus {
                id: finding_id.clone(),
                status: "validated".into(),
                evidence: Some("ev_fixture".into()),
                notes: None,
            })
            .unwrap_err();
        assert!(err.contains("proof"), "{err}");
        {
            let store = rustysec_storage::Store::open(&db).unwrap();
            store
                .add_proof(
                    &finding_id,
                    None,
                    None,
                    None,
                    Some("ev_fixture"),
                    None,
                    "validation",
                )
                .unwrap();
        }
        let out = backend
            .action(ActionRequest::FindingStatus {
                id: finding_id.clone(),
                status: "validated".into(),
                evidence: Some("ev_fixture".into()),
                notes: None,
            })
            .unwrap();
        assert!(out.notice.contains("status=validated"), "{}", out.notice);
        // Exports write 0600 files + audit events.
        let bundle = dir.path().join("bundle.json");
        backend
            .action(ActionRequest::SessionExport {
                id: session_id.clone(),
                out: bundle.clone(),
            })
            .unwrap();
        assert!(bundle.exists());
        let report = dir.path().join("report.md");
        let out = backend
            .action(ActionRequest::ReportExport {
                report_type: "findings".into(),
                format: "md".into(),
                out: report.clone(),
            })
            .unwrap();
        assert!(out.notice.contains("0600"), "{}", out.notice);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&report).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Overwrite refused like CLI without --force.
        assert!(
            backend
                .action(ActionRequest::ReportExport {
                    report_type: "findings".into(),
                    format: "md".into(),
                    out: report.clone(),
                })
                .is_err()
        );
        let store = rustysec_storage::Store::open(&db).unwrap();
        let types = store.audit_event_types(&session_id).unwrap();
        assert!(types.iter().any(|t| t == "session_renamed"), "{types:?}");
        assert!(types.iter().any(|t| t == "session_exported"), "{types:?}");
    }

    /// Phase C (SS-8): Scope Setup preview diff names headers
    /// only, save goes through the Phase A writer (backup +
    /// atomic), preserves program fields the form does not
    /// expose, and binds the path for subsequent submits.
    #[test]
    fn scope_setup_preview_save_backup_and_active_path() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = write_config(
            dir.path(),
            "http://127.0.0.1:9/v1",
            "RUSTYSEC_TUI_MISSING_KEY_XYZ",
        );
        let scope_path = dir.path().join("scope.toml");
        let original = "# operator comment\nname = \"old\"\nallowlist = [\"example.com\"]\n\
            [program]\nplatform = \"hackerone\"\nineligible_classes = [\"open-redirect\"]\n";
        std::fs::write(&scope_path, original).unwrap();
        let cli = Cli::try_parse_from([
            "rustysec",
            "--config",
            cfg.to_str().unwrap(),
            "--scope",
            scope_path.to_str().unwrap(),
            "tui",
        ])
        .unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());
        let draft = rustysec_tui::ScopeSetupDraft {
            name: "example-program".into(),
            platform: "hackerone".into(),
            engagement_type: "bug-bounty".into(),
            allowlist: vec!["*.example.com".into(), "example.com".into()],
            exclusions: vec!["admin.example.com".into()],
            rate_limit_per_target_per_minute: Some(30),
            allowed_risk_classes: vec!["network-active".into()],
            required_headers: vec![("X-HackerOne-Research".into(), "researcher-97".into())],
            required_user_agent: "researcher-agent".into(),
        };
        // Preview: diff shows header name only; TOML preview is
        // the operator's own file; nothing written yet.
        let out = backend
            .action(ActionRequest::ScopePreview {
                draft: draft.clone(),
            })
            .unwrap();
        let preview = out.scope_preview.expect("preview");
        assert!(
            preview
                .diff_text
                .contains("+ required header x-hackerone-research"),
            "{}",
            preview.diff_text
        );
        assert!(!preview.diff_text.contains("researcher-97"));
        assert!(preview.rendered.contains("ineligible_classes"));
        assert_eq!(std::fs::read_to_string(&scope_path).unwrap(), original);

        // Save: backup + atomic write + active binding.
        let out = backend.action(ActionRequest::ScopeSave { draft }).unwrap();
        assert!(
            out.notice.contains("active for the next submit"),
            "{}",
            out.notice
        );
        let saved = out.scope.expect("saved scope");
        let on_disk = std::fs::read_to_string(&scope_path).unwrap();
        let parsed = rustysec_tools::scope::NetworkScope::parse(&on_disk).unwrap();
        assert_eq!(saved.hash, parsed.hash);
        assert_eq!(saved.name.as_deref(), Some("example-program"));
        assert!(
            on_disk.contains("open-redirect"),
            "program extras preserved"
        );
        let backup = dir.path().join("scope.toml.bak");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&scope_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(
            backend.cli.lock().unwrap().scope.as_deref(),
            Some(scope_path.as_path()),
            "saved scope bound for subsequent submits"
        );
        // Audit recorded (SS-14; header names only by writer).
        assert!(
            !out.notice.contains("audit record failed"),
            "{}",
            out.notice
        );
        let db = dir.path().join("data/rustysec.db");
        let store = rustysec_storage::Store::open(&db).unwrap();
        assert!(store.audit_event_count().unwrap() >= 1);
    }

    #[test]
    fn engagement_create_from_active_scope_only() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = write_config(
            dir.path(),
            "http://127.0.0.1:9/v1",
            "RUSTYSEC_TUI_MISSING_KEY_XYZ",
        );
        let scope_path = dir.path().join("scope.toml");
        std::fs::write(
            &scope_path,
            "name=\"Example Program\"\nallowlist=[\"example.com\"]\nengagement_type=\"bug-bounty\"\n[program]\nplatform=\"hackerone\"\n[[program.required_headers]]\nname=\"X-HackerOne-Research\"\nvalue=\"researcher-97\"\n",
        )
        .unwrap();

        // No active scope (file merely exists nearby): refused,
        // never a silent ./scope.toml fallback.
        let cli =
            Cli::try_parse_from(["rustysec", "--config", cfg.to_str().unwrap(), "tui"]).unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());
        let err = backend
            .action(ActionRequest::EngagementCreate {
                name: "example-program".into(),
                engagement_type: Some("bug-bounty".into()),
                budget_tokens: None,
            })
            .unwrap_err();
        assert!(err.contains("no active scope"), "{err}");

        // Active scope via --scope: created, bound to its hash and
        // program rules; header value never in the notice.
        let cli = Cli::try_parse_from([
            "rustysec",
            "--config",
            cfg.to_str().unwrap(),
            "--scope",
            scope_path.to_str().unwrap(),
            "tui",
        ])
        .unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());
        let out = backend
            .action(ActionRequest::EngagementCreate {
                name: "example-program".into(),
                engagement_type: Some("bug-bounty".into()),
                budget_tokens: Some(50_000),
            })
            .unwrap();
        assert!(
            out.notice.contains("created from active scope"),
            "{}",
            out.notice
        );
        assert!(out.notice.contains("zero tokens"), "{}", out.notice);
        assert!(!out.notice.contains("researcher-97"), "{}", out.notice);
        assert_eq!(out.refresh, Some(Screen::Engagement));
        let db = dir.path().join("data/rustysec.db");
        let store = rustysec_storage::Store::open(&db).unwrap();
        let eng = store.get_engagement("example-program").unwrap();
        let scope = rustysec_tools::scope::NetworkScope::parse(
            &std::fs::read_to_string(&scope_path).unwrap(),
        )
        .unwrap();
        assert_eq!(eng.scope_hash, scope.hash);
        assert_eq!(eng.engagement_type.as_deref(), Some("bug-bounty"));
        assert_eq!(eng.budget_tokens, Some(50_000));
        assert_eq!(eng.program.platform.as_deref(), Some("hackerone"));
        assert_eq!(eng.program.required_headers.len(), 1);

        // Duplicate name surfaces as an error for the wizard.
        let err = backend
            .action(ActionRequest::EngagementCreate {
                name: "example-program".into(),
                engagement_type: Some("bug-bounty".into()),
                budget_tokens: None,
            })
            .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
    }

    #[test]
    fn scope_activate_binds_detected_scope_for_next_submit() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = write_config(
            dir.path(),
            "http://127.0.0.1:9/v1",
            "RUSTYSEC_TUI_MISSING_KEY_XYZ",
        );
        let scope_path = dir.path().join("scope.toml");
        std::fs::write(
            &scope_path,
            "name=\"lab\"\nallowlist=[\"example.com\"]\nexclusions=[\"admin.example.com\"]\n",
        )
        .unwrap();
        // No --scope at startup: detected-but-inactive until activate.
        let cli =
            Cli::try_parse_from(["rustysec", "--config", cfg.to_str().unwrap(), "tui"]).unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());
        assert!(backend.cli.lock().unwrap().scope.is_none());
        let out = backend
            .action(ActionRequest::ScopeActivate {
                path: scope_path.display().to_string(),
            })
            .unwrap();
        assert!(out.notice.contains("scope activated"), "{}", out.notice);
        assert!(out.notice.contains("active for the next submit"));
        let scope = out.scope.expect("fresh scope for snapshot/header");
        assert_eq!(scope.name.as_deref(), Some("lab"));
        assert_eq!(scope.allowlist, vec!["example.com".to_string()]);
        assert_eq!(
            backend.cli.lock().unwrap().scope.as_deref(),
            Some(scope_path.as_path()),
            "activated scope bound for subsequent submits"
        );
        // Invalid file: clean error, previous binding untouched.
        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "bogus_key = 1\n").unwrap();
        assert!(
            backend
                .action(ActionRequest::ScopeActivate {
                    path: bad.display().to_string(),
                })
                .is_err()
        );
        assert_eq!(
            backend.cli.lock().unwrap().scope.as_deref(),
            Some(scope_path.as_path())
        );
    }
}
