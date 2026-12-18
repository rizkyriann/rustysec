//! Phase 9 part 2 tests (plan §12): live agent event folding,
//! cancellation semantics, guided launch forms, action keys +
//! destructive confirm, approval `v` full view, and the approval
//! bridge end-to-end through the real policy gate with a fake tool
//! (approve executes, deny blocks, type-ahead/paste/Enter cannot
//! approve, audit events identical to the CLI-handler path).
//! No PTY, network, API key, or scanner binaries required.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rustysec_core::{Autonomy, Mode, RiskClass};
use rustysec_storage::{FindingRow, SessionRow};
use rustysec_tools::policy::ApprovalRequest;
use rustysec_tools::policy::{
    ApprovalDecision, ApprovalHandler, AuditRecord, AuditSink, EvidenceSink, GateConfig,
    MemoryAuditSink, PolicyGate,
};
use rustysec_tools::registry::phase2_registry;
use rustysec_tools::scope::{NetworkScope, ScopeVerdict};
use rustysec_tools::{
    Counts, PreparedCall, RateLimitClass, ScopeCheck, Status, Tool, ToolContext, ToolOutcome,
    ToolSpec,
};
use rustysec_tui::app::{
    ActionRequest, ActivityPhase, ApprovalPrompt, Effect, Header, Screen, UiEvent, format_elapsed,
};
use rustysec_tui::bridge::{AgentUiEvent, ApprovalBridge, SubmitRequest};
use rustysec_tui::data::Snapshot;
use rustysec_tui::render::render_to_string;
use rustysec_tui::{App, Keymap, Theme, ThemeKind};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn session(id: &str) -> SessionRow {
    SessionRow {
        id: id.into(),
        created_at: "2026-12-10T00:00:00Z".into(),
        updated_at: "2026-12-10T01:00:00Z".into(),
        mode: "audit".into(),
        autonomy: "assisted".into(),
        status: "idle".into(),
        scope_hash: None,
        project_id: None,
        title: Some("fixture".into()),
        transcript_mode: "summary".into(),
        archived: false,
        task_count: 1,
        findings_count: 0,
        input_tokens: 0,
        output_tokens: 0,
    }
}

fn finding(id: &str) -> FindingRow {
    FindingRow {
        id: id.into(),
        fingerprint: "fp".into(),
        fingerprint_version: "1".into(),
        project_id: None,
        source_class: "gitleaks".into(),
        rule_id: None,
        title: "fixture finding".into(),
        severity: "high".into(),
        confidence: "high".into(),
        status: "unverified".into(),
        asset: "example.com".into(),
        cvss_vector: None,
        cvss_score: None,
        detail_json: "{}".into(),
        first_seen_at: "2026-12-10T00:00:00Z".into(),
        last_seen_at: "2026-12-10T01:00:00Z".into(),
        seen_count: 1,
        regressed_at: None,
        created_at: "2026-12-10T00:00:00Z".into(),
        updated_at: "2026-12-10T01:00:00Z".into(),
        evidence_ids: vec!["ev_1".into()],
    }
}

fn app() -> App {
    let snapshot = Snapshot {
        sessions: vec![session("sess_1")],
        findings: vec![finding("find_1")],
        ..Default::default()
    };
    App::new(
        Header {
            mode: "audit".into(),
            autonomy: "assisted".into(),
            scope_label: "lab".into(),
            session_label: "latest".into(),
            model_label: "m (standard)".into(),
            budget_task: 40_000,
            budget_session: 200_000,
            budget_phases: vec![],
        },
        Theme::new(ThemeKind::Mono),
        Keymap::default(),
        false,
        0,
        2000,
        "findings".into(),
        "md".into(),
        snapshot,
    )
}

fn key_at(app: &mut App, code: KeyCode, now_ms: u64) -> Vec<Effect> {
    app.update(UiEvent::Key(
        KeyEvent::new(code, KeyModifiers::NONE),
        now_ms,
    ))
}
fn key(app: &mut App, code: KeyCode) -> Vec<Effect> {
    key_at(app, code, 10_000)
}
fn ch(app: &mut App, c: char) -> Vec<Effect> {
    key(app, KeyCode::Char(c))
}
fn type_text(app: &mut App, text: &str) {
    for c in text.chars() {
        ch(app, c);
    }
}

// ------------------------------------------------------------ agent screen

#[test]
fn agent_events_fold_into_scrollback_and_gauges() {
    let mut app = app();
    app.screen = Screen::Agent;
    app.update(UiEvent::Agent(AgentUiEvent::Started {
        session_id: "sess_live".into(),
        notice: "[session sess_live]".into(),
    }));
    assert!(app.agent_running);
    app.update(UiEvent::Agent(AgentUiEvent::Classification(
        "audit · tools=true · rules".into(),
    )));
    app.update(UiEvent::Agent(AgentUiEvent::Routing(
        "hardcoded-secrets".into(),
    )));
    app.update(UiEvent::Agent(AgentUiEvent::AssistantDelta(
        "Hello ".into(),
    )));
    app.update(UiEvent::Agent(AgentUiEvent::AssistantDelta(
        "world\u{1b}[31m".into(),
    )));
    app.update(UiEvent::Agent(AgentUiEvent::Envelope {
        tool: "gitleaks_scan".into(),
        status: "ok".into(),
        summary: "1 finding (1 item(s), 1 shown)".into(),
        target: Some("./repo".into()),
        evidence_id: Some("ev_9".into()),
        cached: true,
        approval_decision: Some("approved-once".into()),
    }));
    app.update(UiEvent::Agent(AgentUiEvent::Usage {
        phase: "analysis".into(),
        input_tokens: 100,
        output_tokens: 20,
        cached_tokens: 0,
        estimated: false,
        cost_usd: 0.0001,
        pricing_configured: false,
        task_used: 120,
        session_used: 1120,
    }));
    assert_eq!(app.agent_task_used, 120);
    assert_eq!(app.agent_session_used, 1120);
    app.update(UiEvent::Agent(AgentUiEvent::Finished {
        summary: "task completed".into(),
        termination: "completed".into(),
        exit_code: 0,
        session_id: "sess_live".into(),
        task_used: 120,
        session_used: 1120,
        tool_calls: 1,
        blocked_calls: 0,
        cache_hits: 1,
    }));
    assert!(!app.agent_running);
    let text = app.scrollback.join("\n");
    assert!(text.contains("assistant: Hello world"), "{text}");
    assert!(!text.contains('\u{1b}'), "hostile delta sanitized");
    assert!(text.contains("▸ gitleaks_scan ./repo — ok"), "{text}");
    assert!(text.contains("evidence ev_9"), "{text}");
    // Metadata must not pollute the conversation pane.
    for metadata in [
        "[session",
        "[classification",
        "[routed:",
        "[tokens phase=",
        "[completed exit=0",
        "task completed",
    ] {
        assert!(!text.contains(metadata), "{metadata} leaked: {text}");
    }
    let details = app.agent_details.join("\n");
    assert!(details.contains("[classification audit"), "{details}");
    assert!(details.contains("[routed: hardcoded-secrets]"), "{details}");
    assert!(details.contains("[tokens phase=analysis"), "{details}");
    assert!(details.contains("[completed exit=0"), "{details}");
    // Two windows: conversation + stats, plus visible input box.
    let rendered = render_to_string(&app, 120, 30);
    assert!(rendered.contains("Conversation"), "{rendered}");
    assert!(rendered.contains("Stats"), "{rendered}");
    assert!(rendered.contains("task    ["), "{rendered}");
    assert!(rendered.contains("last in 100"), "{rendered}");
    assert!(rendered.contains("cost n/a"), "{rendered}");
    assert!(!rendered.contains("est. cost $"), "{rendered}");
    assert!(
        rendered.contains("[NAVIGATION] Message — press i or Enter to type"),
        "{rendered}"
    );
    assert!(!rendered.contains("[classification"), "{rendered}");
    // Ctrl-O swaps the stats pane for the detail log.
    app.update(UiEvent::Key(
        KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL),
        20_000,
    ));
    assert!(app.show_agent_details);
    let rendered = render_to_string(&app, 120, 30);
    assert!(rendered.contains("Details (Ctrl-O stats)"), "{rendered}");
    assert!(rendered.contains("classification"), "{rendered}");
}

#[test]
fn cancellation_first_esc_cancels_second_exits() {
    let mut app = app();
    ch(&mut app, '2'); // Agent, navigation mode
    ch(&mut app, 'i'); // focus chat box
    type_text(&mut app, "hello");
    let effects = key(&mut app, KeyCode::Enter);
    assert!(matches!(effects[0], Effect::Submit(_)));
    assert!(app.agent_running);
    // Submit while running is refused, not queued.
    type_text(&mut app, "again");
    assert!(key(&mut app, KeyCode::Enter).is_empty());
    // q in prompt is text; Esc cancels first.
    assert_eq!(key(&mut app, KeyCode::Esc), vec![Effect::CancelTask]);
    assert!(!app.should_quit);
    // Second Esc exits.
    assert_eq!(key(&mut app, KeyCode::Esc), vec![Effect::Quit]);
    assert!(app.should_quit);
}

#[test]
fn loading_spinner_ticks_only_while_running_and_tracks_phases() {
    let mut app = app();
    // Idle: no activity, no tick, tick events are inert.
    assert!(!app.needs_tick());
    assert!(app.activity_line().is_none());
    app.update(UiEvent::Tick(5_000));
    assert!(app.activity.is_none());

    // Submit a chat at t=10_000 (key timestamp): sending phase.
    ch(&mut app, '2');
    ch(&mut app, 'i');
    type_text(&mut app, "hello");
    let effects = key(&mut app, KeyCode::Enter);
    assert!(matches!(effects[0], Effect::Submit(_)));
    assert!(app.needs_tick());
    let line = app.activity_line().unwrap();
    assert!(line.contains("sending"), "{line}");
    assert!(line.contains("0s"), "{line}");
    let frame0 = app.activity.as_ref().unwrap().spinner();

    // Ticks advance the frame and the elapsed clock.
    app.update(UiEvent::Tick(10_120));
    app.update(UiEvent::Tick(13_000));
    let activity = app.activity.as_ref().unwrap();
    assert_ne!(activity.spinner(), frame0);
    assert_eq!(activity.elapsed_ms, 3_000);
    assert!(app.activity_line().unwrap().contains("3s"));

    // Real-event phase transitions.
    app.update(UiEvent::Agent(AgentUiEvent::Started {
        session_id: "sess_live".into(),
        notice: String::new(),
    }));
    assert_eq!(
        app.activity.as_ref().unwrap().phase,
        ActivityPhase::WaitingProvider
    );
    app.update(UiEvent::Agent(AgentUiEvent::AssistantDelta("hi".into())));
    assert_eq!(
        app.activity.as_ref().unwrap().phase,
        ActivityPhase::Streaming
    );
    app.update(UiEvent::Agent(AgentUiEvent::ToolProposed {
        tool: "httpx_probe".into(),
        target: Some("example.com".into()),
    }));
    assert!(
        app.activity_line().unwrap().contains("running httpx_probe"),
        "{}",
        app.activity_line().unwrap()
    );
    app.update(UiEvent::Agent(AgentUiEvent::Envelope {
        tool: "httpx_probe".into(),
        status: "ok".into(),
        summary: "1 item".into(),
        target: None,
        evidence_id: None,
        cached: false,
        approval_decision: None,
    }));
    assert_eq!(
        app.activity.as_ref().unwrap().phase,
        ActivityPhase::WaitingProvider
    );
    // Elapsed clock survives phase changes (no restart).
    assert_eq!(app.activity.as_ref().unwrap().elapsed_ms, 3_000);

    // Visible in conversation + header/footer on another tab.
    let rendered = render_to_string(&app, 120, 30);
    assert!(rendered.contains("waiting for provider"), "{rendered}");
    key(&mut app, KeyCode::Esc); // cancel
    assert_eq!(
        app.activity.as_ref().unwrap().phase,
        ActivityPhase::Finishing
    );
    app.update(UiEvent::Agent(AgentUiEvent::Failed("cancelled".into())));
    assert!(app.activity.is_none());
    assert!(!app.needs_tick());
    assert!(app.activity_line().is_none());
}

#[test]
fn loading_spinner_pauses_for_approval_and_elapsed_formats() {
    assert_eq!(format_elapsed(0), "0s");
    assert_eq!(format_elapsed(59_900), "59s");
    assert_eq!(format_elapsed(65_000), "1m 05s");
    assert_eq!(format_elapsed(3_720_000), "1h 02m");

    let mut app = app();
    app.update(UiEvent::Agent(AgentUiEvent::Started {
        session_id: "sess_live".into(),
        notice: String::new(),
    }));
    assert!(app.needs_tick());
    let request = ApprovalRequest {
        tool: "httpx_probe".into(),
        target: Some("example.com".into()),
        args_redacted: serde_json::json!({"targets": ["example.com"]}),
        risk_class: RiskClass::NetworkActive,
        scope_verdict: ScopeVerdict::InScope,
        cached: false,
        session_tokens: 10,
    };
    app.update(UiEvent::Approval(
        ApprovalPrompt::new(1, request, true, None),
        20_000,
    ));
    // Blocked on the operator: no tick, static waiting label.
    assert!(!app.needs_tick());
    let line = app.activity_line().unwrap();
    assert!(line.contains("waiting for approval"), "{line}");
    let frame = app.activity.as_ref().unwrap().spinner();
    app.update(UiEvent::Tick(21_000));
    assert_eq!(app.activity.as_ref().unwrap().spinner(), frame);
}

#[test]
fn backend_action_activity_blocks_overlap_and_stops_on_done() {
    let mut app = app();
    // Provider fetch via Dashboard form: p, Enter on endpoint
    // field moves to key, Enter fetches.
    ch(&mut app, 'p');
    key(&mut app, KeyCode::Enter);
    let effects = key(&mut app, KeyCode::Enter);
    assert!(
        matches!(
            effects[0],
            Effect::Action(ActionRequest::ProviderFetchModels { .. })
        ),
        "{effects:?}"
    );
    assert!(app.needs_tick());
    assert!(
        app.activity_line()
            .unwrap()
            .contains("fetching models from provider")
    );
    // A second fetch while one runs is refused, not queued.
    assert!(key(&mut app, KeyCode::Enter).is_empty());
    app.update(UiEvent::Tick(12_000));
    assert!(app.activity_line().unwrap().contains("2s"));
    // Completion stops the animation immediately.
    app.update(UiEvent::ActionDone {
        notice: "models fetched".into(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: None,
        scope_preview: None,
        scope: None,
        is_error: false,
    });
    assert!(app.activity.is_none());
    assert!(!app.needs_tick());
}

#[test]
fn guided_scan_and_audit_forms_emit_submit_requests() {
    let mut app = app();
    ch(&mut app, '2');
    key(&mut app, KeyCode::Esc); // navigation
    ch(&mut app, 'w'); // web scan form (s is Scope Setup everywhere)
    type_text(&mut app, "127.0.0.1");
    // Tab to tool toggles, enable httpx only, Tab to auth label.
    key(&mut app, KeyCode::Tab);
    ch(&mut app, 'j');
    ch(&mut app, ' ');
    key(&mut app, KeyCode::Tab);
    type_text(&mut app, "dvwa-lab");
    let effects = key(&mut app, KeyCode::Enter);
    assert_eq!(
        effects,
        vec![Effect::Submit(SubmitRequest::GuidedScan {
            target: "127.0.0.1".into(),
            tools: vec!["httpx_probe".into()],
            auth: Some("dvwa-lab".into()),
        })]
    );
    // Finish, then audit form with default gitleaks+semgrep.
    app.update(UiEvent::Agent(AgentUiEvent::Failed("done".into())));
    key(&mut app, KeyCode::Esc);
    ch(&mut app, 'a');
    type_text(&mut app, "./repo");
    let effects = key(&mut app, KeyCode::Enter);
    assert_eq!(
        effects,
        vec![Effect::Submit(SubmitRequest::GuidedAudit {
            path: "./repo".into(),
            tools: vec!["gitleaks_scan".into(), "semgrep_scan".into()],
        })]
    );
}

/// Actions now run on a backend thread; simulate its completion
/// before issuing the next one (overlap is refused by design).
fn action_done(app: &mut App) {
    app.update(UiEvent::ActionDone {
        notice: "done".into(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: None,
        scope_preview: None,
        scope: None,
        is_error: false,
    });
}

// ------------------------------------------------------------------ actions

#[test]
fn session_and_finding_action_keys_and_confirm_modal() {
    let mut app = app();
    ch(&mut app, '3'); // Sessions
    assert_eq!(
        ch(&mut app, 'R'),
        vec![Effect::Action(ActionRequest::SessionResume {
            id: "sess_1".into()
        })]
    );
    action_done(&mut app);
    assert_eq!(
        ch(&mut app, 'A'),
        vec![Effect::Action(ActionRequest::SessionArchive {
            id: "sess_1".into(),
            archived: true
        })]
    );
    action_done(&mut app);
    // Rename form prefilled with title.
    ch(&mut app, 'e');
    type_text(&mut app, " v2");
    assert_eq!(
        key(&mut app, KeyCode::Enter),
        vec![Effect::Action(ActionRequest::SessionRename {
            id: "sess_1".into(),
            title: "fixture v2".into()
        })]
    );
    action_done(&mut app);
    // Delete: confirm modal, arming + Enter/paste cannot confirm.
    key_at(&mut app, KeyCode::Char('D'), 20_000);
    assert!(app.confirm.is_some());
    assert!(
        key_at(&mut app, KeyCode::Char('y'), 20_100).is_empty(),
        "arming"
    );
    assert!(key_at(&mut app, KeyCode::Enter, 21_000).is_empty());
    assert!(app.update(UiEvent::Paste("y".into(), 21_000)).is_empty());
    assert!(app.confirm.is_some(), "paste cannot confirm");
    assert_eq!(
        key_at(&mut app, KeyCode::Char('y'), 21_000),
        vec![Effect::Action(ActionRequest::SessionDelete {
            id: "sess_1".into(),
            with_findings: false
        })]
    );
    action_done(&mut app);
    // Findings status form: Tab cycles, evidence text for validated.
    ch(&mut app, '4');
    ch(&mut app, 't'); // status (s is Scope Setup)
    key(&mut app, KeyCode::Tab); // unverified -> validated
    type_text(&mut app, "ev_1");
    assert_eq!(
        key(&mut app, KeyCode::Enter),
        vec![Effect::Action(ActionRequest::FindingStatus {
            id: "find_1".into(),
            status: "validated".into(),
            evidence: Some("ev_1".into()),
            notes: None
        })]
    );
    action_done(&mut app);
    // Report export form.
    ch(&mut app, '7');
    ch(&mut app, 'x');
    let effects = key(&mut app, KeyCode::Enter);
    assert!(
        matches!(
            &effects[0],
            Effect::Action(ActionRequest::ReportExport { report_type, format, .. })
                if report_type == "findings" && format == "md"
        ),
        "{effects:?}"
    );
}

#[test]
fn actions_blocked_while_task_running() {
    let mut app = app();
    app.agent_running = true;
    ch(&mut app, '3');
    assert!(ch(&mut app, 'R').is_empty());
    assert!(app.status_msg.as_deref().unwrap().contains("task running"));
}

// ------------------------------------------------- approval bridge + gate

struct DummyTool {
    executed: Arc<Mutex<bool>>,
}
impl Tool for DummyTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "dummy_tool",
            description: "dummy",
            parameters: serde_json::json!({"type": "object"}),
            risk_class: RiskClass::NetworkActive,
            allowed_modes: &[Mode::Learn, Mode::Lab, Mode::BugBounty, Mode::Audit],
            timeout_default: Duration::from_secs(5),
            timeout_max: Duration::from_secs(5),
            rate_limit_class: RateLimitClass::PerTarget,
        }
    }
    fn prepare(&self, args: &serde_json::Value) -> Result<PreparedCall, rustysec_tools::ToolError> {
        let target = args["target"].as_str().unwrap_or("example.com").to_string();
        let executed = self.executed.clone();
        Ok(PreparedCall {
            tool: "dummy_tool".into(),
            risk_class: RiskClass::NetworkActive,
            target: Some(target.clone()),
            canonical_args: args.to_string(),
            normalized_args: args.clone(),
            args_redacted: args.clone(),
            scope_check: ScopeCheck::Network(target),
            cache_extra: Vec::new(),
            revalidate: false,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |_ctx: &ToolContext, _| {
                *executed.lock().unwrap() = true;
                ToolOutcome::ok(
                    "dummy ok",
                    serde_json::json!({}),
                    Counts::new(1, 1),
                    b"raw".to_vec(),
                )
            }),
        })
    }
}

#[derive(Clone, Default)]
struct SharedSink(Arc<Mutex<MemoryAuditSink>>);
impl AuditSink for SharedSink {
    fn audit(&mut self, record: &AuditRecord) -> Result<(), String> {
        self.0.lock().unwrap().audit(record)
    }
    fn approval(&mut self, record: &rustysec_tools::policy::ApprovalRecord) -> Result<(), String> {
        self.0.lock().unwrap().approval(record)
    }
    fn execution(
        &mut self,
        record: &rustysec_tools::policy::ExecutionRecord,
    ) -> Result<(), String> {
        self.0.lock().unwrap().execution(record)
    }
}
impl EvidenceSink for SharedSink {
    fn store(
        &mut self,
        execution_id: &str,
        raw: &[u8],
        truncated: bool,
        contains_secret_patterns: bool,
    ) -> Result<String, String> {
        self.0
            .lock()
            .unwrap()
            .store(execution_id, raw, truncated, contains_secret_patterns)
    }
}

fn gate(executed: Arc<Mutex<bool>>, sink: SharedSink) -> PolicyGate {
    let dir = std::env::temp_dir();
    let mut registry = phase2_registry();
    registry.register(Box::new(DummyTool { executed }));
    let scope = NetworkScope::parse(
        "allowlist=[\"example.com\"]\nallowed_risk_classes=[\"network-active\"]",
    )
    .unwrap();
    let mut gate = PolicyGate::new(
        registry,
        GateConfig {
            mode: Mode::BugBounty,
            autonomy: Autonomy::Assisted,
            permissions: BTreeMap::from([("network-active".into(), "approval".into())]),
            roots: rustysec_tools::scope::canonicalize_roots(&[dir]).unwrap(),
            scope: Some(scope),
            require_scope_for_network_active: true,
            default_timeout: Duration::from_secs(30),
            max_timeout: Duration::from_secs(300),
            capture_cap_bytes: 1024 * 1024,
            rate_limit_per_target_per_minute: 0,
            rate_limit_global_per_minute: 0,
            session_id: "sess_TEST".into(),
            preapproved_classes: vec![],
            lab_preapproved: false,
        },
        Box::new(sink.clone()),
        Box::new(sink),
    );
    gate.set_task("task_TEST");
    gate
}

fn audit_types(sink: &SharedSink) -> Vec<String> {
    sink.0
        .lock()
        .unwrap()
        .audits
        .iter()
        .map(|a| a.event_type.clone())
        .collect()
}

#[test]
fn approval_bridge_approve_once_executes_audit_matches_cli_path() {
    // CLI-equivalent path: direct handler returning Once.
    struct OnceHandler;
    impl ApprovalHandler for OnceHandler {
        fn request(&mut self, _r: &rustysec_tools::policy::ApprovalRequest) -> ApprovalDecision {
            ApprovalDecision::Once
        }
    }
    let cli_executed = Arc::new(Mutex::new(false));
    let cli_sink = SharedSink::default();
    let mut cli_gate = gate(cli_executed.clone(), cli_sink.clone());
    let cli_out = cli_gate.process(
        "dummy_tool",
        r#"{"target":"example.com"}"#,
        &mut OnceHandler,
        0,
    );
    assert_eq!(cli_out.envelope.status, Status::Ok);
    assert!(*cli_executed.lock().unwrap());

    // TUI bridge path through App state machine.
    let executed = Arc::new(Mutex::new(false));
    let sink = SharedSink::default();
    let (bridge, rx, _control) = ApprovalBridge::channel(0);
    let worker = {
        let executed = executed.clone();
        let sink = sink.clone();
        std::thread::spawn(move || {
            let mut gate = gate(executed, sink);
            let mut handler = bridge.handler();
            gate.process("dummy_tool", r#"{"target":"example.com"}"#, &mut handler, 0)
        })
    };
    let msg = rx.recv().unwrap();
    assert!(msg.prompt.session_offered, "network-active offers session");
    let mut app = app();
    app.update(UiEvent::Approval(msg.prompt, 30_000));
    // Type-ahead during arming, Enter, and paste cannot approve.
    assert!(key_at(&mut app, KeyCode::Char('y'), 30_100).is_empty());
    assert!(key_at(&mut app, KeyCode::Enter, 31_000).is_empty());
    assert!(app.update(UiEvent::Paste("y".into(), 31_000)).is_empty());
    assert!(!*executed.lock().unwrap(), "not executed before decision");
    // v full-args view, then explicit y after arming.
    key_at(&mut app, KeyCode::Char('v'), 31_000);
    assert!(app.current_approval().unwrap().args_full_view);
    let effects = key_at(&mut app, KeyCode::Char('y'), 31_000);
    assert_eq!(
        effects,
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Once
        }]
    );
    msg.reply.send(ApprovalDecision::Once).unwrap();
    let out = worker.join().unwrap();
    assert_eq!(out.envelope.status, Status::Ok);
    assert_eq!(out.approval_decision.as_deref(), Some("approved-once"));
    assert!(*executed.lock().unwrap());
    // Audit events identical to the CLI-handler path.
    assert_eq!(audit_types(&sink), audit_types(&cli_sink));
    let approvals = &sink.0.lock().unwrap().approvals;
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].decision, "approved-once");
}

#[test]
fn approval_bridge_deny_blocks_execution() {
    let executed = Arc::new(Mutex::new(false));
    let sink = SharedSink::default();
    let (bridge, rx, _control) = ApprovalBridge::channel(0);
    let worker = {
        let executed = executed.clone();
        let sink = sink.clone();
        std::thread::spawn(move || {
            let mut gate = gate(executed, sink);
            let mut handler = bridge.handler();
            gate.process("dummy_tool", r#"{"target":"example.com"}"#, &mut handler, 0)
        })
    };
    let msg = rx.recv().unwrap();
    let mut app = app();
    app.update(UiEvent::Approval(msg.prompt, 40_000));
    let effects = key_at(&mut app, KeyCode::Esc, 41_000);
    assert_eq!(
        effects,
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Deny
        }]
    );
    msg.reply.send(ApprovalDecision::Deny).unwrap();
    let out = worker.join().unwrap();
    assert_eq!(out.envelope.status, Status::Blocked);
    assert!(!*executed.lock().unwrap(), "deny blocks execution");
    assert_eq!(sink.0.lock().unwrap().approvals[0].decision, "denied");
}

#[test]
fn frame_render_200x60_within_budget() {
    // D9-13: frame render <= 16 ms at 200x60 (TestBackend).
    let mut app = app();
    app.screen = Screen::Agent;
    for i in 0..500 {
        app.push_scrollback(&format!("line {i} with some representative text content"));
    }
    // Warm up, then average.
    let _ = render_to_string(&app, 200, 60);
    let started = std::time::Instant::now();
    let frames = 50;
    for _ in 0..frames {
        let _ = render_to_string(&app, 200, 60);
    }
    let avg = started.elapsed() / frames;
    eprintln!("avg frame render 200x60: {avg:?}");
    assert!(avg < Duration::from_millis(16), "avg frame render {avg:?}");
}

#[test]
fn wave_d_findings_validate_and_auth_screen_keys() {
    let mut app = app();
    // Findings 'v' opens the intrusive confirm (armed, default deny).
    ch(&mut app, '4');
    ch(&mut app, 'v');
    assert!(app.confirm.is_some());
    assert!(key_at(&mut app, KeyCode::Enter, 30_000).is_empty());
    assert_eq!(
        key_at(&mut app, KeyCode::Char('y'), 30_000),
        vec![Effect::Action(ActionRequest::FindingValidate {
            id: "find_1".into()
        })]
    );
    // Auth screen is 8; no profiles in fixture, D is a no-op.
    ch(&mut app, '8');
    assert_eq!(app.screen, rustysec_tui::Screen::Auth);
    assert!(ch(&mut app, 'D').is_empty());
    assert!(app.confirm.is_none());
}

#[test]
fn agent_narrow_layout_keeps_stats_strip_and_visible_input() {
    let mut app = app();
    ch(&mut app, '2'); // Agent, navigation mode
    ch(&mut app, 'i'); // focus chat box
    type_text(&mut app, "bisa ngerjain project bug bounty?");
    let rendered = render_to_string(&app, 80, 24);
    assert!(rendered.contains("Conversation"), "{rendered}");
    assert!(
        rendered.contains("No messages yet — start here:"),
        "{rendered}"
    );
    assert!(rendered.contains("Stats"), "{rendered}");
    assert!(
        rendered.contains("[TYPING] Message — Enter send"),
        "{rendered}"
    );
    assert!(
        rendered.contains("bisa ngerjain project bug bounty?"),
        "{rendered}"
    );
    // Smallest supported layout still renders all three areas.
    let rendered = render_to_string(&app, 60, 15);
    assert!(rendered.contains("Conversation"), "{rendered}");
    assert!(rendered.contains("Stats"), "{rendered}");
    assert!(rendered.contains("Message"), "{rendered}");
}
