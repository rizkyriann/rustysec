//! TUI release fixes: Engage wizard from active scope, footer
//! truncation, dashboard declutter, beginner Tools emphasis,
//! Sessions/Auth summaries, simple Agent stats, candidate test
//! handoff, Report next steps, small-terminal compact mode.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use rustysec_storage::SessionRow;
use rustysec_tools::scope::NetworkScope;
use rustysec_tui::app::{ActionRequest, Effect, Header, Screen, UiEvent};
use rustysec_tui::data::{
    AuthRow, CandidateView, DashboardData, ProviderSetupData, ReportPreview, ScopeData, Snapshot,
    ToolRow,
};
use rustysec_tui::render::render_to_string;
use rustysec_tui::{App, Keymap, Theme, ThemeKind};

fn ready_provider() -> ProviderSetupData {
    ProviderSetupData {
        base_url: "https://api.groq.com/openai/v1".into(),
        cheap: "model-a".into(),
        standard: "model-a".into(),
        strong: "model-a".into(),
        key_source: "file".into(),
        ..Default::default()
    }
}

fn active_scope() -> ScopeData {
    let scope = NetworkScope::parse(
        "name = \"Example Program\"\nallowlist = [\"example.com\", \"*.example.com\"]\n\
         exclusions = [\"admin.example.com\"]\nengagement_type = \"bug-bounty\"\n\
         [program]\nplatform = \"hackerone\"\n\
         [[program.required_headers]]\nname = \"X-HackerOne-Research\"\nvalue = \"researcher-97\"\n",
    )
    .unwrap();
    ScopeData::from_scope(&scope, Some("./scope.toml".into()))
}

fn app_with(snapshot: Snapshot) -> App {
    App::new(
        Header {
            mode: "bug-bounty".into(),
            autonomy: "assisted".into(),
            scope_label: "Example Program".into(),
            session_label: "latest".into(),
            model_label: "model-a (standard)".into(),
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

fn ready_snapshot() -> Snapshot {
    Snapshot {
        dashboard: DashboardData {
            provider: ready_provider(),
            db_present: true,
            latest_session_id: Some("sess_1".into()),
            latest_task_id: Some("task_1".into()),
            latest_task_used: 1_200,
            latest_session_used: 1_200,
            all_time_calls: 10,
            all_time_input: 900,
            all_time_output: 300,
            ..Default::default()
        },
        scope: Some(active_scope()),
        ..Default::default()
    }
}

fn key(app: &mut App, code: KeyCode) -> Vec<Effect> {
    app.update(UiEvent::Key(
        KeyEvent::new(code, KeyModifiers::NONE),
        10_000,
    ))
}
fn ch(app: &mut App, c: char) -> Vec<Effect> {
    key(app, KeyCode::Char(c))
}

#[test]
fn engage_wizard_creates_from_active_scope_not_cli() {
    let mut app = app_with(ready_snapshot());
    app.screen = Screen::Engagement;
    let text = render_to_string(&app, 120, 32);
    assert!(text.contains("Press n (or Enter) to create"), "{text}");
    assert!(
        text.contains("Active scope ready: Example Program"),
        "{text}"
    );
    assert!(!text.contains("rustysec engagement new"), "{text}");
    // Header values never render, only names.
    assert!(
        text.contains("X-HackerOne-Research") || !text.contains("researcher-97"),
        "{text}"
    );
    assert!(!text.contains("researcher-97"), "{text}");

    // Enter opens the wizard prefilled from the active scope.
    key(&mut app, KeyCode::Enter);
    let form = app.engage_form.as_ref().expect("wizard open");
    assert_eq!(form.step, 1);
    assert_eq!(form.name, "example-program");
    assert_eq!(form.engagement_type, "bug-bounty");
    let text = render_to_string(&app, 120, 32);
    assert!(text.contains("Create engagement — step 1/3"), "{text}");
    assert!(!text.contains("researcher-97"), "{text}");

    // Step 2: cycle type, set budget.
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.engage_form.as_ref().unwrap().step, 2);
    key(&mut app, KeyCode::Right);
    assert_eq!(
        app.engage_form.as_ref().unwrap().engagement_type,
        "red-team"
    );
    key(&mut app, KeyCode::Left);
    assert_eq!(
        app.engage_form.as_ref().unwrap().engagement_type,
        "bug-bounty"
    );
    key(&mut app, KeyCode::Tab); // budget field
    for c in "50000".chars() {
        ch(&mut app, c);
    }
    key(&mut app, KeyCode::Enter); // review
    assert_eq!(app.engage_form.as_ref().unwrap().step, 3);
    let text = render_to_string(&app, 120, 32);
    assert!(text.contains("Step 3/3 — review"), "{text}");
    assert!(text.contains("budget: 50000 tokens"), "{text}");
    assert!(text.contains("bound scope: Example Program"), "{text}");

    // Review Enter emits exactly one create action; form stays
    // open until the backend answers.
    let effects = key(&mut app, KeyCode::Enter);
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::EngagementCreate {
            name: "example-program".into(),
            engagement_type: Some("bug-bounty".into()),
            budget_tokens: Some(50_000),
        })]
    );
    assert!(app.engage_form.is_some());

    // Backend error (duplicate) keeps the wizard for fixing.
    app.update(UiEvent::ActionDone {
        notice: "engagement name 'example-program' already exists".into(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: None,
        scope_preview: None,
        scope: None,
        is_error: true,
    });
    assert!(app.engage_form.is_some());
    assert!(
        app.engage_form
            .as_ref()
            .unwrap()
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("already exists")
    );

    // Success closes the wizard and lands on Engage.
    app.update(UiEvent::ActionDone {
        notice: "engagement 'example-program' created".into(),
        refresh: Some(Screen::Engagement),
        session_id: None,
        provider: None,
        provider_models: None,
        scope_preview: None,
        scope: None,
        is_error: false,
    });
    assert!(app.engage_form.is_none());
    assert_eq!(app.screen, Screen::Engagement);
}

#[test]
fn engage_without_active_scope_guides_to_scope_setup() {
    // No scope at all: n explains, s opens Scope Setup.
    let mut app = app_with(Snapshot {
        dashboard: DashboardData {
            provider: ready_provider(),
            ..Default::default()
        },
        ..Default::default()
    });
    app.screen = Screen::Engagement;
    let text = render_to_string(&app, 120, 32);
    assert!(text.contains("Press s for Scope Setup first"), "{text}");
    assert!(!text.contains("rustysec engagement new"), "{text}");
    ch(&mut app, 'n');
    assert!(app.engage_form.is_none());
    assert!(
        app.status_msg
            .as_deref()
            .unwrap_or_default()
            .contains("active scope"),
        "{:?}",
        app.status_msg
    );
    ch(&mut app, 's');
    assert!(
        app.scope_form.is_some(),
        "s still means Scope Setup on Engage"
    );

    // Found-but-inactive scope: e activates, wizard stays closed.
    let mut app = app_with(Snapshot {
        dashboard: DashboardData {
            provider: ready_provider(),
            ..Default::default()
        },
        inactive_scope_path: Some("./scope.toml".into()),
        ..Default::default()
    });
    app.screen = Screen::Engagement;
    let text = render_to_string(&app, 120, 32);
    assert!(text.contains("inactive and not enforced"), "{text}");
    ch(&mut app, 'n');
    assert!(app.engage_form.is_none());
    let effects = ch(&mut app, 'e');
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::ScopeActivate {
            path: "./scope.toml".into()
        })]
    );
}

#[test]
fn footer_prioritizes_screen_actions_and_discloses_drops() {
    let mut app = app_with(ready_snapshot());
    app.screen = Screen::Engagement;
    for width in [60u16, 80, 120] {
        let text = render_to_string(&app, width, 24);
        let footer = text.lines().last().unwrap();
        assert_eq!(footer.chars().count(), width as usize, "{text}");
        // Screen actions survive at every supported width; the
        // budget segment is what drops first.
        assert!(footer.contains("n/Enter create"), "{width}: {footer}");
        assert!(footer.contains("q quit"), "{width}: {footer}");
    }
    let text = render_to_string(&app, 60, 24);
    let footer = text.lines().last().unwrap();
    assert!(footer.contains('…'), "dropped segments disclosed: {footer}");
    assert!(!footer.contains("task budget"), "{footer}");

    // Findings footer keeps candidate actions visible narrow.
    app.screen = Screen::Findings;
    let text = render_to_string(&app, 80, 24);
    let footer = text.lines().last().unwrap();
    assert!(footer.contains("[ ] candidate"), "{footer}");
    assert!(footer.contains("T test"), "{footer}");
}

#[test]
fn dashboard_declutters_after_setup() {
    let mut app = app_with(ready_snapshot());
    // Existing session => onboarding Done.
    app.sessions.push(SessionRow {
        id: "sess_1".into(),
        created_at: "2026-12-18T00:00:00Z".into(),
        updated_at: "2026-12-18T00:00:00Z".into(),
        mode: "bug-bounty".into(),
        autonomy: "assisted".into(),
        status: "completed".into(),
        scope_hash: None,
        project_id: None,
        title: Some("first".into()),
        transcript_mode: "summary".into(),
        archived: false,
        task_count: 1,
        findings_count: 0,
        input_tokens: 900,
        output_tokens: 300,
    });
    app.dashboard.recent_sessions = app.sessions.clone();
    let text = render_to_string(&app, 80, 24);
    // Collapsed one-line confirmations, no setup guidance prose.
    assert!(
        text.contains("ready · model-a (standard) · key set"),
        "{text}"
    );
    assert!(text.contains("ready · Example Program · allow 2"), "{text}");
    assert!(!text.contains("done · press p only to change"), "{text}");
    assert!(!text.contains("done · s edits with preview"), "{text}");
    // Panels still present below.
    assert!(text.contains("Overview / Usage"), "{text}");
    assert!(text.contains("Engagement / Coverage"), "{text}");
    assert!(text.contains("next: Engage (9), n creates"), "{text}");
    assert!(text.contains("all-time (not vs caps)"), "{text}");
}

#[test]
fn tools_beginner_emphasis_over_missing_list() {
    let tool = |name: &str, binary: &str, available: bool| ToolRow {
        tool: name.into(),
        binary: binary.into(),
        risk_class: "network-active".into(),
        cache_class: "local".into(),
        availability: if available { "ready" } else { "missing" }.into(),
        available,
        install_hint: String::new(),
    };
    let mut snapshot = ready_snapshot();
    snapshot.tools = Some(vec![
        tool("fs_read", "built-in", true),
        tool("httpx_probe", "httpx", false),
        tool("katana_crawl", "katana", false),
        tool("nuclei_scan", "nuclei", true),
        tool("dalfox_xss", "dalfox", false),
    ]);
    let mut app = app_with(snapshot);
    // Dashboard panel: ready + beginner first, missing as count.
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("start now: built-ins + ready"), "{text}");
    assert!(text.contains("beginner installs: httpx, katana"), "{text}");
    assert!(text.contains("optional missing: 3 tool(s)"), "{text}");
    assert!(!text.contains("missing: dalfox"), "{text}");

    // Tools screen summary leads with start-now guidance.
    app.screen = Screen::Tools;
    let text = render_to_string(&app, 120, 32);
    let start = text.find("Start now:").expect("start-now line");
    let missing = text.find("Missing optional tools").expect("missing line");
    assert!(start < missing, "{text}");
    assert!(text.contains("install httpx, katana first"), "{text}");
}

#[test]
fn sessions_and_auth_empty_space_summaries() {
    let mut app = app_with(ready_snapshot());
    app.screen = Screen::Sessions;
    let text = render_to_string(&app, 120, 36);
    assert!(text.contains("What a session is"), "{text}");
    assert!(text.contains("Example (illustration only"), "{text}");
    assert!(text.contains("Next steps"), "{text}");
    assert!(text.contains("Setup is ready: press 2 (Agent)"), "{text}");

    app.screen = Screen::Auth;
    let text = render_to_string(&app, 120, 36);
    assert!(
        text.contains("No auth profiles yet — this is optional"),
        "{text}"
    );
    assert!(text.contains("What a profile is"), "{text}");
    assert!(text.contains("lab-login"), "{text}");
    assert!(text.contains("never paste cookies"), "{text}");

    // With profiles, a summary + selected next action appears.
    app.auth_profiles = vec![AuthRow {
        label: "lab-login".into(),
        kind: "header".into(),
        expiry: "expires in 6d".into(),
        hosts: vec!["app.example.com".into()],
    }];
    let text = render_to_string(&app, 120, 36);
    assert!(text.contains("Summary: 1 profile(s) · 1 host"), "{text}");
    assert!(text.contains("Selected profile"), "{text}");
}

#[test]
fn agent_stats_simple_mode_technical_behind_ctrl_o() {
    let mut app = app_with(ready_snapshot());
    app.screen = Screen::Agent;
    app.classification_line = Some("recon".into());
    app.routing_line = Some("skill-a".into());
    app.context_segments = Some(4);
    app.context_est_tokens = Some(900);
    let text = render_to_string(&app, 160, 40);
    // Simple: model + tokens/budget + cost, no technical lines.
    assert!(text.contains("model: model-a (standard)"), "{text}");
    assert!(text.contains("left of 40000"), "{text}");
    assert!(text.contains("Ctrl-O technical details"), "{text}");
    assert!(!text.contains("class: recon"), "{text}");
    assert!(!text.contains("routed: skill-a"), "{text}");
    assert!(!text.contains("context 4 seg"), "{text}");
    // (research headers stay in the safety banner by design)

    // Ctrl-O reveals the technical detail.
    app.update(UiEvent::Key(
        KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL),
        10_000,
    ));
    assert!(app.show_agent_details);
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("Details (Ctrl-O stats)"), "{text}");
    assert!(text.contains("class: recon"), "{text}");
    assert!(text.contains("routed: skill-a"), "{text}");
    assert!(
        text.contains("research headers: ON (X-HackerOne-Research)"),
        "{text}"
    );
    assert!(!text.contains("researcher-97"), "{text}");
}

#[test]
fn candidate_test_handoff_is_unsent_and_gated() {
    let mut snapshot = ready_snapshot();
    snapshot.candidates = vec![
        CandidateView {
            id: "cand_1".into(),
            title: "Possible IDOR".into(),
            state: "signal".into(),
            class: "idor".into(),
            signal: "sequential ids @ example.com/orders/1".into(),
            next_step: "reproduce safely".into(),
        },
        CandidateView {
            id: "cand_2".into(),
            title: "Old lead".into(),
            state: "rejected".into(),
            class: "xss".into(),
            signal: "none".into(),
            next_step: "closed".into(),
        },
    ];
    let mut app = app_with(snapshot);
    app.screen = Screen::Findings;
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("> cand_1"), "{text}");
    assert!(text.contains("[ ] select · T test in Agent"), "{text}");

    // T hands off to Agent as an unsent, editable prompt: no
    // submit effect, no task running, approvals untouched.
    let effects = ch(&mut app, 'T');
    assert!(effects.is_empty(), "{effects:?}");
    assert_eq!(app.screen, Screen::Agent);
    assert!(app.agent_prompt_focused());
    assert!(!app.agent_running);
    assert!(app.agent_prompt.contains("cand_1"), "{}", app.agent_prompt);
    assert!(
        app.agent_prompt.contains("untrusted data"),
        "{}",
        app.agent_prompt
    );
    assert!(
        app.agent_prompt
            .contains("ask before any active or intrusive"),
        "{}",
        app.agent_prompt
    );
    assert!(
        app.status_msg
            .as_deref()
            .unwrap_or_default()
            .contains("not sent"),
        "{:?}",
        app.status_msg
    );

    // Closed candidates are refused, selection cycles with [ ].
    app.screen = Screen::Findings;
    app.update(UiEvent::Key(
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        10_000,
    ));
    ch(&mut app, ']');
    assert_eq!(app.candidate_selected, 1);
    let prompt_before = app.agent_prompt.clone();
    ch(&mut app, 'T');
    assert_eq!(app.screen, Screen::Findings);
    assert_eq!(app.agent_prompt, prompt_before);
    assert!(
        app.status_msg
            .as_deref()
            .unwrap_or_default()
            .contains("closed"),
        "{:?}",
        app.status_msg
    );
}

#[test]
fn report_concrete_next_steps_by_state() {
    let mut snapshot = ready_snapshot();
    snapshot.report = ReportPreview {
        report_type: "findings".into(),
        format: "md".into(),
        text: "# Report\n".into(),
        size_bytes: 9,
        findings_total: 0,
        ..Default::default()
    };
    snapshot.candidates = vec![CandidateView {
        id: "cand_1".into(),
        title: "lead".into(),
        state: "signal".into(),
        class: "idor".into(),
        signal: "s".into(),
        next_step: "n".into(),
    }];
    let mut app = app_with(snapshot);
    app.screen = Screen::Report;
    let text = render_to_string(&app, 120, 40);
    assert!(text.contains("Next steps"), "{text}");
    assert!(text.contains("No findings to report yet"), "{text}");
    assert!(text.contains("1 candidate(s) are waiting"), "{text}");
    assert!(text.contains("T hands it to Agent"), "{text}");

    // Redaction gate blocked: do-not-export step first.
    app.report.findings_total = 2;
    app.report.redaction_gate = Some("api-key".into());
    let text = render_to_string(&app, 120, 40);
    assert!(text.contains("Do not export or share yet"), "{text}");
    assert!(text.contains("press r to re-check"), "{text}");
    assert!(!text.contains("Ready to export"), "{text}");

    // Clean with findings: ready-to-export steps.
    app.report.redaction_gate = None;
    let text = render_to_string(&app, 120, 40);
    assert!(text.contains("Ready to export: t cycles type"), "{text}");
    assert!(text.contains("never submits for you"), "{text}");
}

#[test]
fn small_terminal_compact_mode() {
    let mut app = app_with(ready_snapshot());
    app.size = (60, 15);
    // All tabs visible at 60 columns (ultra-compact labels).
    let text = render_to_string(&app, 60, 15);
    let tabs = text.lines().nth(1).unwrap();
    assert!(tabs.contains("9 En"), "{tabs}");
    assert!(tabs.contains("1 Da"), "{tabs}");
    assert_eq!(tabs.chars().count(), 60);

    // Compact mouse hit-testing follows the same labels:
    // "1 Da "(5) "2 Ag "(5) "3 Se "(5) -> Sessions starts x=10.
    app.mouse_enabled = true;
    app.update(UiEvent::Mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 11,
            row: 1,
            modifiers: KeyModifiers::NONE,
        },
        10_000,
    ));
    assert_eq!(app.screen, Screen::Sessions);

    // Agent at 60x15: conversation, stats, input all present.
    app.screen = Screen::Agent;
    let text = render_to_string(&app, 60, 15);
    assert!(text.contains("Conversation"), "{text}");
    assert!(text.contains("Stats"), "{text}");
    assert!(text.contains("[NAV] Message"), "{text}");
    assert!(text.contains("SAFETY"), "{text}");

    // Findings candidates strip survives short terminals.
    app.candidates = vec![CandidateView {
        id: "cand_1".into(),
        title: "lead".into(),
        state: "signal".into(),
        class: "idor".into(),
        signal: "s".into(),
        next_step: "n".into(),
    }];
    app.screen = Screen::Findings;
    let text = render_to_string(&app, 60, 15);
    assert!(text.contains("Candidates"), "{text}");
    assert!(text.contains("cand_1"), "{text}");

    // Tools summary survives short terminals.
    app.tools = Some(vec![ToolRow {
        tool: "httpx_probe".into(),
        binary: "httpx".into(),
        risk_class: "network-active".into(),
        cache_class: "local".into(),
        availability: "missing".into(),
        available: false,
        install_hint: String::new(),
    }]);
    app.screen = Screen::Tools;
    let text = render_to_string(&app, 80, 15);
    assert!(text.contains("READY:"), "{text}");
    assert!(text.contains("Start now:"), "{text}");
}

#[test]
fn dashboard_checklist_scope_unchecked_when_absent_and_80x24_fits() {
    // Learn mode: scope is optional, but the checklist checkmark
    // must mean "loaded" — absent scope is unchecked.
    let mut app = app_with(Snapshot::default());
    app.header.mode = "learn".into();
    let text = render_to_string(&app, 140, 40);
    assert!(
        text.contains("[ ] Scope — optional here, none loaded (s)"),
        "{text}"
    );
    assert!(!text.contains("[x] Scope"), "{text}");

    // 80x24: provider guidance, scope note, and all three
    // checklist rows fit whole (no clipped token line).
    let text = render_to_string(&app, 80, 24);
    for needle in [
        "Token stored separately (0600);",
        "never in config.toml",
        "Or env RUSTYSEC_API_KEY.",
        "Enforcement, not legal permission.",
        "[ ] Provider",
        "[ ] Scope",
        "[ ] First target",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
}

#[test]
fn footer_no_ellipsis_at_140_cols() {
    let mut app = app_with(Snapshot::default());
    app.header.mode = "learn".into();
    for screen in Screen::ALL {
        app.screen = screen;
        let text = render_to_string(&app, 140, 40);
        let footer = text.lines().last().unwrap();
        assert!(
            !footer.contains('…'),
            "{screen:?} footer ellipsized at 140: {footer}"
        );
    }
    app.screen = Screen::Dashboard;
    let text = render_to_string(&app, 140, 40);
    assert!(
        text.lines()
            .last()
            .unwrap()
            .contains("task budget left 40000"),
        "{text}"
    );
}

#[test]
fn engage_cta_wraps_at_80x24() {
    let mut app = app_with(Snapshot::default());
    app.screen = Screen::Engagement;
    let text = render_to_string(&app, 80, 24);
    assert!(text.contains("creates the engagement from that"), "{text}");
    assert!(text.contains("│scope."), "CTA tail clipped:\n{text}");
}

#[test]
fn tools_native_built_in_wording_counts_and_alignment() {
    let tool =
        |name: &str, binary: &str, risk: &str, availability: &str, available: bool| ToolRow {
            tool: name.into(),
            binary: binary.into(),
            risk_class: risk.into(),
            cache_class: "none (active payloads)".into(),
            availability: availability.into(),
            available,
            install_hint: String::new(),
        };
    let mut app = app_with(Snapshot {
        tools: Some(vec![
            tool(
                "bypass_probe",
                "typed probe (native)",
                "intrusive",
                "built-in",
                true,
            ),
            tool("fs_read", "built-in", "read-only", "built-in", true),
            tool("nuclei_scan", "nuclei", "network-active", "missing", false),
        ]),
        ..Default::default()
    });
    app.screen = Screen::Tools;
    let text = render_to_string(&app, 140, 40);
    assert!(
        text.contains("READY: 2 (built-in 2 + installed external 0)"),
        "{text}"
    );
    assert!(!text.contains("READY installed"), "{text}");
    // Risk column starts at the same column on every row.
    let risk_col = |needle: &str, risk: &str| {
        let line = text.lines().find(|l| l.contains(needle)).unwrap();
        line.find(risk).unwrap()
    };
    assert_eq!(
        risk_col("bypass_probe", "intrusive"),
        risk_col("fs_read", "read-only")
    );
    assert_eq!(
        risk_col("bypass_probe", "intrusive"),
        risk_col("nuclei_scan", "network-active")
    );
}

#[test]
fn report_preview_wraps_long_lines() {
    let mut snapshot = ready_snapshot();
    snapshot.report = ReportPreview {
        report_type: "findings".into(),
        format: "md".into(),
        text: format!("# Report\n\n{} regression-tail\n", "word ".repeat(40)),
        size_bytes: 220,
        ..Default::default()
    };
    let mut app = app_with(snapshot);
    app.screen = Screen::Report;
    let text = render_to_string(&app, 100, 44);
    assert!(text.contains("regression-tail"), "{text}");
}

#[test]
fn wizard_preset_and_hint_no_ellipsis_at_140() {
    let mut app = app_with(Snapshot::default());
    ch(&mut app, 'p');
    assert!(app.provider_form.is_some());
    let text = render_to_string(&app, 140, 44);
    assert!(!text.contains('…'), "provider wizard ellipsized:\n{text}");
    assert!(
        text.contains("many providers, one key; pick a model slug"),
        "{text}"
    );
    assert!(text.contains("overrides the file"), "{text}");
    let mut app = app_with(Snapshot::default());
    ch(&mut app, 's');
    assert!(app.scope_form.is_some());
    let text = render_to_string(&app, 140, 44);
    assert!(!text.contains('…'), "scope wizard ellipsized:\n{text}");
    assert!(
        text.contains("internal-audit|lab|learn"),
        "platform hint tail clipped:\n{text}"
    );
}
