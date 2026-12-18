//! Phase 9 tests (parts 1+2) (plan §12): TestBackend snapshots per
//! screen at 80x24 and 200x60 (mono), pure state transitions,
//! approval safety (release-blocking), hostile-text fixtures,
//! small-terminal collapse, and loader read models over a temp DB.
//! No PTY, network, API key, or scanner binaries required.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use rustysec_core::{Config, RiskClass};
use rustysec_storage::{FindingInput, FindingRow, SessionRow, Store, UsageRow};
use rustysec_tools::external::ExternalSettings;
use rustysec_tools::policy::{ApprovalDecision, ApprovalRequest};
use rustysec_tools::scope::{NetworkScope, ScopeVerdict};
use rustysec_tui::app::{ApprovalChoice, ApprovalPrompt, Effect, Header, Screen, UiEvent};
use rustysec_tui::data::{DashboardData, Loader, ReportPreview, ScopeData, Snapshot, ToolRow};
use rustysec_tui::render::render_to_string;
use rustysec_tui::{App, Keymap, Theme, ThemeKind};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn session(id: &str, title: &str) -> SessionRow {
    SessionRow {
        id: id.to_string(),
        created_at: "2026-12-10T00:00:00Z".to_string(),
        updated_at: "2026-12-10T01:00:00Z".to_string(),
        mode: "audit".to_string(),
        autonomy: "assisted".to_string(),
        status: "completed".to_string(),
        scope_hash: Some("abc123".to_string()),
        project_id: None,
        title: Some(title.to_string()),
        transcript_mode: "summary".to_string(),
        archived: false,
        task_count: 2,
        findings_count: 1,
        input_tokens: 1000,
        output_tokens: 200,
    }
}

fn finding(id: &str, title: &str, severity: &str) -> FindingRow {
    FindingRow {
        id: id.to_string(),
        fingerprint: "fp".to_string(),
        fingerprint_version: "1".to_string(),
        project_id: None,
        source_class: "gitleaks".to_string(),
        rule_id: Some("generic-api-key".to_string()),
        title: title.to_string(),
        severity: severity.to_string(),
        confidence: "high".to_string(),
        status: "unverified".to_string(),
        asset: "example.com/config.txt".to_string(),
        cvss_vector: None,
        cvss_score: None,
        detail_json: "{\"impact\":\"synthetic\"}".to_string(),
        first_seen_at: "2026-12-10T00:00:00Z".to_string(),
        last_seen_at: "2026-12-10T01:00:00Z".to_string(),
        seen_count: 3,
        regressed_at: None,
        created_at: "2026-12-10T00:00:00Z".to_string(),
        updated_at: "2026-12-10T01:00:00Z".to_string(),
        evidence_ids: vec!["ev_1".to_string()],
    }
}

fn fixture_app() -> App {
    let scope = NetworkScope::parse(
        "name = \"lab\"\nallowlist = [\"example.com\", \"*.lab.example.com\"]\nexclusions = [\"admin.lab.example.com\"]\nrate_limit_per_target_per_minute = 30\n",
    )
    .unwrap();
    let snapshot = Snapshot {
        dashboard: DashboardData {
            latest_session_id: Some("sess_1".to_string()),
            latest_session_used: 1200,
            latest_task_id: Some("task_1".to_string()),
            latest_task_used: 1200,
            all_time_calls: 10,
            all_time_input: 50_000,
            all_time_output: 5_000,
            all_time_cached: 4_096,
            all_time_cost_usd: 0.01,
            by_phase: vec![("analysis".to_string(), 1200, 10)],
            cache_entries: 3,
            cache_hits: 2,
            cache_bytes: 1024,
            recent_sessions: vec![session("sess_1", "fixture audit")],
            db_present: true,
            ..Default::default()
        },
        sessions: vec![
            session("sess_1", "fixture audit"),
            session("sess_2", "second"),
        ],
        findings: vec![
            finding("find_1", "Hardcoded secret pattern", "high"),
            finding("find_2", "Missing header", "low"),
        ],
        tools: Some(vec![ToolRow {
            tool: "gitleaks_scan".to_string(),
            binary: "gitleaks".to_string(),
            risk_class: "read-only".to_string(),
            cache_class: "local-content".to_string(),
            availability: "missing".to_string(),
            available: false,
            install_hint: "install gitleaks yourself".to_string(),
        }]),
        scope: Some(ScopeData {
            name: scope.name.clone(),
            source: Some("scope.toml".to_string()),
            allowlist: scope.allowlist_raw().to_vec(),
            exclusions: scope.exclusions_raw().to_vec(),
            allowed_risk_classes: vec![],
            rate_limit_per_target_per_minute: scope.rate_limit_per_target_per_minute,
            engagement_type: None,
            platform: None,
            required_headers: vec![],
            required_user_agent: None,
            hash: scope.hash.clone(),
            scope,
        }),
        report: ReportPreview {
            report_type: "findings".to_string(),
            format: "md".to_string(),
            text: "# RustySec Report\n\n## Findings\n\n- HIGH unverified\n".to_string(),
            size_bytes: 48,
            findings_total: 2,
            truncated: false,
            total_matching: 2,
            completeness_errors: vec![],
            completeness_warnings: vec![],
            redaction_gate: None,
        },
        ..Default::default()
    };
    App::new(
        Header {
            mode: "audit".to_string(),
            autonomy: "assisted".to_string(),
            scope_label: "lab".to_string(),
            session_label: "latest".to_string(),
            model_label: "standard-model (standard)".to_string(),
            budget_task: 40_000,
            budget_session: 200_000,
            budget_phases: vec![("analysis".to_string(), 20_000)],
        },
        Theme::new(ThemeKind::Mono),
        Keymap::default(),
        false,
        0,
        2000,
        "findings".to_string(),
        "md".to_string(),
        snapshot,
    )
}

fn key(app: &mut App, code: KeyCode) -> Vec<Effect> {
    app.update(UiEvent::Key(
        KeyEvent::new(code, KeyModifiers::NONE),
        10_000,
    ))
}
fn key_at(app: &mut App, code: KeyCode, now_ms: u64) -> Vec<Effect> {
    app.update(UiEvent::Key(
        KeyEvent::new(code, KeyModifiers::NONE),
        now_ms,
    ))
}
fn ch(app: &mut App, c: char) -> Vec<Effect> {
    key(app, KeyCode::Char(c))
}

/// Actions run on a backend thread; simulate completion before
/// issuing the next (overlap is refused by design).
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
fn ch_at(app: &mut App, c: char, now_ms: u64) -> Vec<Effect> {
    key_at(app, KeyCode::Char(c), now_ms)
}

// ------------------------------------------------------------- snapshots

#[test]
fn snapshots_every_screen_80x24_and_200x60_mono() {
    let expect: [(Screen, &str); 7] = [
        (Screen::Dashboard, "latest session"),
        (Screen::Agent, "Conversation"),
        (Screen::Sessions, "fixture audit"),
        (Screen::Findings, "HIGH"),
        (Screen::Tools, "gitleaks_scan"),
        (Screen::Scope, "Allowlist"),
        (Screen::Report, "redaction gate: clean"),
    ];
    for (screen, needle) in expect {
        let mut app = fixture_app();
        app.screen = screen;
        for (w, h) in [(80u16, 24u16), (200, 60)] {
            let text = render_to_string(&app, w, h);
            assert_eq!(text.lines().count(), h as usize, "{screen:?} {w}x{h}");
            assert!(
                text.lines().all(|l| l.chars().count() == w as usize),
                "{screen:?} {w}x{h} line widths"
            );
            assert!(text.contains("RustySec"), "{screen:?} header:\n{text}");
            assert!(
                text.contains(if w >= 110 { "1 Dashboard" } else { "1 Dash" }),
                "{screen:?} tabs:\n{text}"
            );
            assert!(
                text.contains(needle),
                "{screen:?} missing {needle}:\n{text}"
            );
            assert!(!text.contains('\u{1b}'), "{screen:?} leaked ESC");
        }
    }
}

#[test]
fn dashboard_labels_latest_vs_all_time() {
    let app = fixture_app();
    let text = render_to_string(&app, 100, 30);
    assert!(text.contains("all-time (not vs caps)"), "{text}");
    assert!(text.contains("1200/40000"), "{text}");
    assert!(text.contains("severity:"), "{text}");
}

#[test]
fn dashboard_wide_grid_shows_all_segments_once_without_clutter() {
    let app = fixture_app();
    let text = render_to_string(&app, 160, 40);
    for title in [
        "Overview / Usage",
        "Findings (2 loaded, cap 500)",
        "Engagement / Coverage",
        "Recent Sessions",
        " Tools ─",
        " Budget ─",
    ] {
        assert_eq!(
            text.matches(title).count(),
            1,
            "segment {title:?} must appear exactly once:\n{text}"
        );
    }
    // Segment content, each fact in exactly one panel.
    for needle in [
        "latest session sess_1 · task task_1",
        "all-time (not vs caps): calls=10",
        "severity: high=1 low=1",
        "status: unverified=2",
        "no engagement yet",
        "sess_1 audit completed",
        "optional missing: 1 tool(s)",
        "task    38800 left of 40000",
        "analysis    [",
    ] {
        assert!(text.contains(needle), "missing {needle:?}:\n{text}");
    }
    assert_eq!(text.matches("latest session").count(), 1, "{text}");
    assert_eq!(text.matches("all-time").count(), 1, "{text}");
    // Old single-list metadata clutter is gone.
    for clutter in [
        "Wave D",
        "never mixed",
        "misses are per-run",
        "deterministic",
        "Dashboard / Usage",
        "Coverage + prioritized",
    ] {
        assert!(!text.contains(clutter), "clutter {clutter:?}:\n{text}");
    }
    // No duplicated content lines anywhere on the dashboard.
    let mut seen = std::collections::BTreeSet::new();
    for raw in text.lines() {
        let content = raw
            .trim_matches(|c| "│─┌┐└┘ ".contains(c))
            .trim()
            .to_string();
        if content.chars().any(|c| c.is_alphanumeric()) {
            assert!(
                seen.insert(content.clone()),
                "duplicated line {content:?}:\n{text}"
            );
        }
    }
}

#[test]
fn dashboard_medium_grid_shows_all_segments_at_80x24() {
    let app = fixture_app();
    let text = render_to_string(&app, 80, 24);
    for title in [
        "Overview / Usage",
        "Findings (2 loaded, cap 500)",
        "Engagement / Coverage",
        "Recent Sessions",
        " Tools ─",
        " Budget ─",
    ] {
        assert!(text.contains(title), "missing segment {title:?}:\n{text}");
    }
    assert!(text.contains("1200/40000"), "{text}");
    assert!(text.contains("severity: high=1 low=1"), "{text}");
}

#[test]
fn dashboard_small_terminal_stacked_panels_scroll() {
    let mut app = fixture_app();
    // Minimum supported size: stacked whole panels, no overflow.
    let text = render_to_string(&app, 60, 15);
    assert_eq!(text.lines().count(), 15, "{text}");
    assert!(
        text.lines().all(|l| l.chars().count() == 60),
        "line widths:\n{text}"
    );
    assert!(text.contains("Overview / Usage"), "{text}");
    assert!(text.contains("j/k scroll"), "{text}");
    assert!(text.contains("Findings (2 loaded, cap 500)"), "{text}");
    assert!(
        !text.contains(" Budget ─"),
        "budget starts off-screen:\n{text}"
    );
    // Existing j/k navigation scrolls the stack by panel.
    for _ in 0..4 {
        ch(&mut app, 'j');
    }
    let text = render_to_string(&app, 60, 15);
    assert!(text.contains("┌ Tools"), "{text}");
    assert!(text.contains(" Budget ─"), "{text}");
    assert!(text.contains("start now: built-ins"), "{text}");
    assert!(!text.contains("Overview / Usage"), "{text}");
    // Scrolling past the end clamps instead of panicking/blanking.
    for _ in 0..10 {
        ch(&mut app, 'j');
    }
    let text = render_to_string(&app, 60, 15);
    assert!(text.contains(" Budget ─"), "{text}");
}

#[test]
fn dashboard_engagement_synthesis_and_unprobed_tools() {
    let mut app = fixture_app();
    app.tools = None;
    app.engagement.engagements = vec![("lab-eng".to_string(), "active".to_string())];
    app.engagement.synthesis = Some(Default::default());
    let syn = app.engagement.synthesis.as_mut().unwrap();
    syn.engagement_name = "lab-eng".to_string();
    syn.assets_total = 12;
    syn.coverage.tested_percent = 42.5;
    syn.coverage.tested_cells = 17;
    syn.coverage.applicable_cells = 40;
    syn.coverage.gap_cells = 23;
    syn.open_intents = 3;
    syn.awaiting_approval = 1;
    syn.chains_validated = 1;
    syn.chains_unverified = 2;
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("lab-eng [active] · assets 12"), "{text}");
    assert!(
        text.contains("coverage 42.5% tested (17/40 cells, 23 gaps)"),
        "{text}"
    );
    assert!(text.contains("open intents 3 (1 awaiting)"), "{text}");
    // Tools stay lazy: the dashboard never probes versions itself.
    assert!(text.contains("not probed yet"), "{text}");
    assert!(!text.contains("missing:"), "{text}");
}

#[test]
fn dashboard_without_database_is_compact() {
    let mut app = fixture_app();
    app.dashboard.db_present = false;
    app.dashboard.latest_session_id = None;
    app.dashboard.latest_task_id = None;
    let text = render_to_string(&app, 80, 24);
    // Provider unset + no database: Overview carries the next
    // step instead of usage noise.
    assert!(text.contains("next: press p"), "{text}");
    assert!(text.contains("spends zero tokens"), "{text}");
    assert!(!text.contains("all-time"), "{text}");
}

#[test]
fn hostile_text_is_sanitized_in_render() {
    let mut app = fixture_app();
    app.findings[0].title =
        "\x1b[31mFAKE\x1b[0m \x1b]8;;https://evil.example\x07link\x07 \u{202e}moc.elpmaxe\u{202c}"
            .to_string();
    app.findings[0].asset = "a".repeat(10_000);
    app.sessions[0].title = Some("\x1b[2Jcleared".to_string());
    app.screen = Screen::Findings;
    let text = render_to_string(&app, 80, 24);
    assert!(!text.contains('\u{1b}'), "ESC leaked:\n{text:?}");
    assert!(!text.contains('\u{202e}'), "bidi leaked");
    assert!(text.contains("FAKE"), "{text}");
    app.screen = Screen::Sessions;
    let text = render_to_string(&app, 80, 24);
    assert!(text.contains("cleared"), "{text}");
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn small_terminal_collapse_and_too_small_notice() {
    let mut app = fixture_app();
    app.screen = Screen::Findings;
    app.detail_open = true;
    // <80x24 but >=60x15: single pane (detail replaces list).
    let text = render_to_string(&app, 70, 20);
    assert!(text.contains("Finding detail"), "{text}");
    // <60x15: too-small notice, no garbled overlap.
    let text = render_to_string(&app, 50, 10);
    assert!(text.contains("Terminal too small"), "{text}");
    assert!(text.contains("use the CLI"), "{text}");
}

#[test]
fn help_overlay_lists_fixed_approval_keys() {
    let mut app = fixture_app();
    ch(&mut app, '?');
    assert!(app.help_open);
    let text = render_to_string(&app, 100, 40);
    assert!(text.contains("Enter/Space never approve"), "{text}");
    key(&mut app, KeyCode::Esc);
    assert!(!app.help_open);
}

// ------------------------------------------------------------- transitions

#[test]
fn navigation_numbers_tab_and_quit() {
    let mut app = fixture_app();
    ch(&mut app, '3');
    assert_eq!(app.screen, Screen::Sessions);
    key(&mut app, KeyCode::Tab);
    assert_eq!(app.screen, Screen::Findings);
    key(&mut app, KeyCode::BackTab);
    assert_eq!(app.screen, Screen::Sessions);
    // Entering Agent stays in navigation: numbers still switch
    // tabs and nothing is typed into the chat box.
    ch(&mut app, '2');
    assert_eq!(app.screen, Screen::Agent);
    assert!(!app.agent_prompt_focused());
    ch(&mut app, '3');
    assert_eq!(app.screen, Screen::Sessions);
    assert!(app.agent_prompt.is_empty());
    // i focuses explicitly; then q/digits are text, Esc blurs.
    ch(&mut app, '2');
    ch(&mut app, 'i');
    assert!(app.agent_prompt_focused());
    ch(&mut app, 'q');
    ch(&mut app, '3');
    assert!(!app.should_quit, "q types into prompt once focused");
    assert_eq!(app.agent_prompt, "q3");
    assert_eq!(app.screen, Screen::Agent);
    key(&mut app, KeyCode::Esc);
    assert!(!app.agent_prompt_focused());
    let effects = ch(&mut app, 'q');
    assert!(app.should_quit);
    assert_eq!(effects, vec![Effect::Quit]);
}

#[test]
fn agent_focus_is_explicit_and_draft_survives_tab_switches() {
    let mut app = fixture_app();
    // Number into Agent: navigation mode, render says how to type.
    ch(&mut app, '2');
    assert_eq!(app.screen, Screen::Agent);
    assert!(!app.agent_prompt_focused());
    let rendered = render_to_string(&app, 120, 30);
    assert!(
        rendered.contains("[NAVIGATION] Message — press i or Enter to type"),
        "{rendered}"
    );
    assert!(
        rendered.contains("Press i/Enter to type. Example:"),
        "{rendered}"
    );
    // Enter focuses; digits now type instead of switching.
    key(&mut app, KeyCode::Enter);
    assert!(app.agent_prompt_focused());
    for c in "halo 123".chars() {
        ch(&mut app, c);
    }
    assert_eq!(app.agent_prompt, "halo 123");
    assert_eq!(app.screen, Screen::Agent);
    let rendered = render_to_string(&app, 120, 30);
    assert!(
        rendered.contains("[TYPING] Message — Enter send"),
        "{rendered}"
    );
    // Tab away and back: draft preserved, still unfocused.
    key(&mut app, KeyCode::Tab);
    assert_ne!(app.screen, Screen::Agent);
    ch(&mut app, '2');
    assert_eq!(app.screen, Screen::Agent);
    assert!(!app.agent_prompt_focused());
    assert_eq!(app.agent_prompt, "halo 123");
    // Esc after focusing blurs; numbers navigate again.
    ch(&mut app, 'i');
    assert!(app.agent_prompt_focused());
    key(&mut app, KeyCode::Esc);
    assert!(!app.agent_prompt_focused());
    ch(&mut app, '1');
    assert_eq!(app.screen, Screen::Dashboard);
    assert_eq!(app.agent_prompt, "halo 123");
}

#[test]
fn list_movement_paging_filter_detail_refresh() {
    let mut app = fixture_app();
    ch(&mut app, '4'); // Findings
    ch(&mut app, 'j');
    assert_eq!(app.selected[Screen::Findings.index()], 1);
    ch(&mut app, 'G');
    assert_eq!(app.selected[Screen::Findings.index()], 1);
    ch(&mut app, 'g');
    assert_eq!(app.selected[Screen::Findings.index()], 0);
    key(&mut app, KeyCode::PageDown);
    assert_eq!(app.selected[Screen::Findings.index()], 1);
    key(&mut app, KeyCode::PageUp);
    assert_eq!(app.selected[Screen::Findings.index()], 0);
    // Filter narrows to the low finding.
    ch(&mut app, '/');
    for c in "header".chars() {
        ch(&mut app, c);
    }
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.filtered_findings().len(), 1);
    assert_eq!(app.selected_finding().unwrap().id, "find_2");
    key(&mut app, KeyCode::Esc); // clear filter
    assert_eq!(app.filtered_findings().len(), 2);
    // Detail toggle + Esc back.
    key(&mut app, KeyCode::Enter);
    assert!(app.detail_open);
    key(&mut app, KeyCode::Esc);
    assert!(!app.detail_open);
    // Refresh effect names the current screen.
    assert_eq!(ch(&mut app, 'r'), vec![Effect::Refresh(Screen::Findings)]);
}

#[test]
fn sessions_detail_requests_load() {
    let mut app = fixture_app();
    ch(&mut app, '3');
    let effects = key(&mut app, KeyCode::Enter);
    assert!(app.detail_open);
    assert_eq!(
        effects,
        vec![Effect::LoadSessionDetail("sess_1".to_string())]
    );
}

#[test]
fn tools_lazy_load_on_first_entry() {
    let mut app = fixture_app();
    app.tools = None;
    let effects = ch(&mut app, '5');
    assert_eq!(effects, vec![Effect::Refresh(Screen::Tools)]);
}

#[test]
fn agent_prompt_submit_emits_effect_and_scrollback_capped() {
    let mut app = fixture_app();
    app.scrollback_cap = 5;
    ch(&mut app, '2');
    ch(&mut app, 'i'); // focus chat box explicitly
    for c in "audit ./repo".chars() {
        ch(&mut app, c);
    }
    let effects = key(&mut app, KeyCode::Enter);
    assert_eq!(
        effects,
        vec![Effect::Submit(rustysec_tui::SubmitRequest::Chat(
            "audit ./repo".to_string()
        ))]
    );
    assert!(app.agent_running);
    assert!(app.agent_prompt.is_empty());
    assert!(
        app.scrollback
            .iter()
            .any(|l| l.contains("you: audit ./repo")),
        "{:?}",
        app.scrollback
    );
    for i in 0..20 {
        app.push_scrollback(&format!("line {i}"));
    }
    assert_eq!(app.scrollback.len(), 5);
    assert_eq!(app.scrollback.last().unwrap(), "line 19");
}

#[test]
fn scope_matcher_test_uses_gate_matcher() {
    let mut app = fixture_app();
    ch(&mut app, '6');
    key(&mut app, KeyCode::Enter); // focus input
    for c in "admin.lab.example.com".chars() {
        ch(&mut app, c);
    }
    key(&mut app, KeyCode::Enter); // test
    let verdict = app.scope_verdict.clone().unwrap();
    assert!(verdict.contains("excluded"), "{verdict}");
    // Exclusions win; allowlist apex is in scope.
    app.scope_input = "example.com".to_string();
    key(&mut app, KeyCode::Enter); // focus input
    key(&mut app, KeyCode::Enter); // test
    assert!(
        app.scope_verdict.as_deref().unwrap().contains("in-scope"),
        "{:?}",
        app.scope_verdict
    );
}

#[test]
fn report_type_and_format_cycle_with_refresh() {
    let mut app = fixture_app();
    ch(&mut app, '7');
    assert_eq!(ch(&mut app, 'f'), vec![Effect::Refresh(Screen::Report)]);
    assert_eq!(app.report_format, "json");
    assert_eq!(ch(&mut app, 't'), vec![Effect::Refresh(Screen::Report)]);
    assert_eq!(app.report_type, "session");
}

#[test]
fn resize_preserves_state() {
    let mut app = fixture_app();
    ch(&mut app, '4');
    ch(&mut app, 'j');
    app.update(UiEvent::Resize(200, 60));
    assert_eq!(app.size, (200, 60));
    assert_eq!(app.screen, Screen::Findings);
    assert_eq!(app.selected[Screen::Findings.index()], 1);
    app.update(UiEvent::Resize(70, 20));
    assert_eq!(app.selected[Screen::Findings.index()], 1);
}

#[test]
fn mouse_tab_and_wheel_but_never_approve() {
    let mut app = fixture_app();
    app.mouse_enabled = true;
    app.size = (160, 40); // wide labels; compact labels tested separately
    // Click "3 Sessions" tab (row 1). Labels: " 1 Dashboard " (13)
    // + " 2 Agent " (9) = x 22 starts Sessions.
    app.update(UiEvent::Mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 24,
            row: 1,
            modifiers: KeyModifiers::NONE,
        },
        10_000,
    ));
    assert_eq!(app.screen, Screen::Sessions);
    app.update(UiEvent::Mouse(
        MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        },
        10_000,
    ));
    assert_eq!(app.selected[Screen::Sessions.index()], 1);
}

// ------------------------------------------------------------- approval safety

fn approval_app(session_offered: bool, risk: RiskClass) -> App {
    let mut app = fixture_app();
    app.mouse_enabled = true;
    let request = ApprovalRequest {
        tool: "httpx_probe".to_string(),
        target: Some("example.com".to_string()),
        args_redacted: serde_json::json!({"targets": ["example.com"]}),
        risk_class: risk,
        scope_verdict: ScopeVerdict::InScope,
        cached: false,
        session_tokens: 1200,
    };
    app.update(UiEvent::Approval(
        ApprovalPrompt::new(1, request, session_offered, Some(38_800)),
        1_000,
    ));
    app
}

#[test]
fn approval_defaults_to_deny_focus_and_arms_after_300ms() {
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert_eq!(app.current_approval().unwrap().focus, ApprovalChoice::Deny);
    // Type-ahead during arming is discarded, even 'y' and Esc.
    assert!(ch_at(&mut app, 'y', 1_100).is_empty());
    assert!(key_at(&mut app, KeyCode::Esc, 1_299).is_empty());
    assert!(app.current_approval().is_some());
    // At exactly +300ms keys arm.
    let effects = ch_at(&mut app, 'y', 1_300);
    assert_eq!(
        effects,
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Once
        }]
    );
    assert!(app.current_approval().is_none());
}

#[test]
fn approval_enter_space_paste_mouse_never_approve() {
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert!(key_at(&mut app, KeyCode::Enter, 2_000).is_empty());
    assert!(ch_at(&mut app, ' ', 2_000).is_empty());
    assert!(
        app.update(UiEvent::Paste("y".to_string(), 2_000))
            .is_empty()
    );
    assert!(
        app.update(UiEvent::Mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 40,
                row: 12,
                modifiers: KeyModifiers::NONE,
            },
            2_000,
        ))
        .is_empty()
    );
    assert!(app.current_approval().is_some(), "still undecided");
    // Esc denies.
    let effects = key_at(&mut app, KeyCode::Esc, 2_100);
    assert_eq!(
        effects,
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Deny
        }]
    );
}

#[test]
fn approval_session_only_when_offered_and_never_intrusive() {
    // Offered + network-active: s works.
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert_eq!(
        ch_at(&mut app, 's', 2_000),
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Session
        }]
    );
    // Not offered: s is a no-op, modal stays.
    let mut app = approval_app(false, RiskClass::NetworkActive);
    assert!(ch_at(&mut app, 's', 2_000).is_empty());
    assert!(app.current_approval().is_some());
    // Intrusive: session_offered is forced off even if caller asks.
    let mut app = approval_app(true, RiskClass::Intrusive);
    assert!(!app.current_approval().unwrap().session_offered);
    assert!(ch_at(&mut app, 's', 2_000).is_empty());
    assert!(app.current_approval().is_some());
    // n denies, a aborts.
    assert_eq!(
        ch_at(&mut app, 'n', 2_100),
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Deny
        }]
    );
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert_eq!(
        ch_at(&mut app, 'a', 2_000),
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Abort
        }]
    );
}

#[test]
fn approval_queue_serializes_and_rearms() {
    let mut app = approval_app(true, RiskClass::NetworkActive);
    let request = ApprovalRequest {
        tool: "nuclei_scan".to_string(),
        target: Some("example.com".to_string()),
        args_redacted: serde_json::json!({}),
        risk_class: RiskClass::NetworkActive,
        scope_verdict: ScopeVerdict::InScope,
        cached: false,
        session_tokens: 0,
    };
    app.update(UiEvent::Approval(
        ApprovalPrompt::new(2, request, true, None),
        1_100,
    ));
    assert_eq!(app.approval_queue_count(), 1);
    let text = render_to_string(&app, 100, 40);
    assert!(text.contains("1 more approval(s) queued"), "{text}");
    assert!(text.contains("Approval required"), "{text}");
    assert!(text.contains("httpx_probe"), "{text}");
    assert!(text.contains("example.com"), "{text}");
    // Decide first at t=2000; second arms from 2000, not enqueue.
    ch_at(&mut app, 'y', 2_000);
    assert_eq!(app.current_approval().unwrap().id, 2);
    assert_eq!(app.current_approval().unwrap().focus, ApprovalChoice::Deny);
    assert!(ch_at(&mut app, 'y', 2_100).is_empty(), "re-armed");
    assert_eq!(
        ch_at(&mut app, 'y', 2_300),
        vec![Effect::ApprovalDecision {
            id: 2,
            decision: ApprovalDecision::Once
        }]
    );
}

#[test]
fn approval_timeout_and_signal_deny() {
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert_eq!(
        app.update(UiEvent::ApprovalTimeout(1, 5_000)),
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Deny
        }]
    );
    let mut app = approval_app(true, RiskClass::NetworkActive);
    let effects = app.update(UiEvent::Signal(5_000));
    assert!(effects.contains(&Effect::ApprovalDecision {
        id: 1,
        decision: ApprovalDecision::Deny
    }));
    assert!(effects.contains(&Effect::Quit));
    assert!(app.should_quit);
}

#[test]
fn keymap_override_cannot_rebind_approval() {
    let mut keys = BTreeMap::new();
    keys.insert("approve_once".to_string(), "x".to_string());
    keys.insert("quit".to_string(), "y".to_string());
    let km = Keymap::from_config(&keys);
    assert_eq!(km.action_for('y'), None);
    assert_eq!(km.action_for('x'), None);
    // Core validation rejects it too (config error, exit 2 upstream).
    let mut config = Config::default();
    config.tui.keys = keys;
    let (errors, _) = config.validate();
    assert!(
        errors.iter().any(|e| e.contains("cannot be rebound")),
        "{errors:?}"
    );
}

// ------------------------------------------------------------- loader

#[test]
fn loader_reads_usage_sessions_findings_report_tools() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("rustysec.db");
    {
        let store = Store::open(&db_path).unwrap();
        store.create_session("sess_1", "audit", "assisted").unwrap();
        store.create_task("task_1", "sess_1").unwrap();
        store
            .insert_usage(&UsageRow {
                id: "use_1".to_string(),
                session_id: "sess_1".to_string(),
                task_id: "task_1".to_string(),
                provider: "fixture".to_string(),
                model: "fixture-model".to_string(),
                tier: "standard".to_string(),
                phase: "analysis".to_string(),
                input_tokens: 1000,
                output_tokens: 200,
                cached_tokens: 0,
                estimated_cost_usd: 0.001,
                estimated: false,
                api_calls: 1,
                latency_ms: None,
                routing_reason: None,
                est_input_tokens: None,
                est_output_tokens: None,
                created_at: "2026-12-10T00:00:00Z".to_string(),
            })
            .unwrap();
        store
            .upsert_finding(&FindingInput {
                source_class: "gitleaks".to_string(),
                rule_id: Some("generic-api-key".to_string()),
                title: "Hardcoded secret pattern".to_string(),
                severity: "high".to_string(),
                status: "unverified".to_string(),
                asset: "example.com/config.txt".to_string(),
                session_id: Some("sess_1".to_string()),
                ..Default::default()
            })
            .unwrap();
        store
            .create_candidate(
                "Possible IDOR on orders",
                Some("idor"),
                Some("example.com/orders/1"),
                None,
                None,
                Some("sequential order ids"),
            )
            .unwrap();
    }
    // Hermetic tools doctor: configured paths that do not exist, so
    // no version probe ever runs (decision 0006 lesson).
    let mut external = ExternalSettings::default();
    for tool in [
        "gitleaks_scan",
        "semgrep_scan",
        "subfinder_enum",
        "httpx_probe",
        "nuclei_scan",
    ] {
        external
            .binary_paths
            .insert(tool.to_string(), PathBuf::from("/nonexistent/tool"));
    }
    let loader = Loader {
        config: Config::default(),
        provider: Default::default(),
        db_path,
        external,
        scope: None,
        scope_source: None,
        inactive_scope_path: Some("./scope.toml".to_string()),
        pricing_configured: false,
        mode: "audit".to_string(),
    };
    let snapshot = loader.load_initial("findings", "md");
    assert_eq!(snapshot.dashboard.latest_session_used, 1200);
    assert_eq!(snapshot.dashboard.all_time_input, 1000);
    assert_eq!(snapshot.sessions.len(), 1);
    assert_eq!(snapshot.findings.len(), 1);
    assert_eq!(snapshot.candidates.len(), 1);
    assert_eq!(snapshot.candidates[0].state, "hypothesis");
    assert_eq!(snapshot.candidates[0].class, "idor");
    assert!(
        snapshot.candidates[0]
            .signal
            .contains("sequential order ids")
    );
    assert!(!snapshot.dashboard.pricing_configured);
    assert_eq!(
        snapshot.inactive_scope_path.as_deref(),
        Some("./scope.toml")
    );
    assert!(snapshot.tools.is_none(), "tools lazy");
    assert!(
        snapshot.report.text.contains("Hardcoded secret pattern"),
        "{}",
        snapshot.report.text
    );
    assert!(snapshot.report.redaction_gate.is_none());
    let (tools, wordlist) = loader.load_tools();
    assert!(
        wordlist.as_deref().is_some_and(|line| {
            line.contains("Fuzzing wordlist:")
                && line.contains("SecLists")
                && (line.contains("READY") || line.contains("sudo apt install seclists ffuf"))
        }),
        "{wordlist:?}"
    );
    assert_eq!(tools.len(), 37 + 7, "37 adapters + built-ins: {tools:?}");
    assert!(tools.iter().any(|t| t.tool == "fs_read" && t.available));
    assert!(
        tools
            .iter()
            .any(|t| t.tool == "gitleaks_scan" && !t.available)
    );
    let detail = loader.load_session_detail("sess_1").unwrap();
    assert_eq!(detail.tasks.len(), 1);
}

#[test]
fn loader_without_db_is_empty_not_created() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("missing.db");
    let loader = Loader {
        config: Config::default(),
        provider: Default::default(),
        db_path: db_path.clone(),
        external: ExternalSettings::default(),
        scope: None,
        scope_source: None,
        inactive_scope_path: None,
        pricing_configured: true,
        mode: "learn".to_string(),
    };
    let snapshot = loader.load_initial("findings", "md");
    assert!(!snapshot.dashboard.db_present);
    assert!(snapshot.sessions.is_empty());
    assert!(!db_path.exists(), "browsing must not create a database");
}

#[test]
fn engagement_screen_proof_viewer_and_intent_confirm() {
    use rustysec_report::synthesis::{
        ChainHypothesis, ChainLink, CoverageSummary, EngagementSynthesis, ProofSummary,
        ScoreComponents, ScoredIntent,
    };
    use rustysec_tui::app::ActionRequest;
    use rustysec_tui::data::{EngagementData, ProofView};
    let mut app = fixture_app();
    app.engagement = EngagementData {
        engagements: vec![("example".into(), "active".into())],
        selected: Some("example".into()),
        engagement_type: Some("bug-bounty".into()),
        platform: Some("hackerone".into()),
        definition_line: Some("define: checkout -> ato | select: idor,xss | route: deep".into()),
        phase: Some("find".into()),
        phase_reason: Some("mapping complete".into()),
        effort_line: Some(
            "effort guidance (SaaS bug-bounty): recon/map 10% / find 70% / prove+validate-report 20% (planning guidance, not a quota)"
                .into(),
        ),
        asset_phase_counts: vec![("find".into(), 2), ("map".into(), 1)],
        pending_pause: Some((
            "asset_9".into(),
            "https://app.example.com/admin".into(),
            42,
            "administrative surface".into(),
        )),
        rotation_prompts_due: vec!["rotation [endpoint] https://app.example.com/item: 25m elapsed".into()],
        negative_results: 3,
        pushback_line: Some("pushback planned: 3 additional hunt skill(s)".into()),
        deep_line: Some("deep-coverage: offered (D offer/accept, X decline)".into()),
        triage_lines: vec!["triage seven-question=pass all 7 questions pass".into()],
        gap_support_line: Some("manual/gap coverage (never fake-tested): oauth [gap, 2 gap]".into()),
        synthesis: Some(EngagementSynthesis {
            engagement_name: "example".into(),
            assets_total: 3,
            coverage: CoverageSummary {
                applicable_cells: 100,
                tested_cells: 95,
                gap_cells: 5,
                tested_percent: 95.0,
                ..Default::default()
            },
            proof: ProofSummary {
                findings_total: 2,
                validated_findings: 1,
                proof_bound_validated: 1,
                proof_bound_percent: 100.0,
                findings_with_proof: 1,
                proof_rows: 1,
                ..Default::default()
            },
            chains: vec![ChainHypothesis {
                schema_version: "chain/v1".into(),
                id: "chain_abc".into(),
                rule: "ssrf-internal-service".into(),
                title: "SSRF reaching internal service".into(),
                status: "validated".into(),
                source: "deterministic".into(),
                severity_hint: "high".into(),
                links: vec![ChainLink {
                    role: "weakness".into(),
                    label: "ssrf finding".into(),
                    finding_id: Some("find_1".into()),
                    asset_id: None,
                    asset: "https://app.example.com/fetch?url".into(),
                    vuln_class: Some("ssrf".into()),
                    proof_ids: vec!["proof_1".into()],
                    proof_state: "proof-bound".into(),
                }],
                missing_proof: vec![],
                rationale: "fixture".into(),
                methodology_path: Some("ssrf-internal-proof".into()),
                minimum_proof: Some("callback + bounded internal proof".into()),
                stop_condition: Some("stop at bounded proof".into()),
                clicks: Some(0),
                quantification: Some("internal services by evidence".into()),
            }],
            chains_validated: 1,
            prioritized_intents: vec![ScoredIntent {
                intent_id: "intent_1".into(),
                kind: "validate".into(),
                status: "proposed".into(),
                asset: Some("https://app.example.com/admin".into()),
                asset_kind: Some("endpoint".into()),
                vuln_class: Some("idor".into()),
                risk_class: "intrusive".into(),
                base_priority: 48,
                score: 80,
                components: ScoreComponents {
                    asset_value: 25,
                    coverage_gap: 25,
                    signal_strength: 25,
                    cost_efficiency: 5,
                },
                estimated_cost_tokens: 850,
                reasons: vec!["asset_value=25 (endpoint asset, sensitive path)".into()],
            }],
            open_intents: 1,
            awaiting_approval: 1,
            budget_tokens: Some(100_000),
            usage_tokens: 1_200,
            ..Default::default()
        }),
        proof: vec![ProofView {
            finding_id: "find_1".into(),
            proof_id: "proof_1".into(),
            source: "proxy".into(),
            capture_id: Some("cap_1".into()),
            verbatim_quote: Some("internal service banner".into()),
            captured_at: "2026-12-11T00:00:00Z".into(),
            retest_verdict: Some("still-vulnerable".into()),
        }],
    };
    // Screen 9 renders coverage/budget/intent queue.
    ch(&mut app, '9');
    assert_eq!(app.screen, Screen::Engagement);
    let text = render_to_string(&app, 200, 60);
    assert!(text.contains("engagement_type: bug-bounty"), "{text}");
    assert!(
        text.contains("define: checkout -> ato | select: idor,xss | route: deep"),
        "{text}"
    );
    assert!(text.contains("coverage 95.0% tested"), "{text}");
    assert!(text.contains("score=80"), "{text}");
    assert!(text.contains("chains: 1 validated"), "{text}");
    // Wave B Engage parity: phase/effort/pause/timer/negatives.
    assert!(text.contains("phase=find"), "{text}");
    assert!(text.contains("effort guidance (SaaS bug-bounty)"), "{text}");
    assert!(text.contains("INTEREST PAUSE [42]"), "{text}");
    assert!(text.contains("rotation due:"), "{text}");
    assert!(text.contains("negatives=3"), "{text}");
    // Wave F Engage parity: pushback/deep/triage/gap honesty.
    assert!(text.contains("pushback planned:"), "{text}");
    assert!(text.contains("deep-coverage: offered"), "{text}");
    assert!(text.contains("triage seven-question=pass"), "{text}");
    assert!(text.contains("oauth [gap"), "{text}");
    // Enter opens proof viewer with chain links + bound proof quote.
    key(&mut app, KeyCode::Enter);
    assert!(app.detail_open);
    let text = render_to_string(&app, 200, 60);
    assert!(text.contains("Proof viewer"), "{text}");
    assert!(text.contains("internal service banner"), "{text}");
    assert!(text.contains("proof-bound"), "{text}");
    key(&mut app, KeyCode::Esc);
    assert!(!app.detail_open);
    // A opens confirm (arming + Enter never confirms); y after
    // arming emits the intent-approve action.
    ch_at(&mut app, 'A', 20_000);
    assert!(app.confirm.is_some());
    let effects = key_at(&mut app, KeyCode::Enter, 21_000);
    assert!(effects.is_empty(), "Enter never confirms: {effects:?}");
    assert!(app.confirm.is_some());
    let effects = ch_at(&mut app, 'y', 21_000);
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::IntentApprove {
            id: "intent_1".into()
        })]
    );
    action_done(&mut app);
    // Wave F keys: p pushback, D accept (offered), X decline —
    // each behind the confirm modal.
    ch_at(&mut app, 'p', 30_000);
    assert!(app.confirm.is_some());
    let effects = ch_at(&mut app, 'y', 31_000);
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::PushbackPlan {
            engagement: "example".into()
        })]
    );
    action_done(&mut app);
    ch_at(&mut app, 'D', 40_000);
    let effects = ch_at(&mut app, 'y', 41_000);
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::DeepCoverage {
            engagement: "example".into(),
            decision: "accept".into()
        })]
    );
    action_done(&mut app);
    ch_at(&mut app, 'X', 50_000);
    let effects = ch_at(&mut app, 'y', 51_000);
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::DeepCoverage {
            engagement: "example".into(),
            decision: "decline".into()
        })]
    );
}

#[test]
fn provider_setup_two_step_fetch_pick_and_save() {
    use rustysec_tui::ProviderModelList;
    use rustysec_tui::app::ActionRequest;
    let mut app = fixture_app();
    // Default fixture provider is placeholder + no key: prominent,
    // existing tiers still shown on the panel.
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("Provider Setup — ACTION NEEDED"), "{text}");
    assert!(text.contains("endpoint + API token"), "{text}");
    assert!(text.contains("stored separately (0600)"), "{text}");
    // Step 1: endpoint + API key only.
    ch(&mut app, 'p');
    let form = app.provider_form.as_ref().unwrap();
    assert_eq!(form.step, 1);
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("step 1/2"), "{text}");
    assert!(text.contains("endpoint"), "{text}");
    assert!(!text.contains("cheap model"), "{text}");
    key(&mut app, KeyCode::Tab); // endpoint -> api key
    app.update(UiEvent::Paste(
        "synthetic-pasted-key-123".to_string(),
        10_000,
    ));
    let text = render_to_string(&app, 160, 40);
    assert!(
        !text.contains("synthetic-pasted-key-123"),
        "key must render masked:\n{text}"
    );
    assert!(text.contains("••••"), "{text}");
    let form_debug = format!("{:?}", app.provider_form.as_ref().unwrap());
    assert!(!form_debug.contains("synthetic-pasted-key"), "{form_debug}");
    // Enter on the key field fetches models, carrying the key;
    // Debug redacts it. Ctrl-S in step 1 also fetches (no save yet).
    let effects = key(&mut app, KeyCode::Enter);
    assert_eq!(effects.len(), 1);
    match &effects[0] {
        Effect::Action(action @ ActionRequest::ProviderFetchModels { api_key, .. }) => {
            assert_eq!(api_key.as_deref(), Some("synthetic-pasted-key-123"));
            assert!(!format!("{action:?}").contains("synthetic-pasted-key"));
        }
        other => panic!("expected ProviderFetchModels, got {other:?}"),
    }
    // Fetch result folds into step 2 picker.
    app.update(UiEvent::ActionDone {
        notice: "provider models fetched".to_string(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: Some(ProviderModelList {
            models: vec![
                "alpha-model".to_string(),
                "beta-model".to_string(),
                "gamma-model".to_string(),
            ],
            total: 3,
            truncated: false,
            error: None,
        }),
        scope_preview: None,
        scope: None,
        is_error: false,
    });
    let form = app.provider_form.as_ref().unwrap();
    assert_eq!(form.step, 2);
    assert!(!form.manual);
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("step 2/2"), "{text}");
    assert!(text.contains("beta-model"), "{text}");
    assert!(text.contains("all tiers"), "{text}");
    // Type-to-filter narrows; selection follows the filter.
    for c in "gamma".chars() {
        ch(&mut app, c);
    }
    assert_eq!(
        app.provider_form
            .as_ref()
            .unwrap()
            .selected_model()
            .as_deref(),
        Some("gamma-model")
    );
    // Enter saves the one chosen model.
    let effects = key(&mut app, KeyCode::Enter);
    match &effects[0] {
        Effect::Action(ActionRequest::ProviderSave { model, api_key, .. }) => {
            assert_eq!(model, "gamma-model");
            assert_eq!(api_key.as_deref(), Some("synthetic-pasted-key-123"));
        }
        other => panic!("expected ProviderSave, got {other:?}"),
    }
    // Esc from step 2 goes back to step 1; Esc again cancels.
    key(&mut app, KeyCode::Esc);
    assert_eq!(app.provider_form.as_ref().unwrap().step, 1);
    key(&mut app, KeyCode::Esc);
    assert!(app.provider_form.is_none());
}

#[test]
fn provider_setup_preselects_current_and_manual_fallbacks() {
    use rustysec_tui::ProviderModelList;
    use rustysec_tui::app::ActionRequest;
    // Preselect: current standard model is highlighted in the list.
    let mut app = fixture_app();
    app.dashboard.provider.standard = "beta-model".to_string();
    app.dashboard.provider.cheap = "old-cheap".to_string();
    app.dashboard.provider.strong = "old-strong".to_string();
    ch(&mut app, 'p');
    // Opening the form does not destroy existing tiers.
    assert_eq!(app.dashboard.provider.cheap, "old-cheap");
    app.update(UiEvent::ActionDone {
        notice: "fetched".to_string(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: Some(ProviderModelList {
            models: vec!["alpha-model".into(), "beta-model".into()],
            total: 2,
            truncated: false,
            error: None,
        }),
        scope_preview: None,
        scope: None,
        is_error: false,
    });
    assert_eq!(
        app.provider_form
            .as_ref()
            .unwrap()
            .selected_model()
            .as_deref(),
        Some("beta-model")
    );
    // Arrow keys move; Tab switches to manual entry prefilled with
    // the current model, Tab back to the list.
    key(&mut app, KeyCode::Up);
    assert_eq!(
        app.provider_form
            .as_ref()
            .unwrap()
            .selected_model()
            .as_deref(),
        Some("alpha-model")
    );
    key(&mut app, KeyCode::Tab);
    let form = app.provider_form.as_ref().unwrap();
    assert!(form.manual);
    assert_eq!(form.manual_model, "beta-model");
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("model (manual)"), "{text}");
    key(&mut app, KeyCode::Tab);
    assert!(!app.provider_form.as_ref().unwrap().manual);

    // Fetch failure -> manual fallback with the error disclosed.
    let mut app = fixture_app();
    ch(&mut app, 'p');
    app.update(UiEvent::ActionDone {
        notice: "provider model fetch failed".to_string(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: Some(ProviderModelList {
            models: Vec::new(),
            total: 0,
            truncated: false,
            error: Some("authentication failed (HTTP 401)".to_string()),
        }),
        scope_preview: None,
        scope: None,
        is_error: false,
    });
    let form = app.provider_form.as_ref().unwrap();
    assert_eq!(form.step, 2);
    assert!(form.manual);
    assert!(
        form.message
            .as_deref()
            .unwrap_or_default()
            .contains("manually"),
        "{:?}",
        form.message
    );
    for c in "typed-model".chars() {
        ch(&mut app, c);
    }
    let effects = app.update(UiEvent::Key(
        KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL),
        10_000,
    ));
    match &effects[0] {
        Effect::Action(ActionRequest::ProviderSave { model, .. }) => {
            assert_eq!(model, "typed-model");
        }
        other => panic!("expected ProviderSave, got {other:?}"),
    }

    // Empty model list -> manual fallback too.
    let mut app = fixture_app();
    ch(&mut app, 'p');
    app.update(UiEvent::ActionDone {
        notice: "fetched".to_string(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: Some(ProviderModelList::default()),
        scope_preview: None,
        scope: None,
        is_error: false,
    });
    let form = app.provider_form.as_ref().unwrap();
    assert!(form.manual);
    assert!(
        form.message
            .as_deref()
            .unwrap_or_default()
            .contains("no models"),
        "{:?}",
        form.message
    );
    // Saving with no manual model typed stays in the form.
    let effects = key(&mut app, KeyCode::Enter);
    assert!(effects.is_empty());
    assert!(app.provider_form.is_some());
}

// ------------------------------------------------------- Scope Setup (SS-8)

fn ctrl(app: &mut App, c: char) -> Vec<Effect> {
    app.update(UiEvent::Key(
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL),
        10_000,
    ))
}
fn paste(app: &mut App, text: &str) {
    app.update(UiEvent::Paste(text.to_string(), 10_000));
}
fn type_text(app: &mut App, text: &str) {
    for c in text.chars() {
        ch(app, c);
    }
}

#[test]
fn scope_setup_action_needed_staged_form_preview_and_save() {
    use rustysec_tui::ScopePreviewData;
    use rustysec_tui::app::ActionRequest;
    let mut app = fixture_app();
    app.scope = None;
    app.scope_path = "./scope.toml".to_string();
    app.header.mode = "bug-bounty".to_string();
    app.header.scope_label = "none".to_string();
    assert!(app.scope_setup_needed());
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("Scope Setup — ACTION NEEDED (s)"), "{text}");
    assert!(text.contains("Press s to create ./scope.toml"), "{text}");

    // Step 1: name/platform/type.
    ch(&mut app, 's');
    let form = app.scope_form.as_ref().unwrap();
    assert_eq!(form.step, 1);
    assert_eq!(form.engagement_type, "bug-bounty");
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("Scope Setup — step 1/5"), "{text}");
    assert!(
        text.contains("not legal permission"),
        "SS-13 line on the form:\n{text}"
    );
    paste(&mut app, "example-program");
    key(&mut app, KeyCode::Tab);
    type_text(&mut app, "hackerone");
    key(&mut app, KeyCode::Tab);
    ctrl(&mut app, 'n');
    assert_eq!(app.scope_form.as_ref().unwrap().step, 2);

    // Step 2: invalid entry is flagged live and blocks advance.
    paste(&mut app, "not a host\nexample.com");
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("error: allowlist entry"), "{text}");
    ctrl(&mut app, 'n');
    assert_eq!(
        app.scope_form.as_ref().unwrap().step,
        2,
        "invalid allowlist must not advance"
    );
    ctrl(&mut app, 'u');
    paste(&mut app, "*.example.com\nexample.com");
    key(&mut app, KeyCode::Tab);
    paste(&mut app, "admin.example.com\nexample.com");
    let text = render_to_string(&app, 160, 40);
    assert!(
        text.contains("exclusion wins"),
        "in+out conflict disclosed:\n{text}"
    );
    ctrl(&mut app, 'n');
    assert_eq!(app.scope_form.as_ref().unwrap().step, 3);

    // Step 3: rate + risk toggles.
    type_text(&mut app, "30");
    key(&mut app, KeyCode::Tab);
    key(&mut app, KeyCode::Down);
    ch(&mut app, ' ');
    key(&mut app, KeyCode::Down);
    ch(&mut app, ' ');
    ctrl(&mut app, 'n');
    assert_eq!(app.scope_form.as_ref().unwrap().step, 4);

    // Step 4: research header + UA; advancing dispatches preview.
    paste(&mut app, "X-HackerOne-Research: researcher-97");
    key(&mut app, KeyCode::Tab);
    type_text(&mut app, "researcher-agent");
    let effects = ctrl(&mut app, 'n');
    assert_eq!(app.scope_form.as_ref().unwrap().step, 5);
    match &effects[0] {
        Effect::Action(action @ ActionRequest::ScopePreview { draft }) => {
            assert_eq!(draft.name, "example-program");
            assert_eq!(draft.platform, "hackerone");
            assert_eq!(draft.allowlist, vec!["*.example.com", "example.com"]);
            assert_eq!(draft.rate_limit_per_target_per_minute, Some(30));
            assert_eq!(
                draft.allowed_risk_classes,
                vec!["network-passive", "network-active"]
            );
            assert_eq!(
                draft.required_headers,
                vec![(
                    "X-HackerOne-Research".to_string(),
                    "researcher-97".to_string()
                )]
            );
            assert!(
                !format!("{action:?}").contains("researcher-97"),
                "header value must not reach Debug"
            );
        }
        other => panic!("expected ScopePreview, got {other:?}"),
    }
    assert!(
        app.activity_line()
            .is_some_and(|l| l.contains("building scope preview")),
        "worker spinner while preview runs"
    );

    // Preview folds in; Enter dispatches the confirmed save.
    let saved_scope = NetworkScope::parse(
        "name = \"example-program\"\nallowlist = [\"*.example.com\", \"example.com\"]\n\
         exclusions = [\"admin.example.com\", \"example.com\"]\n\
         allowed_risk_classes = [\"network-active\", \"network-passive\"]\n\
         rate_limit_per_target_per_minute = 30\nengagement_type = \"bug-bounty\"\n\
         [program]\nplatform = \"hackerone\"\nrequired_user_agent = \"researcher-agent\"\n\
         [[program.required_headers]]\nname = \"X-HackerOne-Research\"\nvalue = \"researcher-97\"\n",
    )
    .unwrap();
    app.update(UiEvent::ActionDone {
        notice: "scope preview ready".to_string(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: None,
        scope_preview: Some(Box::new(ScopePreviewData {
            path: "./scope.toml".to_string(),
            rendered: "allowlist = [\"example.com\"]\n".to_string(),
            diff_text: "+ allowlist example.com\n+ required header x-hackerone-research"
                .to_string(),
            hash: saved_scope.hash.clone(),
            warnings: vec![],
        })),
        scope: None,
        is_error: false,
    });
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("step 5/5"), "{text}");
    assert!(text.contains("+ required header"), "{text}");
    assert!(text.contains("scope.toml preview"), "{text}");
    let effects = key(&mut app, KeyCode::Enter);
    assert!(
        matches!(&effects[0], Effect::Action(ActionRequest::ScopeSave { .. })),
        "{effects:?}"
    );

    // Saved scope replaces panel/header/read-only view at once.
    let hash = saved_scope.hash.clone();
    app.update(UiEvent::ActionDone {
        notice: "scope saved".to_string(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: None,
        scope_preview: None,
        scope: Some(Box::new(ScopeData::from_scope(
            &saved_scope,
            Some("./scope.toml".to_string()),
        ))),
        is_error: false,
    });
    assert!(app.scope_form.is_none());
    assert!(!app.scope_setup_needed());
    assert_eq!(app.header.scope_label, "example-program");
    assert_eq!(app.scope.as_ref().unwrap().hash, hash);
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("Scope — ready (s)"), "{text}");
    assert!(text.contains(&hash[..12]), "{text}");
    app.screen = Screen::Scope;
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains(&format!("hash: {hash}")), "{text}");
    assert!(text.contains("X-HackerOne-Research"), "{text}");
    assert!(
        !text.contains("researcher-97"),
        "header value not rendered on Scope panel:\n{text}"
    );
}

#[test]
fn scope_setup_cancel_and_prefill_existing() {
    let mut app = fixture_app();
    let hash_before = app.scope.as_ref().unwrap().hash.clone();
    ch(&mut app, 's');
    let form = app.scope_form.as_ref().unwrap();
    assert_eq!(form.name, "lab");
    assert!(form.allowlist_text.contains("example.com"));
    assert_eq!(form.rate_text, "30");
    // Esc on step 1 cancels: no effect, scope untouched.
    let effects = key(&mut app, KeyCode::Esc);
    assert!(effects.is_empty());
    assert!(app.scope_form.is_none());
    assert_eq!(app.scope.as_ref().unwrap().hash, hash_before);
    assert!(
        app.status_msg
            .as_deref()
            .is_some_and(|m| m.contains("nothing written"))
    );
    // Esc from a later step goes back, keeping edits.
    ch(&mut app, 's');
    ctrl(&mut app, 'n');
    assert_eq!(app.scope_form.as_ref().unwrap().step, 2);
    key(&mut app, KeyCode::Esc);
    assert_eq!(app.scope_form.as_ref().unwrap().step, 1);
}

#[test]
fn scope_setup_validation_allow_all_and_empty() {
    let mut app = fixture_app();
    app.scope = None;
    app.header.mode = "bug-bounty".to_string();
    ch(&mut app, 's');
    // Empty allowlist cannot advance past step 2.
    ctrl(&mut app, 'n');
    ctrl(&mut app, 'n');
    assert_eq!(app.scope_form.as_ref().unwrap().step, 2);
    // Allow-all refused outside lab (SS-13), allowed in lab type.
    paste(&mut app, "*");
    let errors = app.scope_form.as_ref().unwrap().step_errors(2);
    assert!(errors.iter().any(|e| e.contains("allow-all")), "{errors:?}");
    app.scope_form.as_mut().unwrap().engagement_type = "lab".to_string();
    assert!(app.scope_form.as_ref().unwrap().step_errors(2).is_empty());
}

#[test]
fn first_run_sequence_provider_scope_first_target() {
    use rustysec_tui::app::OnboardingStep;
    use rustysec_tui::data::ProviderSetupData;
    let mut app = App::new(
        Header {
            mode: "bug-bounty".to_string(),
            autonomy: "assisted".to_string(),
            scope_label: "none".to_string(),
            session_label: "latest".to_string(),
            model_label: "standard-model-name (standard)".to_string(),
            budget_task: 40_000,
            budget_session: 200_000,
            budget_phases: vec![],
        },
        Theme::new(ThemeKind::Mono),
        Keymap::default(),
        false,
        0,
        2000,
        "findings".to_string(),
        "md".to_string(),
        Snapshot::default(),
    );
    assert_eq!(app.onboarding_step(), OnboardingStep::Provider);
    let text = render_to_string(&app, 160, 40);
    // Guidance lives inside the existing panels: no separate
    // step windows, no Budget/Tools/Engagement noise yet.
    for needle in [
        "Provider Setup — ACTION NEEDED (p)",
        "endpoint + API token",
        "Scope Setup — ACTION NEEDED (s)",
        "Press s to create",
        "next: press p (or Enter)",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
    for absent in [
        "Start here:",
        "Step 1/3",
        "Step 2/3",
        "Step 3/3",
        "First target — locked",
        " Budget ─",
        " Tools ─",
        "Engagement / Coverage",
        "missing adapters",
    ] {
        assert!(!text.contains(absent), "unexpected {absent}:\n{text}");
    }
    // Dashboard Enter opens the current step, not always Provider.
    key(&mut app, KeyCode::Enter);
    assert!(app.provider_form.is_some());
    app.update(UiEvent::ActionDone {
        notice: "provider saved".to_string(),
        refresh: None,
        session_id: None,
        provider: Some(ProviderSetupData {
            base_url: "https://provider.example/v1".to_string(),
            cheap: "model-a".to_string(),
            standard: "model-a".to_string(),
            strong: "model-a".to_string(),
            key_source: "file".to_string(),
            ..Default::default()
        }),
        provider_models: None,
        scope_preview: None,
        scope: None,
        is_error: false,
    });
    assert!(app.provider_form.is_none());
    assert!(app.scope_form.is_some(), "provider save chains to scope");
    assert_eq!(app.onboarding_step(), OnboardingStep::Scope);

    let saved_scope = NetworkScope::parse(
        "name = \"example-program\"\nallowlist = [\"*.example.com\"]\n\
         exclusions = [\"admin.example.com\"]\nengagement_type = \"bug-bounty\"\n\
         [program]\nplatform = \"hackerone\"\n\
         [[program.required_headers]]\nname = \"X-HackerOne-Research\"\nvalue = \"researcher-97\"\n",
    )
    .unwrap();
    app.update(UiEvent::ActionDone {
        notice: "scope saved".to_string(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: None,
        scope_preview: None,
        scope: Some(Box::new(ScopeData::from_scope(
            &saved_scope,
            Some("./scope.toml".to_string()),
        ))),
        is_error: false,
    });
    assert_eq!(app.onboarding_step(), OnboardingStep::FirstTarget);
    assert_eq!(app.screen, Screen::Agent);
    assert!(app.agent_prompt_focused());
    // Example is a placeholder only, never actual input text.
    assert!(app.agent_prompt.is_empty(), "{:?}", app.agent_prompt);
    assert!(app.example_prompt().contains("api.example.com"));
    let text = render_to_string(&app, 160, 40);
    for needle in [
        "SAFETY",
        "program: example-program",
        "mode: bug-bounty/assisted",
        "research headers: ON (X-HackerOne-Research)",
        "network: in-scope only",
        "[TYPING] Message",
        "Example (placeholder, not sent): Recon api.example.com",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
    assert!(
        !text.contains("researcher-97"),
        "header value hidden:\n{text}"
    );
}

#[test]
fn s_means_scope_setup_outside_approval_modal() {
    let mut app = fixture_app();
    ch(&mut app, '2');
    ch(&mut app, 's');
    assert!(app.scope_form.is_some(), "Agent s opens Scope Setup");
    assert!(app.form.is_none(), "Agent s no longer opens scan");
    key(&mut app, KeyCode::Esc);
    ch(&mut app, 'w');
    assert!(app.form.is_some(), "Agent w opens web scan");
    key(&mut app, KeyCode::Esc);
    ch(&mut app, '4');
    ch(&mut app, 't');
    assert!(app.form.is_some(), "Findings t opens status");
    key(&mut app, KeyCode::Esc);
    ch(&mut app, '?');
    let text = render_to_string(&app, 160, 50);
    assert!(text.contains("s always means Scope Setup"), "{text}");
    assert!(text.contains("w web scan"), "{text}");
    assert!(text.contains("Findings: t status"), "{text}");
}

#[test]
fn approval_modal_starts_with_plain_decision_summary() {
    let app = approval_app(true, RiskClass::NetworkActive);
    let text = render_to_string(&app, 120, 40);
    assert!(
        text.contains("Decision: allow httpx_probe (network-active) on example.com?"),
        "{text}"
    );
    assert!(text.contains("Impact: target gets traffic"), "{text}");
    assert!(text.contains("If unsure, press n"), "{text}");
    assert!(
        text.contains("target is inside the declared allowlist"),
        "{text}"
    );
}

#[test]
fn empty_states_name_the_next_step() {
    let mut app = fixture_app();
    app.sessions.clear();
    app.findings.clear();
    app.auth_profiles.clear();
    app.report.findings_total = 0;
    for (screen, needle) in [
        (Screen::Sessions, "Provider and Scope panels guide setup"),
        (Screen::Findings, "records findings only with evidence"),
        (Screen::Auth, "No auth profiles yet — this is optional"),
        (Screen::Report, "No findings to report yet"),
    ] {
        app.screen = screen;
        let text = render_to_string(&app, 120, 30);
        assert!(
            text.contains(needle),
            "{screen:?} missing {needle}:\n{text}"
        );
    }
}
