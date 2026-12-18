//! Junior P0/P1 UI: found-but-inactive scope, placeholder example,
//! approval key-leak guard, cost n/a, provider presets, scope-form
//! step-local validation/risk presets/optional headers, candidates,
//! sessions auto-refresh, and grouped tools.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rustysec_core::RiskClass;
use rustysec_tools::policy::{ApprovalDecision, ApprovalRequest};
use rustysec_tools::scope::{NetworkScope, ScopeVerdict};
use rustysec_tui::app::{ActionRequest, ApprovalPrompt, Effect, Header, Screen, UiEvent};
use rustysec_tui::bridge::AgentUiEvent;
use rustysec_tui::data::{
    CandidateView, DashboardData, ProviderSetupData, ScopeData, Snapshot, ToolRow,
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

fn app_with(snapshot: Snapshot) -> App {
    App::new(
        Header {
            mode: "bug-bounty".into(),
            autonomy: "assisted".into(),
            scope_label: "none".into(),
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

fn key_at(app: &mut App, code: KeyCode, modifiers: KeyModifiers, now_ms: u64) -> Vec<Effect> {
    app.update(UiEvent::Key(KeyEvent::new(code, modifiers), now_ms))
}
fn key(app: &mut App, code: KeyCode) -> Vec<Effect> {
    key_at(app, code, KeyModifiers::NONE, 10_000)
}
fn ch(app: &mut App, c: char) -> Vec<Effect> {
    key(app, KeyCode::Char(c))
}
fn ctrl(app: &mut App, c: char) -> Vec<Effect> {
    key_at(app, KeyCode::Char(c), KeyModifiers::CONTROL, 10_000)
}

#[test]
fn inactive_scope_panel_enter_and_e_activate_s_still_setup() {
    let snapshot = Snapshot {
        dashboard: DashboardData {
            provider: ready_provider(),
            ..Default::default()
        },
        inactive_scope_path: Some("./scope.toml".into()),
        ..Default::default()
    };
    let mut app = app_with(snapshot);
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("Scope found — inactive"), "{text}");
    assert!(text.contains("NOT active or enforced yet"), "{text}");
    assert!(text.contains("Enter/e activates"), "{text}");

    // s still means Scope Setup, not activation.
    ch(&mut app, 's');
    assert!(app.scope_form.is_some());
    key(&mut app, KeyCode::Esc);
    assert!(app.scope_form.is_none());

    // Enter on the onboarding Scope step activates explicitly.
    let effects = key(&mut app, KeyCode::Enter);
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::ScopeActivate {
            path: "./scope.toml".into()
        })]
    );
    // Backend returns the activated scope; inactive clears.
    let scope = NetworkScope::parse("name = \"prog\"\nallowlist = [\"example.com\"]\n").unwrap();
    app.update(UiEvent::ActionDone {
        notice: "scope activated".into(),
        refresh: None,
        session_id: None,
        provider: None,
        provider_models: None,
        scope_preview: None,
        scope: Some(Box::new(ScopeData::from_scope(
            &scope,
            Some("./scope.toml".into()),
        ))),
        is_error: false,
    });
    assert!(app.scope.is_some());
    assert!(app.inactive_scope_path.is_none());

    // e also activates from Dashboard.
    let snapshot = Snapshot {
        dashboard: DashboardData {
            provider: ready_provider(),
            ..Default::default()
        },
        inactive_scope_path: Some("found/scope.toml".into()),
        ..Default::default()
    };
    let mut app = app_with(snapshot);
    let effects = ch(&mut app, 'e');
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::ScopeActivate {
            path: "found/scope.toml".into()
        })]
    );
}

#[test]
fn example_is_placeholder_and_ctrl_editing_works() {
    let mut app = app_with(Snapshot {
        dashboard: DashboardData {
            provider: ready_provider(),
            ..Default::default()
        },
        ..Default::default()
    });
    app.header.mode = "learn".into();
    // Dashboard Enter -> Agent, prompt stays empty.
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.screen, Screen::Agent);
    assert!(app.agent_prompt_focused());
    assert!(app.agent_prompt.is_empty());
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("Example (placeholder, not sent)"), "{text}");
    // Enter on empty placeholder sends nothing.
    assert!(key(&mut app, KeyCode::Enter).is_empty());
    assert!(!app.agent_running);

    for c in "hello world".chars() {
        ch(&mut app, c);
    }
    ctrl(&mut app, 'a');
    assert_eq!(app.agent_cursor, 0);
    ctrl(&mut app, 'k');
    assert!(app.agent_prompt.is_empty());
    for c in "abcdef".chars() {
        ch(&mut app, c);
    }
    key(&mut app, KeyCode::Left);
    key(&mut app, KeyCode::Left);
    ctrl(&mut app, 'u');
    assert_eq!(app.agent_prompt, "ef");
    assert_eq!(app.agent_cursor, 0);
    ctrl(&mut app, 'e');
    assert_eq!(app.agent_cursor, 2);
}

#[test]
fn approval_decision_drains_repeated_keys() {
    let mut app = app_with(Snapshot::default());
    app.screen = Screen::Agent;
    app.update(UiEvent::Approval(
        ApprovalPrompt::new(
            1,
            ApprovalRequest {
                tool: "httpx_probe".into(),
                target: Some("example.com".into()),
                args_redacted: serde_json::json!({"target": "example.com"}),
                risk_class: RiskClass::NetworkActive,
                scope_verdict: ScopeVerdict::InScope,
                cached: false,
                session_tokens: 0,
            },
            true,
            None,
        ),
        1_000,
    ));
    let effects = key_at(&mut app, KeyCode::Char('y'), KeyModifiers::NONE, 2_000);
    assert_eq!(
        effects,
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Once
        }]
    );
    // Repeats within the guard window leak nowhere: s must not
    // open Scope Setup, a must not open the audit form.
    for c in ['y', 's', 'n', 'a'] {
        assert!(key_at(&mut app, KeyCode::Char(c), KeyModifiers::NONE, 2_100).is_empty());
    }
    assert!(app.scope_form.is_none());
    assert!(app.form.is_none());
    // After the window, s means Scope Setup again.
    key_at(&mut app, KeyCode::Char('s'), KeyModifiers::NONE, 2_400);
    assert!(app.scope_form.is_some());
}

#[test]
fn cost_na_everywhere_until_pricing_configured() {
    let mut app = app_with(Snapshot {
        dashboard: DashboardData {
            provider: ready_provider(),
            db_present: true,
            all_time_calls: 3,
            all_time_cost_usd: 0.0,
            pricing_configured: false,
            ..Default::default()
        },
        ..Default::default()
    });
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("cost n/a"), "{text}");
    assert!(!text.contains("est. cost $"), "{text}");

    app.screen = Screen::Agent;
    app.update(UiEvent::Agent(AgentUiEvent::Usage {
        phase: "analysis".into(),
        input_tokens: 10,
        output_tokens: 5,
        cached_tokens: 0,
        estimated: false,
        cost_usd: 0.0,
        pricing_configured: false,
        task_used: 15,
        session_used: 15,
    }));
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("cost n/a"), "{text}");
    assert!(!text.contains("$0.000000"), "{text}");
    assert!(app.agent_details.join("\n").contains("cost n/a"));

    app.update(UiEvent::Agent(AgentUiEvent::Usage {
        phase: "analysis".into(),
        input_tokens: 10,
        output_tokens: 5,
        cached_tokens: 0,
        estimated: false,
        cost_usd: 0.001234,
        pricing_configured: true,
        task_used: 30,
        session_used: 30,
    }));
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("est. cost $0.001234"), "{text}");
}

#[test]
fn provider_presets_alt_digits_and_shift_tab_cycle() {
    let mut app = app_with(Snapshot::default());
    ch(&mut app, 'p');
    let text = render_to_string(&app, 160, 44);
    for needle in ["Groq", "OpenAI", "OpenRouter", "Ollama (local)", "Alt+1"] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
    let text = render_to_string(&app, 80, 24);
    assert!(text.contains("endpoint"), "{text}");
    assert!(text.contains("api key"), "{text}");
    key_at(&mut app, KeyCode::Char('3'), KeyModifiers::ALT, 10_000);
    let form = app.provider_form.as_ref().unwrap();
    assert_eq!(form.base_url, "https://openrouter.ai/api/v1");
    assert_eq!(form.field, 1, "preset moves focus to the key field");
    assert!(
        form.message
            .as_deref()
            .unwrap_or_default()
            .contains("OpenRouter"),
        "{:?}",
        form.message
    );
    // Shift-Tab cycles to the next preset (Ollama).
    key(&mut app, KeyCode::BackTab);
    assert_eq!(
        app.provider_form.as_ref().unwrap().base_url,
        "http://localhost:11434/v1"
    );
    // Groq preset carries the recommended-model preselection.
    key_at(&mut app, KeyCode::Char('1'), KeyModifiers::ALT, 10_000);
    let form = app.provider_form.as_ref().unwrap();
    assert_eq!(form.base_url, "https://api.groq.com/openai/v1");
    assert_eq!(form.current_model, "openai/gpt-oss-120b");
    // Plain digits still type into the focused key field.
    ch(&mut app, '7');
    assert_eq!(app.provider_form.as_ref().unwrap().api_key, "7");
}

#[test]
fn scope_form_step1_no_allowlist_error_risk_presets_optional_headers() {
    let mut app = app_with(Snapshot::default());
    ch(&mut app, 's');
    let text = render_to_string(&app, 160, 44);
    assert!(
        !text.contains("error: allowlist"),
        "step 1 must not show step-2 allowlist error:\n{text}"
    );
    assert!(app.scope_form.as_ref().unwrap().visible_errors().is_empty());

    // Advance to step 3 with a valid allowlist.
    ctrl(&mut app, 'n');
    app.update(UiEvent::Paste("example.com".into(), 10_000));
    ctrl(&mut app, 'n');
    assert_eq!(app.scope_form.as_ref().unwrap().step, 3);
    let text = render_to_string(&app, 160, 44);
    assert!(text.contains("empty = ALL classes"), "{text}");
    assert!(text.contains("not auto-approve"), "{text}");
    // Tab to risk list, preset 2 = standard.
    key(&mut app, KeyCode::Tab);
    ch(&mut app, '2');
    let selected: Vec<&str> = app
        .scope_form
        .as_ref()
        .unwrap()
        .risk
        .iter()
        .filter(|(_, on)| *on)
        .map(|(class, _)| class.as_str())
        .collect();
    assert_eq!(
        selected,
        vec!["read-only", "network-passive", "network-active"]
    );
    ch(&mut app, '1');
    let selected: Vec<&str> = app
        .scope_form
        .as_ref()
        .unwrap()
        .risk
        .iter()
        .filter(|(_, on)| *on)
        .map(|(class, _)| class.as_str())
        .collect();
    assert_eq!(selected, vec!["read-only", "network-passive"]);
    ch(&mut app, '0');
    assert!(
        app.scope_form
            .as_ref()
            .unwrap()
            .risk
            .iter()
            .all(|(_, on)| !on)
    );

    ctrl(&mut app, 'n');
    assert_eq!(app.scope_form.as_ref().unwrap().step, 4);
    let text = render_to_string(&app, 160, 44);
    assert!(text.contains("headers (optional)"), "{text}");
    assert!(
        text.contains("leave blank unless the program requires"),
        "{text}"
    );
}

#[test]
fn findings_show_candidates_section() {
    let mut app = app_with(Snapshot {
        candidates: vec![CandidateView {
            id: "cand_1".into(),
            title: "Possible IDOR on orders".into(),
            state: "signal".into(),
            class: "idor".into(),
            signal: "sequential order ids @ example.com/orders/1".into(),
            next_step: "reproduce safely; do not report yet".into(),
        }],
        ..Default::default()
    });
    app.screen = Screen::Findings;
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("Candidates — not findings yet (1"), "{text}");
    assert!(text.contains("Possible IDOR on orders"), "{text}");
    assert!(text.contains("[signal / idor]"), "{text}");
    assert!(text.contains("reproduce safely"), "{text}");
}

#[test]
fn sessions_auto_refresh_on_entry_and_task_end() {
    let mut app = app_with(Snapshot::default());
    let effects = ch(&mut app, '3');
    assert_eq!(app.screen, Screen::Sessions);
    assert_eq!(effects, vec![Effect::Refresh(Screen::Sessions)]);

    let effects = app.update(UiEvent::Agent(AgentUiEvent::Finished {
        summary: String::new(),
        termination: "completed".into(),
        exit_code: 0,
        session_id: "sess_1".into(),
        task_used: 1,
        session_used: 1,
        tool_calls: 0,
        blocked_calls: 0,
        cache_hits: 0,
    }));
    assert_eq!(effects, vec![Effect::Refresh(Screen::Sessions)]);

    let effects = app.update(UiEvent::Agent(AgentUiEvent::Failed("boom".into())));
    assert_eq!(effects, vec![Effect::Refresh(Screen::Sessions)]);
}

#[test]
fn tools_grouped_ready_first_with_beginner_recommendation() {
    let tool = |name: &str, binary: &str, available: bool| ToolRow {
        tool: name.into(),
        binary: binary.into(),
        risk_class: "network-active".into(),
        cache_class: "local".into(),
        availability: if available { "ready" } else { "missing" }.into(),
        available,
        install_hint: String::new(),
    };
    let mut app = app_with(Snapshot {
        tools: Some(vec![
            tool("nuclei_scan", "nuclei", false),
            tool("fs_read", "built-in", true),
            tool("httpx_probe", "httpx", true),
            tool("katana_crawl", "katana", false),
        ]),
        ..Default::default()
    });
    // Grouped order: ready first (alphabetical), optional missing after.
    let order: Vec<&str> = app
        .filtered_tools()
        .iter()
        .map(|&i| app.tools.as_ref().unwrap()[i].tool.as_str())
        .collect();
    assert_eq!(
        order,
        vec!["fs_read", "httpx_probe", "katana_crawl", "nuclei_scan"]
    );
    app.screen = Screen::Tools;
    let text = render_to_string(&app, 160, 40);
    assert!(text.contains("READY:"), "{text}");
    assert!(text.contains("OPTIONAL MISSING: 2"), "{text}");
    assert!(
        text.contains("Start now: built-ins + ready tools"),
        "{text}"
    );
    assert!(text.contains("install katana, nuclei first"), "{text}");
    assert!(text.contains("READY built-in"), "{text}");
    assert!(text.contains("OPTIONAL missing"), "{text}");
    // Ready rows render above optional-missing rows.
    assert!(
        text.find("fs_read").unwrap() < text.find("nuclei_scan").unwrap(),
        "{text}"
    );
}
