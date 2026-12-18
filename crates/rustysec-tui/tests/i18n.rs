//! Indonesian TUI localization: tabs, dashboard, agent, help,
//! approval, and empty states render in Indonesian when the UI
//! language is `id`, while identifiers/commands/tool names and
//! the English default stay unchanged.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rustysec_core::{Config, RiskClass, UiLanguage};
use rustysec_tools::policy::ApprovalRequest;
use rustysec_tools::scope::NetworkScope;
use rustysec_tools::scope::ScopeVerdict;
use rustysec_tui::app::{ApprovalPrompt, Header, Screen, UiEvent};
use rustysec_tui::data::ScopeData;
use rustysec_tui::data::Snapshot;
use rustysec_tui::render::render_to_string;
use rustysec_tui::{App, Keymap, Theme, ThemeKind};

fn app(lang: UiLanguage) -> App {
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
        Snapshot::default(),
    )
    .with_language(lang)
}

#[test]
fn indonesian_dashboard_tabs_and_panels() {
    let app = app(UiLanguage::Id);
    let text = render_to_string(&app, 140, 40);
    // Tabs.
    for label in ["Dasbor", "Sesi", "Temuan", "Alat", "Laporan", "Hunt"] {
        assert!(text.contains(label), "missing tab {label}:\n{text}");
    }
    // Identifiers/commands are never localized.
    for label in ["Agent", "Scope", "Auth", "Provider Setup", "scope.toml"] {
        assert!(text.contains(label), "missing identifier {label}:\n{text}");
    }
    assert!(text.contains("PERLU AKSI"), "{text}");
    assert!(text.contains("Ringkasan / Penggunaan"), "{text}");
    assert!(text.contains("bantuan"), "{text}"); // footer ? bantuan
    assert!(text.contains("keluar"), "{text}"); // footer q keluar
}

#[test]
fn english_is_the_default_rendering() {
    let app = app(UiLanguage::En);
    let text = render_to_string(&app, 140, 40);
    assert!(text.contains("Dashboard"), "{text}");
    assert!(text.contains("ACTION NEEDED"), "{text}");
    assert!(!text.contains("Dasbor"), "{text}");
}

#[test]
fn indonesian_agent_empty_state_and_placeholder() {
    let mut app = app(UiLanguage::Id);
    app.screen = Screen::Agent;
    let text = render_to_string(&app, 140, 40);
    assert!(text.contains("Percakapan"), "{text}");
    assert!(text.contains("Belum ada pesan"), "{text}");
    assert!(text.contains("Statistik"), "{text}");
    assert!(text.contains("Pesan"), "{text}");
    // Example prompt is Indonesian too (it is sent to the model
    // only if the operator types/sends it; placeholder only).
    assert!(
        app.example_prompt().contains("Jelaskan"),
        "{}",
        app.example_prompt()
    );
}

#[test]
fn indonesian_empty_states_per_screen() {
    for (screen, needle) in [
        (Screen::Sessions, "Belum ada sesi"),
        (Screen::Findings, "Belum ada temuan"),
        (Screen::Engagement, "Belum ada engagement"),
        (Screen::Auth, "Belum ada profil auth"),
        (Screen::Scope, "Penampil scope"),
        (Screen::Report, "Pratinjau laporan"),
    ] {
        let mut app = app(UiLanguage::Id);
        app.screen = screen;
        let text = render_to_string(&app, 140, 40);
        assert!(
            text.contains(needle),
            "{screen:?} missing {needle}:\n{text}"
        );
    }
}

#[test]
fn indonesian_help_and_approval() {
    let mut app = app(UiLanguage::Id);
    app.help_open = true;
    let text = render_to_string(&app, 140, 44);
    assert!(text.contains("Bantuan"), "{text}");
    assert!(text.contains("MULAI DI SINI"), "{text}");
    assert!(text.contains("Modal persetujuan"), "{text}");
    app.help_open = false;

    let request = ApprovalRequest {
        tool: "httpx_probe".into(),
        target: Some("example.com".into()),
        args_redacted: serde_json::json!({"targets": ["example.com"]}),
        risk_class: RiskClass::NetworkActive,
        scope_verdict: ScopeVerdict::InScope,
        cached: false,
        session_tokens: 1200,
    };
    app.update(UiEvent::Approval(
        ApprovalPrompt::new(1, request, true, Some(38_800)),
        1_000,
    ));
    let text = render_to_string(&app, 140, 44);
    assert!(text.contains("Persetujuan dibutuhkan"), "{text}");
    assert!(text.contains("Keputusan: izinkan httpx_probe"), "{text}");
    assert!(text.contains("Dampak:"), "{text}");
    assert!(text.contains("mengirim trafik ke target"), "{text}");
    assert!(text.contains("y sekali"), "{text}");
    assert!(text.contains("n tolak"), "{text}");
    // Tool name and risk slug stay canonical.
    assert!(text.contains("network-active"), "{text}");
}

#[test]
fn config_language_resolution() {
    // Default auto: Indonesian locale -> id, else English.
    let config = Config::default();
    assert_eq!(config.ui_language(Some("id_ID.UTF-8")), UiLanguage::Id);
    assert_eq!(config.ui_language(Some("en_US.UTF-8")), UiLanguage::En);
    assert_eq!(config.ui_language(None), UiLanguage::En);
    // Explicit config wins over locale; ui beats tui alias.
    let mut config = Config::default();
    config.tui.language = "id".into();
    assert_eq!(config.ui_language(Some("en_US.UTF-8")), UiLanguage::Id);
    config.ui.language = "en".into();
    assert_eq!(config.ui_language(Some("id_ID.UTF-8")), UiLanguage::En);
}

#[test]
fn indonesian_checklist_footer_banner_stats_and_wizard() {
    // Checklist fully Indonesian; absent optional scope unchecked.
    let mut app = app(UiLanguage::Id);
    app.header.mode = "learn".into();
    let text = render_to_string(&app, 140, 40);
    for needle in [
        "[ ] Provider — endpoint + token API + model (p)",
        "[ ] Scope — opsional di sini, belum dimuat (s)",
        "[ ] Target pertama — contoh Agent, tidak dikirim otomatis (Enter)",
        "sisa budget 40000",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
    assert!(!text.contains("authorized targets"), "{text}");
    assert!(!text.contains("First target"), "{text}");
    // Footer fits 140 cols on every screen, no ellipsis.
    for screen in Screen::ALL {
        app.screen = screen;
        let text = render_to_string(&app, 140, 40);
        let footer = text.lines().last().unwrap();
        assert!(!footer.contains('…'), "{screen:?} footer: {footer}");
    }

    // Safety banner + stats in Indonesian.
    app.screen = Screen::Agent;
    let text = render_to_string(&app, 140, 40);
    for needle in [
        "KEAMANAN",
        "program: belum diatur",
        "scope: TIDAK ADA",
        "header riset: MATI",
        "jaringan: DIBLOKIR",
        "status: diam",
        "sisa dari 40000",
        "terakhir masuk -",
        "biaya n/a (harga belum diatur)",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
    for absent in [
        "SAFETY",
        "program: not set",
        "network: BLOCKED",
        "state: idle",
        "left of",
        "pricing not configured",
    ] {
        assert!(!text.contains(absent), "EN leftover {absent}:\n{text}");
    }

    // Engage wizard in Indonesian (active scope bound).
    let scope =
        NetworkScope::parse("name = \"lab-demo\"\nallowlist = [\"example.com\"]\n").unwrap();
    app.scope = Some(ScopeData::from_scope(&scope, Some("./scope.toml".into())));
    app.screen = Screen::Engagement;
    app.update(UiEvent::Key(
        KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
        10_000,
    ));
    assert!(app.engage_form.is_some());
    let text = render_to_string(&app, 140, 44);
    for needle in ["scope aktif: lab-demo", "header riset mati", "> nama:"] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
    assert!(!text.contains("active scope:"), "{text}");
    assert!(!text.contains("research headers off"), "{text}");
}
