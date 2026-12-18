//! Rendering (Phase 9 §6, §8). Immediate-mode ratatui widgets over
//! `App` state; every untrusted string is sanitized before it
//! reaches a cell (§8.3). Severity/status always render as text
//! labels, never color alone (D9-8).

use crate::app::{
    App, ApprovalChoice, FINDING_STATUSES, FormKind, PROVIDER_PRESETS, SCOPE_ENGAGEMENT_TYPES,
    Screen, tab_label_for_lang,
};
use crate::sanitize::{sanitize_line, sanitize_text};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use std::collections::BTreeMap;

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width < 60 || area.height < 15 {
        let mut lines = vec![
            Line::from("RustySec TUI"),
            Line::from(""),
            Line::from(app.t(
                "Terminal too small (need at least 60x15; 80x24 recommended).",
                "Terminal terlalu kecil (minimal 60x15; disarankan 80x24).",
            )),
            Line::from(app.t(
                "Resize, or use the CLI: usage / session list / findings list / tools doctor / report.",
                "Perbesar, atau pakai CLI: usage / session list / findings list / tools doctor / report.",
            )),
            Line::from(app.t("q quits.", "q keluar.")),
        ];
        if let Some(activity) = app.activity_line() {
            lines.push(Line::from(""));
            lines.push(Line::from(activity));
        }
        let msg = Paragraph::new(lines)
            .style(app.theme.header)
            .wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(area);
    draw_header(frame, app, chunks[0]);
    draw_tabs(frame, app, chunks[1]);
    draw_screen(frame, app, chunks[2]);
    draw_footer(frame, app, chunks[3]);
    if app.help_open {
        draw_help(frame, app, area);
    }
    if app.form.is_some() {
        draw_form(frame, app, area);
    }
    if app.provider_form.is_some() {
        draw_provider_form(frame, app, area);
    }
    if app.scope_form.is_some() {
        draw_scope_form(frame, app, area);
    }
    if app.engage_form.is_some() {
        draw_engage_form(frame, app, area);
    }
    if app.confirm.is_some() {
        draw_confirm(frame, app, area);
    }
    if app.current_approval().is_some() {
        draw_approval(frame, app, area);
    }
}

/// Join `segments` (already in priority order) within `width`
/// columns: segments that do not fit are dropped whole — never
/// clipped mid-word by the paragraph — and the drop is disclosed
/// with a trailing `…` when there is room for it. The first
/// segment is always kept, ellipsized if it alone is too long.
fn join_segments(segments: &[String], width: usize) -> String {
    let mut out = String::new();
    let mut dropped = false;
    for segment in segments {
        if segment.is_empty() {
            continue;
        }
        let candidate = if out.is_empty() {
            segment.clone()
        } else {
            format!("{out} · {segment}")
        };
        if candidate.chars().count() <= width {
            out = candidate;
        } else if out.is_empty() {
            out = fit(segment, width);
            dropped = true;
        } else {
            dropped = true;
        }
    }
    if dropped && out.chars().count() + 2 <= width && !out.ends_with('…') {
        out.push_str(" …");
    }
    fit(&out, width)
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let h = &app.header;
    // Priority: identity/activity, scope, model, mode; autonomy
    // and session label are the first to drop on narrow terminals
    // instead of the model/scope being clipped off the right edge.
    let mut segments = vec![" RustySec".to_string()];
    if let Some(activity) = app.activity_line() {
        segments.push(activity);
    }
    segments.push(format!("scope: {}", sanitize_line(&h.scope_label)));
    segments.push(sanitize_line(&h.model_label));
    segments.push(sanitize_line(&h.mode));
    segments.push(sanitize_line(&h.autonomy));
    segments.push(format!(
        "{}: {}",
        app.t("session", "sesi"),
        sanitize_line(&h.session_label)
    ));
    let text = join_segments(&segments, area.width as usize);
    frame.render_widget(Paragraph::new(text).style(app.theme.header), area);
}

fn draw_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let spans: Vec<Span> = Screen::ALL
        .iter()
        .map(|s| {
            let style = if *s == app.screen {
                app.theme.tab_active
            } else {
                app.theme.tab_inactive
            };
            Span::styled(tab_label_for_lang(*s, area.width, app.lang), style)
        })
        .collect();
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn footer_text(app: &App, width: usize) -> String {
    let t = |en: &'static str, id: &'static str| app.t(en, id).to_string();
    // Every branch is width-fitted: long guidance is ellipsized
    // visibly, and the normal footer drops whole low-priority
    // segments (budget/filter) before screen actions, instead of
    // the paragraph silently clipping the right-hand keys.
    if let Some(activity) = app.activity_line() {
        let segments = if app.agent_running {
            vec![
                format!(" {activity}"),
                t("Esc/Ctrl-C cancel", "Esc/Ctrl-C batal"),
                format!(
                    "task {}/{} {} {}/{} token",
                    app.agent_task_used,
                    app.header.budget_task,
                    app.t("session", "sesi"),
                    app.agent_session_used,
                    app.header.budget_session
                ),
            ]
        } else {
            vec![format!(" {activity}"), t("please wait", "mohon tunggu")]
        };
        return join_segments(&segments, width);
    }
    if let Some(msg) = &app.status_msg {
        return fit(&format!(" {msg}"), width);
    }
    if let Some(form) = &app.engage_form {
        let segments: Vec<String> = match form.step {
            1 => vec![
                t(" Engage 1/3 name", " Hunt 1/3 nama"),
                t("Enter/Ctrl-N next", "Enter/Ctrl-N lanjut"),
                t("Esc cancel (nothing created)", "Esc batal (belum dibuat)"),
            ],
            2 => vec![
                t(" Engage 2/3 type + budget", " Hunt 2/3 tipe + budget"),
                t("←→ type", "←→ tipe"),
                "Tab budget".into(),
                t("Enter/Ctrl-N review", "Enter/Ctrl-N tinjau"),
                t("Esc back", "Esc kembali"),
            ],
            _ => vec![
                t(" Engage 3/3 review", " Hunt 3/3 tinjau"),
                t(
                    "Enter create from active scope",
                    "Enter buat dari scope aktif",
                ),
                t("Esc back", "Esc kembali"),
            ],
        };
        return join_segments(&segments, width);
    }
    if let Some(form) = &app.scope_form {
        let segments: Vec<String> = match form.step {
            1 => vec![
                " Scope Setup 1/5".into(),
                t("Tab/Enter field", "Tab/Enter kolom"),
                t("←→ engagement type", "←→ tipe engagement"),
                t("Ctrl-N next", "Ctrl-N lanjut"),
                t("Esc cancel (nothing written)", "Esc batal (belum ditulis)"),
            ],
            2 => vec![
                " Scope Setup 2/5".into(),
                t("Enter new entry", "Enter entri baru"),
                t("Tab allowlist/exclusions", "Tab allowlist/exclusions"),
                t("live validation", "validasi langsung"),
                t("Ctrl-N next", "Ctrl-N lanjut"),
                t("Esc back", "Esc kembali"),
            ],
            3 => vec![
                " Scope Setup 3/5".into(),
                t(
                    "rate, Tab risk classes (↑↓ + Space; none = all)",
                    "rate, Tab kelas risiko (↑↓ + Space; kosong = semua)",
                ),
                t("Ctrl-N next", "Ctrl-N lanjut"),
                t("Esc back", "Esc kembali"),
            ],
            4 => vec![
                " Scope Setup 4/5".into(),
                t(
                    "headers optional (only if program requires)",
                    "header opsional (hanya jika program mewajibkan)",
                ),
                t("Tab User-Agent (optional)", "Tab User-Agent (opsional)"),
                t("Ctrl-N preview", "Ctrl-N pratinjau"),
                t("Esc back", "Esc kembali"),
            ],
            _ => vec![
                " Scope Setup 5/5".into(),
                t("j/k scroll preview+diff", "j/k gulir pratinjau+diff"),
                t(
                    "Enter save (backup + atomic 0600)",
                    "Enter simpan (backup + atomik 0600)",
                ),
                t("Esc back", "Esc kembali"),
            ],
        };
        return join_segments(&segments, width);
    }
    if let Some(form) = &app.provider_form {
        let segments: Vec<String> = if form.step == 2 {
            vec![
                " Provider Setup 2/2".into(),
                t("type to filter", "ketik untuk filter"),
                t("↑↓ choose", "↑↓ pilih"),
                t("Tab manual/list", "Tab manual/daftar"),
                t(
                    "Enter/Ctrl-S save model for all tiers",
                    "Enter/Ctrl-S simpan model untuk semua tier",
                ),
                t("Esc back", "Esc kembali"),
            ]
        } else {
            vec![
                " Provider Setup 1/2".into(),
                t("Alt+1-4 / Shift-Tab preset", "Alt+1-4 / Shift-Tab preset"),
                t("Tab/↑↓ field", "Tab/↑↓ kolom"),
                t("Enter/Ctrl-T fetch models", "Enter/Ctrl-T ambil model"),
                t("F2 show/hide key", "F2 tampil/sembunyi key"),
                t("Esc cancel", "Esc batal"),
            ]
        };
        return join_segments(&segments, width);
    }
    if app.form.is_some() {
        return join_segments(
            &[
                t(" form: Enter apply", " form: Enter terapkan"),
                t("Esc cancel", "Esc batal"),
                t("Tab cycle/toggles", "Tab pindah/toggle"),
            ],
            width,
        );
    }
    if app.input_active() {
        let segments: Vec<String> = match app.screen {
            Screen::Agent => vec![
                t(" TYPING: Enter send", " MENGETIK: Enter kirim"),
                t("Esc navigation", "Esc navigasi"),
                t("Ctrl-O details", "Ctrl-O detail"),
                t("Ctrl-A/E start/end", "Ctrl-A/E awal/akhir"),
                t(
                    "Ctrl-U/K delete before/after",
                    "Ctrl-U/K hapus sebelum/sesudah",
                ),
                t("Ctrl-C quit", "Ctrl-C keluar"),
            ],
            Screen::Scope => vec![
                t(" Enter test target", " Enter uji target"),
                t("Esc back", "Esc kembali"),
                t("Ctrl-C quit", "Ctrl-C keluar"),
            ],
            _ => vec![
                format!(" filter: {}_", sanitize_line(&app.filter)),
                t("Enter keep", "Enter simpan"),
                t("Esc clear", "Esc bersihkan"),
                t("Ctrl-C quit", "Ctrl-C keluar"),
            ],
        };
        return join_segments(&segments, width);
    }
    let remaining = app
        .header
        .budget_task
        .saturating_sub(app.dashboard.latest_task_used);
    // Screen actions outrank generic navigation and budget: on a
    // narrow terminal the keys that do something here stay visible.
    let actions: Vec<String> = match app.screen {
        Screen::Dashboard => {
            if app.scope.is_none() && app.inactive_scope_path.is_some() && app.provider_ready() {
                vec![
                    t("Enter/e use found scope", "Enter/e pakai scope ditemukan"),
                    t("p provider", "p provider"),
                    t("s scope setup", "s scope setup"),
                ]
            } else if app.scope.is_none() && app.inactive_scope_path.is_some() {
                vec![
                    t("Enter provider first", "Enter provider dulu"),
                    t("e use found scope", "e pakai scope ditemukan"),
                    t("s scope setup", "s scope setup"),
                ]
            } else {
                vec![
                    t("Enter next step", "Enter berikutnya"),
                    t("p provider", "p provider"),
                    t("s scope", "s scope"),
                ]
            }
        }
        Screen::Scope => {
            if app.scope.is_none() && app.inactive_scope_path.is_some() {
                vec![
                    t("e use found scope", "e pakai scope ditemukan"),
                    t("s scope setup", "s scope setup"),
                    t("Enter/i test target", "Enter/i uji target"),
                ]
            } else {
                vec![
                    t("s scope setup", "s scope setup"),
                    t("Enter/i test target", "Enter/i uji target"),
                ]
            }
        }
        Screen::Sessions => vec![
            t("R resume", "R lanjutkan"),
            t("e rename", "e nama"),
            t("A archive", "A arsip"),
            t("D delete", "D hapus"),
            t("x export", "x ekspor"),
        ],
        Screen::Findings => vec![
            t("[ ] candidate", "[ ] kandidat"),
            t("T test", "T uji"),
            t("t status", "t status"),
            t("v validate", "v validasi"),
            t("x export", "x ekspor"),
        ],
        Screen::Auth => vec![
            t("D forget", "D lupakan"),
            t("CLI auth add", "CLI auth add"),
        ],
        Screen::Report => vec![
            t("j/k preview", "j/k pratinjau"),
            t("t type", "t tipe"),
            t("f format", "f format"),
            t("x export", "x ekspor"),
        ],
        Screen::Engagement => {
            if app.engagement.synthesis.is_none() {
                if app.scope.is_some() {
                    vec![
                        t("n/Enter create engagement", "n/Enter buat engagement"),
                        t("s scope", "s scope"),
                    ]
                } else if app.inactive_scope_path.is_some() {
                    vec![
                        t("e activate found scope", "e aktifkan scope ditemukan"),
                        t("s scope setup", "s scope setup"),
                        t("n create after scope", "n buat setelah scope"),
                    ]
                } else {
                    vec![
                        t("s scope setup first", "s scope setup dulu"),
                        t("n create after scope", "n buat setelah scope"),
                    ]
                }
            } else {
                vec![
                    t("n new", "n baru"),
                    t("Enter proof/chains", "Enter proof/chains"),
                    t("A approve intent", "A setujui intent"),
                    t("S skip", "S lewati"),
                    t("c/x/l interest pause", "c/x/l jeda minat"),
                    t("[ ] engagement", "[ ] engagement"),
                ]
            }
        }
        Screen::Agent => vec![
            t("i/Enter type", "i/Enter ketik"),
            t("w web scan", "w web scan"),
            t("a local audit", "a audit lokal"),
            t("s scope", "s scope"),
            t("Ctrl-O details", "Ctrl-O detail"),
        ],
        Screen::Tools => vec![
            t("Enter detail", "Enter detail"),
            t("r re-probe", "r probe ulang"),
        ],
    };
    let mut segments: Vec<String> = vec![
        t(" 1-9 screens", " 1-9 layar"),
        t("? help", "? bantuan"),
        t("q quit", "q keluar"),
    ];
    segments.extend(actions.iter().map(|a| a.to_string()));
    let budget = format!("{} {remaining}", app.t("task budget left", "sisa budget"));
    // Generic navigation keys are the lowest priority: show each
    // only when it fits alongside the screen actions and the
    // budget, so a 140-column footer never ellipsizes. They stay
    // listed in help (?). / filter only applies to list screens.
    let mut generic = vec![t("j/k move", "j/k gerak")];
    if matches!(
        app.screen,
        Screen::Sessions | Screen::Findings | Screen::Tools
    ) {
        generic.push(t("/ filter", "/ filter"));
    }
    generic.push(t("r refresh", "r segarkan"));
    let core_len: usize = segments
        .iter()
        .map(|x| x.chars().count() + 3)
        .sum::<usize>()
        + budget.chars().count();
    let mut room = width.saturating_sub(core_len);
    for segment in generic {
        let cost = segment.chars().count() + 3;
        if cost <= room {
            room -= cost;
            segments.push(segment);
        }
    }
    segments.push(budget);
    if !app.filter.is_empty() {
        segments.push(format!("filter: {}", sanitize_line(&app.filter)));
    }
    join_segments(&segments, width)
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    frame.render_widget(
        Paragraph::new(footer_text(app, area.width as usize)).style(app.theme.dim),
        area,
    );
}

fn block<'a>(app: &App, title: &'a str) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.border)
        .title(Span::styled(format!(" {title} "), app.theme.title))
}

fn cost_label_lang(app: &App, pricing_configured: bool, cost_usd: f64, decimals: usize) -> String {
    if pricing_configured {
        format!(
            "{} ${cost_usd:.decimals$}",
            app.t("est. cost", "perkiraan biaya")
        )
    } else {
        app.t(
            "cost n/a (pricing not configured)",
            "biaya n/a (harga belum diatur)",
        )
        .to_string()
    }
}

fn gauge(used: u64, limit: u64, width: usize) -> String {
    if limit == 0 {
        return format!("[{}] {used}/-", "-".repeat(width));
    }
    let filled = ((used as f64 / limit as f64) * width as f64)
        .round()
        .clamp(0.0, width as f64) as usize;
    format!(
        "[{}{}] {used}/{limit}",
        "#".repeat(filled),
        "-".repeat(width - filled)
    )
}

fn window<'a>(lines: &'a [Line<'a>], scroll: usize, height: usize) -> Vec<Line<'a>> {
    if height == 0 {
        return Vec::new();
    }
    let max_start = lines.len().saturating_sub(height);
    let start = scroll.min(max_start);
    lines[start..(start + height).min(lines.len())].to_vec()
}

fn draw_lines(
    frame: &mut Frame,
    app: &App,
    area: Rect,
    title: &str,
    lines: Vec<Line>,
    scroll: usize,
) {
    let inner_h = area.height.saturating_sub(2) as usize;
    let visible = window(&lines, scroll, inner_h);
    frame.render_widget(Paragraph::new(visible).block(block(app, title)), area);
}

/// List with selection highlight; returns nothing, selection window
/// keeps the selected row visible.
fn draw_list(
    frame: &mut Frame,
    app: &App,
    area: Rect,
    title: &str,
    rows: Vec<Line>,
    selected: usize,
) {
    let inner_h = (area.height.saturating_sub(2) as usize).max(1);
    let start = if selected >= inner_h {
        selected + 1 - inner_h
    } else {
        0
    };
    let visible: Vec<Line> = rows
        .into_iter()
        .enumerate()
        .skip(start)
        .take(inner_h)
        .map(|(i, line)| {
            if i == selected {
                Line::from(
                    line.spans
                        .into_iter()
                        .map(|s| Span::styled(s.content, app.theme.selected))
                        .collect::<Vec<_>>(),
                )
            } else {
                line
            }
        })
        .collect();
    frame.render_widget(Paragraph::new(visible).block(block(app, title)), area);
}

/// Split body into list + detail when wide enough; below 100 cols
/// (including the <80x24 collapse) detail replaces the list.
fn list_detail_areas(area: Rect, detail_open: bool) -> (Rect, Option<Rect>) {
    if !detail_open {
        return (area, None);
    }
    if area.width >= 100 {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);
        (chunks[0], Some(chunks[1]))
    } else {
        (area, Some(area))
    }
}

fn draw_screen(frame: &mut Frame, app: &App, area: Rect) {
    match app.screen {
        Screen::Dashboard => draw_dashboard(frame, app, area),
        Screen::Agent => draw_agent(frame, app, area),
        Screen::Sessions => draw_sessions(frame, app, area),
        Screen::Findings => draw_findings(frame, app, area),
        Screen::Tools => draw_tools(frame, app, area),
        Screen::Auth => draw_auth(frame, app, area),
        Screen::Scope => draw_scope(frame, app, area),
        Screen::Report => draw_report(frame, app, area),
        Screen::Engagement => draw_engagement(frame, app, area),
    }
}

/// Wave F engagement view: coverage matrix summary, budget gauge,
/// prioritized intent queue (transparent scores), chains, and a
/// proof viewer detail (Enter). CLI parity: graph
/// coverage|gaps|chains|prioritize, intent approve|skip, proof list.
fn draw_engagement(frame: &mut Frame, app: &App, area: Rect) {
    let data = &app.engagement;
    let Some(syn) = &data.synthesis else {
        // Creation lives here, from the active scope — no CLI
        // dead-end. Without an active scope the next step is
        // Scope Setup / explicit activation, in that order.
        let inner_w = area.width.saturating_sub(2) as usize;
        let mut lines: Vec<Line> = Vec::new();
        lines.extend(wrap_lines(
            app.t("No engagements yet. An engagement is the optional structured-hunt container (coverage, intents, chains, proof) bound to your active scope.", "Belum ada engagement. Engagement adalah wadah hunt terstruktur opsional (coverage, intent, chain, proof) yang terikat ke scope aktifmu."),
            inner_w,
        ));
        lines.push(Line::from(""));
        match &app.scope {
            Some(scope) => {
                lines.extend(wrap_lines(
                    &format!(
                        "{}: {} · hash {} · allow {} · excl {} · {} {} · platform {}.",
                        app.t("Active scope ready", "Scope aktif siap"),
                        sanitize_line(scope.name.as_deref().unwrap_or("(unnamed)")),
                        &scope.hash[..12.min(scope.hash.len())],
                        scope.allowlist.len(),
                        scope.exclusions.len(),
                        app.t("type", "tipe"),
                        sanitize_line(
                            scope
                                .engagement_type
                                .as_deref()
                                .unwrap_or(app.t("unset", "belum diatur"))
                        ),
                        sanitize_line(
                            scope
                                .platform
                                .as_deref()
                                .unwrap_or(app.t("none", "tidak ada"))
                        )
                    ),
                    inner_w,
                ));
                lines.extend(wrap_styled_lines(
                    app.t("Press n (or Enter) to create an engagement from this scope — 3 steps: name → type/budget → review.", "Tekan n (atau Enter) untuk membuat engagement dari scope ini — 3 langkah: nama → tipe/budget → tinjau."),
                    inner_w,
                    app.theme.title,
                ));
                lines.extend(wrap_lines(
                    app.t("Creating it spends zero tokens and runs no tools. After create: Agent (2) for a first target; this screen fills with coverage/intents as work is recorded.", "Membuatnya nol token dan tidak menjalankan tool. Setelah dibuat: Agent (2) untuk target pertama; layar ini terisi coverage/intent saat pekerjaan tercatat."),
                    inner_w,
                ));
            }
            None if app.inactive_scope_path.is_some() => {
                lines.extend(wrap_lines(
                    &format!(
                        "Found scope {} is inactive and not enforced yet, so no engagement can bind to it.",
                        sanitize_line(app.inactive_scope_path.as_deref().unwrap_or(""))
                    ),
                    inner_w,
                ));
                lines.extend(wrap_styled_lines(
                    app.t("Press e to activate it (check it is your authorized scope), or s for Scope Setup — then n here creates the engagement.", "Tekan e untuk mengaktifkannya (pastikan ini scope yang kamu berwenang), atau s untuk Scope Setup — lalu n di sini membuat engagement."),
                    inner_w,
                    app.theme.title,
                ));
            }
            None => {
                lines.extend(wrap_lines(
                    app.t("No active scope yet, so there is nothing safe to bind an engagement to. Network work stays blocked until a scope exists.", "Belum ada scope aktif, jadi belum ada yang aman untuk mengikat engagement. Pekerjaan jaringan tetap diblokir sampai scope ada."),
                    inner_w,
                ));
                lines.extend(wrap_styled_lines(
                    app.t("Press s for Scope Setup first — then n here creates the engagement from that scope.", "Tekan s untuk Scope Setup dulu — lalu n di sini membuat engagement dari scope itu."),
                    inner_w,
                    app.theme.title,
                ));
            }
        }
        lines.push(Line::from(""));
        lines.extend(wrap_lines(
            app.t("Not ready for structured hunting? That is fine: Agent (2) with w web scan / a local audit works without an engagement. Browsing spends zero tokens. Scope is enforcement, not legal permission.", "Belum siap hunt terstruktur? Tidak apa: Agent (2) dengan w web scan / a audit lokal jalan tanpa engagement. Browsing nol token. Scope adalah penegakan teknis, bukan izin hukum."),
            inner_w,
        ));
        draw_lines(
            frame,
            app,
            area,
            app.t(
                "Engage — create from active scope (n)",
                "Hunt — buat dari scope aktif (n)",
            ),
            lines,
            0,
        );
        return;
    };
    if app.detail_open {
        // Proof viewer: chains with per-link proof state + bound
        // proof rows (redacted quotes) + selected intent reasons.
        let mut lines: Vec<Line> = Vec::new();
        if let Some(item) = app.selected_intent() {
            lines.push(Line::from(Span::styled(
                format!(
                    "Intent {} score={}",
                    sanitize_line(&item.intent_id),
                    item.score
                ),
                app.theme.title,
            )));
            for reason in &item.reasons {
                lines.push(Line::from(format!("  {}", sanitize_line(reason))));
            }
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            format!(
                "Chains ({} validated, {} unverified; validated = proof per finding link)",
                syn.chains_validated, syn.chains_unverified
            ),
            app.theme.title,
        )));
        if syn.chains.is_empty() {
            lines.push(Line::from(
                "  no chains derived from current graph/findings",
            ));
        }
        for chain in &syn.chains {
            lines.push(Line::from(format!(
                "[{}] {} {} (rule {})",
                sanitize_line(&chain.status.to_ascii_uppercase()),
                sanitize_line(&chain.id),
                sanitize_line(&chain.title),
                sanitize_line(&chain.rule)
            )));
            for link in &chain.links {
                lines.push(Line::from(format!(
                    "  {}: {} — {} [{}] proof={}",
                    sanitize_line(&link.role),
                    sanitize_line(&link.label),
                    sanitize_line(&link.asset),
                    sanitize_line(&link.proof_state),
                    if link.proof_ids.is_empty() {
                        "none".to_string()
                    } else {
                        link.proof_ids.join(",")
                    }
                )));
            }
            for missing in &chain.missing_proof {
                lines.push(Line::from(format!(
                    "  missing proof: {}",
                    sanitize_line(missing)
                )));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Proof viewer ({} bound proof row(s), redacted quotes)",
                data.proof.len()
            ),
            app.theme.title,
        )));
        if data.proof.is_empty() {
            lines.push(Line::from(
                "  no proof bound yet: proxy run + proof bind, or findings validate (CLI)",
            ));
        }
        for proof in &data.proof {
            lines.push(Line::from(format!(
                "{} finding={} source={} capture={} at={} retest={}",
                sanitize_line(&proof.proof_id),
                sanitize_line(&proof.finding_id),
                sanitize_line(&proof.source),
                sanitize_line(proof.capture_id.as_deref().unwrap_or("-")),
                sanitize_line(&proof.captured_at),
                sanitize_line(proof.retest_verdict.as_deref().unwrap_or("-"))
            )));
            if let Some(quote) = &proof.verbatim_quote {
                lines.push(Line::from(format!("  quote: \"{}\"", sanitize_line(quote))));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(
            "Esc back · CLI: graph chains|prioritize · intent approve|skip · proof list --finding <id>",
        ));
        draw_lines(
            frame,
            app,
            area,
            app.t(
                "Engagement proof/chains — Esc back",
                "Proof/chain engagement — Esc kembali",
            ),
            lines,
            app.scroll[Screen::Engagement.index()],
        );
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);
    let mut summary: Vec<Line> = Vec::new();
    // Wave A header: engagement type is the first line (BM-1),
    // then Define/Select/route (BM-4/BM-5).
    summary.push(Line::from(Span::styled(
        match &data.engagement_type {
            Some(kind) => format!("engagement_type: {}", sanitize_line(kind)),
            None => "engagement_type: unset — hunt refuses active intents until confirmed (engagement set-type)".to_string(),
        },
        app.theme.title,
    )));
    summary.push(Line::from(format!(
        "{} · platform {}",
        data.definition_line
            .as_deref()
            .map(sanitize_line)
            .unwrap_or_else(
                || "define/select/route: unset (hunt --define … --select … --route …)".into()
            ),
        data.platform.as_deref().unwrap_or("none")
    )));
    summary.push(Line::from(format!(
        "engagement {} [{}] · assets {} ({}) · open intents {} ({} awaiting approval)",
        sanitize_line(&syn.engagement_name),
        data.engagements
            .iter()
            .find(|(name, _)| name == &syn.engagement_name)
            .map(|(_, status)| sanitize_line(status))
            .unwrap_or_default(),
        syn.assets_total,
        syn.assets_by_kind
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" "),
        syn.open_intents,
        syn.awaiting_approval
    )));
    summary.push(Line::from(format!(
        "budget {}",
        gauge(syn.usage_tokens, syn.budget_tokens.unwrap_or(0), 24)
    )));
    summary.push(Line::from(format!(
        "coverage {:.1}% tested ({}/{} cells, {} gaps) — tested-clean = tested with evidence, not secure",
        syn.coverage.tested_percent,
        syn.coverage.tested_cells,
        syn.coverage.applicable_cells,
        syn.coverage.gap_cells
    )));
    // Coverage matrix: one compact line per vuln class.
    let matrix: Vec<String> = syn
        .coverage
        .by_class
        .iter()
        .map(|(class, (tested, applicable))| format!("{class} {tested}/{applicable}"))
        .collect();
    for chunk in matrix.chunks(4) {
        summary.push(Line::from(format!("  {}", chunk.join(" · "))));
    }
    summary.push(Line::from(format!(
        "proof: validated {} ({} proof-bound, {:.1}%) · findings with proof {}/{} · retests {}",
        syn.proof.validated_findings,
        syn.proof.proof_bound_validated,
        syn.proof.proof_bound_percent,
        syn.proof.findings_with_proof,
        syn.proof.findings_total,
        if syn.proof.retests_by_verdict.is_empty() {
            "none".to_string()
        } else {
            syn.proof
                .retests_by_verdict
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",")
        }
    )));
    // Wave B methodology state (BM-6..BM-8).
    summary.push(Line::from(format!(
        "phase={} ({}) · asset phases {} · negatives={}",
        sanitize_line(data.phase.as_deref().unwrap_or("session-start")),
        sanitize_line(data.phase_reason.as_deref().unwrap_or("")),
        if data.asset_phase_counts.is_empty() {
            "-".to_string()
        } else {
            data.asset_phase_counts
                .iter()
                .map(|(p, n)| format!("{p}={n}"))
                .collect::<Vec<_>>()
                .join(" ")
        },
        data.negative_results
    )));
    if let Some(effort) = &data.effort_line {
        summary.push(Line::from(sanitize_line(effort)));
    }
    if let Some((_, asset, score, reasons)) = &data.pending_pause {
        summary.push(Line::from(format!(
            "INTEREST PAUSE [{}] {} — {}; press c continue / s skip / l later",
            score,
            sanitize_line(asset),
            sanitize_line(reasons)
        )));
    }
    for due in data.rotation_prompts_due.iter().take(3) {
        summary.push(Line::from(format!("rotation due: {}", sanitize_line(due))));
    }
    summary.push(Line::from(format!(
        "chains: {} validated / {} unverified (Enter = proof viewer)",
        syn.chains_validated, syn.chains_unverified
    )));
    // Wave F Engage parity (BM-22/BM-23) + triage gate view.
    summary.push(Line::from(
        data.pushback_line
            .as_deref()
            .map(sanitize_line)
            .unwrap_or_else(|| "pushback: none (p = 3-skill re-attack plan)".into()),
    ));
    summary.push(Line::from(
        data.deep_line
            .as_deref()
            .map(sanitize_line)
            .unwrap_or_else(|| "deep-coverage: none".into()),
    ));
    if let Some(line) = &data.gap_support_line {
        summary.push(Line::from(sanitize_line(line)));
    }
    for line in data.triage_lines.iter().take(4) {
        summary.push(Line::from(sanitize_line(line)));
    }
    if data.engagements.len() > 1 {
        summary.push(Line::from(format!(
            "engagements: {} ([ ] switch)",
            data.engagements
                .iter()
                .map(|(name, status)| format!("{name}[{status}]"))
                .collect::<Vec<_>>()
                .join(" ")
        )));
    }
    draw_lines(
        frame,
        app,
        chunks[0],
        app.t(
            "Engagement synthesis (deterministic, zero tokens)",
            "Sintesis engagement (deterministik, nol token)",
        ),
        summary,
        0,
    );
    let rows: Vec<Line> = syn
        .prioritized_intents
        .iter()
        .map(|item| {
            Line::from(format!(
                "score={:<3} {:<10} {:<11} class={:<16} {:<15} {}",
                item.score,
                sanitize_line(&item.status),
                sanitize_line(&item.kind),
                sanitize_line(item.vuln_class.as_deref().unwrap_or("-")),
                sanitize_line(&item.risk_class),
                sanitize_line(item.asset.as_deref().unwrap_or("-"))
            ))
        })
        .collect();
    if rows.is_empty() {
        draw_lines(
            frame,
            app,
            chunks[1],
            app.t("Prioritized intents", "Intent prioritas"),
            vec![Line::from(app.t(
                "no open intents (hunt proposes from coverage gaps)",
                "tidak ada intent terbuka (hunt mengusulkan dari celah coverage)",
            ))],
            0,
        );
    } else {
        draw_list(
            frame,
            app,
            chunks[1],
            "Prioritized intents (score = asset+gap+signal+cost; A approve S skip Enter detail)",
            rows,
            app.selected[Screen::Engagement.index()],
        );
    }
}

/// Dashboard segments. One tab, six bordered panels over data the
/// snapshot already loaded (dashboard/findings/coverage/engagement/
/// tools); rendering adds no queries and browsing stays zero-token.
/// Wide terminals get a 3x2 grid, medium 2x3, and narrow/short
/// terminals a stacked column scrolled with the existing j/k keys
/// (scroll offset = first visible panel). Panel content is ordered
/// most-important-first and capped to the panel height, with
/// "+n more" disclosure where a list is truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DashPanel {
    Overview,
    Findings,
    Engagement,
    Sessions,
    Tools,
    Budget,
}

const DASH_PANELS: [DashPanel; 6] = [
    DashPanel::Overview,
    DashPanel::Findings,
    DashPanel::Engagement,
    DashPanel::Sessions,
    DashPanel::Tools,
    DashPanel::Budget,
];

/// Truncate to `width` columns with an ellipsis. The ellipsis is
/// East-Asian ambiguous width, so reserve two columns for it: a
/// truncated line never overflows its panel border.
fn fit(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    if width < 3 {
        return ".".repeat(width);
    }
    let mut out: String = text.chars().take(width - 2).collect();
    out.push('…');
    out
}

/// Join items within `width`, disclosing how many were left out.
fn join_fit(items: &[String], width: usize) -> String {
    let mut out = String::new();
    for (i, item) in items.iter().enumerate() {
        let sep = if out.is_empty() { "" } else { ", " };
        let remaining = items.len() - i - 1;
        let suffix = if remaining > 0 {
            format!(" (+{remaining} more)")
        } else {
            String::new()
        };
        if out.chars().count() + sep.len() + item.chars().count() + suffix.chars().count() > width {
            let left = items.len() - i;
            let note = format!("(+{left} more)");
            if out.is_empty() {
                return fit(&format!("{item} {note}"), width);
            }
            return fit(&format!("{out} {note}"), width);
        }
        out.push_str(sep);
        out.push_str(item);
    }
    out
}

/// Word-wrap guidance text to the panel width instead of
/// truncating it: setup instructions must stay readable whole.
fn wrap_lines(text: &str, inner_w: usize) -> Vec<Line<'static>> {
    wrap_conversation_line(text, inner_w.max(1))
        .into_iter()
        .map(Line::from)
        .collect()
}

/// Word-wrapped lines carrying one style (CTA / hint lines must
/// wrap whole, never clip at the panel border).
fn wrap_styled_lines(text: &str, inner_w: usize, style: Style) -> Vec<Line<'static>> {
    wrap_conversation_line(text, inner_w.max(1))
        .into_iter()
        .map(|line| Line::from(Span::styled(line, style)))
        .collect()
}

/// `label [gauge] used/limit` with the gauge sized to the panel so
/// the numbers are never the part that gets clipped.
fn gauge_line(label: &str, used: u64, limit: u64, inner_w: usize) -> String {
    let numbers = if limit == 0 {
        format!("{used}/-")
    } else {
        format!("{used}/{limit}")
    };
    // label + space + [gauge] + space + numbers
    let fixed = label.chars().count() + 4 + numbers.chars().count();
    let gauge_w = inner_w.saturating_sub(fixed).clamp(4, 24);
    fit(&format!("{label} {}", gauge(used, limit, gauge_w)), inner_w)
}

/// Native/built-in tools carry `availability == "built-in"` while
/// their `binary` field is descriptive ("typed probe (native)",
/// "crt.sh (native)"); fs/git tools use binary "built-in" too.
/// Classify on either, never on binary alone.
fn tool_is_built_in(t: &crate::data::ToolRow) -> bool {
    t.availability == "built-in" || t.binary == "built-in"
}

fn dash_panel_content(app: &App, panel: DashPanel, area: Rect) -> (String, Vec<Line<'static>>) {
    let d = &app.dashboard;
    let inner_w = area.width.saturating_sub(2) as usize;
    let inner_h = area.height.saturating_sub(2) as usize;
    let line = |text: String| Line::from(fit(&text, inner_w));
    match panel {
        DashPanel::Overview => {
            use crate::app::OnboardingStep;
            let mut lines = Vec::new();
            let mut guidance: Vec<Line> = Vec::new();
            // First-target / next-step guidance lives here, in the
            // existing Overview panel — no separate step windows.
            match app.onboarding_step() {
                OnboardingStep::Provider => {
                    guidance.extend(wrap_lines(
                        if inner_w < 55 {
                            app.t("next: press p — endpoint + API token, then pick a model.", "berikutnya: tekan p — endpoint + token API, lalu pilih model.")
                        } else {
                            app.t("next: press p (or Enter) in the Provider panel above — endpoint + API token, then pick a model.", "berikutnya: tekan p (atau Enter) di panel Provider di atas — endpoint + token API, lalu pilih model.")
                        },
                        inner_w,
                    ));
                    if !d.db_present || inner_h > 7 {
                        guidance.extend(wrap_lines(
                            app.t(
                                "browsing is offline and spends zero tokens",
                                "browsing offline dan nol token",
                            ),
                            inner_w,
                        ));
                    }
                }
                OnboardingStep::Scope => {
                    if let Some(path) = &app.inactive_scope_path {
                        guidance.extend(wrap_lines(
                            &format!(
                                "next: found scope {} is inactive — Enter/e activates it; s creates/edits instead. Network stays blocked until activated.",
                                sanitize_line(path)
                            ),
                            inner_w,
                        ));
                    } else {
                        guidance.extend(wrap_lines(
                            if inner_w < 55 {
                                app.t("next: press s — create scope.toml; network blocked until then.", "berikutnya: tekan s — buat scope.toml; jaringan diblokir sampai saat itu.")
                            } else {
                                app.t("next: press s (or Enter) in the Scope panel above — create scope.toml; network stays blocked until then.", "berikutnya: tekan s (atau Enter) di panel Scope di atas — buat scope.toml; jaringan tetap diblokir sampai saat itu.")
                            },
                            inner_w,
                        ));
                    }
                    if !d.db_present || inner_h > 7 {
                        guidance.extend(wrap_lines(
                            app.t(
                                "browsing is offline and spends zero tokens",
                                "browsing offline dan nol token",
                            ),
                            inner_w,
                        ));
                    }
                }
                OnboardingStep::FirstTarget => {
                    guidance.extend(wrap_lines(
                        app.t("next: Enter opens Agent; the example is a placeholder only. Nothing is sent automatically.", "berikutnya: Enter membuka Agent; contoh hanya placeholder. Tidak ada yang dikirim otomatis."),
                        inner_w,
                    ));
                    guidance.extend(wrap_lines(
                        &format!("example: {}", app.example_prompt()),
                        inner_w,
                    ));
                    guidance.extend(wrap_lines(
                        app.t("w = web scan · a = local audit · approvals ask before risky actions", "w = web scan · a = audit lokal · persetujuan ditanya sebelum aksi berisiko"),
                        inner_w,
                    ));
                }
                OnboardingStep::Done => {}
            }
            if app.onboarding_step() != OnboardingStep::Done {
                let mark = |done: bool| if done { "[x]" } else { "[ ]" };
                if inner_h > 7 {
                    guidance.push(Line::from(""));
                }
                let compact = inner_w < 55;
                guidance.extend(wrap_lines(
                    &format!(
                        "{} {}",
                        mark(app.provider_ready()),
                        if compact {
                            app.t(
                                "Provider — endpoint + token (p)",
                                "Provider — endpoint + token (p)",
                            )
                        } else {
                            app.t(
                                "Provider — endpoint + API token + model (p)",
                                "Provider — endpoint + token API + model (p)",
                            )
                        }
                    ),
                    inner_w,
                ));
                // scope_ready() is true in learn/audit where scope
                // is optional; the checkmark must mean a scope is
                // actually loaded, never merely not required.
                let scope_key = if app.inactive_scope_path.is_some() {
                    app.t("e use found / s edit", "e pakai ditemukan / s edit")
                } else {
                    "s"
                };
                let scope_label = if compact {
                    if app.scope_ready() && app.scope.is_none() {
                        format!(
                            "{} ({scope_key})",
                            app.t("Scope — optional, none", "Scope — opsional, kosong")
                        )
                    } else {
                        format!("Scope — scope.toml ({scope_key})")
                    }
                } else if app.scope.is_some() || !app.scope_ready() {
                    format!(
                        "{} ({scope_key})",
                        app.t(
                            "Scope — authorized targets in scope.toml",
                            "Scope — target berwenang di scope.toml"
                        )
                    )
                } else {
                    format!(
                        "{} ({scope_key})",
                        app.t(
                            "Scope — optional here, none loaded",
                            "Scope — opsional di sini, belum dimuat"
                        )
                    )
                };
                guidance.extend(wrap_lines(
                    &format!("{} {scope_label}", mark(app.scope.is_some())),
                    inner_w,
                ));
                guidance.extend(wrap_lines(
                    &format!(
                        "{} {}",
                        mark(app.first_target_done()),
                        if compact {
                            app.t(
                                "First target — Agent example (Enter)",
                                "Target pertama — contoh Agent (Enter)",
                            )
                        } else {
                            app.t(
                                "First target — Agent example, nothing auto-sent (Enter)",
                                "Target pertama — contoh Agent, tidak dikirim otomatis (Enter)",
                            )
                        }
                    ),
                    inner_w,
                ));
            }
            if !d.db_present
                || (app.onboarding_step() != OnboardingStep::Done && inner_h <= 7 && inner_w < 50)
            {
                lines.append(&mut guidance);
                if d.db_present {
                    // Checklist first at 80x24, but the latest
                    // session identity still shows below it.
                    lines.push(line(format!(
                        "latest session {} · task {}",
                        sanitize_line(d.latest_session_id.as_deref().unwrap_or("-")),
                        sanitize_line(d.latest_task_id.as_deref().unwrap_or("-"))
                    )));
                    lines.push(line(gauge_line(
                        "task   ",
                        d.latest_task_used,
                        app.header.budget_task,
                        inner_w,
                    )));
                    return (
                        app.t("Overview / Usage", "Ringkasan / Penggunaan")
                            .to_string(),
                        lines,
                    );
                }
            }
            if d.db_present {
                let session_id = sanitize_line(d.latest_session_id.as_deref().unwrap_or("-"));
                let task_id = sanitize_line(d.latest_task_id.as_deref().unwrap_or("-"));
                if inner_w >= 50 {
                    lines.push(line(format!(
                        "latest session {session_id} · task {task_id}"
                    )));
                } else {
                    // Narrow panel: one id per line so neither is
                    // clipped mid-identifier.
                    lines.push(line(format!(
                        "latest session {}",
                        fit(&session_id, inner_w.saturating_sub(15))
                    )));
                    lines.push(line(format!(
                        "latest task {}",
                        fit(&task_id, inner_w.saturating_sub(12))
                    )));
                }
            } else if app.onboarding_step() == OnboardingStep::Done {
                lines.push(line(
                    app.t(
                        "no sessions yet — press 2 for Agent, w web scan, a local audit",
                        "belum ada sesi — tekan 2 untuk Agent, w web scan, a audit lokal",
                    )
                    .to_string(),
                ));
                lines.push(line(
                    app.t(
                        "browsing is offline and spends zero tokens",
                        "browsing offline dan nol token",
                    )
                    .to_string(),
                ));
            }
            // Usage gauges are noise before the first task exists;
            // show them only once there is a database to report on.
            if d.db_present {
                lines.push(line(gauge_line(
                    "session",
                    d.latest_session_used,
                    app.header.budget_session,
                    inner_w,
                )));
                lines.push(line(gauge_line(
                    "task   ",
                    d.latest_task_used,
                    app.header.budget_task,
                    inner_w,
                )));
                // Cost rides the all-time line when it fits, so
                // compact panels still show it exactly once.
                // Unconfigured pricing always reads `cost n/a`.
                let cost = cost_label_lang(app, d.pricing_configured, d.all_time_cost_usd, 4);
                let all_time_with_cost = format!(
                    "all-time (not vs caps): calls={} · {cost}",
                    d.all_time_calls
                );
                let cost_on_all_time = all_time_with_cost.chars().count() <= inner_w;
                lines.push(line(if cost_on_all_time {
                    all_time_with_cost
                } else {
                    format!("all-time (not vs caps): calls={}", d.all_time_calls)
                }));
                let io_line = if cost_on_all_time {
                    format!(
                        "in={} out={} cached={}",
                        d.all_time_input, d.all_time_output, d.all_time_cached
                    )
                } else {
                    format!(
                        "in={} out={} cached={} {cost}",
                        d.all_time_input, d.all_time_output, d.all_time_cached
                    )
                };
                // Decluttered overview (setup done, short panel):
                // in/out/cached + cache detail is technical noise;
                // it returns on taller panels. Cost still shows
                // exactly once — on the all-time line above, or
                // here when that line had no room for it.
                let declutter = app.onboarding_step() == OnboardingStep::Done && inner_h <= 6;
                if !declutter || !cost_on_all_time {
                    // Very large totals: drop cached before the cost
                    // label gets clipped.
                    lines.push(line(if io_line.chars().count() <= inner_w {
                        io_line
                    } else {
                        format!("in={} out={} {cost}", d.all_time_input, d.all_time_output)
                    }));
                }
                if !declutter && inner_h > lines.len() {
                    lines.push(line(format!(
                        "cache entries={} hits={} bytes={}",
                        d.cache_entries, d.cache_hits, d.cache_bytes
                    )));
                }
            }
            if d.db_present {
                lines.append(&mut guidance);
            }
            (
                app.t("Overview / Usage", "Ringkasan / Penggunaan")
                    .to_string(),
                lines,
            )
        }
        DashPanel::Budget => {
            let remaining = |used: u64, cap: u64| {
                if cap == 0 {
                    format!(
                        "{used} {}",
                        app.t("used · no cap", "terpakai · tanpa batas")
                    )
                } else {
                    format!(
                        "{} {} {cap} ({}%)",
                        cap.saturating_sub(used),
                        app.t("left of", "sisa dari"),
                        used.saturating_mul(100) / cap
                    )
                }
            };
            let mut lines = vec![
                line(format!(
                    "task    {}",
                    remaining(d.latest_task_used, app.header.budget_task)
                )),
                line(format!(
                    "{:<8}{}",
                    app.t("session", "sesi"),
                    remaining(d.latest_session_used, app.header.budget_session)
                )),
            ];
            if app.header.budget_phases.is_empty() {
                lines.push(line(
                    app.t(
                        "no per-phase caps — task/session caps still apply",
                        "tidak ada batas per-fase — batas task/sesi tetap berlaku",
                    )
                    .to_string(),
                ));
            } else {
                let mut phases: Vec<(String, u64, u64)> = app
                    .header
                    .budget_phases
                    .iter()
                    .map(|(phase, limit)| {
                        let used = d
                            .by_phase
                            .iter()
                            .find(|(p, _, _)| p == phase)
                            .map(|(_, u, _)| *u)
                            .unwrap_or(0);
                        (phase.clone(), used, *limit)
                    })
                    .collect();
                let slots = inner_h.saturating_sub(lines.len());
                if phases.len() > slots && slots > 0 {
                    // Compact panels: phases that actually spent
                    // tokens first, the rest disclosed, not hidden.
                    phases.sort_by_key(|(_, used, _)| std::cmp::Reverse(*used));
                    let shown = slots.saturating_sub(1);
                    let hidden = phases.len() - shown;
                    phases.truncate(shown);
                    for (phase, used, limit) in &phases {
                        lines.push(line(gauge_line(
                            &format!("{phase:<11}"),
                            *used,
                            *limit,
                            inner_w,
                        )));
                    }
                    lines.push(line(format!("+{hidden} more phases")));
                } else {
                    for (phase, used, limit) in &phases {
                        lines.push(line(gauge_line(
                            &format!("{phase:<11}"),
                            *used,
                            *limit,
                            inner_w,
                        )));
                    }
                }
            }
            (app.t("Budget", "Budget").to_string(), lines)
        }
        DashPanel::Findings => {
            let title = format!(
                "{} ({} {}, cap {})",
                app.t("Findings", "Temuan"),
                app.findings.len(),
                app.t("loaded", "dimuat"),
                crate::data::FINDING_CAP
            );
            if app.findings.is_empty() {
                let mut lines = Vec::new();
                for text in [
                    app.t(
                        "none yet — findings appear only with evidence",
                        "belum ada — temuan hanya muncul dengan bukti",
                    ),
                    if app.provider_ready() && app.scope_ready() {
                        app.t(
                            "next: Agent (2), w web scan, a local audit",
                            "berikutnya: Agent (2), w web scan, a audit lokal",
                        )
                    } else {
                        app.t(
                            "next: Agent (2) when setup is ready",
                            "berikutnya: Agent (2) saat setup siap",
                        )
                    },
                    app.t(
                        "severity and status counts will appear here",
                        "jumlah severity dan status akan muncul di sini",
                    ),
                ] {
                    lines.extend(wrap_lines(text, inner_w));
                }
                return (title, lines);
            }
            let mut by_sev: BTreeMap<String, u64> = BTreeMap::new();
            let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
            for f in &app.findings {
                *by_sev.entry(f.severity.clone()).or_default() += 1;
                *by_status.entry(f.status.clone()).or_default() += 1;
            }
            // Canonical severity order first, unknown labels after.
            let mut severities: Vec<String> = ["critical", "high", "medium", "low", "info"]
                .iter()
                .filter(|s| by_sev.contains_key(**s))
                .map(|s| s.to_string())
                .collect();
            let extra: Vec<String> = by_sev
                .keys()
                .filter(|s| !severities.contains(s))
                .cloned()
                .collect();
            severities.extend(extra);
            let mut sev_spans = vec![Span::raw("severity: ")];
            for (i, sev) in severities.iter().enumerate() {
                if i > 0 {
                    sev_spans.push(Span::raw(" "));
                }
                sev_spans.push(Span::styled(
                    format!("{}={}", sanitize_line(sev), by_sev[sev]),
                    app.theme.severity(sev),
                ));
            }
            let mut lines = vec![
                Line::from(sev_spans),
                line(format!(
                    "status: {}",
                    by_status
                        .iter()
                        .map(|(k, v)| format!("{}={v}", sanitize_line(k)))
                        .collect::<Vec<_>>()
                        .join(" ")
                )),
            ];
            let slots = inner_h.saturating_sub(lines.len()).min(5);
            if slots > 0 && !app.prioritized.is_empty() {
                let truncated = app.prioritized.len() > slots;
                let shown = if truncated && slots > 1 {
                    slots - 1
                } else {
                    slots
                };
                for item in app.prioritized.iter().take(shown) {
                    lines.push(line(format!(
                        "[{}] {} score={} {}",
                        sanitize_line(&item.severity).to_ascii_uppercase(),
                        sanitize_line(&item.finding_id),
                        item.score,
                        sanitize_line(&item.next_step)
                    )));
                }
                if truncated && slots > 1 {
                    lines.push(line(format!(
                        "+{} more prioritized (Findings tab)",
                        app.prioritized.len() - shown
                    )));
                }
            }
            (title, lines)
        }
        DashPanel::Engagement => {
            let mut lines = Vec::new();
            match &app.engagement.synthesis {
                Some(syn) => {
                    let status = app
                        .engagement
                        .engagements
                        .iter()
                        .find(|(name, _)| name == &syn.engagement_name)
                        .map(|(_, status)| sanitize_line(status))
                        .unwrap_or_default();
                    lines.push(line(format!(
                        "{} [{}] · assets {}",
                        sanitize_line(&syn.engagement_name),
                        status,
                        syn.assets_total
                    )));
                    lines.push(line(format!(
                        "type {} · {}",
                        app.engagement.engagement_type.as_deref().unwrap_or("unset"),
                        app.engagement
                            .definition_line
                            .as_deref()
                            .map(sanitize_line)
                            .unwrap_or_else(|| "define/select unset".into())
                    )));
                    lines.push(line(format!(
                        "coverage {:.1}% tested ({}/{} cells, {} gaps)",
                        syn.coverage.tested_percent,
                        syn.coverage.tested_cells,
                        syn.coverage.applicable_cells,
                        syn.coverage.gap_cells
                    )));
                    lines.push(line(format!(
                        "open intents {} ({} awaiting) · chains {}/{} validated",
                        syn.open_intents,
                        syn.awaiting_approval,
                        syn.chains_validated,
                        syn.chains_validated + syn.chains_unverified
                    )));
                    if let Some(item) = syn.prioritized_intents.first() {
                        lines.push(line(format!(
                            "next intent score={} class={} {}",
                            item.score,
                            sanitize_line(item.vuln_class.as_deref().unwrap_or("-")),
                            sanitize_line(item.asset.as_deref().unwrap_or("-"))
                        )));
                    }
                    for asset in syn.interesting_assets.iter().take(2) {
                        lines.push(line(format!(
                            "interesting score={} {}",
                            asset.score,
                            sanitize_line(&asset.asset)
                        )));
                    }
                }
                None => {
                    lines.push(line(
                        app.t(
                            "no engagement yet — optional structured hunt",
                            "belum ada engagement — hunt terstruktur opsional",
                        )
                        .to_string(),
                    ));
                    lines.push(line(if app.scope.is_some() {
                        app.t(
                            "next: Engage (9), n creates from scope",
                            "berikutnya: Hunt (9), n membuat dari scope",
                        )
                        .to_string()
                    } else {
                        app.t(
                            "next: Agent (2) first target; Engage (9) after scope",
                            "berikutnya: Agent (2) target pertama; Hunt (9) setelah scope",
                        )
                        .to_string()
                    }));
                    if app.coverage.phases.is_empty() {
                        lines.push(line(
                            app.t(
                                "coverage: no phase data yet",
                                "coverage: belum ada data fase",
                            )
                            .to_string(),
                        ));
                    } else {
                        let names = |covered: bool| {
                            app.coverage
                                .phases
                                .iter()
                                .filter(|p| p.covered == covered)
                                .map(|p| sanitize_line(&p.phase))
                                .collect::<Vec<_>>()
                        };
                        let covered = names(true);
                        let uncovered = names(false);
                        lines.push(line(format!(
                            "covered: {}",
                            if covered.is_empty() {
                                "none".to_string()
                            } else {
                                join_fit(&covered, inner_w.saturating_sub(9))
                            }
                        )));
                        lines.push(line(format!(
                            "not covered: {}",
                            if uncovered.is_empty() {
                                "none".to_string()
                            } else {
                                join_fit(&uncovered, inner_w.saturating_sub(13))
                            }
                        )));
                    }
                    // Coverage gaps / missing adapters are noise
                    // until Provider + Scope setup is done.
                    let setup_done =
                        (app.provider_ready() && app.scope_ready()) || app.dashboard.db_present;
                    if setup_done {
                        for gap in app.coverage.gaps.iter().take(2) {
                            lines.extend(wrap_lines(
                                &format!("gap: {}", sanitize_line(gap)),
                                inner_w,
                            ));
                        }
                        if app.coverage.gaps.len() > 2 {
                            lines.push(line(format!(
                                "+{} more gaps (Engage 9)",
                                app.coverage.gaps.len() - 2
                            )));
                        }
                    }
                    if setup_done && !app.coverage.missing_adapters.is_empty() {
                        lines.push(line(format!(
                            "missing adapters: {} (Tools panel)",
                            app.coverage.missing_adapters.len()
                        )));
                    }
                }
            }
            (
                app.t("Engagement / Coverage", "Engagement / Coverage")
                    .to_string(),
                lines,
            )
        }
        DashPanel::Sessions => {
            if d.recent_sessions.is_empty() {
                let mut lines = Vec::new();
                for text in [
                    app.t(
                        "none yet — your first Agent task creates one",
                        "belum ada — task Agent pertamamu membuatnya",
                    ),
                    if app.provider_ready() && app.scope_ready() {
                        app.t(
                            "next: Agent (2) sends the first task",
                            "berikutnya: Agent (2) mengirim task pertama",
                        )
                    } else {
                        app.t(
                            "next: finish setup above, then Agent (2)",
                            "berikutnya: selesaikan setup di atas, lalu Agent (2)",
                        )
                    },
                    app.t(
                        "task history and token usage will appear here",
                        "riwayat task dan penggunaan token akan muncul di sini",
                    ),
                ] {
                    lines.extend(wrap_lines(text, inner_w));
                }
                return (app.t("Recent Sessions", "Sesi Terakhir").to_string(), lines);
            }
            let truncated = d.recent_sessions.len() > inner_h && inner_h > 1;
            let shown = if truncated { inner_h - 1 } else { inner_h };
            let mut lines: Vec<Line> = d
                .recent_sessions
                .iter()
                .take(shown)
                .map(|s| {
                    // Id gets whatever width the counts leave, so
                    // the numbers are never clipped.
                    let suffix = format!(
                        "{} {} t={} f={} tok={}",
                        sanitize_line(&s.mode),
                        sanitize_line(&s.status),
                        s.task_count,
                        s.findings_count,
                        s.input_tokens + s.output_tokens
                    );
                    let id_w = inner_w
                        .saturating_sub(suffix.chars().count() + 1)
                        .clamp(6, 16);
                    line(format!("{} {suffix}", fit(&sanitize_line(&s.id), id_w)))
                })
                .collect();
            if truncated {
                lines.push(line(format!(
                    "+{} more (Sessions tab)",
                    d.recent_sessions.len() - shown
                )));
            }
            (app.t("Recent Sessions", "Sesi Terakhir").to_string(), lines)
        }
        DashPanel::Tools => match &app.tools {
            // Never probe versions from the dashboard: that stays
            // lazy on first Tools-tab entry, as before.
            None => (
                "Tools".to_string(),
                vec![
                    line(app.t("not probed yet", "belum diprobe").to_string()),
                    line(
                        app.t(
                            "open the Tools tab (5) to probe versions",
                            "buka tab Alat (5) untuk probe versi",
                        )
                        .to_string(),
                    ),
                ],
            ),
            Some(tools) => {
                let external: Vec<_> = tools.iter().filter(|t| !tool_is_built_in(t)).collect();
                let built_in = tools.len() - external.len();
                let ready: Vec<String> = external
                    .iter()
                    .filter(|t| t.available)
                    .map(|t| sanitize_line(&t.tool))
                    .collect();
                let missing: Vec<String> = external
                    .iter()
                    .filter(|t| !t.available)
                    .map(|t| sanitize_line(&t.tool))
                    .collect();
                // Beginner emphasis: what is ready and what to do
                // first outrank the missing list, which is a count
                // here (names + hints live on the Tools tab).
                let beginner_missing: Vec<&str> = ["httpx", "katana", "nuclei"]
                    .into_iter()
                    .filter(|binary| external.iter().any(|t| t.binary == *binary && !t.available))
                    .collect();
                let mut lines = vec![line(format!(
                    "READY external {}/{} · built-in {built_in} · OPTIONAL missing {}",
                    ready.len(),
                    external.len(),
                    missing.len()
                ))];
                if missing.is_empty() {
                    lines.push(line(format!(
                        "ready: {}",
                        join_fit(&ready, inner_w.saturating_sub(7))
                    )));
                    lines.push(line(
                        app.t(
                            "all external tools ready — Agent (2), w web scan",
                            "semua tool eksternal siap — Agent (2), w web scan",
                        )
                        .to_string(),
                    ));
                } else {
                    lines.push(line(
                        app.t(
                            "start now: built-ins + ready; missing optional",
                            "mulai sekarang: built-in + yang siap; yang hilang opsional",
                        )
                        .to_string(),
                    ));
                    if !beginner_missing.is_empty() {
                        lines.push(line(format!(
                            "beginner installs: {} (Tools 5)",
                            beginner_missing.join(", ")
                        )));
                    } else {
                        lines.push(line(
                            app.t(
                                "beginner tools ready — Agent (2), w",
                                "tool pemula siap — Agent (2), w",
                            )
                            .to_string(),
                        ));
                    }
                    if inner_h > 3 {
                        lines.push(line(format!(
                            "optional missing: {} tool(s) — ignore until needed (Tools 5)",
                            missing.len()
                        )));
                    }
                }
                ("Tools".to_string(), lines)
            }
        },
    }
}

fn draw_dash_panel(frame: &mut Frame, app: &App, area: Rect, panel: DashPanel, title_suffix: &str) {
    let (title, lines) = dash_panel_content(app, panel, area);
    draw_lines(
        frame,
        app,
        area,
        &format!("{title}{title_suffix}"),
        lines,
        0,
    );
}

fn draw_provider_panel(frame: &mut Frame, app: &App, area: Rect) {
    let p = &app.dashboard.provider;
    let inner_w = area.width.saturating_sub(2) as usize;
    // Guidance lives inside this existing panel: unfilled, it tells
    // a new user exactly what to enter; filled, it just confirms.
    let mut lines: Vec<Line> = Vec::new();
    if p.needs_setup() && inner_w < 50 {
        for text in [
            app.t(
                "p: endpoint + API token → pick model.",
                "p: endpoint + token API → pilih model.",
            ),
            app.t(
                "Token stored separately (0600);",
                "Token disimpan terpisah (0600);",
            ),
            app.t(
                "never in config.toml. No file editing.",
                "tidak pernah di config.toml.",
            ),
            &format!("{} env {}.", app.t("Or", "Atau"), p.api_key_env),
        ] {
            lines.extend(wrap_lines(text, inner_w));
        }
    } else if p.needs_setup() {
        lines.extend(wrap_lines(
            app.t("Press p: enter the provider endpoint + API token, then pick a model from its list.", "Tekan p: masukkan endpoint provider + token API, lalu pilih model dari daftarnya."),
            inner_w,
        ));
        lines.extend(wrap_lines(
            app.t(
                "The token is stored separately (0600), never in config.toml. No file editing.",
                "Token disimpan terpisah (0600), tidak pernah di config.toml. Tanpa edit file.",
            ),
            inner_w,
        ));
        lines.extend(wrap_lines(
            &format!(
                "{} {} {}.",
                app.t("Or set", "Atau set"),
                p.api_key_env,
                app.t("in the environment instead", "di environment saja")
            ),
            inner_w,
        ));
    } else if area.height <= 3 {
        // Setup done: one confirmation line; detail lives behind p.
        lines.push(Line::from(fit(
            &format!(
                "{} · {} · key {} ({}) · p {}",
                app.t("ready", "siap"),
                sanitize_line(&p.model_label()),
                app.t("set", "terpasang"),
                p.key_source,
                app.t("to change", "untuk mengubah")
            ),
            inner_w,
        )));
    } else {
        lines.extend(wrap_lines(
            &format!(
                "{} · model {} · endpoint {}",
                app.t("ready", "siap"),
                sanitize_line(&p.model_label()),
                sanitize_line(&p.base_url)
            ),
            inner_w,
        ));
        lines.extend(wrap_lines(
            &format!(
                "api key: {} ({}: {}) · {}",
                app.t("set", "terpasang"),
                app.t("source", "sumber"),
                p.key_source,
                app.t("stored separately (0600)", "disimpan terpisah (0600)")
            ),
            inner_w,
        ));
        lines.extend(wrap_lines(
            app.t(
                "done · press p only to change endpoint/token/model",
                "selesai · tekan p hanya untuk mengubah endpoint/token/model",
            ),
            inner_w,
        ));
    }
    if let Some(err) = &p.credential_error {
        lines.push(Line::from(Span::styled(
            fit(&sanitize_line(err), inner_w),
            app.theme.error,
        )));
    }
    let title = if p.needs_setup() {
        app.t(
            "Provider Setup — ACTION NEEDED (p)",
            "Provider Setup — PERLU AKSI (p)",
        )
    } else {
        app.t("Provider — ready (p)", "Provider — siap (p)")
    };
    draw_lines(frame, app, area, title, lines, 0);
}

fn draw_scope_panel(frame: &mut Frame, app: &App, area: Rect) {
    let inner_w = area.width.saturating_sub(2) as usize;
    let needed = app.scope_setup_needed();
    // Same pattern as Provider: missing scope.toml turns this
    // existing panel into the instructions for creating it.
    let (title, mut lines): (&str, Vec<Line>) = match &app.scope {
        Some(s) => (
            app.t("Scope — ready (s)", "Scope — siap (s)"),
            [
                format!(
                    "{} · hash {}",
                    sanitize_line(s.name.as_deref().unwrap_or("(unnamed)")),
                    &s.hash[..12.min(s.hash.len())]
                ),
                format!(
                    "allow {} · excl {} · rate {} · {} {}",
                    s.allowlist.len(),
                    s.exclusions.len(),
                    s.rate_limit_per_target_per_minute
                        .map(|r| format!("{r}/min"))
                        .unwrap_or_else(|| "default".to_string()),
                    app.t("research headers", "header riset"),
                    if s.required_headers.is_empty() {
                        app.t("off", "mati").to_string()
                    } else {
                        format!("{} ({})", app.t("ON", "AKTIF"), s.required_headers.len())
                    }
                ),
                app.t("done · s edits with preview + diff before save", "selesai · s mengedit dengan pratinjau + diff sebelum simpan").to_string(),
            ]
            .iter()
            .flat_map(|t| wrap_lines(t, inner_w))
            .collect(),
        ),
        None if app.inactive_scope_path.is_some() => (
            if app.provider_ready() {
                app.t("Scope found — inactive (Enter/e use · s setup)", "Scope ditemukan — tidak aktif (Enter/e pakai · s setup)")
            } else {
                app.t("Scope found — inactive (e use · s setup)", "Scope ditemukan — tidak aktif (e pakai · s setup)")
            },
            if inner_w < 50 {
                vec![
                    format!(
                        "{} {} — {}.",
                        app.t("Found", "Ditemukan"),
                        sanitize_line(app.inactive_scope_path.as_deref().unwrap_or("")),
                        app.t("inactive, not enforced", "tidak aktif, belum ditegakkan")
                    ),
                    if app.provider_ready() {
                        app.t("Enter/e activates · s creates/edits.", "Enter/e mengaktifkan · s membuat/mengedit.")
                    } else {
                        app.t("e activates · s creates/edits.", "e mengaktifkan · s membuat/mengedit.")
                    }
                    .to_string(),
                    app.t("Check it is your authorized scope.", "Pastikan ini scope yang kamu berwenang.").to_string(),
                    app.t("Enforcement, not legal permission.", "Penegakan teknis, bukan izin hukum.").to_string(),
                ]
            } else {
                vec![
                format!(
                    "{} {} {}.",
                    app.t("Found", "Ditemukan"),
                    sanitize_line(app.inactive_scope_path.as_deref().unwrap_or("")),
                    app.t("but it is NOT active or enforced yet", "tetapi BELUM aktif atau ditegakkan")
                ),
                if app.provider_ready() {
                    app.t("Enter/e activates it for the next submit · s creates/edits instead.", "Enter/e mengaktifkannya untuk submit berikutnya · s membuat/mengedit.")
                } else {
                    app.t("e activates it for the next submit · s creates/edits instead.", "e mengaktifkannya untuk submit berikutnya · s membuat/mengedit.")
                }
                .to_string(),
                app.t("Check it is your authorized scope. Scope is enforcement, not legal permission.", "Pastikan ini scope yang kamu berwenang. Scope adalah penegakan teknis, bukan izin hukum.")
                    .to_string(),
                ]
            }
            .iter()
            .flat_map(|t| wrap_lines(t, inner_w))
            .collect(),
        ),
        None if needed => (
            app.t("Scope Setup — ACTION NEEDED (s)", "Scope Setup — PERLU AKSI (s)"),
            if inner_w < 50 {
                vec![
                    format!("{} {} — {}.", app.t("Press s to create", "Tekan s untuk membuat"), app.scope_path, app.t("no TOML by hand", "tanpa TOML manual")),
                    app.t("Targets, exclusions, rate, headers.", "Target, exclusions, rate, header.").to_string(),
                    app.t("Network blocked until then.", "Jaringan diblokir sampai saat itu.").to_string(),
                    app.t("Enforcement, not legal permission.", "Penegakan teknis, bukan izin hukum.").to_string(),
                ]
            } else {
                vec![
                    format!("{} {} — {}.", app.t("Press s to create", "Tekan s untuk membuat"), app.scope_path, app.t("no TOML by hand", "tanpa TOML manual")),
                    app.t("Declare authorized targets, exclusions, rate limit, research headers.", "Deklarasikan target berwenang, exclusions, rate limit, research header.").to_string(),
                    app.t("Network blocked until then. Scope is enforcement, not legal permission.", "Jaringan diblokir sampai saat itu. Scope adalah penegakan teknis, bukan izin hukum.")
                        .to_string(),
                ]
            }
            .iter()
            .flat_map(|t| wrap_lines(t, inner_w))
            .collect(),
        ),
        None => (
            app.t("Scope — optional here (s)", "Scope — opsional di sini (s)"),
            if inner_w < 50 {
                vec![
                    app.t("No scope loaded · network blocked.", "Tidak ada scope · jaringan diblokir.").to_string(),
                    format!("s {} {} {}.", app.t("creates", "membuat"), app.scope_path, app.t("when needed", "saat dibutuhkan")),
                    app.t("Enforcement, not legal permission.", "Penegakan teknis, bukan izin hukum.").to_string(),
                ]
            } else {
                vec![
                    app.t("No scope loaded · network work blocked.", "Tidak ada scope dimuat · pekerjaan jaringan diblokir.").to_string(),
                    format!("{} {} {}.", app.t("Press s to create", "Tekan s untuk membuat"), app.scope_path, app.t("when you need one", "saat kamu membutuhkannya")),
                    app.t("Scope is enforcement, not legal permission.", "Scope adalah penegakan teknis, bukan izin hukum.").to_string(),
                ]
            }
            .iter()
            .flat_map(|t| wrap_lines(t, inner_w))
            .collect(),
        ),
    };
    if area.height <= 3
        && let Some(scope) = &app.scope
    {
        // Setup done: one confirmation line; s still edits.
        lines = vec![Line::from(fit(
            &format!(
                "{} · {} · allow {} · excl {} · headers {} · s {}",
                app.t("ready", "siap"),
                sanitize_line(scope.name.as_deref().unwrap_or("(unnamed)")),
                scope.allowlist.len(),
                scope.exclusions.len(),
                if scope.required_headers.is_empty() {
                    "off".to_string()
                } else {
                    format!("ON ({})", scope.required_headers.len())
                },
                app.t("to edit", "untuk mengedit")
            ),
            inner_w,
        ))];
    }
    lines.truncate(area.height.saturating_sub(2) as usize);
    draw_lines(frame, app, area, title, lines, 0);
}

fn draw_dashboard(frame: &mut Frame, app: &App, area: Rect) {
    use DashPanel::*;
    // Two existing panels carry all setup guidance: Provider (p)
    // and Scope (s). First-target guidance sits in Overview below.
    // Enter still opens the next incomplete step.
    let setup_done = app.provider_ready() && app.scope_ready();
    let quiet_first_run =
        !setup_done && !app.dashboard.db_present && app.dashboard.recent_sessions.is_empty();
    // After Provider + Scope setup the strip declutters to a
    // one-line confirmation each (3 rows incl. borders) and the
    // panels below get the space; guidance height is only spent
    // while setup is actually incomplete.
    let strip_h = if setup_done {
        3
    } else if area.height < 16 {
        4
    } else if app.dashboard.provider.credential_error.is_some() || area.height >= 24 {
        7
    } else {
        6
    }
    .min(area.height.saturating_sub(7).max(3));
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(strip_h), Constraint::Min(3)])
        .split(area);
    let strips = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(split[0]);
    draw_provider_panel(frame, app, strips[0]);
    draw_scope_panel(frame, app, strips[1]);
    let area = split[1];
    if quiet_first_run {
        // First run stays quiet: Overview (next step) plus the two
        // empty-state panels. Budget / Tools / Engagement coverage
        // detail appears only after Provider + Scope are ready.
        if area.width >= 80 && area.height >= 10 {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints(if area.height <= 17 {
                    // 80x24: Overview must fit next-step +
                    // browsing + all three checklist rows.
                    [Constraint::Length(8), Constraint::Min(3)]
                } else {
                    [Constraint::Percentage(45), Constraint::Percentage(55)]
                })
                .split(area);
            draw_dash_panel(frame, app, rows[0], Overview, "");
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                .split(rows[1]);
            draw_dash_panel(frame, app, cols[0], Findings, "");
            draw_dash_panel(frame, app, cols[1], Sessions, "");
        } else {
            draw_dash_stack(frame, app, area, &[Overview, Findings, Sessions]);
        }
        return;
    }
    if area.width >= 110 && area.height >= 14 {
        // Wide: 3x2 grid. Overview/Engagement get the wider column
        // (gauges, coverage names); the rest share the remainder.
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area);
        let grid = [[Overview, Findings, Budget], [Engagement, Sessions, Tools]];
        for (row, panels) in rows.iter().zip(grid) {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([
                    Constraint::Percentage(40),
                    Constraint::Percentage(30),
                    Constraint::Percentage(30),
                ])
                .split(*row);
            for (col, panel) in cols.iter().zip(panels) {
                draw_dash_panel(frame, app, *col, panel, "");
            }
        }
    } else if area.width >= 80 && area.height >= 12 {
        // Medium (incl. 80x24): 2x3 grid. At small heights the
        // Overview row gets fixed extra height so the setup
        // checklist fits whole; lower rows keep title + first
        // lines (detail lives on their tabs).
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints(if area.height <= 17 {
                [
                    Constraint::Length(9),
                    Constraint::Length(3),
                    Constraint::Min(3),
                ]
            } else {
                [
                    Constraint::Percentage(40),
                    Constraint::Percentage(32),
                    Constraint::Percentage(28),
                ]
            })
            .split(area);
        let grid = [
            [Overview, Budget],
            [Findings, Engagement],
            [Sessions, Tools],
        ];
        for (row, panels) in rows.iter().zip(grid) {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                .split(*row);
            for (col, panel) in cols.iter().zip(panels) {
                draw_dash_panel(frame, app, *col, panel, "");
            }
        }
    } else {
        draw_dash_stack(frame, app, area, &DASH_PANELS);
    }
}

/// Narrow/short terminals: stacked whole panels, as many as fit,
/// j/k scrolls by panel — no clipped borders or half-titles.
fn draw_dash_stack(frame: &mut Frame, app: &App, area: Rect, panels: &[DashPanel]) {
    let visible = ((area.height / 5) as usize).clamp(2, panels.len());
    let start = app.scroll[Screen::Dashboard.index()].min(panels.len() - visible);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(vec![Constraint::Ratio(1, visible as u32); visible])
        .split(area);
    for (i, row) in rows.iter().enumerate() {
        let suffix = if i == 0 && visible < panels.len() {
            " · j/k scroll"
        } else {
            ""
        };
        draw_dash_panel(frame, app, *row, panels[start + i], suffix);
    }
}

fn draw_auth(frame: &mut Frame, app: &App, area: Rect) {
    let inner_w = area.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    let push = |lines: &mut Vec<Line>, text: &str| {
        lines.extend(wrap_lines(text, inner_w));
    };
    lines.push(Line::from(Span::styled(
        fit(
            "Auth profiles (label/kind/expiry/hosts only; header values are never rendered)",
            inner_w,
        ),
        app.theme.title,
    )));
    if app.auth_profiles.is_empty() {
        push(
            &mut lines,
            app.t("No auth profiles yet — this is optional. Most recon needs none; add one only when a target you are authorized to test requires login.", "Belum ada profil auth — ini opsional. Kebanyakan recon tidak membutuhkannya; tambah hanya saat target yang kamu berwenang menguji butuh login."),
        );
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            app.t("What a profile is", "Apa itu profil"),
            app.theme.title,
        )));
        push(
            &mut lines,
            "A named login header set stored in the local vault. RustySec injects it only for its hosts; the TUI shows label/kind/expiry/hosts, never the secret value; never paste cookies or tokens into chat or this screen.",
        );
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Example (illustration only, not a real profile)",
            app.theme.title,
        )));
        push(
            &mut lines,
            "> lab-login   header   expires in 6d   hosts=app.example.com",
        );
        push(
            &mut lines,
            "With that profile you would: Agent (2) → w web scan → Tab to auth label → type lab-login → Enter. Requests then carry the login only to app.example.com, still inside scope and approval rules.",
        );
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            app.t("Next steps", "Langkah berikutnya"),
            app.theme.title,
        )));
        push(
            &mut lines,
            "1. No login needed? Skip this screen — Agent (2), w web scan, a local audit.",
        );
        push(
            &mut lines,
            "2. Login needed? Add with CLI: rustysec --scope scope.toml auth add <label> (material via stdin/--from-file only, never chat).",
        );
        push(
            &mut lines,
            "3. Press r here to refresh; D forgets a profile later (destructive confirm). Expired profiles should be forgotten and re-added, not reused.",
        );
    } else {
        let hosts_total: usize = app.auth_profiles.iter().map(|r| r.hosts.len()).sum();
        push(
            &mut lines,
            &format!(
                "Summary: {} profile(s) · {} host binding(s). Use one in the web scan form (Agent 2 → w → Tab to auth label) or CLI scan/chat --auth <label>.",
                app.auth_profiles.len(),
                hosts_total
            ),
        );
        push(
            &mut lines,
            "Add with CLI: rustysec --scope scope.toml auth add <label> (material via stdin/--from-file only).",
        );
        lines.push(Line::from(""));
        for (i, row) in app.auth_profiles.iter().enumerate() {
            push(
                &mut lines,
                &format!(
                    "{} {:<24} {:<10} {} hosts={}",
                    if i == app.selected[Screen::Auth.index()] {
                        ">"
                    } else {
                        " "
                    },
                    sanitize_line(&row.label),
                    sanitize_line(&row.kind),
                    sanitize_line(&row.expiry),
                    sanitize_line(&row.hosts.join(","))
                ),
            );
        }
        lines.push(Line::from(""));
        if let Some(row) = app.auth_profiles.get(app.selected[Screen::Auth.index()]) {
            lines.push(Line::from(Span::styled(
                app.t("Selected profile", "Profil terpilih"),
                app.theme.title,
            )));
            push(
                &mut lines,
                &format!(
                    "{} ({}) · {} · hosts: {}. Next: Agent (2) → w → Tab to auth label → {} → Enter, or D here to forget it.",
                    sanitize_line(&row.label),
                    sanitize_line(&row.kind),
                    sanitize_line(&row.expiry),
                    sanitize_line(&row.hosts.join(", ")),
                    sanitize_line(&row.label)
                ),
            );
        }
        push(
            &mut lines,
            "Safety: material stays in the vault, is injected only for listed hosts, and never widens scope. Forget expired/compromised profiles with D (confirm).",
        );
    }
    lines.push(Line::from(""));
    push(
        &mut lines,
        "D forget selected profile (destructive confirm) · r refresh · j/k move",
    );
    draw_lines(
        frame,
        app,
        area,
        app.t("Auth", "Auth"),
        lines,
        app.scroll[Screen::Auth.index()],
    );
}

fn wrap_conversation_line(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return Vec::new();
    }
    if text.is_empty() {
        return vec![String::new()];
    }
    // Continuation lines align under the message body for the
    // common "you: " / "assistant: " prefixes.
    let indent = if text.starts_with("assistant: ") {
        11
    } else if text.starts_with("you: ") {
        5
    } else {
        0
    }
    .min(width.saturating_sub(1));
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split(' ') {
        let mut rest = word;
        loop {
            let sep = usize::from(!current.is_empty() && !current.ends_with(' '));
            let room = width.saturating_sub(current.chars().count() + sep);
            if rest.chars().count() <= room {
                if sep == 1 {
                    current.push(' ');
                }
                current.push_str(rest);
                break;
            }
            if room > 0 && current.trim().is_empty() {
                // One over-long word: hard-wrap it.
                let take: String = rest.chars().take(room).collect();
                current.push_str(&take);
                rest = &rest[take.len()..];
                lines.push(std::mem::take(&mut current));
                current = " ".repeat(indent);
                continue;
            }
            lines.push(std::mem::take(&mut current));
            current = " ".repeat(indent);
        }
    }
    lines.push(current);
    lines
}

fn draw_agent_stats(frame: &mut Frame, app: &App, area: Rect, compact: bool) {
    let (task_used, session_used) = if app.agent_task_used > 0 || app.agent_running {
        (app.agent_task_used, app.agent_session_used)
    } else {
        (
            app.dashboard.latest_task_used,
            app.dashboard.latest_session_used,
        )
    };
    if app.show_agent_details {
        // Technical detail lives here, behind Ctrl-O: session/mode/
        // scope/headers/context/routing/tool counts first, then the
        // bounded detail log. The simple stats pane stays clean.
        let inner_w = area.width.saturating_sub(2) as usize;
        let mut lines: Vec<Line> = Vec::new();
        let tech = [
            format!(
                "{}: {}",
                app.t("session", "sesi"),
                sanitize_line(&app.header.session_label)
            ),
            format!(
                "mode: {} · {}",
                sanitize_line(&app.header.mode),
                sanitize_line(&app.header.autonomy)
            ),
            format!("scope: {}", sanitize_line(&app.header.scope_label)),
            format!(
                "{}: {}",
                app.t("research headers", "header riset"),
                match &app.scope {
                    Some(scope) if !scope.required_headers.is_empty() => format!(
                        "{} ({})",
                        app.t("ON", "AKTIF"),
                        scope
                            .required_headers
                            .iter()
                            .map(|(name, _)| sanitize_line(name))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    Some(_) => app
                        .t("off (none in scope)", "mati (tidak ada di scope)")
                        .to_string(),
                    None => app.t("off (no scope)", "mati (tanpa scope)").to_string(),
                }
            ),
        ];
        for line in tech {
            lines.extend(wrap_lines(&line, inner_w));
        }
        if let (Some(segments), Some(est)) = (app.context_segments, app.context_est_tokens) {
            lines.push(Line::from(format!(
                "{} {segments} seg · ~{est} tok",
                app.t("context", "konteks")
            )));
        }
        if let Some(class) = &app.classification_line {
            lines.extend(wrap_lines(
                &format!("{}: {}", app.t("class", "kelas"), sanitize_line(class)),
                inner_w,
            ));
        }
        if let Some(routed) = &app.routing_line {
            lines.extend(wrap_lines(
                &format!(
                    "{}: {}",
                    app.t("routed", "diarahkan"),
                    sanitize_line(routed)
                ),
                inner_w,
            ));
        }
        if let Some(done) = &app.last_termination {
            lines.extend(wrap_lines(
                &format!(
                    "{}: {} · {} {} · {} {} · cache {}",
                    app.t("last task", "task terakhir"),
                    sanitize_line(done),
                    app.t("tools", "alat"),
                    app.last_tool_calls,
                    app.t("blocked", "diblokir"),
                    app.last_blocked_calls,
                    app.last_cache_hits
                ),
                inner_w,
            ));
        }
        if let Some(budget) = &app.last_budget_line {
            lines.push(Line::from(Span::styled(
                fit(&format!("budget: {}", sanitize_line(budget)), inner_w),
                app.theme.warn,
            )));
        }
        lines.push(Line::from(""));
        if app.agent_details.is_empty() {
            lines.push(Line::from(Span::styled(
                app.t(
                    "no task details yet — send a message or run w/a; details appear here",
                    "belum ada detail task — kirim pesan atau jalankan w/a; detail muncul di sini",
                ),
                app.theme.dim,
            )));
        }
        for detail in &app.agent_details {
            for wrapped in wrap_conversation_line(&sanitize_line(detail), inner_w) {
                lines.push(Line::from(Span::styled(wrapped, app.theme.dim)));
            }
        }
        draw_lines(
            frame,
            app,
            area,
            app.t("Details (Ctrl-O stats)", "Detail (Ctrl-O statistik)"),
            lines,
            usize::MAX / 2,
        );
        return;
    }

    // Simple mode (default): state, model, tokens vs budget, last
    // usage, cost. Everything technical is one Ctrl-O away.
    let state = match app.activity_line() {
        Some(activity) => activity,
        None => app.t("idle", "diam").to_string(),
    };
    let last = if app.last_usage_phase.is_some() {
        format!(
            "{} {} · {} {} · {} {}{}",
            app.t("last in", "terakhir masuk"),
            app.last_input_tokens,
            app.t("out", "keluar"),
            app.last_output_tokens,
            app.t("cached", "cache"),
            app.last_cached_tokens,
            if app.last_usage_estimated {
                app.t(" (est.)", " (perkiraan)")
            } else {
                ""
            }
        )
    } else {
        format!(
            "{} - · {} - · {} -",
            app.t("last in", "terakhir masuk"),
            app.t("out", "keluar"),
            app.t("cached", "cache")
        )
    };
    let remaining = |used: u64, cap: u64| -> String {
        if cap == 0 {
            format!(
                "{used} {}",
                app.t("used · no cap", "terpakai · tanpa batas")
            )
        } else {
            format!(
                "{} {} {cap}",
                cap.saturating_sub(used),
                app.t("left of", "sisa dari")
            )
        }
    };
    let lines = if compact {
        vec![
            Line::from(format!(
                "{state} · task {task_used}/{} · {} {session_used}/{}",
                app.header.budget_task,
                app.t("session", "sesi"),
                app.header.budget_session
            )),
            Line::from(format!(
                "{last} · {} · Ctrl-O {}",
                cost_label_lang(app, app.last_pricing_configured, app.last_cost_usd, 6),
                app.t("details", "detail")
            )),
            Line::from(format!(
                "model {} · task {}",
                sanitize_line(&app.header.model_label),
                remaining(task_used, app.header.budget_task)
            )),
        ]
    } else {
        let mut lines = vec![
            Line::from(Span::styled(
                format!("{}: {state}", app.t("state", "status")),
                app.theme.title,
            )),
            Line::from(format!("model: {}", sanitize_line(&app.header.model_label))),
            Line::from(""),
            Line::from(Span::styled(app.t("tokens", "token"), app.theme.title)),
            Line::from(format!(
                "task    {}",
                gauge(task_used, app.header.budget_task, 10)
            )),
            Line::from(format!(
                "        {}",
                remaining(task_used, app.header.budget_task)
            )),
            Line::from(format!(
                "{:<8}{}",
                app.t("session", "sesi"),
                gauge(session_used, app.header.budget_session, 10)
            )),
            Line::from(format!(
                "        {}",
                remaining(session_used, app.header.budget_session)
            )),
            Line::from(last),
            Line::from(cost_label_lang(
                app,
                app.last_pricing_configured,
                app.last_cost_usd,
                6,
            )),
        ];
        if let Some(budget) = &app.last_budget_line {
            lines.push(Line::from(Span::styled(
                format!("budget: {}", sanitize_line(budget)),
                app.theme.warn,
            )));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            app.t("Ctrl-O technical details", "Ctrl-O detail teknis"),
            app.theme.dim,
        )));
        lines.push(Line::from(Span::styled(
            app.t(
                "w web scan · a local audit · s scope",
                "w web scan · a audit lokal · s scope",
            ),
            app.theme.dim,
        )));
        lines
    };
    let inner_w = area.width.saturating_sub(2) as usize;
    let lines: Vec<Line> = lines
        .into_iter()
        .flat_map(|line| {
            let text: String = line.spans.iter().map(|sp| sp.content.as_ref()).collect();
            if text.chars().count() <= inner_w {
                return vec![line];
            }
            let style = line.spans.first().map(|sp| sp.style).unwrap_or_default();
            wrap_conversation_line(&text, inner_w)
                .into_iter()
                .map(move |wrapped| Line::from(Span::styled(wrapped, style)))
                .collect()
        })
        .collect();
    draw_lines(frame, app, area, app.t("Stats", "Statistik"), lines, 0);
}

fn draw_agent_safety_banner(frame: &mut Frame, app: &App, area: Rect) {
    let width = area.width as usize;
    let (line1, line2, style) = match &app.scope {
        Some(scope) => {
            let program = scope
                .name
                .as_deref()
                .or(scope.platform.as_deref())
                .unwrap_or(app.t("(unnamed program)", "(program tanpa nama)"));
            let headers = if scope.required_headers.is_empty() {
                format!(
                    "{}: {}",
                    app.t("research headers", "header riset"),
                    app.t("OFF", "MATI")
                )
            } else {
                format!(
                    "{}: {} ({})",
                    app.t("research headers", "header riset"),
                    app.t("ON", "AKTIF"),
                    scope
                        .required_headers
                        .iter()
                        .map(|(name, _)| sanitize_line(name))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            if width < 100 {
                (
                    format!(
                        "{} {} · {} · scope {}/{} · {} {} · {}",
                        app.t("SAFETY", "KEAMANAN"),
                        fit(&sanitize_line(program), 18),
                        sanitize_line(&app.header.mode),
                        scope.allowlist.len(),
                        scope.exclusions.len(),
                        app.t("headers", "header"),
                        if scope.required_headers.is_empty() {
                            app.t("OFF", "MATI")
                        } else {
                            app.t("ON", "AKTIF")
                        },
                        app.t("network in-scope only", "jaringan hanya dalam scope")
                    ),
                    app.t("Authorized targets only · exclusions win · risky actions ask approval", "Hanya target berwenang · exclusions menang · aksi berisiko minta persetujuan")
                        .to_string(),
                    app.theme.ok,
                )
            } else {
                (
                    format!(
                        " {} · program: {} · mode: {}/{} · scope: {} allow / {} excl · {} · {}",
                        app.t("SAFETY", "KEAMANAN"),
                        sanitize_line(program),
                        sanitize_line(&app.header.mode),
                        sanitize_line(&app.header.autonomy),
                        scope.allowlist.len(),
                        scope.exclusions.len(),
                        headers,
                        app.t("network: in-scope only", "jaringan: hanya dalam scope")
                    ),
                    app.t(" Only test targets you are authorized to test. Exclusions win; risky actions ask approval; header values stay hidden.", " Hanya uji target yang kamu berwenang menguji. Exclusions menang; aksi berisiko minta persetujuan; nilai header tetap tersembunyi.")
                        .to_string(),
                    app.theme.ok,
                )
            }
        }
        None => {
            if width < 100 {
                (
                    format!(
                        "{} {} · {} · scope {} · {} {} · {}",
                        app.t("SAFETY", "KEAMANAN"),
                        app.t("not set", "belum diatur"),
                        sanitize_line(&app.header.mode),
                        app.t("NONE", "TIDAK ADA"),
                        app.t("headers", "header"),
                        app.t("OFF", "MATI"),
                        app.t("network BLOCKED", "jaringan DIBLOKIR")
                    ),
                    app.t(
                        "Press s for Scope Setup · local audit (a) sends no target traffic",
                        "Tekan s untuk Scope Setup · audit lokal (a) tidak mengirim trafik target",
                    )
                    .to_string(),
                    app.theme.warn,
                )
            } else {
                (
                    format!(
                        " {} · program: {} · mode: {}/{} · scope: {} · {}: {} · {}",
                        app.t("SAFETY", "KEAMANAN"),
                        app.t("not set", "belum diatur"),
                        sanitize_line(&app.header.mode),
                        sanitize_line(&app.header.autonomy),
                        app.t("NONE", "TIDAK ADA"),
                        app.t("research headers", "header riset"),
                        app.t("OFF", "MATI"),
                        app.t("network: BLOCKED", "jaringan: DIBLOKIR")
                    ),
                    app.t(" Press s for Scope Setup before network work. Local audit (a) does not send target traffic.", " Tekan s untuk Scope Setup sebelum pekerjaan jaringan. Audit lokal (a) tidak mengirim trafik target.")
                        .to_string(),
                    app.theme.warn,
                )
            }
        }
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(fit(&line1, width), style)),
            Line::from(Span::styled(fit(&line2, width), app.theme.dim)),
        ]),
        area,
    );
}

fn draw_agent(frame: &mut Frame, app: &App, area: Rect) {
    // Compact mode (short terminals): safety banner keeps its key
    // first line only, so conversation + input stay usable.
    let banner_h = if area.height < 16 { 1 } else { 2 };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(banner_h),
            Constraint::Min(3),
            Constraint::Length(3),
        ])
        .split(area);
    draw_agent_safety_banner(frame, app, rows[0]);

    // Two windows: conversation gets the space; token/session stats
    // live beside it on wide terminals and as a compact strip above
    // the input on narrow ones.
    let (conversation_area, stats_area, compact_stats) = if rows[1].width >= 100 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(40), Constraint::Length(34)])
            .split(rows[1]);
        (cols[0], cols[1], false)
    } else {
        // Border + 3 simple-mode lines (5) / detail lines (7):
        // shrinking further would clip the model/budget line.
        let stats_h = if app.show_agent_details { 7 } else { 5 };
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(stats_h)])
            .split(rows[1]);
        (split[0], split[1], true)
    };

    let inner_w = conversation_area.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    if app.scrollback.is_empty() {
        use crate::app::OnboardingStep;
        lines.push(Line::from(Span::styled(
            app.t(
                "No messages yet — start here:",
                "Belum ada pesan — mulai di sini:",
            ),
            app.theme.title,
        )));
        match app.onboarding_step() {
            OnboardingStep::Provider => lines.push(Line::from(Span::styled(
                app.t("Provider not set: press 1, then p to connect the AI model.", "Provider belum diatur: tekan 1, lalu p untuk menghubungkan model AI."),
                app.theme.warn,
            ))),
            OnboardingStep::Scope => lines.push(Line::from(Span::styled(
                app.t("Scope not set: press s to declare authorized targets before network work.", "Scope belum diatur: tekan s untuk mendeklarasikan target berwenang sebelum pekerjaan jaringan."),
                app.theme.warn,
            ))),
            OnboardingStep::FirstTarget | OnboardingStep::Done if app.agent_prompt.is_empty() => {
                for wrapped in wrap_conversation_line(
                    &format!(
                        "{}: {}",
                        app.t("Example placeholder (not input, not sent)", "Contoh placeholder (bukan input, tidak dikirim)"),
                        app.example_prompt()
                    ),
                    inner_w,
                ) {
                    lines.push(Line::from(Span::styled(wrapped, app.theme.dim)));
                }
            }
            OnboardingStep::FirstTarget | OnboardingStep::Done => {}
        }
        lines.push(Line::from(Span::styled(
            app.t(
                "i/Enter type · w web scan · a local audit · s Scope Setup · Ctrl-O details",
                "i/Enter ketik · w web scan · a audit lokal · s Scope Setup · Ctrl-O detail",
            ),
            app.theme.dim,
        )));
    }
    for raw in &app.scrollback {
        let clean = sanitize_line(raw);
        let style = if clean.starts_with("you:") {
            app.theme.title
        } else if clean.starts_with("[error:") {
            app.theme.error
        } else if clean.starts_with('▸') {
            app.theme.ok
        } else {
            Style::default()
        };
        for wrapped in wrap_conversation_line(&clean, inner_w) {
            lines.push(Line::from(Span::styled(wrapped, style)));
        }
    }
    if let Some(activity) = app.activity_line() {
        lines.push(Line::from(Span::styled(activity, app.theme.title)));
    }
    let conversation_title = match app.activity_line() {
        Some(activity) => format!("{} ({activity})", app.t("Conversation", "Percakapan")),
        None => app.t("Conversation", "Percakapan").to_string(),
    };
    draw_lines(
        frame,
        app,
        conversation_area,
        &conversation_title,
        lines,
        app.scroll[Screen::Agent.index()],
    );
    draw_agent_stats(frame, app, stats_area, compact_stats);

    // Always-visible chat input. Empty shows a placeholder; typed
    // text scrolls horizontally so the cursor stays in view.
    let prompt_focused = app.agent_prompt_focused();
    let prompt_title = if area.width < 80 {
        if prompt_focused {
            app.t(
                "[TYPING] Message · Enter send · Esc nav",
                "[MENGETIK] Pesan · Enter kirim · Esc nav",
            )
        } else {
            app.t(
                "[NAV] Message · i/Enter to type",
                "[NAV] Pesan · i/Enter untuk mengetik",
            )
        }
    } else if prompt_focused {
        app.t(
            "[TYPING] Message — Enter send · Esc navigation",
            "[MENGETIK] Pesan — Enter kirim · Esc navigasi",
        )
    } else {
        app.t(
            "[NAVIGATION] Message — press i or Enter to type",
            "[NAVIGASI] Pesan — tekan i atau Enter untuk mengetik",
        )
    };
    let input_area = rows[2];
    let text_width = (input_area.width.saturating_sub(4) as usize).max(1);
    let chars: Vec<char> = app.agent_prompt.chars().collect();
    let cursor = app.agent_cursor.min(chars.len());
    let start = cursor.saturating_sub(text_width.saturating_sub(1));
    let visible: String = chars.iter().skip(start).take(text_width).collect();
    let prompt_line = if chars.is_empty() {
        Line::from(vec![
            Span::styled("> ", app.theme.title),
            Span::styled(
                fit(
                    &if prompt_focused {
                        format!(
                            "{}: {}",
                            app.t(
                                "Example (placeholder, not sent)",
                                "Contoh (placeholder, tidak dikirim)"
                            ),
                            app.example_prompt()
                        )
                    } else {
                        format!(
                            "{}. {}: {}",
                            app.t("Press i/Enter to type", "Tekan i/Enter untuk mengetik"),
                            app.t("Example", "Contoh"),
                            app.example_prompt()
                        )
                    },
                    text_width,
                ),
                app.theme.dim,
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled("> ", app.theme.title),
            Span::styled(sanitize_line(&visible), app.theme.input),
        ])
    };
    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_style(if prompt_focused {
            app.theme.border_focused
        } else {
            app.theme.border
        })
        .title(Span::styled(format!(" {prompt_title} "), app.theme.title));
    frame.render_widget(Paragraph::new(prompt_line).block(input_block), input_area);
    if prompt_focused {
        let x = input_area.x + 3 + (cursor - start).min(u16::MAX as usize) as u16;
        let y = input_area.y + 1;
        if x < input_area.x + input_area.width.saturating_sub(1) {
            frame.set_cursor_position((x, y));
        }
    }
}

fn draw_sessions(frame: &mut Frame, app: &App, area: Rect) {
    let (list_area, detail_area) = list_detail_areas(area, app.detail_open);
    if detail_area != Some(area) || !app.detail_open {
        let rows: Vec<Line> = app
            .filtered_sessions()
            .iter()
            .map(|&i| {
                let s = &app.sessions[i];
                Line::from(format!(
                    "{} {:<24} {} {} tasks={} findings={} tok={}{}",
                    sanitize_line(&s.id),
                    sanitize_line(s.title.as_deref().unwrap_or("-")),
                    sanitize_line(&s.mode),
                    sanitize_line(&s.status),
                    s.task_count,
                    s.findings_count,
                    s.input_tokens + s.output_tokens,
                    if s.archived { " [archived]" } else { "" }
                ))
            })
            .collect();
        let title = format!(
            "Sessions ({}/{}, Enter detail)",
            rows.len(),
            app.sessions.len()
        );
        if rows.is_empty() {
            let inner_w = list_area.width.saturating_sub(2) as usize;
            let mut lines: Vec<Line> = Vec::new();
            if app.sessions.is_empty() {
                lines.extend(wrap_lines(
                    app.t("No sessions yet.", "Belum ada sesi."),
                    inner_w,
                ));
                lines.extend(wrap_lines(
                    app.t("Next: Dashboard (1) — Provider and Scope panels guide setup, then send the first Agent message.", "Berikutnya: Dasbor (1) — panel Provider dan Scope memandu setup, lalu kirim pesan Agent pertama."),
                    inner_w,
                ));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    app.t("What a session is", "Apa itu sesi"),
                    app.theme.title,
                )));
                lines.extend(wrap_lines(
                    "One Agent conversation/task run with its mode, token usage, tasks, and findings. Sessions are created automatically by your first Agent message, w web scan, or a local audit — there is nothing to create here by hand.",
                    inner_w,
                ));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Example (illustration only, not a real session)",
                    app.theme.title,
                )));
                lines.extend(wrap_lines(
                    "sess_example  first recon          bug-bounty completed tasks=1 findings=0 tok=1234",
                    inner_w,
                ));
                lines.extend(wrap_lines(
                    "Read it as: id · title · mode · status · task count · finding count · tokens used. Enter opens detail; R resumes in Agent (approvals are never carried over).",
                    inner_w,
                ));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    app.t("Next steps", "Langkah berikutnya"),
                    app.theme.title,
                )));
                lines.extend(wrap_lines(
                    if app.provider_ready() && app.scope_ready() {
                        "1. Setup is ready: press 2 (Agent), review the example placeholder, type your authorized target, Enter sends."
                    } else {
                        "1. Finish Dashboard setup first (p Provider, s Scope), then press 2 (Agent) for the first task."
                    },
                    inner_w,
                ));
                lines.extend(wrap_lines(
                    "2. Or press w on Agent for a guided web scan, a for a local audit. Risky tools ask approval each run.",
                    inner_w,
                ));
                lines.extend(wrap_lines(
                    "3. Come back here to resume (R), rename (e), archive (A), delete (D, confirm), or export (x). Browsing spends zero tokens.",
                    inner_w,
                ));
            } else {
                lines.extend(wrap_lines(
                    app.t(
                        "No sessions match this filter — press Esc to clear it.",
                        "Tidak ada sesi cocok filter ini — tekan Esc untuk membersihkan.",
                    ),
                    inner_w,
                ));
                lines.extend(wrap_lines(
                    &format!(
                        "{} session(s) exist; the filter hides all of them. / edits the filter.",
                        app.sessions.len()
                    ),
                    inner_w,
                ));
            }
            draw_lines(frame, app, list_area, &title, lines, 0);
        } else if list_area.height >= 16 && !app.detail_open {
            // Summary strip under the list: totals + selected next
            // action, instead of empty box space under few rows.
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(3), Constraint::Length(6)])
                .split(list_area);
            draw_list(
                frame,
                app,
                chunks[0],
                &title,
                rows,
                app.selected[Screen::Sessions.index()],
            );
            let inner_w = chunks[1].width.saturating_sub(2) as usize;
            let tasks: u64 = app.sessions.iter().map(|s| s.task_count).sum();
            let findings: u64 = app.sessions.iter().map(|s| s.findings_count).sum();
            let tokens: u64 = app
                .sessions
                .iter()
                .map(|s| s.input_tokens + s.output_tokens)
                .sum();
            let archived = app.sessions.iter().filter(|s| s.archived).count();
            let mut lines: Vec<Line> = Vec::new();
            lines.extend(wrap_lines(
                &format!(
                    "{} session(s) · {} task(s) · {} finding(s) · {} tokens total · {} archived",
                    app.sessions.len(),
                    tasks,
                    findings,
                    tokens,
                    archived
                ),
                inner_w,
            ));
            if let Some(session) = app.selected_session() {
                lines.extend(wrap_lines(
                    &format!(
                        "selected {} ({}, {}): Enter detail · R resume in Agent · e rename · A {} · x export · D delete (confirm)",
                        sanitize_line(&session.id),
                        sanitize_line(&session.mode),
                        sanitize_line(&session.status),
                        if session.archived { "unarchive" } else { "archive" }
                    ),
                    inner_w,
                ));
            }
            lines.extend(wrap_lines(
                "Resume never carries approvals over; scope is re-checked before network work.",
                inner_w,
            ));
            draw_lines(
                frame,
                app,
                chunks[1],
                app.t("Sessions summary", "Ringkasan sesi"),
                lines,
                0,
            );
        } else {
            draw_list(
                frame,
                app,
                list_area,
                &title,
                rows,
                app.selected[Screen::Sessions.index()],
            );
        }
    }
    if let Some(detail) = detail_area
        && app.detail_open
    {
        let mut lines = Vec::new();
        if let Some(s) = app.selected_session() {
            lines.push(Line::from(format!("id: {}", sanitize_line(&s.id))));
            lines.push(Line::from(format!(
                "title: {}",
                sanitize_line(s.title.as_deref().unwrap_or("-"))
            )));
            lines.push(Line::from(format!(
                "mode/autonomy: {} / {}",
                sanitize_line(&s.mode),
                sanitize_line(&s.autonomy)
            )));
            lines.push(Line::from(format!(
                "status: {} archived: {} transcript: {}",
                sanitize_line(&s.status),
                s.archived,
                sanitize_line(&s.transcript_mode)
            )));
            lines.push(Line::from(format!(
                "created: {} updated: {}",
                sanitize_line(&s.created_at),
                sanitize_line(&s.updated_at)
            )));
            lines.push(Line::from(format!(
                "tasks: {} findings: {} tokens in/out: {}/{}",
                s.task_count, s.findings_count, s.input_tokens, s.output_tokens
            )));
            lines.push(Line::from(format!(
                "scope hash: {}",
                sanitize_line(s.scope_hash.as_deref().unwrap_or("-"))
            )));
        }
        match &app.session_detail {
            Some(d) => {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    app.t("Tasks", "Task"),
                    app.theme.title,
                )));
                for t in &d.tasks {
                    lines.push(Line::from(format!(
                        "{} {} {}",
                        sanitize_line(&t.id),
                        sanitize_line(&t.status),
                        sanitize_line(t.prompt_redacted.as_deref().unwrap_or(""))
                    )));
                    if let Some(final_text) = &t.final_summary_redacted {
                        lines.push(Line::from(format!("  -> {}", sanitize_line(final_text))));
                    }
                }
                if !d.summaries.is_empty() {
                    lines.push(Line::from(format!(
                        "task summaries stored: {}",
                        d.summaries.len()
                    )));
                }
            }
            None => lines.push(Line::from("loading tasks… (r refresh)")),
        }
        lines.push(Line::from(""));
        lines.push(Line::from(
            "R resume · e rename · A archive · D delete (confirm) · x export bundle; CLI: session …",
        ));
        draw_lines(
            frame,
            app,
            detail,
            app.t("Session detail — Esc back", "Detail sesi — Esc kembali"),
            lines,
            0,
        );
    }
}

/// Candidates section under the findings list: hypotheses/signals
/// that are not findings yet, with state/class/signal/next step.
fn draw_candidates(frame: &mut Frame, app: &App, area: Rect) {
    let inner_w = area.width.saturating_sub(2) as usize;
    let inner_h = area.height.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    if app.candidates.is_empty() {
        lines.extend(wrap_lines(
            "none yet — suspicious signals appear here as candidates before they can become findings",
            inner_w,
        ));
        lines.extend(wrap_lines(
            "next: Agent (2) recon or w web scan; then [ ] picks a candidate and T hands it to Agent for safe testing",
            inner_w,
        ));
    } else {
        // Window keeps the selected candidate visible.
        let start = if app.candidate_selected >= inner_h.max(1) {
            app.candidate_selected + 1 - inner_h.max(1)
        } else {
            0
        };
        for (i, candidate) in app
            .candidates
            .iter()
            .enumerate()
            .skip(start)
            .take(inner_h.max(1))
        {
            let marker = if i == app.candidate_selected {
                ">"
            } else {
                " "
            };
            let text = fit(
                &format!(
                    "{marker} {} [{} / {}] {} — signal: {} · next: {}",
                    sanitize_line(&candidate.id),
                    sanitize_line(&candidate.state),
                    sanitize_line(&candidate.class),
                    sanitize_line(&candidate.title),
                    sanitize_line(&candidate.signal),
                    sanitize_line(&candidate.next_step)
                ),
                inner_w,
            );
            lines.push(if i == app.candidate_selected {
                Line::from(Span::styled(text, app.theme.selected))
            } else {
                Line::from(text)
            });
        }
    }
    draw_lines(
        frame,
        app,
        area,
        &format!(
            "Candidates — not findings yet ({}; proof required; [ ] select · T test in Agent)",
            app.candidates.len()
        ),
        lines,
        0,
    );
}

fn draw_findings(frame: &mut Frame, app: &App, area: Rect) {
    let (list_area, detail_area) = list_detail_areas(area, app.detail_open);
    // Findings list on top, candidates section below it.
    let (findings_area, candidates_area) = if list_area.height >= 8 {
        // Compact terminals still get the candidates strip (the
        // T test action must stay reachable); 3 rows = border +
        // selected candidate.
        let candidates_h = (list_area.height / 3).clamp(3, 8);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(candidates_h)])
            .split(list_area);
        (chunks[0], Some(chunks[1]))
    } else {
        (list_area, None)
    };
    if detail_area != Some(area) || !app.detail_open {
        let rows: Vec<Line> = app
            .filtered_findings()
            .iter()
            .map(|&i| {
                let f = &app.findings[i];
                Line::from(vec![
                    Span::styled(
                        format!("{:<8}", sanitize_line(&f.severity).to_ascii_uppercase()),
                        app.theme.severity(&f.severity),
                    ),
                    Span::raw(format!(
                        " {:<14} {:<40} {}",
                        sanitize_line(&f.status),
                        sanitize_line(&f.title),
                        sanitize_line(&f.asset)
                    )),
                ])
            })
            .collect();
        let title = format!(
            "Findings ({}/{}, Enter detail)",
            rows.len(),
            app.findings.len()
        );
        if rows.is_empty() {
            draw_lines(
                frame,
                app,
                findings_area,
                &title,
                if app.findings.is_empty() {
                    vec![
                        Line::from(app.t(
                            "No findings yet — RustySec records findings only with evidence.",
                            "Belum ada temuan — RustySec mencatat temuan hanya dengan bukti.",
                        )),
                        Line::from(app.t(
                            "Next: Agent (2), w for a web scan, or a for a local audit.",
                            "Berikutnya: Agent (2), w untuk web scan, atau a untuk audit lokal.",
                        )),
                    ]
                } else {
                    vec![Line::from(app.t(
                        "No findings match this filter — press Esc to clear it.",
                        "Tidak ada temuan cocok filter ini — tekan Esc untuk membersihkan.",
                    ))]
                },
                0,
            );
        } else {
            draw_list(
                frame,
                app,
                findings_area,
                &title,
                rows,
                app.selected[Screen::Findings.index()],
            );
        }
    }
    if (detail_area != Some(area) || !app.detail_open)
        && let Some(candidates_area) = candidates_area
    {
        draw_candidates(frame, app, candidates_area);
    }
    if let Some(detail) = detail_area
        && app.detail_open
        && let Some(f) = app.selected_finding()
    {
        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    sanitize_line(&f.severity).to_ascii_uppercase(),
                    app.theme.severity(&f.severity),
                ),
                Span::raw(format!(
                    " {} · confidence {}",
                    sanitize_line(&f.status),
                    sanitize_line(&f.confidence)
                )),
            ]),
            Line::from(sanitize_line(&f.title)),
            Line::from(format!("id: {}", sanitize_line(&f.id))),
            Line::from(format!("asset: {}", sanitize_line(&f.asset))),
            Line::from(format!(
                "source: {} rule: {}",
                sanitize_line(&f.source_class),
                sanitize_line(f.rule_id.as_deref().unwrap_or("-"))
            )),
            Line::from(format!(
                "seen: {}x first {} last {}{}",
                f.seen_count,
                sanitize_line(&f.first_seen_at),
                sanitize_line(&f.last_seen_at),
                if f.regressed_at.is_some() {
                    " [REGRESSED]"
                } else {
                    ""
                }
            )),
            Line::from(format!(
                "cvss: {} {}",
                sanitize_line(f.cvss_vector.as_deref().unwrap_or("-")),
                f.cvss_score
                    .map(|s| format!("({s:.1})"))
                    .unwrap_or_default()
            )),
            Line::from(format!(
                "evidence: {}",
                if f.evidence_ids.is_empty() {
                    "none (unverified)".to_string()
                } else {
                    f.evidence_ids
                        .iter()
                        .map(|e| sanitize_line(e))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            )),
            Line::from({
                let knowledge = rustysec_report::knowledge::map_finding(f);
                format!(
                    "knowledge: CWE={} CVE={} (mapping: {}){}",
                    knowledge.cwe_ids.join(","),
                    knowledge.cve_ids.join(","),
                    sanitize_line(&knowledge.mapping_source),
                    knowledge
                        .fixed_version
                        .as_ref()
                        .filter(|v| !v.is_empty())
                        .map(|v| format!(" fixed={}", sanitize_line(v)))
                        .unwrap_or_default()
                )
            }),
            Line::from(
                match app.prioritized.iter().find(|p| p.finding_id == f.id) {
                    Some(p) => format!(
                        "priority score={} next: {} ({})",
                        p.score,
                        sanitize_line(&p.next_step),
                        sanitize_line(&p.label)
                    ),
                    None => "priority: not in top deterministic list".to_string(),
                },
            ),
            Line::from(match app.proof.get(&f.id) {
                Some(rows) if !rows.is_empty() => format!(
                    "proof: {}",
                    rows.iter()
                        .map(|p| format!(
                            "{} source={} capture={} retest={}{}",
                            sanitize_line(&p.proof_id),
                            sanitize_line(&p.source),
                            sanitize_line(p.capture_id.as_deref().unwrap_or("-")),
                            sanitize_line(p.retest_verdict.as_deref().unwrap_or("-")),
                            p.verbatim_quote
                                .as_ref()
                                .map(|q| format!(" quote=\"{}\"", sanitize_line(q)))
                                .unwrap_or_default()
                        ))
                        .collect::<Vec<_>>()
                        .join(" · ")
                ),
                _ => "proof: none bound (validated requires proof; CLI proof bind / findings validate)"
                    .to_string(),
            }),
            Line::from(""),
            Line::from(Span::styled("detail (redacted, capped)", app.theme.title)),
        ];
        for line in sanitize_text(&f.detail_json).lines().take(12) {
            lines.push(Line::from(sanitize_line(line)));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(
            "t status · v validate (confirm, intrusive) · x export json; CLI: findings status/validate/prioritize/coverage",
        ));
        draw_lines(
            frame,
            app,
            detail,
            app.t("Finding detail — Esc back", "Detail temuan — Esc kembali"),
            lines,
            0,
        );
    }
}

fn draw_tools(frame: &mut Frame, app: &App, area: Rect) {
    let (list_area, detail_area) = list_detail_areas(area, app.detail_open);
    match &app.tools {
        None => draw_lines(
            frame,
            app,
            area,
            app.t("Tools doctor", "Dokter alat"),
            vec![Line::from("probing tool versions… (r refresh)")],
            0,
        ),
        Some(tools) => {
            if detail_area != Some(area) || !app.detail_open {
                // Grouped: ready (built-in + installed) first,
                // optional missing second (filtered_tools order).
                let ready = tools.iter().filter(|t| t.available).count();
                let built_in = tools
                    .iter()
                    .filter(|t| t.available && tool_is_built_in(t))
                    .count();
                let installed_external = ready - built_in;
                let missing = tools.len() - ready;
                // Summary height scales with the terminal: compact
                // terminals keep the beginner guidance (ready +
                // first installs) instead of dropping it entirely.
                let summary_h = if list_area.height >= 18 {
                    9
                } else if list_area.height >= 16 {
                    8
                } else if list_area.height >= 12 {
                    6
                } else if list_area.height >= 9 {
                    4
                } else {
                    0
                };
                let (summary_area, tools_area) = if summary_h > 0 {
                    let chunks = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([Constraint::Length(summary_h), Constraint::Min(3)])
                        .split(list_area);
                    (Some(chunks[0]), chunks[1])
                } else {
                    (None, list_area)
                };
                if let Some(summary_area) = summary_area {
                    let inner_w = summary_area.width.saturating_sub(2) as usize;
                    let beginner_missing: Vec<&str> = ["httpx", "katana", "nuclei"]
                        .into_iter()
                        .filter(|binary| tools.iter().any(|t| t.binary == *binary && !t.available))
                        .collect();
                    // Beginner emphasis order: start-now, first
                    // installs, wordlist, and only then the missing
                    // count. Names/hints are in the list below.
                    let mut lines: Vec<Line> = Vec::new();
                    lines.extend(wrap_lines(
                        &format!(
                            "READY: {ready} (built-in {built_in} + installed external {installed_external}) · OPTIONAL MISSING: {missing}"
                        ),
                        inner_w,
                    ));
                    lines.extend(wrap_lines(
                        "Start now: built-ins + ready tools already work — Agent (2), w web scan (default pipeline), a local audit. You do not need every tool installed.",
                        inner_w,
                    ));
                    if beginner_missing.is_empty() {
                        lines.extend(wrap_lines(
                            "Beginner tools ready: httpx (probing), katana (crawling), nuclei (template checks).",
                            inner_w,
                        ));
                    } else {
                        lines.extend(wrap_lines(
                            &format!(
                                "Beginner recommendation: install {} first — httpx probing, katana crawling, nuclei template checks. Enter on a row shows its install hint; RustySec never auto-installs.",
                                beginner_missing.join(", ")
                            ),
                            inner_w,
                        ));
                    }
                    lines.extend(wrap_lines(
                        app.tools_wordlist.as_deref().unwrap_or(
                            app.t("Fuzzing requires ffuf + SecLists (sudo apt install seclists ffuf) or a custom wordlist.", "Fuzzing butuh ffuf + SecLists (sudo apt install seclists ffuf) atau wordlist kustom."),
                        ),
                        inner_w,
                    ));
                    lines.extend(wrap_lines(
                        &format!(
                            "Missing optional tools ({missing}) are okay — ignore them until a task needs one; they are listed below the READY rows."
                        ),
                        inner_w,
                    ));
                    draw_lines(
                        frame,
                        app,
                        summary_area,
                        app.t(
                            "Tools — ready first, optional later",
                            "Alat — siap dulu, opsional nanti",
                        ),
                        lines,
                        0,
                    );
                }
                let tools_inner_w = tools_area.width.saturating_sub(2) as usize;
                let rows: Vec<Line> = app
                    .filtered_tools()
                    .iter()
                    .map(|&i| {
                        let t = &tools[i];
                        let status = if t.available {
                            if tool_is_built_in(t) {
                                "READY built-in"
                            } else {
                                "READY installed"
                            }
                        } else {
                            "OPTIONAL missing"
                        };
                        // Fixed column widths sized to the longest
                        // catalog values (tool 19, binary
                        // "typed transform (native)" 24, risk 15)
                        // so columns line up on every row. The
                        // availability label only appears when it
                        // adds information beyond the status word
                        // (too old / not configured / probe failed).
                        let extra = if matches!(t.availability.as_str(), "built-in" | "missing")
                            || t.availability.starts_with("available")
                        {
                            String::new()
                        } else {
                            format!(" · {}", sanitize_line(&t.availability))
                        };
                        if tools_inner_w >= 102 {
                            Line::from(format!(
                                "{status:<16} {:<20} {:<24} {:<16} {}{extra}",
                                sanitize_line(&t.tool),
                                sanitize_line(&t.binary),
                                sanitize_line(&t.risk_class),
                                sanitize_line(&t.cache_class),
                            ))
                        } else {
                            // Narrow: status + tool + risk stay
                            // aligned; binary/cache live in detail.
                            Line::from(format!(
                                "{status:<16} {:<20} {}{extra}",
                                sanitize_line(&t.tool),
                                sanitize_line(&t.risk_class),
                            ))
                        }
                    })
                    .collect();
                if rows.is_empty() {
                    draw_lines(
                        frame,
                        app,
                        tools_area,
                        "Tools doctor (r re-probe, Enter detail)",
                        vec![
                            Line::from(app.t("No tools match this filter — press Esc to clear it.", "Tidak ada alat cocok filter ini — tekan Esc untuk membersihkan.")),
                            Line::from(
                                app.t("Missing optional tools are okay; RustySec never auto-installs them.", "Tool opsional yang hilang tidak apa; RustySec tidak pernah menginstal otomatis."),
                            ),
                        ],
                        0,
                    );
                } else {
                    draw_list(
                        frame,
                        app,
                        tools_area,
                        app.t("Tools doctor — READY first, OPTIONAL missing below (r re-probe, Enter detail)", "Dokter alat — SIAP dulu, OPSIONAL hilang di bawah (r probe ulang, Enter detail)"),
                        rows,
                        app.selected[Screen::Tools.index()],
                    );
                }
            }
            if let Some(detail) = detail_area
                && app.detail_open
                && let Some(&i) = app
                    .filtered_tools()
                    .get(app.selected[Screen::Tools.index()])
            {
                let t = &tools[i];
                let mut lines = vec![
                    Line::from(format!("tool: {}", sanitize_line(&t.tool))),
                    Line::from(format!("binary: {}", sanitize_line(&t.binary))),
                    Line::from(format!("risk class: {}", sanitize_line(&t.risk_class))),
                    Line::from(format!("cache class: {}", sanitize_line(&t.cache_class))),
                    Line::from(format!("availability: {}", sanitize_line(&t.availability))),
                ];
                if !t.available && !t.install_hint.is_empty() {
                    lines.push(Line::from(format!(
                        "hint: {}",
                        sanitize_line(&t.install_hint)
                    )));
                    lines.push(Line::from(app.t(
                        "RustySec never auto-installs tools (SEC-12).",
                        "RustySec tidak pernah menginstal tool otomatis (SEC-12).",
                    )));
                }
                draw_lines(
                    frame,
                    app,
                    detail,
                    app.t("Tool detail — Esc back", "Detail alat — Esc kembali"),
                    lines,
                    0,
                );
            }
        }
    }
}

fn draw_scope(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    match &app.scope {
        None => {
            if let Some(path) = &app.inactive_scope_path {
                lines.push(Line::from(format!(
                    "Found scope {} — inactive, not enforced yet.",
                    sanitize_line(path)
                )));
                lines.push(Line::from(
                    "Press e to activate it for the next submit, or s to create/edit a scope instead.",
                ));
            }
            lines.push(Line::from("No scope file loaded (--scope, [scope] scope_file, or security.default_scope_path)."));
            lines.push(Line::from(app.t(
                "Network-active work without a declared scope is blocked by the gate.",
                "Pekerjaan network-active tanpa scope terdeklarasi diblokir gate.",
            )));
            lines.push(Line::from(format!(
                "Press s for Scope Setup — create {} without writing TOML by hand.",
                app.scope_path
            )));
        }
        Some(s) => {
            lines.push(Line::from(format!(
                "name: {}",
                sanitize_line(s.name.as_deref().unwrap_or("-"))
            )));
            lines.push(Line::from(format!(
                "source: {}",
                sanitize_line(s.source.as_deref().unwrap_or("-"))
            )));
            lines.push(Line::from(format!("hash: {}", sanitize_line(&s.hash))));
            lines.push(Line::from(format!(
                "engagement type: {} · platform: {}",
                sanitize_line(s.engagement_type.as_deref().unwrap_or("-")),
                sanitize_line(s.platform.as_deref().unwrap_or("-"))
            )));
            lines.push(Line::from(format!(
                "required research headers: {} · User-Agent: {}",
                if s.required_headers.is_empty() {
                    "none".to_string()
                } else {
                    s.required_headers
                        .iter()
                        .map(|(n, _)| sanitize_line(n))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                if s.required_user_agent.is_some() {
                    "set (engine-injected)"
                } else {
                    "not set"
                }
            )));
            lines.push(Line::from(format!(
                "rate limit: {}",
                s.rate_limit_per_target_per_minute
                    .map(|r| format!("{r}/min per target"))
                    .unwrap_or_else(|| "config default".to_string())
            )));
            lines.push(Line::from(format!(
                "allowed risk classes: {}",
                if s.allowed_risk_classes.is_empty() {
                    "all (gate still applies)".to_string()
                } else {
                    s.allowed_risk_classes
                        .iter()
                        .map(|c| sanitize_line(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                app.t("Allowlist", "Allowlist"),
                app.theme.title,
            )));
            for entry in &s.allowlist {
                lines.push(Line::from(format!("  {}", sanitize_line(entry))));
            }
            lines.push(Line::from(Span::styled(
                app.t("Exclusions (always win)", "Exclusions (selalu menang)"),
                app.theme.title,
            )));
            if s.exclusions.is_empty() {
                lines.push(Line::from("  none"));
            }
            for entry in &s.exclusions {
                lines.push(Line::from(format!("  {}", sanitize_line(entry))));
            }
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        "test target{}: {}",
        if app.input_active() {
            " (typing)"
        } else {
            " (Enter/i)"
        },
        sanitize_line(&app.scope_input)
    )));
    if let Some(verdict) = &app.scope_verdict {
        lines.push(Line::from(Span::styled(
            sanitize_line(verdict),
            app.theme.warn,
        )));
    }
    lines.push(Line::from(
        "Press s for Scope Setup (staged form, preview + diff, backup before save). Scope is technical enforcement, not legal permission.",
    ));
    draw_lines(
        frame,
        app,
        area,
        app.t(
            "Scope viewer + matcher test",
            "Penampil scope + uji matcher",
        ),
        lines,
        app.scroll[Screen::Scope.index()],
    );
}

fn draw_report(frame: &mut Frame, app: &App, area: Rect) {
    let r = &app.report;
    let inner_w = area.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    lines.extend(wrap_lines(
        &format!(
            "type={} format={} size={} bytes findings={}{} (t type, f format, x export, r refresh)",
            sanitize_line(&r.report_type),
            sanitize_line(&r.format),
            r.size_bytes,
            r.findings_total,
            if r.truncated {
                format!(" truncated of {}", r.total_matching)
            } else {
                String::new()
            }
        ),
        inner_w,
    ));
    match &r.redaction_gate {
        Some(class) => lines.extend(wrap_lines(
            &format!("REDACTION GATE: {class} pattern present — export would block (D8-12)"),
            inner_w,
        )),
        None => lines.push(Line::from(Span::styled(
            "redaction gate: clean",
            app.theme.ok,
        ))),
    }
    for e in &r.completeness_errors {
        lines.extend(wrap_lines(
            &format!("completeness error: {}", sanitize_line(e)),
            inner_w,
        ));
    }
    for w in &r.completeness_warnings {
        lines.extend(wrap_lines(
            &format!("completeness warning: {}", sanitize_line(w)),
            inner_w,
        ));
    }
    // Concrete next steps for the state on screen, before the
    // preview — not generic advice.
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        app.t("Next steps", "Langkah berikutnya"),
        app.theme.title,
    )));
    let mut steps: Vec<String> = Vec::new();
    if let Some(class) = &r.redaction_gate {
        steps.push(format!(
            "Do not export or share yet: a {class} secret pattern is in the report and x export will block. Remove/rotate the exposed secret at its source, fix the finding detail, then press r to re-check the gate."
        ));
    }
    if !r.completeness_errors.is_empty() {
        steps.push(
            "Fix completeness errors first: Findings (4) → Enter detail → t status with evidence/proof, or v validate for a safe re-probe; then r here to rebuild the preview."
                .to_string(),
        );
    } else if !r.completeness_warnings.is_empty() {
        steps.push(
            "Review completeness warnings above; add evidence/proof in Findings (4) if a warning would weaken the report, then r to refresh."
                .to_string(),
        );
    }
    if r.findings_total == 0 {
        steps.push(
            app.t("No findings to report yet — run Agent (2), w web scan, or a local audit first; then press r here.", "Belum ada temuan untuk dilaporkan — jalankan Agent (2), w web scan, atau audit lokal dulu; lalu tekan r di sini.")
                .to_string(),
        );
        if !app.candidates.is_empty() {
            steps.push(format!(
                "{} candidate(s) are waiting in Findings (4): [ ] selects one, T hands it to Agent for safe testing (not sent until you press Enter; approvals still ask).",
                app.candidates.len()
            ));
        }
        steps.push(
            app.t("Candidates are not findings: only evidence-backed, validated results belong in a report.", "Kandidat bukan temuan: hanya hasil terbukti dan tervalidasi yang masuk laporan.")
                .to_string(),
        );
    } else {
        let mut by_sev: BTreeMap<String, u64> = BTreeMap::new();
        for f in &app.findings {
            *by_sev.entry(f.severity.clone()).or_default() += 1;
        }
        if !by_sev.is_empty() {
            steps.push(format!(
                "Review the preview below (j/k scroll): {} finding(s) loaded — {}.",
                app.findings.len(),
                by_sev
                    .iter()
                    .map(|(k, v)| format!("{}={v}", sanitize_line(k)))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        } else {
            steps.push("Review the preview below (j/k scroll) before exporting.".to_string());
        }
        if r.truncated {
            steps.push(format!(
                "Preview is truncated ({} of {} matching): export still uses the report cap — narrow with t type, or export findings JSON from Findings (4) x for the full list.",
                r.findings_total, r.total_matching
            ));
        }
        if r.redaction_gate.is_none() && r.completeness_errors.is_empty() {
            steps.push(format!(
                "Ready to export: t cycles type (now {}), f cycles format (now {}), x exports to a path you confirm (atomic 0600 + audit + redaction gate).",
                sanitize_line(&r.report_type),
                sanitize_line(&r.format)
            ));
            steps.push(
                "After export, submit through the program's own channel yourself — RustySec never submits for you. Keep the exported file private; it contains target data."
                    .to_string(),
            );
        }
    }
    for (i, step) in steps.iter().enumerate() {
        lines.extend(wrap_lines(&format!("{}. {step}", i + 1), inner_w));
    }
    lines.push(Line::from(""));
    lines.extend(wrap_lines(
        "preview (x export via Phase 8 path: atomic 0600 + audit + redaction gate; CLI: report):",
        inner_w,
    ));
    lines.push(Line::from(""));
    // Cap preview lines in memory/render; size above is exact.
    // Preview lines wrap to the panel width: a long summary line
    // must never clip at the border (exported file is unchanged).
    for line in sanitize_text(&r.text).lines().take(2_000) {
        lines.extend(wrap_lines(&sanitize_line(line), inner_w));
    }
    draw_lines(
        frame,
        app,
        area,
        app.t(
            "Report preview (deterministic, zero LLM calls)",
            "Pratinjau laporan (deterministik, nol panggilan LLM)",
        ),
        lines,
        app.scroll[Screen::Report.index()],
    );
}

fn centered(area: Rect, pct_x: u16, pct_y: u16) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - pct_y) / 2),
            Constraint::Percentage(pct_y),
            Constraint::Percentage((100 - pct_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - pct_x) / 2),
            Constraint::Percentage(pct_x),
            Constraint::Percentage((100 - pct_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn draw_help(frame: &mut Frame, app: &App, area: Rect) {
    let rect = centered(area, 86, 92);
    let q = app.keymap.key_for(crate::keys::Action::Quit).unwrap_or('q');
    let lines = vec![
        Line::from(app.t("START HERE: Dashboard Enter follows 1 Provider → 2 Scope → 3 First target.", "MULAI DI SINI: Enter di Dasbor mengikuti 1 Provider → 2 Scope → 3 Target pertama.")),
        Line::from(app.t("s always means Scope Setup, except inside the approval modal (s = session).", "s selalu berarti Scope Setup, kecuali di modal persetujuan (s = sesi).")),
        Line::from(
            app.t("Found scope inactive: Enter/e activates, s setup. Example = placeholder; Ctrl-A/E/U/K edit.", "Scope ditemukan tidak aktif: Enter/e mengaktifkan, s setup. Contoh = placeholder; Ctrl-A/E/U/K edit."),
        ),
        Line::from(
            app.t("Agent input: [TYPING] letters go to the message; [NAVIGATION] letters are shortcuts.", "Input Agent: [MENGETIK] huruf masuk ke pesan; [NAVIGASI] huruf adalah shortcut."),
        ),
        Line::from(app.t("1-9 / Tab / Shift-Tab   switch screen (incl. Auth, Engage)", "1-9 / Tab / Shift-Tab   pindah layar (termasuk Auth, Hunt)")),
        Line::from(app.t("j/k, arrows             move / scroll", "j/k, panah              gerak / gulir")),
        Line::from(app.t("d/u, PgUp/PgDn          page down/up", "d/u, PgUp/PgDn          halaman bawah/atas")),
        Line::from(app.t("g/G, Home/End           top/bottom", "g/G, Home/End           atas/bawah")),
        Line::from(app.t("/                       filter list (Sessions/Findings/Tools)", "/                       filter daftar (Sesi/Temuan/Alat)")),
        Line::from(app.t("Enter                   detail / focus input", "Enter                   detail / fokus input")),
        Line::from(app.t("Esc                     back one level", "Esc                     kembali satu level")),
        Line::from(app.t("r                       refresh (no polling); spinner = task/action running", "r                       muat ulang (tanpa polling); spinner = task/aksi berjalan")),
        Line::from(app.t("t / f / x               report type / format / export (Report)", "t / f / x               tipe laporan / format / ekspor (Laporan)")),
        Line::from(app.t("Agent: i/Enter type · w web scan · a audit · s scope · Ctrl-O details", "Agent: i/Enter ketik · w web scan · a audit · s scope · Ctrl-O detail")),
        Line::from(app.t("Sessions: R resume e rename A archive D delete x export", "Sesi: R lanjutkan e ganti nama A arsip D hapus x ekspor")),
        Line::from(app.t("Findings: t status · v validate · x export · [ ] candidate · T test", "Temuan: t status · v validasi · x ekspor · [ ] kandidat · T uji")),
        Line::from(app.t("Auth: labels/expiry only; D forget (confirm); add via CLI `auth add`", "Auth: hanya label/kedaluwarsa; D lupakan (konfirmasi); tambah via CLI `auth add`")),
        Line::from(app.t("Engage: n create from active scope (s scope first, e activate found);", "Hunt: n buat dari scope aktif (s scope dulu, e aktifkan yang ditemukan);")),
        Line::from(app.t("        Enter proof viewer / create wizard; coverage/intents/chains;", "        Enter penampil proof / wizard buat; coverage/intent/chain;")),
        Line::from(
            app.t("        A approve intent S skip (confirm; intrusive still approve-each); [ ] switch engagement", "        A setujui intent S lewati (konfirmasi; intrusive tetap approve-each); [ ] pindah engagement"),
        ),
        Line::from(
            app.t("        c/x/l interest pause; p pushback; D deep-coverage; X decline (confirm)", "        c/x/l jeda minat; p pushback; D deep-coverage; X tolak (konfirmasi)"),
        ),
        Line::from(
            app.t("Web scan form (w): no tools selected = default pipeline; Tab tools -> auth label", "Form web scan (w): tanpa tool terpilih = pipeline default; Tab tool -> label auth"),
        ),
        Line::from(app.t("Dashboard: Enter next/activate found scope · e use found · p Provider Setup", "Dasbor: Enter lanjut/aktifkan scope ditemukan · e pakai · p Provider Setup")),
        Line::from(app.t("Provider presets: Alt+1 Groq Alt+2 OpenAI Alt+3 OpenRouter Alt+4 Ollama", "Preset provider: Alt+1 Groq Alt+2 OpenAI Alt+3 OpenRouter Alt+4 Ollama")),
        Line::from(
            app.t("Dashboard/Scope/Agent: s Scope Setup (5 steps, preview+diff, Enter save, Esc back)", "Dasbor/Scope/Agent: s Scope Setup (5 langkah, pratinjau+diff, Enter simpan, Esc kembali)"),
        ),
        Line::from(app.t("Esc/Ctrl-C              cancel running task; again to exit", "Esc/Ctrl-C              batalkan task berjalan; sekali lagi keluar")),
        Line::from(format!("{q}                       {}", app.t("quit (idle)", "keluar (diam)"))),
        Line::from(app.t("Ctrl-C                  quit (idle); cancel task; deny in modal", "Ctrl-C                  keluar (diam); batalkan task; tolak di modal")),
        Line::from(app.t("Approval modal (fixed keys, not rebindable):", "Modal persetujuan (tombol tetap, tidak bisa diubah):")),
        Line::from(app.t("  y once · s session (only if offered) · n/Esc deny · a abort · v full args", "  y sekali · s sesi (hanya jika ditawarkan) · n/Esc tolak · a abort · v args penuh")),
        Line::from(app.t("  Enter/Space never approve; paste and mouse cannot approve;", "  Enter/Space tidak pernah menyetujui; paste dan mouse tidak bisa menyetujui;")),
        Line::from(app.t("  keys arm 300 ms after the modal opens; focus starts on Deny.", "  tombol aktif 300 ms setelah modal terbuka; fokus mulai di Tolak.")),
        Line::from(app.t("Browsing spends zero tokens; provider built only on submit.", "Browsing nol token; provider dibuat hanya saat submit.")),
        Line::from(
            app.t("CLI parity: usage / chat / session / findings / tools doctor / report / graph chains|prioritize / intent.", "Paritas CLI: usage / chat / session / findings / tools doctor / report / graph chains|prioritize / intent."),
        ),
        Line::from(""),
        Line::from(app.t("j/k or ↑↓ scroll help · Esc or ? closes help.", "j/k atau ↑↓ gulir bantuan · Esc atau ? menutup bantuan.")),
    ];
    let inner_h = rect.height.saturating_sub(2) as usize;
    let visible = window(&lines, app.help_scroll, inner_h);
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(visible)
            .block(block(
                app,
                app.t("Help — j/k scroll", "Bantuan — j/k gulir"),
            ))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn risk_meaning(lang: crate::i18n::UiLanguage, risk: &str) -> &'static str {
    match risk {
        "read-only" => lang.pick(
            "reads local data, no network",
            "membaca data lokal, tanpa jaringan",
        ),
        "network-passive" => lang.pick(
            "queries third parties about the target",
            "bertanya ke pihak ketiga soal target",
        ),
        "network-active" => lang.pick("sends traffic to the target", "mengirim trafik ke target"),
        "intrusive" => lang.pick(
            "intrusive validation; approval every run, never session-approved",
            "validasi intrusive; persetujuan tiap jalan, tidak pernah sesi",
        ),
        "filesystem-write" => lang.pick(
            "writes files; approval every run",
            "menulis file; persetujuan tiap jalan",
        ),
        "shell-template" => lang.pick(
            "allowlisted read-only shell template",
            "template shell read-only yang diizinkan",
        ),
        _ => lang.pick("see CLI approval prompt", "lihat prompt persetujuan CLI"),
    }
}

fn risk_impact(lang: crate::i18n::UiLanguage, risk: &str) -> &'static str {
    match risk {
        "read-only" => lang.pick(
            "no network traffic and no intended change",
            "tanpa trafik jaringan dan tanpa perubahan yang disengaja",
        ),
        "network-passive" => lang.pick(
            "third parties are queried; no direct target traffic",
            "pihak ketiga ditanya; tanpa trafik langsung ke target",
        ),
        "network-active" => lang.pick(
            "target gets traffic; may log/rate-limit it",
            "target menerima trafik; mungkin mencatat/rate-limit",
        ),
        "intrusive" => lang.pick(
            "may trigger defenses or change test state",
            "bisa memicu pertahanan atau mengubah state uji",
        ),
        "filesystem-write" => lang.pick(
            "local files may be created or changed",
            "file lokal bisa dibuat atau diubah",
        ),
        "shell-template" => lang.pick(
            "allowlisted local command runs",
            "perintah lokal yang diizinkan berjalan",
        ),
        _ => lang.pick(
            "review the exact arguments before deciding",
            "tinjau argumen persisnya sebelum memutuskan",
        ),
    }
}

fn scope_meaning(lang: crate::i18n::UiLanguage, verdict: &str) -> &'static str {
    match verdict {
        "in-scope" => lang.pick(
            "target is inside the declared allowlist",
            "target di dalam allowlist terdeklarasi",
        ),
        "out-of-scope" => lang.pick(
            "target is outside the declared allowlist",
            "target di luar allowlist terdeklarasi",
        ),
        "excluded" => lang.pick(
            "target is explicitly excluded; exclusions win",
            "target eksplisit dikecualikan; exclusions menang",
        ),
        "no-scope-required" => lang.pick(
            "this local action does not need a network scope",
            "aksi lokal ini tidak butuh scope jaringan",
        ),
        _ => lang.pick(
            "review scope before deciding",
            "tinjau scope sebelum memutuskan",
        ),
    }
}

fn draw_approval(frame: &mut Frame, app: &App, area: Rect) {
    let Some(prompt) = app.current_approval() else {
        return;
    };
    let req = &prompt.request;
    let rect = centered(area, 84, 76);
    let args = serde_json::to_string_pretty(&req.args_redacted)
        .unwrap_or_else(|_| req.args_redacted.to_string());
    let args = sanitize_text(&rustysec_core::redact::redact(&args));
    let arg_lines: Vec<&str> = args.lines().collect();
    let target = sanitize_line(req.target.as_deref().unwrap_or("(local)"));
    let summary = format!(
        "{}: {} {} ({}) {} {}? {}: {}.",
        app.t("Decision", "Keputusan"),
        app.t("allow", "izinkan"),
        sanitize_line(&req.tool),
        req.risk_class.as_str(),
        app.t("on", "pada"),
        target,
        app.t("Impact", "Dampak"),
        risk_impact(app.lang, req.risk_class.as_str())
    );
    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            app.t(
                "Approval required — default is DENY",
                "Persetujuan dibutuhkan — default TOLAK",
            ),
            app.theme.warn,
        )),
        Line::from(Span::styled(
            fit(&summary, rect.width.saturating_sub(2) as usize),
            app.theme.title,
        )),
        Line::from(app.t(
            "If unsure, press n. Approving once does not widen scope.",
            "Jika ragu, tekan n. Menyetujui sekali tidak memperluas scope.",
        )),
        Line::from(format!("tool: {}", sanitize_line(&req.tool))),
        Line::from(format!(
            "{}: {} ({})",
            app.t("risk", "risiko"),
            req.risk_class.as_str(),
            risk_meaning(app.lang, req.risk_class.as_str())
        )),
        Line::from(format!("{}: {target}", app.t("target", "target"))),
        Line::from(format!(
            "{}: {} ({})",
            app.t("scope verdict", "putusan scope"),
            req.scope_verdict.as_str(),
            scope_meaning(app.lang, req.scope_verdict.as_str())
        )),
        Line::from(format!(
            "cache: {}",
            if req.cached {
                app.t("cached result", "hasil cache")
            } else {
                app.t("fresh execution", "eksekusi baru")
            }
        )),
        Line::from(format!(
            "{}: {}{}",
            app.t("session tokens so far", "token sesi sejauh ini"),
            req.session_tokens,
            prompt
                .budget_remaining
                .map(|b| format!(
                    " · {}: {b}",
                    app.t("task budget remaining", "sisa budget task")
                ))
                .unwrap_or_default()
        )),
        Line::from(app.t("args (redacted):", "args (teredaksi):")),
    ];
    // Show as many arg lines as fit; truncation is disclosed, never
    // silent. `v` opens the full scrollable view (§7.2).
    let budget = (rect.height as usize).saturating_sub(18).max(1);
    if prompt.args_full_view {
        let start = prompt.args_scroll.min(arg_lines.len().saturating_sub(1));
        for line in arg_lines.iter().skip(start).take(budget) {
            lines.push(Line::from(format!("  {}", sanitize_line(line))));
        }
        lines.push(Line::from(Span::styled(
            format!(
                "  full args {}/{} lines (j/k scroll, v back)",
                (start + budget).min(arg_lines.len()),
                arg_lines.len()
            ),
            app.theme.dim,
        )));
    } else {
        for line in arg_lines.iter().take(budget) {
            lines.push(Line::from(format!("  {}", sanitize_line(line))));
        }
        if arg_lines.len() > budget {
            lines.push(Line::from(Span::styled(
                format!(
                    "  … {} more arg lines not shown; press v for full args before deciding",
                    arg_lines.len() - budget
                ),
                app.theme.warn,
            )));
        }
    }
    lines.push(Line::from(""));
    let choice = |label: &str, c: ApprovalChoice, offered: bool| -> Span<'static> {
        let text = if offered {
            format!(" [{label}] ")
        } else {
            format!(" [{label}: not offered] ")
        };
        if prompt.focus == c {
            Span::styled(text, app.theme.deny_focus)
        } else if offered {
            Span::raw(text)
        } else {
            Span::styled(text, app.theme.dim)
        }
    };
    lines.push(Line::from(vec![
        choice(app.t("y once", "y sekali"), ApprovalChoice::Once, true),
        choice(
            app.t("s session", "s sesi"),
            ApprovalChoice::Session,
            prompt.session_offered,
        ),
        choice(app.t("n deny", "n tolak"), ApprovalChoice::Deny, true),
        choice(app.t("a abort", "a abort"), ApprovalChoice::Abort, true),
    ]));
    lines.push(Line::from(
        app.t("Enter/Space never approve · paste/mouse cannot approve · keys arm 300 ms after open · v full args", "Enter/Space tidak pernah menyetujui · paste/mouse tidak bisa menyetujui · tombol aktif 300 ms setelah terbuka · v args penuh"),
    ));
    let queued = app.approval_queue_count();
    if queued > 0 {
        lines.push(Line::from(format!(
            "{queued} {}",
            app.t("more approval(s) queued", "persetujuan lagi antre")
        )));
    }
    if app.approval_timeout_secs > 0 {
        lines.push(Line::from(format!(
            "{} {}s {}",
            app.t("auto-deny after", "tolak otomatis setelah"),
            app.approval_timeout_secs,
            app.t("without a decision", "tanpa keputusan")
        )));
    }
    let title = format!(" {} #{} ", app.t("Approval", "Persetujuan"), prompt.id);
    let modal_block = Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.modal_border)
        .title(Span::styled(title, app.theme.warn));
    frame.render_widget(Clear, rect);
    frame.render_widget(Paragraph::new(lines).block(modal_block), rect);
}

fn draw_form(frame: &mut Frame, app: &App, area: Rect) {
    let Some(form) = &app.form else { return };
    let rect = centered(area, 84, 44);
    let mut lines = vec![
        Line::from(Span::styled(sanitize_line(&form.label), app.theme.title)),
        Line::from(""),
    ];
    if matches!(form.kind, FormKind::FindingStatus { .. }) {
        lines.push(Line::from(format!(
            "status: {} (Tab cycles: {})",
            FINDING_STATUSES[form.status_idx % FINDING_STATUSES.len()],
            FINDING_STATUSES.join(" | ")
        )));
    }
    lines.push(Line::from(format!(
        "> {}{}",
        sanitize_line(&form.input),
        if form.tools_focus || form.auth_focus {
            ""
        } else {
            "_"
        }
    )));
    if matches!(form.kind, FormKind::GuidedScan) {
        lines.push(Line::from(format!(
            "auth profile label (optional, label only): {}{}",
            sanitize_line(&form.auth_input),
            if form.auth_focus { "_" } else { "" }
        )));
    }
    if !form.tools.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(if form.tools_focus {
            "tools (j/k move, Space toggle, Tab back to input):"
        } else {
            "tools (Tab to toggle):"
        }));
        for (i, (name, on)) in form.tools.iter().enumerate() {
            lines.push(Line::from(format!(
                "{} [{}] {}",
                if form.tools_focus && i == form.tool_idx {
                    ">"
                } else {
                    " "
                },
                if *on { "x" } else { " " },
                sanitize_line(name)
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        sanitize_line(&form.hint),
        app.theme.dim,
    )));
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(app, "Form"))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_provider_form(frame: &mut Frame, app: &App, area: Rect) {
    let Some(form) = &app.provider_form else {
        return;
    };
    let p = &app.dashboard.provider;
    let rect = centered(area, 84, 72);
    let inner_w = rect.width.saturating_sub(4) as usize;
    let inner_h = rect.height.saturating_sub(2) as usize;
    let field_line = |idx: usize, label: &str, value: &str| -> Line<'static> {
        let marker = if form.field == idx { ">" } else { " " };
        let cursor = if form.field == idx { "_" } else { "" };
        let text = format!("{marker} {label:<14} {value}{cursor}");
        if form.field == idx {
            Line::from(Span::styled(fit(&text, inner_w), app.theme.selected))
        } else {
            Line::from(fit(&text, inner_w))
        }
    };
    let mut lines: Vec<Line> = Vec::new();
    if form.step == 1 {
        let key_display = if form.api_key.is_empty() {
            if p.key_set() {
                format!(
                    "•••••••• ({} {}; {})",
                    app.t("saved via", "tersimpan via"),
                    p.key_source,
                    app.t(
                        "leave empty to keep, type to replace",
                        "kosongkan untuk tetap, ketik untuk ganti"
                    )
                )
            } else {
                app.t(
                    "(paste or type your API key)",
                    "(tempel atau ketik API key kamu)",
                )
                .to_string()
            }
        } else if form.show_key {
            sanitize_line(&form.api_key)
        } else {
            "•".repeat(form.api_key.chars().count().min(32))
        };
        let compact_wizard = inner_w < 90;
        lines.extend(wrap_styled_lines(
            if compact_wizard {
                app.t("Step 1/2 — endpoint + API key (key → credential file 0600 only)", "Langkah 1/2 — endpoint + API key (key → file kredensial 0600 saja)")
            } else {
                app.t("Step 1/2 — endpoint + API key. Models are fetched from the provider next; the key goes ONLY to the separate credential file (0600)", "Langkah 1/2 — endpoint + API key. Model diambil dari provider berikutnya; key HANYA ke file kredensial terpisah (0600)")
            },
            inner_w,
            app.theme.title,
        ));
        if compact_wizard {
            lines.extend(wrap_lines(
                &format!(
                    "{}: {} · {} {}",
                    app.t("credentials", "kredensial"),
                    p.credential_path,
                    p.api_key_env,
                    app.t("env overrides", "env mengalahkan")
                ),
                inner_w,
            ));
        } else {
            lines.extend(wrap_lines(
                &format!(
                    "config: {} · {}: {} · {} {}",
                    p.config_path,
                    app.t("credentials", "kredensial"),
                    p.credential_path,
                    p.api_key_env,
                    app.t("env overrides the file", "env mengalahkan file")
                ),
                inner_w,
            ));
        }
        lines.extend(wrap_styled_lines(
            if compact_wizard {
                app.t("Presets (Alt+1..4 / Shift-Tab; endpoint only):", "Preset (Alt+1..4 / Shift-Tab; endpoint saja):")
            } else {
                app.t("Presets (Alt+1..4 or Shift-Tab cycles; fills endpoint only, never a key):", "Preset (Alt+1..4 atau Shift-Tab bergilir; hanya mengisi endpoint, tidak pernah key):")
            },
            inner_w,
            app.theme.title,
        ));
        for (i, preset) in PROVIDER_PRESETS.iter().enumerate() {
            let marker = if form.preset_index() == Some(i) {
                ">"
            } else {
                " "
            };
            let head = format!(
                "{marker} Alt+{} {:<14} {}",
                i + 1,
                preset.name,
                preset.base_url
            );
            let note = app.t(preset.note, preset.note_id);
            if compact_wizard {
                // Narrow modal: name + endpoint only; the note
                // shows in the status line when selected. Keeps
                // the endpoint/key fields on screen at 80x24.
                lines.push(Line::from(fit(&head, inner_w)));
            } else if head.chars().count() + 3 + note.chars().count() <= inner_w {
                lines.push(Line::from(format!("{head} — {note}")));
            } else {
                // Note on its own line, aligned under the URL,
                // instead of ellipsizing it.
                lines.push(Line::from(head));
                for wrapped in
                    wrap_conversation_line(&format!("— {note}"), inner_w.saturating_sub(23).max(10))
                {
                    lines.push(Line::from(format!(
                        "{}{wrapped}",
                        " ".repeat(23.min(inner_w.saturating_sub(1)))
                    )));
                }
            }
        }
        lines.push(Line::from(""));
        lines.push(field_line(0, "endpoint", &sanitize_line(&form.base_url)));
        lines.push(field_line(1, "api key", &key_display));
        lines.push(Line::from(""));
        lines.extend(wrap_styled_lines(
            app.t("Alt+1..4 preset · Tab/↑↓ field · Enter next / fetch models · Ctrl-T fetch · F2 show/hide key · Ctrl-U clear", "Alt+1..4 preset · Tab/↑↓ kolom · Enter lanjut / ambil model · Ctrl-T ambil · F2 tampil/sembunyi key · Ctrl-U bersihkan"),
            inner_w,
            app.theme.dim,
        ));
        if !compact_wizard {
            lines.extend(wrap_styled_lines(
                app.t("Ctrl-D remove saved key (confirm) · Esc cancel (entered key discarded) · paste supported", "Ctrl-D hapus key tersimpan (konfirmasi) · Esc batal (key yang dimasukkan dibuang) · paste didukung"),
                inner_w,
                app.theme.dim,
            ));
        }
    } else {
        lines.push(Line::from(Span::styled(
            app.t("Step 2/2 — choose ONE model; it is saved for all tiers (cheap = standard = strong)", "Langkah 2/2 — pilih SATU model; disimpan untuk semua tier (cheap = standard = strong)"),
            app.theme.title,
        )));
        lines.push(Line::from(fit(
            &format!("endpoint: {}", sanitize_line(&form.base_url)),
            inner_w,
        )));
        lines.push(Line::from(""));
        if form.manual {
            let marker = ">";
            lines.push(Line::from(Span::styled(
                fit(
                    &format!(
                        "{marker} {:<14} {}_",
                        "model (manual)",
                        sanitize_line(&form.manual_model)
                    ),
                    inner_w,
                ),
                app.theme.selected,
            )));
            lines.push(Line::from(""));
            lines.extend(wrap_styled_lines(
                if form.models.is_empty() {
                    app.t("type the model name · Enter/Ctrl-S save · Ctrl-U clear · Esc back to endpoint/key", "ketik nama model · Enter/Ctrl-S simpan · Ctrl-U bersihkan · Esc kembali ke endpoint/key")
                } else {
                    app.t("type the model name · Enter/Ctrl-S save · Tab back to provider list · Esc back", "ketik nama model · Enter/Ctrl-S simpan · Tab kembali ke daftar provider · Esc kembali")
                },
                inner_w,
                app.theme.dim,
            ));
        } else {
            let filtered = form.filtered_models();
            lines.push(Line::from(fit(
                &format!(
                    "filter: {}_  ({}/{} {}{})",
                    sanitize_line(&form.filter),
                    filtered.len(),
                    form.models.len(),
                    app.t("shown", "ditampilkan"),
                    if form.models_truncated {
                        format!(" {} {} total", app.t("of", "dari"), form.models_total)
                    } else {
                        String::new()
                    }
                ),
                inner_w,
            )));
            // Scrollable viewport that keeps the selection visible.
            let reserved = 9usize;
            let view_h = inner_h.saturating_sub(reserved).max(1);
            let start = form
                .selected
                .saturating_sub(view_h.saturating_sub(1))
                .min(filtered.len().saturating_sub(view_h));
            for (i, model) in filtered.iter().enumerate().skip(start).take(view_h) {
                let text = format!(
                    "{} {}",
                    if i == form.selected { ">" } else { " " },
                    sanitize_line(model)
                );
                if i == form.selected {
                    lines.push(Line::from(Span::styled(
                        fit(&text, inner_w),
                        app.theme.selected,
                    )));
                } else {
                    lines.push(Line::from(fit(&text, inner_w)));
                }
            }
            if filtered.is_empty() {
                lines.extend(wrap_styled_lines(
                    app.t("no model matches the filter — Backspace/Ctrl-U to clear, or Tab for manual entry", "tidak ada model cocok filter — Backspace/Ctrl-U untuk membersihkan, atau Tab untuk entri manual"),
                    inner_w,
                    app.theme.warn,
                ));
            } else if filtered.len() > view_h {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{} {}–{} {} {} · PgUp/PgDn/Home/End {}",
                        app.t("showing", "menampilkan"),
                        start + 1,
                        (start + view_h).min(filtered.len()),
                        app.t("of", "dari"),
                        filtered.len(),
                        app.t("jump", "lompat")
                    ),
                    app.theme.dim,
                )));
            }
            lines.push(Line::from(""));
            lines.extend(wrap_styled_lines(
                app.t("type to filter · ↑↓ choose · Enter/Ctrl-S save · Tab manual entry · Esc back to endpoint/key", "ketik untuk filter · ↑↓ pilih · Enter/Ctrl-S simpan · Tab entri manual · Esc kembali ke endpoint/key"),
                inner_w,
                app.theme.dim,
            ));
        }
    }
    if let Some(activity) = app.activity_line() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            fit(&activity, inner_w),
            app.theme.title,
        )));
    } else if let Some(message) = &form.message {
        lines.push(Line::from(""));
        lines.extend(wrap_styled_lines(
            &sanitize_line(message),
            inner_w,
            app.theme.warn,
        ));
    }
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(
                app,
                &format!(
                    "Provider Setup — {} {}/2",
                    app.t("step", "langkah"),
                    form.step
                ),
            ))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_scope_form(frame: &mut Frame, app: &App, area: Rect) {
    let Some(form) = &app.scope_form else {
        return;
    };
    let rect = centered(area, 88, 84);
    let inner_w = rect.width.saturating_sub(4) as usize;
    let inner_h = rect.height.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    let field_line = |lines: &mut Vec<Line>, idx: usize, label: &str, value: &str| {
        let marker = if form.field == idx { ">" } else { " " };
        let cursor = if form.field == idx { "_" } else { "" };
        let text = format!("{marker} {label:<16} {}{cursor}", sanitize_line(value));
        if form.field == idx {
            lines.push(Line::from(Span::styled(
                fit(&text, inner_w),
                app.theme.selected,
            )));
        } else {
            lines.push(Line::from(fit(&text, inner_w)));
        }
    };
    let multi_lines = |lines: &mut Vec<Line>, idx: usize, label: &str, text: &str, hint: &str| {
        let marker = if form.field == idx { ">" } else { " " };
        let head = format!("{marker} {label} ({hint})");
        if form.field == idx {
            lines.push(Line::from(Span::styled(
                fit(&head, inner_w),
                app.theme.selected,
            )));
        } else {
            lines.push(Line::from(Span::styled(
                fit(&head, inner_w),
                app.theme.title,
            )));
        }
        let entries: Vec<&str> = if text.is_empty() {
            vec![""]
        } else {
            text.lines().collect()
        };
        let cap = 8usize;
        let start = entries.len().saturating_sub(cap);
        if start > 0 {
            lines.push(Line::from(Span::styled(
                format!("    (+{start} earlier lines)"),
                app.theme.dim,
            )));
        }
        for (i, entry) in entries.iter().enumerate().skip(start) {
            let cursor = if form.field == idx && i + 1 == entries.len() {
                "_"
            } else {
                ""
            };
            lines.push(Line::from(fit(
                &format!("    {}{cursor}", sanitize_line(entry)),
                inner_w,
            )));
        }
    };
    lines.extend(wrap_styled_lines(
        app.t("Scope is technical enforcement, not legal permission — only test systems the program authorizes you to test.", "Scope adalah penegakan teknis, bukan izin hukum — hanya uji sistem yang program izinkan kamu uji."),
        inner_w,
        app.theme.warn,
    ));
    lines.extend(wrap_lines(
        &format!(
            "file: {} · {}",
            app.scope_path,
            app.t(
                "saved scope is active for the next submit (no restart)",
                "scope tersimpan aktif untuk submit berikutnya (tanpa restart)"
            )
        ),
        inner_w,
    ));
    lines.push(Line::from(""));
    match form.step {
        1 => {
            lines.push(Line::from(Span::styled(
                app.t(
                    "Step 1/5 — program name, platform, engagement type",
                    "Langkah 1/5 — nama program, platform, tipe engagement",
                ),
                app.theme.title,
            )));
            field_line(&mut lines, 0, app.t("name", "nama"), &form.name);
            field_line(&mut lines, 1, "platform", &form.platform);
            field_line(
                &mut lines,
                2,
                app.t("engagement type", "tipe engagement"),
                &form.engagement_type,
            );
            lines.push(Line::from(""));
            lines.extend(wrap_styled_lines(
                app.t("platform: hackerone|bugcrowd|intigriti|immunefi|vdp|private|none (blank = none) · type: ←→ cycle bug-bounty|red-team|pentest|internal-audit|lab|learn", "platform: hackerone|bugcrowd|intigriti|immunefi|vdp|private|none (kosong = none) · tipe: ←→ bergilir bug-bounty|red-team|pentest|internal-audit|lab|learn"),
                inner_w,
                app.theme.dim,
            ));
        }
        2 => {
            lines.push(Line::from(Span::styled(
                app.t("Step 2/5 — allowlist / exclusions (one entry per line, live validation)", "Langkah 2/5 — allowlist / exclusions (satu entri per baris, validasi langsung)"),
                app.theme.title,
            )));
            multi_lines(
                &mut lines,
                0,
                "allowlist",
                &form.allowlist_text,
                "host, *.domain, URL, CIDR",
            );
            multi_lines(
                &mut lines,
                1,
                "exclusions",
                &form.exclusions_text,
                app.t("always win", "selalu menang"),
            );
            lines.extend(wrap_styled_lines(
                app.t("Enter = new entry · Tab = next field/step · no allow-all outside lab type", "Enter = entri baru · Tab = kolom/langkah berikutnya · tanpa allow-all di luar tipe lab"),
                inner_w,
                app.theme.dim,
            ));
        }
        3 => {
            lines.push(Line::from(Span::styled(
                app.t(
                    "Step 3/5 — rate limit + allowed risk classes",
                    "Langkah 3/5 — rate limit + kelas risiko yang diizinkan",
                ),
                app.theme.title,
            )));
            field_line(&mut lines, 0, "rate /min/target", &form.rate_text);
            lines.extend(wrap_styled_lines(
                &format!(
                    "{} {} (↑↓ + Space; {})",
                    if form.field == 1 { ">" } else { " " },
                    app.t("risk classes", "kelas risiko"),
                    app.t(
                        "none selected = all, approvals still apply",
                        "kosong = semua, persetujuan tetap berlaku"
                    )
                ),
                inner_w,
                if form.field == 1 {
                    app.theme.selected
                } else {
                    app.theme.title
                },
            ));
            for (i, (class, on)) in form.risk.iter().enumerate() {
                let text = format!(
                    "    {} [{}] {}",
                    if form.field == 1 && i == form.risk_idx {
                        ">"
                    } else {
                        " "
                    },
                    if *on { "x" } else { " " },
                    class
                );
                if form.field == 1 && i == form.risk_idx {
                    lines.push(Line::from(Span::styled(
                        fit(&text, inner_w),
                        app.theme.selected,
                    )));
                } else {
                    lines.push(Line::from(fit(&text, inner_w)));
                }
            }
            let selected: Vec<&str> = form
                .risk
                .iter()
                .filter(|(_, on)| *on)
                .map(|(class, _)| class.as_str())
                .collect();
            lines.extend(wrap_styled_lines(
                &if selected.is_empty() {
                    app.t("risk selection empty = ALL classes allowed by scope; approvals, scope, and rate still apply (not auto-approve)", "pilihan risiko kosong = SEMUA kelas diizinkan scope; persetujuan, scope, dan rate tetap berlaku (bukan auto-approve)").to_string()
                } else {
                    format!(
                        "{}: {} — {}",
                        app.t("risk selection", "pilihan risiko"),
                        selected.join(", "),
                        app.t(
                            "other classes are blocked by scope; approvals still apply",
                            "kelas lain diblokir scope; persetujuan tetap berlaku"
                        )
                    )
                },
                inner_w,
                app.theme.warn,
            ));
            lines.extend(wrap_styled_lines(
                app.t("presets (risk list focused): 1 safe (read-only+passive) · 2 standard (+network-active) · 3 all · 0 clear", "preset (daftar risiko fokus): 1 aman (read-only+passive) · 2 standar (+network-active) · 3 semua · 0 bersihkan"),
                inner_w,
                app.theme.dim,
            ));
            lines.extend(wrap_styled_lines(
                app.t(
                    "rate blank = config default · scope can only lower the rate",
                    "rate kosong = default config · scope hanya bisa menurunkan rate",
                ),
                inner_w,
                app.theme.dim,
            ));
        }
        4 => {
            lines.push(Line::from(Span::styled(
                app.t(
                    "Step 4/5 — research headers (optional) + User-Agent (optional)",
                    "Langkah 4/5 — research header (opsional) + User-Agent (opsional)",
                ),
                app.theme.title,
            )));
            lines.extend(wrap_styled_lines(
                app.t("Optional: leave blank unless the program requires a research header / User-Agent.", "Opsional: kosongkan kecuali program mewajibkan research header / User-Agent."),
                inner_w,
                app.theme.dim,
            ));
            multi_lines(
                &mut lines,
                0,
                app.t("headers (optional)", "header (opsional)"),
                &form.headers_text,
                app.t("Name: value per line", "Nama: nilai per baris"),
            );
            field_line(
                &mut lines,
                1,
                app.t("user-agent (opt)", "user-agent (ops)"),
                &form.user_agent,
            );
            lines.extend(wrap_styled_lines(
                app.t("header values never enter the model prompt/envelope/audit (names only) · adapters without a header channel stay unadvertised", "nilai header tidak pernah masuk prompt/envelope/audit model (hanya nama) · adapter tanpa kanal header tidak diiklankan"),
                inner_w,
                app.theme.dim,
            ));
        }
        _ => {
            lines.push(Line::from(Span::styled(
                app.t("Step 5/5 — preview TOML + diff (Enter saves: backup .toml.bak + atomic 0600)", "Langkah 5/5 — pratinjau TOML + diff (Enter simpan: backup .toml.bak + atomik 0600)"),
                app.theme.title,
            )));
            match &form.preview {
                None => {
                    lines.push(Line::from(app.t(
                        "building preview… (spinner in header/footer)",
                        "membangun pratinjau… (spinner di header/footer)",
                    )));
                }
                Some(preview) => {
                    lines.push(Line::from(fit(
                        &format!("{} · hash {}", preview.path, preview.hash),
                        inner_w,
                    )));
                    let mut body: Vec<String> = Vec::new();
                    body.push(
                        app.t(
                            "--- diff vs current file ---",
                            "--- diff vs file saat ini ---",
                        )
                        .to_string(),
                    );
                    body.extend(preview.diff_text.lines().map(|l| l.to_string()));
                    for warning in &preview.warnings {
                        body.push(format!("{}: {warning}", app.t("warning", "peringatan")));
                    }
                    body.push(
                        app.t("--- scope.toml preview ---", "--- pratinjau scope.toml ---")
                            .to_string(),
                    );
                    body.extend(preview.rendered.lines().map(|l| l.to_string()));
                    let reserved = lines.len() + 4;
                    let view_h = inner_h.saturating_sub(reserved).max(1);
                    let start = form.preview_scroll.min(body.len().saturating_sub(view_h));
                    for text in body.iter().skip(start).take(view_h) {
                        // sanitize_line trims; restore TOML indent.
                        let indent = text.len() - text.trim_start_matches(' ').len();
                        let shown = format!("{}{}", " ".repeat(indent.min(8)), sanitize_line(text));
                        lines.push(Line::from(fit(&shown, inner_w)));
                    }
                    if body.len() > view_h {
                        lines.push(Line::from(Span::styled(
                            format!(
                                "{} {}–{} {} {} {} · j/k/PgUp/PgDn {}",
                                app.t("showing", "menampilkan"),
                                start + 1,
                                (start + view_h).min(body.len()),
                                app.t("of", "dari"),
                                body.len(),
                                app.t("lines", "baris"),
                                app.t("scroll", "gulir")
                            ),
                            app.theme.dim,
                        )));
                    }
                }
            }
        }
    }
    // Live validation (steps 1-4; step 5 preview carries its own).
    if form.step < 5 {
        // Only this step's errors: e.g. the empty allowlist
        // (step 2) must not appear while still on step 1.
        let errors = form.visible_errors();
        let warnings = form.visible_warnings();
        for error in errors.iter().take(4) {
            lines.extend(wrap_styled_lines(
                &format!("error: {}", sanitize_line(error)),
                inner_w,
                app.theme.error,
            ));
        }
        if errors.len() > 4 {
            lines.push(Line::from(Span::styled(
                format!(
                    "(+{} {})",
                    errors.len() - 4,
                    app.t("more errors", "error lagi")
                ),
                app.theme.error,
            )));
        }
        for warning in warnings.iter().take(2) {
            lines.extend(wrap_styled_lines(
                &format!(
                    "{}: {}",
                    app.t("warning", "peringatan"),
                    sanitize_line(warning)
                ),
                inner_w,
                app.theme.warn,
            ));
        }
    }
    if let Some(activity) = app.activity_line() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            fit(&activity, inner_w),
            app.theme.title,
        )));
    } else if let Some(message) = &form.message {
        lines.push(Line::from(""));
        for text in sanitize_text(message).lines().take(4) {
            lines.extend(wrap_styled_lines(text, inner_w, app.theme.warn));
        }
    }
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(
                app,
                &format!("Scope Setup — {} {}/5", app.t("step", "langkah"), form.step),
            ))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

/// Engage creation wizard modal (active scope only). Review step
/// shows exactly what will be bound — scope name/hash/counts and
/// research-header *names* — never header values.
fn draw_engage_form(frame: &mut Frame, app: &App, area: Rect) {
    let Some(form) = &app.engage_form else { return };
    let rect = centered(area, 84, 62);
    let inner_w = rect.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    let scope_line = match &app.scope {
        Some(scope) => format!(
            "{}: {} · hash {} · allow {} · excl {} · {} {}",
            app.t("active scope", "scope aktif"),
            sanitize_line(
                scope
                    .name
                    .as_deref()
                    .unwrap_or(app.t("(unnamed)", "(tanpa nama)"))
            ),
            &scope.hash[..12.min(scope.hash.len())],
            scope.allowlist.len(),
            scope.exclusions.len(),
            app.t("research headers", "header riset"),
            if scope.required_headers.is_empty() {
                app.t("off", "mati").to_string()
            } else {
                format!(
                    "{} ({})",
                    app.t("ON", "AKTIF"),
                    scope
                        .required_headers
                        .iter()
                        .map(|(name, _)| sanitize_line(name))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        ),
        None => format!(
            "{}: {} — {}",
            app.t("active scope", "scope aktif"),
            app.t("NONE", "TIDAK ADA"),
            app.t(
                "press Esc, then s for Scope Setup",
                "tekan Esc, lalu s untuk Scope Setup"
            )
        ),
    };
    lines.extend(wrap_lines(&scope_line, inner_w));
    lines.push(Line::from(""));
    match form.step {
        1 => {
            lines.extend(wrap_lines(
                app.t("Step 1/3 — name this engagement (structured hunt container; creating it spends zero tokens and runs no tools).", "Langkah 1/3 — beri nama engagement ini (wadah hunt terstruktur; membuatnya nol token dan tidak menjalankan tool)."),
                inner_w,
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(format!("> {}: ", app.t("name", "nama")), app.theme.title),
                Span::styled(sanitize_line(&form.name), app.theme.input),
                Span::styled("_", app.theme.title),
            ]));
            lines.extend(wrap_lines(
                app.t("Example: example-program-2026. Enter/Ctrl-N next · Esc cancel (nothing created).", "Contoh: example-program-2026. Enter/Ctrl-N lanjut · Esc batal (belum dibuat)."),
                inner_w,
            ));
        }
        2 => {
            lines.extend(wrap_lines(
                app.t(
                    "Step 2/3 — engagement type and optional token budget.",
                    "Langkah 2/3 — tipe engagement dan budget token opsional.",
                ),
                inner_w,
            ));
            lines.push(Line::from(""));
            let type_marker = if form.field == 0 { ">" } else { " " };
            lines.extend(wrap_lines(
                &format!(
                    "{type_marker} {}: < {} >  (←→ {}: {})",
                    app.t("engagement type", "tipe engagement"),
                    sanitize_line(&form.engagement_type),
                    app.t("choose", "pilih"),
                    SCOPE_ENGAGEMENT_TYPES.join(" | ")
                ),
                inner_w,
            ));
            let budget_marker = if form.field == 1 { ">" } else { " " };
            lines.push(Line::from(vec![
                Span::styled(
                    format!(
                        "{budget_marker} {}: ",
                        app.t("budget tokens (optional)", "budget token (opsional)")
                    ),
                    app.theme.title,
                ),
                Span::styled(
                    if form.budget_text.is_empty() {
                        app.t(
                            "(empty = no engagement cap; task/session caps still apply)",
                            "(kosong = tanpa batas engagement; batas task/sesi tetap berlaku)",
                        )
                        .to_string()
                    } else {
                        sanitize_line(&form.budget_text)
                    },
                    app.theme.input,
                ),
            ]));
            lines.extend(wrap_lines(
                app.t("Tab switches type/budget · Enter/Ctrl-N review · Esc back. Type sets the discipline/mode; it never widens scope.", "Tab pindah tipe/budget · Enter/Ctrl-N tinjau · Esc kembali. Tipe mengatur disiplin/mode; tidak pernah memperluas scope."),
                inner_w,
            ));
        }
        _ => {
            lines.extend(wrap_lines(
                app.t("Step 3/3 — review. Enter creates this engagement bound to the active scope above.", "Langkah 3/3 — tinjau. Enter membuat engagement ini terikat ke scope aktif di atas."),
                inner_w,
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "{}: {}",
                app.t("name", "nama"),
                sanitize_line(&form.name)
            )));
            lines.push(Line::from(format!(
                "{}: {}",
                app.t("engagement type", "tipe engagement"),
                sanitize_line(&form.engagement_type)
            )));
            lines.push(Line::from(format!(
                "budget: {}",
                form.budget_tokens()
                    .map(|b| format!("{b} {}", app.t("tokens", "token")))
                    .unwrap_or_else(|| {
                        app.t(
                            "no engagement cap (task/session caps still apply)",
                            "tanpa batas engagement (batas task/sesi tetap berlaku)",
                        )
                        .into()
                    })
            )));
            if let Some(scope) = &app.scope {
                lines.extend(wrap_lines(
                    &format!(
                        "{}: {} (hash {}…) · platform {} · allowlist {} · exclusions {} ({})",
                        app.t("bound scope", "scope terikat"),
                        sanitize_line(
                            scope
                                .name
                                .as_deref()
                                .unwrap_or(app.t("(unnamed)", "(tanpa nama)"))
                        ),
                        &scope.hash[..12.min(scope.hash.len())],
                        sanitize_line(
                            scope
                                .platform
                                .as_deref()
                                .unwrap_or(app.t("none", "tidak ada"))
                        ),
                        scope.allowlist.len(),
                        scope.exclusions.len(),
                        app.t("exclusions always win", "exclusions selalu menang")
                    ),
                    inner_w,
                ));
            }
            lines.extend(wrap_lines(
                app.t("Next after create: Agent (2) for a first target; coverage/intents/chains fill in here as work is recorded. Approvals and scope checks are unchanged. Esc back to edit.", "Setelah dibuat: Agent (2) untuk target pertama; coverage/intent/chain terisi di sini saat pekerjaan tercatat. Persetujuan dan cek scope tidak berubah. Esc kembali untuk edit."),
                inner_w,
            ));
        }
    }
    for error in form.step_errors().iter().take(3) {
        lines.extend(wrap_styled_lines(
            &format!("error: {}", sanitize_line(error)),
            inner_w,
            app.theme.error,
        ));
    }
    if let Some(activity) = app.activity_line() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            fit(&activity, inner_w),
            app.theme.title,
        )));
    } else if let Some(message) = &form.message {
        lines.push(Line::from(""));
        for wrapped in wrap_conversation_line(&sanitize_line(message), inner_w) {
            lines.push(Line::from(Span::styled(wrapped, app.theme.warn)));
        }
    }
    let title = format!(
        " {} — {} {}/3 ",
        app.t("Create engagement", "Buat engagement"),
        app.t("step", "langkah"),
        form.step
    );
    let modal_block = Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.modal_border)
        .title(Span::styled(title, app.theme.title));
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(modal_block)
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_confirm(frame: &mut Frame, app: &App, area: Rect) {
    let Some(confirm) = &app.confirm else { return };
    let rect = centered(area, 84, 40);
    let lines = vec![
        Line::from(Span::styled(
            format!("{} — {}", sanitize_line(&confirm.title), app.t("default is KEEP (deny)", "default SIMPAN (tolak)")),
            app.theme.warn,
        )),
        Line::from(""),
        Line::from(sanitize_line(&confirm.body)),
        Line::from(""),
        Line::from(format!(" [y {}]  [n/Esc {}] ", app.t("confirm", "konfirmasi"), app.t("keep", "simpan"))),
        Line::from(Span::styled(
            app.t("Enter/Space never confirm · paste/mouse cannot confirm · keys arm 300 ms after open", "Enter/Space tidak pernah konfirmasi · paste/mouse tidak bisa konfirmasi · tombol aktif 300 ms setelah terbuka"),
            app.theme.dim,
        )),
    ];
    let modal_block = Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.modal_border)
        .title(Span::styled(
            format!(" {} ", app.t("Confirm", "Konfirmasi")),
            app.theme.warn,
        ));
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(modal_block)
            .wrap(Wrap { trim: false }),
        rect,
    );
}

/// Render to a string via TestBackend (snapshot tests + first-frame
/// measurement). Mono or themed per `app.theme`.
pub fn render_to_string(app: &App, width: u16, height: u16) -> String {
    let backend = ratatui::backend::TestBackend::new(width, height);
    let mut terminal = ratatui::Terminal::new(backend).expect("test backend");
    terminal.draw(|frame| draw(frame, app)).expect("test draw");
    let buffer = terminal.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}
