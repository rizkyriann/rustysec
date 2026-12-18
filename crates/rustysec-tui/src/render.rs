//! Rendering (Phase 9 §6, §8). Immediate-mode ratatui widgets over
//! `App` state; every untrusted string is sanitized before it
//! reaches a cell (§8.3). Severity/status always render as text
//! labels, never color alone (D9-8).

use crate::app::{
    App, ApprovalChoice, FINDING_STATUSES, FormKind, PROVIDER_PRESETS, Screen, tab_label,
};
use crate::data::cost_label;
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
            Line::from("Terminal too small (need at least 60x15; 80x24 recommended)."),
            Line::from(
                "Resize, or use the CLI: usage / session list / findings list / tools doctor / report.",
            ),
            Line::from("q quits."),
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
    if app.confirm.is_some() {
        draw_confirm(frame, app, area);
    }
    if app.current_approval().is_some() {
        draw_approval(frame, app, area);
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let h = &app.header;
    let activity = app
        .activity_line()
        .map(|line| format!(" · {line}"))
        .unwrap_or_default();
    let text = format!(
        " RustySec{activity} · {} · {} · scope: {} · session: {} · {}",
        sanitize_line(&h.mode),
        sanitize_line(&h.autonomy),
        sanitize_line(&h.scope_label),
        sanitize_line(&h.session_label),
        sanitize_line(&h.model_label),
    );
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
            Span::styled(tab_label(*s), style)
        })
        .collect();
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn footer_text(app: &App) -> String {
    if let Some(activity) = app.activity_line() {
        return if app.agent_running {
            format!(
                " {activity} · Esc/Ctrl-C cancel · task {}/{} session {}/{} tokens",
                app.agent_task_used,
                app.header.budget_task,
                app.agent_session_used,
                app.header.budget_session
            )
        } else {
            format!(" {activity} · please wait")
        };
    }
    if let Some(msg) = &app.status_msg {
        return format!(" {msg}");
    }
    if let Some(form) = &app.scope_form {
        return match form.step {
            1 => " Scope Setup step 1/5: Tab/Enter field · ←→ engagement type · Ctrl-N next · Esc cancel (nothing written)"
                .to_string(),
            2 => " Scope Setup step 2/5: Enter new entry · Tab allowlist/exclusions/next · live validation · Ctrl-N next · Esc back"
                .to_string(),
            3 => " Scope Setup step 3/5: rate, then Tab to risk classes (↑↓ + Space; none = all) · Ctrl-N next · Esc back"
                .to_string(),
            4 => " Scope Setup step 4/5: headers optional (only if program requires) · Tab to User-Agent (optional) · Ctrl-N preview · Esc back"
                .to_string(),
            _ => " Scope Setup step 5/5: j/k scroll preview+diff · Enter save (backup + atomic 0600) · Esc back"
                .to_string(),
        };
    }
    if let Some(form) = &app.provider_form {
        return if form.step == 2 {
            " Provider Setup step 2/2: type to filter · ↑↓ choose · Tab manual/list · Enter/Ctrl-S save model for all tiers · Esc back"
                .to_string()
        } else {
            " Provider Setup step 1/2: Alt+1-4 / Shift-Tab preset · Tab/↑↓ field · Enter/Ctrl-T fetch models · F2 show/hide key · Esc cancel"
                .to_string()
        };
    }
    if app.form.is_some() {
        return " form: Enter apply · Esc cancel · Tab cycle/toggles".to_string();
    }
    if app.input_active() {
        return match app.screen {
            Screen::Agent => {
                " TYPING: Enter send · Esc navigation · Ctrl-A/E start/end · Ctrl-U/K delete before/after · Ctrl-O details · Ctrl-C quit"
                    .to_string()
            }
            Screen::Scope => " Enter test target · Esc back · Ctrl-C quit".to_string(),
            _ => format!(
                " filter: {}_ · Enter keep · Esc clear · Ctrl-C quit",
                sanitize_line(&app.filter)
            ),
        };
    }
    let remaining = app
        .header
        .budget_task
        .saturating_sub(app.dashboard.latest_task_used);
    let filter_note = if app.filter.is_empty() {
        String::new()
    } else {
        format!(" · filter: {}", sanitize_line(&app.filter))
    };
    let actions = match app.screen {
        Screen::Dashboard => {
            if app.scope.is_none() && app.inactive_scope_path.is_some() && app.provider_ready() {
                " · Enter/e use found scope · p provider · s scope setup"
            } else if app.scope.is_none() && app.inactive_scope_path.is_some() {
                " · Enter provider first · e use found scope · s scope setup"
            } else {
                " · Enter next step · p provider · s scope"
            }
        }
        Screen::Scope => {
            if app.scope.is_none() && app.inactive_scope_path.is_some() {
                " · e use found scope · s scope setup · Enter/i test target"
            } else {
                " · s scope setup · Enter/i test target"
            }
        }
        Screen::Sessions => " · R resume e rename A archive D delete x export",
        Screen::Findings => " · t status v validate x export",
        Screen::Auth => " · D forget (add via CLI auth add)",
        Screen::Report => " · t type f format x export",
        Screen::Engagement => {
            " · Enter proof/chains A approve intent S skip c/x/l interest pause [ ] engagement"
        }
        Screen::Agent => {
            " · NAVIGATION: i/Enter type · w web scan · a local audit · s scope · Ctrl-O details"
        }
        _ => "",
    };
    format!(
        " 1-9/Tab screens · j/k move · / filter · r refresh · ? help · q quit{actions} · task budget remaining {remaining}{filter_note}"
    )
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    frame.render_widget(Paragraph::new(footer_text(app)).style(app.theme.dim), area);
}

fn block<'a>(app: &App, title: &'a str) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.border)
        .title(Span::styled(format!(" {title} "), app.theme.title))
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
        draw_lines(
            frame,
            app,
            area,
            "Engagement (Wave F)",
            vec![
                Line::from("no engagements yet"),
                Line::from(
                    "create one: rustysec engagement new --name <name> --scope-file scope.toml --type bug-bounty",
                ),
                Line::from(
                    "then: rustysec hunt --scope scope.toml --engagement <name> --define <target> --impact ato --select idor --route wide",
                ),
                Line::from("browsing spends zero tokens"),
            ],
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
            "Engagement proof/chains — Esc back",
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
        "Engagement synthesis (deterministic, zero tokens)",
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
            "Prioritized intents",
            vec![Line::from(
                "no open intents (hunt proposes from coverage gaps)",
            )],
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
                        "next: press p (or Enter) in the Provider panel above — endpoint + API token, then pick a model.",
                        inner_w,
                    ));
                    guidance.extend(wrap_lines(
                        "browsing is offline and spends zero tokens",
                        inner_w,
                    ));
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
                            "next: press s (or Enter) in the Scope panel above — create scope.toml; network stays blocked until then.",
                            inner_w,
                        ));
                    }
                    guidance.extend(wrap_lines(
                        "browsing is offline and spends zero tokens",
                        inner_w,
                    ));
                }
                OnboardingStep::FirstTarget => {
                    guidance.extend(wrap_lines(
                        "next: Enter opens Agent; the example is a placeholder only. Nothing is sent automatically.",
                        inner_w,
                    ));
                    guidance.extend(wrap_lines(
                        &format!("example: {}", app.example_prompt()),
                        inner_w,
                    ));
                    guidance.extend(wrap_lines(
                        "w = web scan · a = local audit · approvals ask before risky actions",
                        inner_w,
                    ));
                }
                OnboardingStep::Done => {}
            }
            if app.onboarding_step() != OnboardingStep::Done {
                let mark = |done: bool| if done { "[x]" } else { "[ ]" };
                guidance.push(Line::from(""));
                guidance.extend(wrap_lines(
                    &format!(
                        "{} Provider — endpoint + API token + model (p)",
                        mark(app.provider_ready())
                    ),
                    inner_w,
                ));
                guidance.extend(wrap_lines(
                    &format!(
                        "{} Scope — authorized targets in scope.toml ({})",
                        mark(app.scope_ready()),
                        if app.inactive_scope_path.is_some() {
                            "e use found / s edit"
                        } else {
                            "s"
                        }
                    ),
                    inner_w,
                ));
                guidance.extend(wrap_lines(
                    &format!(
                        "{} First target — Agent example, nothing auto-sent (Enter)",
                        mark(app.first_target_done())
                    ),
                    inner_w,
                ));
            }
            if !d.db_present {
                lines.append(&mut guidance);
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
                    "no sessions yet — press 2 for Agent, w web scan, a local audit".to_string(),
                ));
                lines.push(line(
                    "browsing is offline and spends zero tokens".to_string(),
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
                let cost = cost_label(d.pricing_configured, d.all_time_cost_usd, 4);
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
                // Very large totals: drop cached before the cost
                // label gets clipped.
                lines.push(line(if io_line.chars().count() <= inner_w {
                    io_line
                } else {
                    format!("in={} out={} {cost}", d.all_time_input, d.all_time_output)
                }));
                if inner_h > lines.len() {
                    lines.push(line(format!(
                        "cache entries={} hits={} bytes={}",
                        d.cache_entries, d.cache_hits, d.cache_bytes
                    )));
                }
            }
            if d.db_present {
                lines.append(&mut guidance);
            }
            ("Overview / Usage".to_string(), lines)
        }
        DashPanel::Budget => {
            let remaining = |used: u64, cap: u64| {
                if cap == 0 {
                    format!("{used} used · no cap")
                } else {
                    format!(
                        "{} left of {cap} ({}%)",
                        cap.saturating_sub(used),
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
                    "session {}",
                    remaining(d.latest_session_used, app.header.budget_session)
                )),
            ];
            if app.header.budget_phases.is_empty() {
                lines.push(line(
                    "no per-phase caps — task/session caps still apply".to_string(),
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
            ("Budget".to_string(), lines)
        }
        DashPanel::Findings => {
            let title = format!(
                "Findings ({} loaded, cap {})",
                app.findings.len(),
                crate::data::FINDING_CAP
            );
            if app.findings.is_empty() {
                return (
                    title,
                    vec![
                        line("none yet — findings appear only with evidence".to_string()),
                        line(if app.provider_ready() && app.scope_ready() {
                            "next: Agent (2), w web scan, a local audit".to_string()
                        } else {
                            "next: Agent (2) when setup is ready".to_string()
                        }),
                        line("severity and status counts will appear here".to_string()),
                    ],
                );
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
                        "no engagement yet — optional structured hunt".to_string(),
                    ));
                    lines.push(line(
                        "next: Agent (2) for a first target, or Engage (9)".to_string(),
                    ));
                    if app.coverage.phases.is_empty() {
                        lines.push(line("coverage: no phase data yet".to_string()));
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
            ("Engagement / Coverage".to_string(), lines)
        }
        DashPanel::Sessions => {
            if d.recent_sessions.is_empty() {
                return (
                    "Recent Sessions".to_string(),
                    vec![
                        line("none yet — your first Agent task creates one".to_string()),
                        line(if app.provider_ready() && app.scope_ready() {
                            "next: Agent (2) sends the first task".to_string()
                        } else {
                            "next: finish setup above, then Agent (2)".to_string()
                        }),
                        line("task history and token usage will appear here".to_string()),
                    ],
                );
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
            ("Recent Sessions".to_string(), lines)
        }
        DashPanel::Tools => match &app.tools {
            // Never probe versions from the dashboard: that stays
            // lazy on first Tools-tab entry, as before.
            None => (
                "Tools".to_string(),
                vec![
                    line("not probed yet".to_string()),
                    line("open the Tools tab (5) to probe versions".to_string()),
                ],
            ),
            Some(tools) => {
                let external: Vec<_> = tools.iter().filter(|t| t.binary != "built-in").collect();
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
                let mut lines = vec![
                    line(format!(
                        "READY external {}/{} · built-in {built_in} · OPTIONAL missing {}",
                        ready.len(),
                        external.len(),
                        missing.len()
                    )),
                    line(format!(
                        "missing: {}",
                        if missing.is_empty() {
                            "none".to_string()
                        } else {
                            join_fit(&missing, inner_w.saturating_sub(9))
                        }
                    )),
                ];
                if inner_h > 2 && !missing.is_empty() {
                    lines.push(line(
                        "beginner first installs: httpx, katana, nuclei (Tools 5)".to_string(),
                    ));
                } else if inner_h > 2 && !ready.is_empty() {
                    lines.push(line(format!(
                        "ready: {}",
                        join_fit(&ready, inner_w.saturating_sub(7))
                    )));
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
    if p.needs_setup() {
        lines.extend(wrap_lines(
            "Press p: enter the provider endpoint + API token, then pick a model from its list.",
            inner_w,
        ));
        lines.extend(wrap_lines(
            "The token is stored separately (0600), never in config.toml. No file editing.",
            inner_w,
        ));
        lines.extend(wrap_lines(
            &format!("Or set {} in the environment instead.", p.api_key_env),
            inner_w,
        ));
    } else {
        lines.extend(wrap_lines(
            &format!(
                "ready · model {} · endpoint {}",
                sanitize_line(&p.model_label()),
                sanitize_line(&p.base_url)
            ),
            inner_w,
        ));
        lines.extend(wrap_lines(
            &format!(
                "api key: set (source: {}) · stored separately (0600)",
                p.key_source
            ),
            inner_w,
        ));
        lines.extend(wrap_lines(
            "done · press p only to change endpoint/token/model",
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
        "Provider Setup — ACTION NEEDED (p)"
    } else {
        "Provider — ready (p)"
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
            "Scope — ready (s)",
            [
                format!(
                    "{} · hash {}",
                    sanitize_line(s.name.as_deref().unwrap_or("(unnamed)")),
                    &s.hash[..12.min(s.hash.len())]
                ),
                format!(
                    "allow {} · excl {} · rate {} · research headers {}",
                    s.allowlist.len(),
                    s.exclusions.len(),
                    s.rate_limit_per_target_per_minute
                        .map(|r| format!("{r}/min"))
                        .unwrap_or_else(|| "default".to_string()),
                    if s.required_headers.is_empty() {
                        "off".to_string()
                    } else {
                        format!("ON ({})", s.required_headers.len())
                    }
                ),
                "done · s edits with preview + diff before save".to_string(),
            ]
            .iter()
            .flat_map(|t| wrap_lines(t, inner_w))
            .collect(),
        ),
        None if app.inactive_scope_path.is_some() => (
            if app.provider_ready() {
                "Scope found — inactive (Enter/e use · s setup)"
            } else {
                "Scope found — inactive (e use · s setup)"
            },
            [
                format!(
                    "Found {} but it is NOT active or enforced yet.",
                    sanitize_line(app.inactive_scope_path.as_deref().unwrap_or(""))
                ),
                if app.provider_ready() {
                    "Enter/e activates it for the next submit · s creates/edits instead."
                } else {
                    "e activates it for the next submit · s creates/edits instead."
                }
                .to_string(),
                "Check it is your authorized scope. Scope is enforcement, not legal permission."
                    .to_string(),
            ]
            .iter()
            .flat_map(|t| wrap_lines(t, inner_w))
            .collect(),
        ),
        None if needed => (
            "Scope Setup — ACTION NEEDED (s)",
            [
                format!("Press s to create {} — no TOML by hand.", app.scope_path),
                "Declare authorized targets, exclusions, rate limit, research headers.".to_string(),
                "Network blocked until then. Scope is enforcement, not legal permission."
                    .to_string(),
            ]
            .iter()
            .flat_map(|t| wrap_lines(t, inner_w))
            .collect(),
        ),
        None => (
            "Scope — optional here (s)",
            [
                "No scope loaded · network work blocked.".to_string(),
                format!("Press s to create {} when you need one.", app.scope_path),
                "Scope is enforcement, not legal permission.".to_string(),
            ]
            .iter()
            .flat_map(|t| wrap_lines(t, inner_w))
            .collect(),
        ),
    };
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
    let strip_h = if area.height < 16 {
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
                .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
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
        // Medium (incl. 80x24): 2x3 grid.
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(38),
                Constraint::Percentage(33),
                Constraint::Percentage(29),
            ])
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
    let mut lines = vec![
        Line::from(Span::styled(
            "Auth profiles (label/kind/expiry/hosts only; header values are never rendered)",
            app.theme.title,
        )),
        Line::from(
            "Add with CLI: rustysec --scope scope.toml auth add <label> (material via stdin/--from-file only).",
        ),
        Line::from(
            "Use in the web scan form (w on Agent, Tab to auth label) or CLI scan/chat --auth <label>.",
        ),
        Line::from(""),
    ];
    if app.auth_profiles.is_empty() {
        lines.push(Line::from("No auth profiles yet — this is optional."));
        lines.push(Line::from(
            "Next only if a target needs login: add one with the CLI command above; never paste cookies here.",
        ));
    }
    for (i, row) in app.auth_profiles.iter().enumerate() {
        lines.push(Line::from(format!(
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
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(
        "D forget selected profile (destructive confirm) · r refresh",
    ));
    draw_lines(
        frame,
        app,
        area,
        "Auth",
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
    if app.show_agent_details {
        let inner_w = area.width.saturating_sub(2) as usize;
        let mut lines: Vec<Line> = Vec::new();
        if app.agent_details.is_empty() {
            lines.push(Line::from(Span::styled(
                "no task details yet — send a message or run w/a; details appear here",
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
            "Details (Ctrl-O stats)",
            lines,
            usize::MAX / 2,
        );
        return;
    }

    let (task_used, session_used) = if app.agent_task_used > 0 || app.agent_running {
        (app.agent_task_used, app.agent_session_used)
    } else {
        (
            app.dashboard.latest_task_used,
            app.dashboard.latest_session_used,
        )
    };
    let state = match app.activity_line() {
        Some(activity) => activity,
        None => "idle".to_string(),
    };
    let last = if app.last_usage_phase.is_some() {
        format!(
            "last in {} · out {} · cached {}{}",
            app.last_input_tokens,
            app.last_output_tokens,
            app.last_cached_tokens,
            if app.last_usage_estimated {
                " (est.)"
            } else {
                ""
            }
        )
    } else {
        "last in - · out - · cached -".to_string()
    };
    let lines = if compact {
        vec![
            Line::from(format!(
                "{state} · task {task_used}/{} · session {session_used}/{}",
                app.header.budget_task, app.header.budget_session
            )),
            Line::from(format!(
                "{last} · {} · Ctrl-O details",
                cost_label(app.last_pricing_configured, app.last_cost_usd, 6)
            )),
            Line::from(format!(
                "session {} · {}",
                sanitize_line(&app.header.session_label),
                sanitize_line(&app.header.model_label)
            )),
        ]
    } else {
        let mut lines = vec![
            Line::from(Span::styled(format!("state: {state}"), app.theme.title)),
            Line::from(format!(
                "session: {}",
                sanitize_line(&app.header.session_label)
            )),
            Line::from(format!("model: {}", sanitize_line(&app.header.model_label))),
            Line::from(format!(
                "mode: {} · {}",
                sanitize_line(&app.header.mode),
                sanitize_line(&app.header.autonomy)
            )),
            Line::from(format!("scope: {}", sanitize_line(&app.header.scope_label))),
            Line::from(format!(
                "research headers: {}",
                match &app.scope {
                    Some(scope) if !scope.required_headers.is_empty() => format!(
                        "ON ({})",
                        scope
                            .required_headers
                            .iter()
                            .map(|(name, _)| sanitize_line(name))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    Some(_) => "off (none in scope)".to_string(),
                    None => "off (no scope)".to_string(),
                }
            )),
            Line::from(""),
            Line::from(Span::styled("tokens", app.theme.title)),
            Line::from(format!(
                "task    {}",
                gauge(task_used, app.header.budget_task, 10)
            )),
            Line::from(format!(
                "session {}",
                gauge(session_used, app.header.budget_session, 10)
            )),
            Line::from(last),
            Line::from(cost_label(
                app.last_pricing_configured,
                app.last_cost_usd,
                6,
            )),
        ];
        if let (Some(segments), Some(est)) = (app.context_segments, app.context_est_tokens) {
            lines.push(Line::from(format!("context {segments} seg · ~{est} tok")));
        }
        if let Some(class) = &app.classification_line {
            lines.push(Line::from(format!("class: {}", sanitize_line(class))));
        }
        if let Some(routed) = &app.routing_line {
            lines.push(Line::from(format!("routed: {}", sanitize_line(routed))));
        }
        if let Some(done) = &app.last_termination {
            lines.push(Line::from(format!(
                "last task: {} · tools {} · blocked {} · cache {}",
                sanitize_line(done),
                app.last_tool_calls,
                app.last_blocked_calls,
                app.last_cache_hits
            )));
        }
        if let Some(budget) = &app.last_budget_line {
            lines.push(Line::from(Span::styled(
                format!("budget: {}", sanitize_line(budget)),
                app.theme.warn,
            )));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Ctrl-O task details",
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
    draw_lines(frame, app, area, "Stats", lines, 0);
}

fn draw_agent_safety_banner(frame: &mut Frame, app: &App, area: Rect) {
    let width = area.width as usize;
    let (line1, line2, style) = match &app.scope {
        Some(scope) => {
            let program = scope
                .name
                .as_deref()
                .or(scope.platform.as_deref())
                .unwrap_or("(unnamed program)");
            let headers = if scope.required_headers.is_empty() {
                "research headers: OFF".to_string()
            } else {
                format!(
                    "research headers: ON ({})",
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
                        "SAFETY {} · {} · scope {}/{} · headers {} · network in-scope only",
                        fit(&sanitize_line(program), 18),
                        sanitize_line(&app.header.mode),
                        scope.allowlist.len(),
                        scope.exclusions.len(),
                        if scope.required_headers.is_empty() {
                            "OFF"
                        } else {
                            "ON"
                        }
                    ),
                    "Authorized targets only · exclusions win · risky actions ask approval"
                        .to_string(),
                    app.theme.ok,
                )
            } else {
                (
                    format!(
                        " SAFETY · program: {} · mode: {}/{} · scope: {} allow / {} excl · {} · network: in-scope only",
                        sanitize_line(program),
                        sanitize_line(&app.header.mode),
                        sanitize_line(&app.header.autonomy),
                        scope.allowlist.len(),
                        scope.exclusions.len(),
                        headers
                    ),
                    " Only test targets you are authorized to test. Exclusions win; risky actions ask approval; header values stay hidden."
                        .to_string(),
                    app.theme.ok,
                )
            }
        }
        None => {
            if width < 100 {
                (
                    format!(
                        "SAFETY not set · {} · scope NONE · headers OFF · network BLOCKED",
                        sanitize_line(&app.header.mode)
                    ),
                    "Press s for Scope Setup · local audit (a) sends no target traffic".to_string(),
                    app.theme.warn,
                )
            } else {
                (
                    format!(
                        " SAFETY · program: not set · mode: {}/{} · scope: NONE · research headers: OFF · network: BLOCKED",
                        sanitize_line(&app.header.mode),
                        sanitize_line(&app.header.autonomy)
                    ),
                    " Press s for Scope Setup before network work. Local audit (a) does not send target traffic."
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
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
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
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(3),
                Constraint::Length(if app.show_agent_details { 7 } else { 5 }),
            ])
            .split(rows[1]);
        (split[0], split[1], true)
    };

    let inner_w = conversation_area.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    if app.scrollback.is_empty() {
        use crate::app::OnboardingStep;
        lines.push(Line::from(Span::styled(
            "No messages yet — start here:",
            app.theme.title,
        )));
        match app.onboarding_step() {
            OnboardingStep::Provider => lines.push(Line::from(Span::styled(
                "Provider not set: press 1, then p to connect the AI model.",
                app.theme.warn,
            ))),
            OnboardingStep::Scope => lines.push(Line::from(Span::styled(
                "Scope not set: press s to declare authorized targets before network work.",
                app.theme.warn,
            ))),
            OnboardingStep::FirstTarget | OnboardingStep::Done if app.agent_prompt.is_empty() => {
                for wrapped in wrap_conversation_line(
                    &format!(
                        "Example placeholder (not input, not sent): {}",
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
            "i/Enter type · w web scan · a local audit · s Scope Setup · Ctrl-O details",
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
        Some(activity) => format!("Conversation ({activity})"),
        None => "Conversation".to_string(),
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
    let prompt_title = if prompt_focused {
        "[TYPING] Message — Enter send · Esc navigation"
    } else {
        "[NAVIGATION] Message — press i or Enter to type"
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
                        format!("Example (placeholder, not sent): {}", app.example_prompt())
                    } else {
                        format!("Press i/Enter to type. Example: {}", app.example_prompt())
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
            draw_lines(
                frame,
                app,
                list_area,
                &title,
                if app.sessions.is_empty() {
                    vec![
                        Line::from("No sessions yet."),
                        Line::from(
                            "Next: Dashboard (1) — Provider and Scope panels guide setup, then send the first Agent message.",
                        ),
                    ]
                } else {
                    vec![Line::from(
                        "No sessions match this filter — press Esc to clear it.",
                    )]
                },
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
                lines.push(Line::from(Span::styled("Tasks", app.theme.title)));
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
        draw_lines(frame, app, detail, "Session detail — Esc back", lines, 0);
    }
}

/// Candidates section under the findings list: hypotheses/signals
/// that are not findings yet, with state/class/signal/next step.
fn draw_candidates(frame: &mut Frame, app: &App, area: Rect) {
    let inner_w = area.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    if app.candidates.is_empty() {
        lines.push(Line::from(
            "none yet — suspicious signals appear here as candidates before they can become findings",
        ));
    } else {
        for candidate in &app.candidates {
            lines.push(Line::from(fit(
                &format!(
                    "{} [{} / {}] {} — signal: {} · next: {}",
                    sanitize_line(&candidate.id),
                    sanitize_line(&candidate.state),
                    sanitize_line(&candidate.class),
                    sanitize_line(&candidate.title),
                    sanitize_line(&candidate.signal),
                    sanitize_line(&candidate.next_step)
                ),
                inner_w,
            )));
        }
    }
    draw_lines(
        frame,
        app,
        area,
        &format!(
            "Candidates — not findings yet ({}; proof required)",
            app.candidates.len()
        ),
        lines,
        0,
    );
}

fn draw_findings(frame: &mut Frame, app: &App, area: Rect) {
    let (list_area, detail_area) = list_detail_areas(area, app.detail_open);
    // Findings list on top, candidates section below it.
    let (findings_area, candidates_area) = if list_area.height >= 10 {
        let candidates_h = (list_area.height / 3).clamp(4, 8);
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
                        Line::from(
                            "No findings yet — RustySec records findings only with evidence.",
                        ),
                        Line::from("Next: Agent (2), w for a web scan, or a for a local audit."),
                    ]
                } else {
                    vec![Line::from(
                        "No findings match this filter — press Esc to clear it.",
                    )]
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
        draw_lines(frame, app, detail, "Finding detail — Esc back", lines, 0);
    }
}

fn draw_tools(frame: &mut Frame, app: &App, area: Rect) {
    let (list_area, detail_area) = list_detail_areas(area, app.detail_open);
    match &app.tools {
        None => draw_lines(
            frame,
            app,
            area,
            "Tools doctor",
            vec![Line::from("probing tool versions… (r refresh)")],
            0,
        ),
        Some(tools) => {
            if detail_area != Some(area) || !app.detail_open {
                // Grouped: ready (built-in + installed) first,
                // optional missing second (filtered_tools order).
                let ready = tools.iter().filter(|t| t.available).count();
                let built_in = tools.iter().filter(|t| t.binary == "built-in").count();
                let missing = tools.len() - ready;
                let (summary_area, tools_area) = if list_area.height >= 12 {
                    let chunks = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([Constraint::Length(7), Constraint::Min(3)])
                        .split(list_area);
                    (Some(chunks[0]), chunks[1])
                } else {
                    (None, list_area)
                };
                if let Some(summary_area) = summary_area {
                    draw_lines(
                        frame,
                        app,
                        summary_area,
                        "Tools — ready vs optional",
                        vec![
                            Line::from(format!(
                                "READY: {ready} (built-in {built_in} + installed external {}) · OPTIONAL MISSING: {missing}",
                                ready - built_in.min(ready)
                            )),
                            Line::from(
                                "Beginner recommendation: install httpx, katana, and nuclei first — they cover probing, crawling, and template checks.",
                            ),
                            Line::from(
                                "Missing optional tools are okay and never auto-installed; built-ins keep working.",
                            ),
                            Line::from(sanitize_line(
                                app.tools_wordlist.as_deref().unwrap_or(
                                    "Fuzzing requires ffuf + SecLists (sudo apt install seclists ffuf) or a custom wordlist.",
                                ),
                            )),
                            Line::from(
                                "New users: install SecLists before fuzzing; RustySec has no bundled wordlist and never downloads one.",
                            ),
                        ],
                        0,
                    );
                }
                let rows: Vec<Line> = app
                    .filtered_tools()
                    .iter()
                    .map(|&i| {
                        let t = &tools[i];
                        Line::from(format!(
                            "{:<16} {:<16} {:<10} {:<16} {:<16} {}",
                            if t.available {
                                if t.binary == "built-in" {
                                    "READY built-in"
                                } else {
                                    "READY installed"
                                }
                            } else {
                                "OPTIONAL missing"
                            },
                            sanitize_line(&t.tool),
                            sanitize_line(&t.binary),
                            sanitize_line(&t.risk_class),
                            sanitize_line(&t.cache_class),
                            sanitize_line(&t.availability)
                        ))
                    })
                    .collect();
                if rows.is_empty() {
                    draw_lines(
                        frame,
                        app,
                        tools_area,
                        "Tools doctor (r re-probe, Enter detail)",
                        vec![
                            Line::from("No tools match this filter — press Esc to clear it."),
                            Line::from(
                                "Missing optional tools are okay; RustySec never auto-installs them.",
                            ),
                        ],
                        0,
                    );
                } else {
                    draw_list(
                        frame,
                        app,
                        tools_area,
                        "Tools doctor — READY first, OPTIONAL missing below (r re-probe, Enter detail)",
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
                    lines.push(Line::from("RustySec never auto-installs tools (SEC-12)."));
                }
                draw_lines(frame, app, detail, "Tool detail — Esc back", lines, 0);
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
            lines.push(Line::from(
                "Network-active work without a declared scope is blocked by the gate.",
            ));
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
            lines.push(Line::from(Span::styled("Allowlist", app.theme.title)));
            for entry in &s.allowlist {
                lines.push(Line::from(format!("  {}", sanitize_line(entry))));
            }
            lines.push(Line::from(Span::styled(
                "Exclusions (always win)",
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
        "Scope viewer + matcher test",
        lines,
        app.scroll[Screen::Scope.index()],
    );
}

fn draw_report(frame: &mut Frame, app: &App, area: Rect) {
    let r = &app.report;
    let mut lines: Vec<Line> = vec![Line::from(format!(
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
    ))];
    match &r.redaction_gate {
        Some(class) => lines.push(Line::from(Span::styled(
            format!("REDACTION GATE: {class} pattern present — export would block (D8-12)"),
            app.theme.error,
        ))),
        None => lines.push(Line::from(Span::styled(
            "redaction gate: clean",
            app.theme.ok,
        ))),
    }
    for e in &r.completeness_errors {
        lines.push(Line::from(Span::styled(
            format!("completeness error: {}", sanitize_line(e)),
            app.theme.error,
        )));
    }
    for w in &r.completeness_warnings {
        lines.push(Line::from(Span::styled(
            format!("completeness warning: {}", sanitize_line(w)),
            app.theme.warn,
        )));
    }
    if r.findings_total == 0 {
        lines.push(Line::from(
            "No findings to report yet — run Agent (2), w web scan, or a local audit first; then press r here.",
        ));
    }
    lines.push(Line::from(
        "preview (x export via Phase 8 path: atomic 0600 + audit + redaction gate; CLI: report):",
    ));
    lines.push(Line::from(""));
    // Cap preview lines in memory/render; size above is exact.
    for line in sanitize_text(&r.text).lines().take(2_000) {
        lines.push(Line::from(sanitize_line(line)));
    }
    draw_lines(
        frame,
        app,
        area,
        "Report preview (deterministic, zero LLM calls)",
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
        Line::from("START HERE: Dashboard Enter follows 1 Provider → 2 Scope → 3 First target."),
        Line::from("s always means Scope Setup, except inside the approval modal (s = session)."),
        Line::from(
            "Found scope inactive: Enter/e activates, s setup. Example = placeholder; Ctrl-A/E/U/K edit.",
        ),
        Line::from(
            "Agent input: [TYPING] letters go to the message; [NAVIGATION] letters are shortcuts.",
        ),
        Line::from("1-9 / Tab / Shift-Tab   switch screen (incl. Auth, Engage)"),
        Line::from("j/k, arrows             move / scroll"),
        Line::from("d/u, PgUp/PgDn          page down/up"),
        Line::from("g/G, Home/End           top/bottom"),
        Line::from("/                       filter list (Sessions/Findings/Tools)"),
        Line::from("Enter                   detail / focus input"),
        Line::from("Esc                     back one level"),
        Line::from("r                       refresh (no polling); spinner = task/action running"),
        Line::from("t / f / x               report type / format / export (Report)"),
        Line::from("Agent: i/Enter type/send · Esc nav · w web scan · a audit · s scope · Ctrl-O"),
        Line::from("Sessions: R resume e rename A archive D delete x export"),
        Line::from("Findings: t status (Tab cycle) v validate (confirm) x export json"),
        Line::from("Auth: labels/expiry only; D forget (confirm); add via CLI `auth add`"),
        Line::from("Engage: coverage/budget/intent queue/chains; Enter proof viewer;"),
        Line::from(
            "        A approve intent S skip (confirm; intrusive still approve-each); [ ] switch engagement",
        ),
        Line::from(
            "        c/x/l interest pause; p pushback; D deep-coverage; X decline (confirm)",
        ),
        Line::from(
            "Web scan form (w): no tools selected = default pipeline; Tab tools -> auth label",
        ),
        Line::from("Dashboard: Enter next/activate found scope · e use found · p Provider Setup"),
        Line::from("Provider presets: Alt+1 Groq Alt+2 OpenAI Alt+3 OpenRouter Alt+4 Ollama"),
        Line::from(
            "Dashboard/Scope/Agent: s Scope Setup (5 steps, preview+diff, Enter save, Esc back)",
        ),
        Line::from("Esc/Ctrl-C              cancel running task; again to exit"),
        Line::from(format!("{q}                       quit (idle)")),
        Line::from("Ctrl-C                  quit (idle); cancel task; deny in modal"),
        Line::from("Approval modal (fixed keys, not rebindable):"),
        Line::from("  y once · s session (only if offered) · n/Esc deny · a abort · v full args"),
        Line::from("  Enter/Space never approve; paste and mouse cannot approve;"),
        Line::from("  keys arm 300 ms after the modal opens; focus starts on Deny."),
        Line::from("Browsing spends zero tokens; provider built only on submit."),
        Line::from(
            "CLI parity: usage / chat / session / findings / tools doctor / report / graph chains|prioritize / intent.",
        ),
        Line::from(""),
        Line::from("j/k or ↑↓ scroll help · Esc or ? closes help."),
    ];
    let inner_h = rect.height.saturating_sub(2) as usize;
    let visible = window(&lines, app.help_scroll, inner_h);
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(visible)
            .block(block(app, "Help — j/k scroll"))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn risk_meaning(risk: &str) -> &'static str {
    match risk {
        "read-only" => "reads local data, no network",
        "network-passive" => "queries third parties about the target",
        "network-active" => "sends traffic to the target",
        "intrusive" => "intrusive validation; approval every run, never session-approved",
        "filesystem-write" => "writes files; approval every run",
        "shell-template" => "allowlisted read-only shell template",
        _ => "see CLI approval prompt",
    }
}

fn risk_impact(risk: &str) -> &'static str {
    match risk {
        "read-only" => "no network traffic and no intended change",
        "network-passive" => "third parties are queried; no direct target traffic",
        "network-active" => "target gets traffic; may log/rate-limit it",
        "intrusive" => "may trigger defenses or change test state",
        "filesystem-write" => "local files may be created or changed",
        "shell-template" => "allowlisted local command runs",
        _ => "review the exact arguments before deciding",
    }
}

fn scope_meaning(verdict: &str) -> &'static str {
    match verdict {
        "in-scope" => "target is inside the declared allowlist",
        "out-of-scope" => "target is outside the declared allowlist",
        "excluded" => "target is explicitly excluded; exclusions win",
        "no-scope-required" => "this local action does not need a network scope",
        _ => "review scope before deciding",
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
        "Decision: allow {} ({}) on {}? Impact: {}.",
        sanitize_line(&req.tool),
        req.risk_class.as_str(),
        target,
        risk_impact(req.risk_class.as_str())
    );
    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            "Approval required — default is DENY",
            app.theme.warn,
        )),
        Line::from(Span::styled(
            fit(&summary, rect.width.saturating_sub(2) as usize),
            app.theme.title,
        )),
        Line::from("If unsure, press n. Approving once does not widen scope."),
        Line::from(format!("tool: {}", sanitize_line(&req.tool))),
        Line::from(format!(
            "risk: {} ({})",
            req.risk_class.as_str(),
            risk_meaning(req.risk_class.as_str())
        )),
        Line::from(format!("target: {target}")),
        Line::from(format!(
            "scope verdict: {} ({})",
            req.scope_verdict.as_str(),
            scope_meaning(req.scope_verdict.as_str())
        )),
        Line::from(format!(
            "cache: {}",
            if req.cached {
                "cached result"
            } else {
                "fresh execution"
            }
        )),
        Line::from(format!(
            "session tokens so far: {}{}",
            req.session_tokens,
            prompt
                .budget_remaining
                .map(|b| format!(" · task budget remaining: {b}"))
                .unwrap_or_default()
        )),
        Line::from("args (redacted):"),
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
        choice("y once", ApprovalChoice::Once, true),
        choice("s session", ApprovalChoice::Session, prompt.session_offered),
        choice("n deny", ApprovalChoice::Deny, true),
        choice("a abort", ApprovalChoice::Abort, true),
    ]));
    lines.push(Line::from(
        "Enter/Space never approve · paste/mouse cannot approve · keys arm 300 ms after open · v full args",
    ));
    let queued = app.approval_queue_count();
    if queued > 0 {
        lines.push(Line::from(format!("{queued} more approval(s) queued")));
    }
    if app.approval_timeout_secs > 0 {
        lines.push(Line::from(format!(
            "auto-deny after {}s without a decision",
            app.approval_timeout_secs
        )));
    }
    let title = format!(" Approval #{} ", prompt.id);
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
                    "•••••••• (saved via {}; leave empty to keep, type to replace)",
                    p.key_source
                )
            } else {
                "(paste or type your API key)".to_string()
            }
        } else if form.show_key {
            sanitize_line(&form.api_key)
        } else {
            "•".repeat(form.api_key.chars().count().min(32))
        };
        lines.push(Line::from(Span::styled(
            "Step 1/2 — endpoint + API key. Models are fetched from the provider next; the key goes ONLY to the separate credential file (0600)",
            app.theme.title,
        )));
        lines.push(Line::from(fit(
            &format!(
                "config: {} · credentials: {} · {} env overrides the file",
                p.config_path, p.credential_path, p.api_key_env
            ),
            inner_w,
        )));
        lines.push(Line::from(Span::styled(
            "Presets (Alt+1..4 or Shift-Tab cycles; fills endpoint only, never a key):",
            app.theme.title,
        )));
        for (i, preset) in PROVIDER_PRESETS.iter().enumerate() {
            let marker = if form.preset_index() == Some(i) {
                ">"
            } else {
                " "
            };
            lines.push(Line::from(fit(
                &format!(
                    "{marker} Alt+{} {:<14} {} — {}",
                    i + 1,
                    preset.name,
                    preset.base_url,
                    preset.note
                ),
                inner_w,
            )));
        }
        lines.push(Line::from(""));
        lines.push(field_line(0, "endpoint", &sanitize_line(&form.base_url)));
        lines.push(field_line(1, "api key", &key_display));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Alt+1..4 preset · Tab/↑↓ field · Enter next / fetch models · Ctrl-T fetch · F2 show/hide key · Ctrl-U clear",
            app.theme.dim,
        )));
        lines.push(Line::from(Span::styled(
            "Ctrl-D remove saved key (confirm) · Esc cancel (entered key discarded) · paste supported",
            app.theme.dim,
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Step 2/2 — choose ONE model; it is saved for all tiers (cheap = standard = strong)",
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
            lines.push(Line::from(Span::styled(
                if form.models.is_empty() {
                    "type the model name · Enter/Ctrl-S save · Ctrl-U clear · Esc back to endpoint/key"
                } else {
                    "type the model name · Enter/Ctrl-S save · Tab back to provider list · Esc back"
                },
                app.theme.dim,
            )));
        } else {
            let filtered = form.filtered_models();
            lines.push(Line::from(fit(
                &format!(
                    "filter: {}_  ({}/{} shown{})",
                    sanitize_line(&form.filter),
                    filtered.len(),
                    form.models.len(),
                    if form.models_truncated {
                        format!(" of {} total", form.models_total)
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
                lines.push(Line::from(Span::styled(
                    "no model matches the filter — Backspace/Ctrl-U to clear, or Tab for manual entry",
                    app.theme.warn,
                )));
            } else if filtered.len() > view_h {
                lines.push(Line::from(Span::styled(
                    format!(
                        "showing {}–{} of {} · PgUp/PgDn/Home/End jump",
                        start + 1,
                        (start + view_h).min(filtered.len()),
                        filtered.len()
                    ),
                    app.theme.dim,
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "type to filter · ↑↓ choose · Enter/Ctrl-S save · Tab manual entry · Esc back to endpoint/key",
                app.theme.dim,
            )));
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
        lines.push(Line::from(Span::styled(
            fit(&sanitize_line(message), inner_w),
            app.theme.warn,
        )));
    }
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(
                app,
                &format!("Provider Setup — step {}/2", form.step),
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
    lines.push(Line::from(Span::styled(
        fit(
            "Scope is technical enforcement, not legal permission — only test systems the program authorizes you to test.",
            inner_w,
        ),
        app.theme.warn,
    )));
    lines.push(Line::from(fit(
        &format!(
            "file: {} · saved scope is active for the next submit (no restart)",
            app.scope_path
        ),
        inner_w,
    )));
    lines.push(Line::from(""));
    match form.step {
        1 => {
            lines.push(Line::from(Span::styled(
                "Step 1/5 — program name, platform, engagement type",
                app.theme.title,
            )));
            field_line(&mut lines, 0, "name", &form.name);
            field_line(&mut lines, 1, "platform", &form.platform);
            field_line(&mut lines, 2, "engagement type", &form.engagement_type);
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                fit("platform: hackerone|bugcrowd|intigriti|immunefi|vdp|private|none (blank = none) · type: ←→ cycle bug-bounty|red-team|pentest|internal-audit|lab|learn", inner_w),
                app.theme.dim,
            )));
        }
        2 => {
            lines.push(Line::from(Span::styled(
                "Step 2/5 — allowlist / exclusions (one entry per line, live validation)",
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
                "always win",
            );
            lines.push(Line::from(Span::styled(
                "Enter = new entry · Tab = next field/step · no allow-all outside lab type",
                app.theme.dim,
            )));
        }
        3 => {
            lines.push(Line::from(Span::styled(
                "Step 3/5 — rate limit + allowed risk classes",
                app.theme.title,
            )));
            field_line(&mut lines, 0, "rate /min/target", &form.rate_text);
            lines.push(Line::from(Span::styled(
                fit(
                    &format!(
                        "{} risk classes (↑↓ + Space; none selected = all, approvals still apply)",
                        if form.field == 1 { ">" } else { " " }
                    ),
                    inner_w,
                ),
                if form.field == 1 {
                    app.theme.selected
                } else {
                    app.theme.title
                },
            )));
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
            lines.push(Line::from(Span::styled(
                fit(
                    &if selected.is_empty() {
                        "risk selection empty = ALL classes allowed by scope; approvals, scope, and rate still apply (not auto-approve)".to_string()
                    } else {
                        format!(
                            "risk selection: {} — other classes are blocked by scope; approvals still apply",
                            selected.join(", ")
                        )
                    },
                    inner_w,
                ),
                app.theme.warn,
            )));
            lines.push(Line::from(Span::styled(
                "presets (risk list focused): 1 safe (read-only+passive) · 2 standard (+network-active) · 3 all · 0 clear",
                app.theme.dim,
            )));
            lines.push(Line::from(Span::styled(
                "rate blank = config default · scope can only lower the rate",
                app.theme.dim,
            )));
        }
        4 => {
            lines.push(Line::from(Span::styled(
                "Step 4/5 — research headers (optional) + User-Agent (optional)",
                app.theme.title,
            )));
            lines.push(Line::from(Span::styled(
                "Optional: leave blank unless the program requires a research header / User-Agent.",
                app.theme.dim,
            )));
            multi_lines(
                &mut lines,
                0,
                "headers (optional)",
                &form.headers_text,
                "Name: value per line",
            );
            field_line(&mut lines, 1, "user-agent (opt)", &form.user_agent);
            lines.push(Line::from(Span::styled(
                fit("header values never enter the model prompt/envelope/audit (names only) · adapters without a header channel stay unadvertised", inner_w),
                app.theme.dim,
            )));
        }
        _ => {
            lines.push(Line::from(Span::styled(
                "Step 5/5 — preview TOML + diff (Enter saves: backup .toml.bak + atomic 0600)",
                app.theme.title,
            )));
            match &form.preview {
                None => {
                    lines.push(Line::from("building preview… (spinner in header/footer)"));
                }
                Some(preview) => {
                    lines.push(Line::from(fit(
                        &format!("{} · hash {}", preview.path, preview.hash),
                        inner_w,
                    )));
                    let mut body: Vec<String> = Vec::new();
                    body.push("--- diff vs current file ---".to_string());
                    body.extend(preview.diff_text.lines().map(|l| l.to_string()));
                    for warning in &preview.warnings {
                        body.push(format!("warning: {warning}"));
                    }
                    body.push("--- scope.toml preview ---".to_string());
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
                                "showing {}–{} of {} lines · j/k/PgUp/PgDn scroll",
                                start + 1,
                                (start + view_h).min(body.len()),
                                body.len()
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
            lines.push(Line::from(Span::styled(
                fit(&format!("error: {}", sanitize_line(error)), inner_w),
                app.theme.error,
            )));
        }
        if errors.len() > 4 {
            lines.push(Line::from(Span::styled(
                format!("(+{} more errors)", errors.len() - 4),
                app.theme.error,
            )));
        }
        for warning in warnings.iter().take(2) {
            lines.push(Line::from(Span::styled(
                fit(&format!("warning: {}", sanitize_line(warning)), inner_w),
                app.theme.warn,
            )));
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
            lines.push(Line::from(Span::styled(fit(text, inner_w), app.theme.warn)));
        }
    }
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(app, &format!("Scope Setup — step {}/5", form.step)))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_confirm(frame: &mut Frame, app: &App, area: Rect) {
    let Some(confirm) = &app.confirm else { return };
    let rect = centered(area, 84, 40);
    let lines = vec![
        Line::from(Span::styled(
            format!("{} — default is KEEP (deny)", sanitize_line(&confirm.title)),
            app.theme.warn,
        )),
        Line::from(""),
        Line::from(sanitize_line(&confirm.body)),
        Line::from(""),
        Line::from(" [y confirm]  [n/Esc keep] "),
        Line::from(Span::styled(
            "Enter/Space never confirm · paste/mouse cannot confirm · keys arm 300 ms after open",
            app.theme.dim,
        )),
    ];
    let modal_block = Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.modal_border)
        .title(Span::styled(" Confirm ", app.theme.warn));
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
