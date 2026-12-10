//! Pure App state machine (Phase 9 §5.3): `update(state, event)`
//! folds input/data/approval events into state and returns effects
//! for the runtime to execute. No terminal, provider, or policy
//! logic lives here; approval decisions are returned as effects for
//! the part-2 `ApprovalHandler` bridge to deliver to the gate.

use crate::data::{
    DashboardData, DataPatch, ReportPreview, ScopeData, SessionDetail, Snapshot, ToolRow,
};
use crate::keys::{Action, Keymap, approval};
use crate::sanitize::{sanitize_line, sanitize_text};
use crate::theme::Theme;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind};
use rustysec_storage::{FindingRow, SessionRow};
use rustysec_tools::policy::{ApprovalDecision, ApprovalRequest};
use std::collections::VecDeque;

/// Approval arming delay (D9-6): decision keys arriving sooner are
/// discarded as type-ahead/repeat.
pub const APPROVAL_ARMING_MS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Dashboard,
    Agent,
    Sessions,
    Findings,
    Tools,
    Scope,
    Report,
}

impl Screen {
    pub const ALL: [Screen; 7] = [
        Screen::Dashboard,
        Screen::Agent,
        Screen::Sessions,
        Screen::Findings,
        Screen::Tools,
        Screen::Scope,
        Screen::Report,
    ];
    pub fn label(&self) -> &'static str {
        match self {
            Screen::Dashboard => "Dashboard",
            Screen::Agent => "Agent",
            Screen::Sessions => "Sessions",
            Screen::Findings => "Findings",
            Screen::Tools => "Tools",
            Screen::Scope => "Scope",
            Screen::Report => "Report",
        }
    }
    pub fn index(&self) -> usize {
        Screen::ALL.iter().position(|s| s == self).unwrap_or(0)
    }
    fn from_index(i: usize) -> Screen {
        Screen::ALL[i % Screen::ALL.len()]
    }
}

/// Header/footer facts resolved by the CLI from config + global
/// flags (mode/autonomy/scope/budget/model apply as in `chat`).
#[derive(Debug, Clone, Default)]
pub struct Header {
    pub mode: String,
    pub autonomy: String,
    pub scope_label: String,
    pub session_label: String,
    pub model_label: String,
    pub budget_task: u64,
    pub budget_session: u64,
    /// (phase, limit) in display order.
    pub budget_phases: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalChoice {
    Once,
    Session,
    Deny,
    Abort,
}

/// One queued approval request. The part-2 bridge constructs this
/// from the gate's `ApprovalRequest` (already redacted) plus a
/// correlation `id` and whether the gate offers a session approval
/// (never for intrusive/filesystem-write; the modal also refuses
/// `s` when `session_offered` is false regardless of risk class).
#[derive(Debug, Clone)]
pub struct ApprovalPrompt {
    pub id: u64,
    pub request: ApprovalRequest,
    pub session_offered: bool,
    pub budget_remaining: Option<u64>,
    /// When this prompt became the visible modal (arming starts
    /// then, not at enqueue time). Set by `App`.
    pub opened_at_ms: Option<u64>,
    /// Visual focus; always starts on Deny (D9-6). Enter/Space
    /// never activate a choice, focused or not.
    pub focus: ApprovalChoice,
}

impl ApprovalPrompt {
    pub fn new(
        id: u64,
        request: ApprovalRequest,
        session_offered: bool,
        budget_remaining: Option<u64>,
    ) -> ApprovalPrompt {
        let session_offered = session_offered && !request.risk_class.never_preapprovable();
        ApprovalPrompt {
            id,
            request,
            // Defense in depth: never offer session approval for
            // classes the gate itself never session-approves.
            session_offered,
            budget_remaining,
            opened_at_ms: None,
            focus: ApprovalChoice::Deny,
        }
    }

    pub fn armed(&self, now_ms: u64) -> bool {
        self.opened_at_ms
            .is_some_and(|opened| now_ms >= opened.saturating_add(APPROVAL_ARMING_MS))
    }
}

#[derive(Debug, Clone)]
pub enum UiEvent {
    /// Key with a monotonic timestamp (ms) for approval arming.
    Key(KeyEvent, u64),
    Paste(String, u64),
    Mouse(MouseEvent, u64),
    Resize(u16, u16),
    Data(DataPatch),
    /// Enqueue an approval prompt (part-2 bridge entry point).
    Approval(ApprovalPrompt, u64),
    /// Approval timeout fired for this prompt id: auto-deny (D9-6,
    /// timeout never approves). Sent by the bridge, not a UI timer.
    ApprovalTimeout(u64, u64),
    /// SIGINT/SIGTERM observed by the runtime.
    Signal(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Quit,
    Refresh(Screen),
    LoadSessionDetail(String),
    /// Agent prompt submitted. Part 1 runtime acknowledges without
    /// any provider call; part 2 wires this to the agent loop.
    SubmitPrompt(String),
    /// Operator decision for the bridge to return to the gate.
    ApprovalDecision {
        id: u64,
        decision: ApprovalDecision,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputMode {
    Normal,
    Filter,
    AgentPrompt,
    ScopeTest,
}

pub struct App {
    pub screen: Screen,
    pub header: Header,
    pub theme: Theme,
    pub keymap: Keymap,
    pub mouse_enabled: bool,
    pub approval_timeout_secs: u64,
    pub size: (u16, u16),
    pub should_quit: bool,
    pub help_open: bool,
    pub status_msg: Option<String>,

    pub dashboard: DashboardData,
    pub sessions: Vec<SessionRow>,
    pub findings: Vec<FindingRow>,
    pub tools: Option<Vec<ToolRow>>,
    pub scope: Option<ScopeData>,
    pub report: ReportPreview,
    pub session_detail: Option<SessionDetail>,

    /// Selected row per screen (index into the filtered list).
    pub selected: [usize; 7],
    /// Scroll offset (lines) per screen for text screens.
    pub scroll: [usize; 7],
    pub detail_open: bool,
    pub filter: String,

    input_mode: InputMode,
    pub agent_prompt: String,
    pub agent_cursor: usize, // char index
    pub scrollback: Vec<String>,
    pub scrollback_cap: usize,
    pub agent_running: bool,

    pub scope_input: String,
    pub scope_verdict: Option<String>,

    pub report_type: String,
    pub report_format: String,

    pub approvals: VecDeque<ApprovalPrompt>,
}

impl App {
    // Constructor mirrors TuiOptions fields resolved by the CLI.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        header: Header,
        theme: Theme,
        keymap: Keymap,
        mouse_enabled: bool,
        approval_timeout_secs: u64,
        scrollback_cap: usize,
        report_type: String,
        report_format: String,
        snapshot: Snapshot,
    ) -> App {
        App {
            screen: Screen::Dashboard,
            header,
            theme,
            keymap,
            mouse_enabled,
            approval_timeout_secs,
            size: (80, 24),
            should_quit: false,
            help_open: false,
            status_msg: None,
            dashboard: snapshot.dashboard,
            sessions: snapshot.sessions,
            findings: snapshot.findings,
            tools: snapshot.tools,
            scope: snapshot.scope,
            report: snapshot.report,
            session_detail: None,
            selected: [0; 7],
            scroll: [0; 7],
            detail_open: false,
            filter: String::new(),
            input_mode: InputMode::Normal,
            agent_prompt: String::new(),
            agent_cursor: 0,
            scrollback: vec![
                "Agent screen (part 1): prompt + scrollback state only.".to_string(),
                "Live agent wiring lands in part 2; submitting makes no provider call.".to_string(),
            ],
            scrollback_cap: scrollback_cap.max(1),
            agent_running: false,
            scope_input: String::new(),
            scope_verdict: None,
            report_type,
            report_format,
            approvals: VecDeque::new(),
        }
    }

    pub fn input_active(&self) -> bool {
        self.input_mode != InputMode::Normal
    }

    pub fn current_approval(&self) -> Option<&ApprovalPrompt> {
        self.approvals.front()
    }

    /// Approvals waiting behind the visible modal.
    pub fn approval_queue_count(&self) -> usize {
        self.approvals.len().saturating_sub(1)
    }

    fn page_size(&self) -> usize {
        (self.size.1 as usize).saturating_sub(6).max(1)
    }

    // ------------------------------------------------------------ filters

    fn matches(&self, haystacks: &[&str]) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let needle = self.filter.to_ascii_lowercase();
        haystacks
            .iter()
            .any(|h| h.to_ascii_lowercase().contains(&needle))
    }

    pub fn filtered_sessions(&self) -> Vec<usize> {
        self.sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                self.matches(&[&s.id, s.title.as_deref().unwrap_or(""), &s.mode, &s.status])
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn filtered_findings(&self) -> Vec<usize> {
        self.findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                self.matches(&[
                    &f.id,
                    &f.title,
                    &f.asset,
                    &f.severity,
                    &f.status,
                    f.rule_id.as_deref().unwrap_or(""),
                ])
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn filtered_tools(&self) -> Vec<usize> {
        match &self.tools {
            Some(tools) => tools
                .iter()
                .enumerate()
                .filter(|(_, t)| {
                    self.matches(&[&t.tool, &t.binary, &t.risk_class, &t.availability])
                })
                .map(|(i, _)| i)
                .collect(),
            None => Vec::new(),
        }
    }

    fn list_len(&self, screen: Screen) -> usize {
        match screen {
            Screen::Sessions => self.filtered_sessions().len(),
            Screen::Findings => self.filtered_findings().len(),
            Screen::Tools => self.filtered_tools().len(),
            _ => 0,
        }
    }

    fn clamp_selection(&mut self) {
        for screen in Screen::ALL {
            let len = self.list_len(screen);
            let sel = &mut self.selected[screen.index()];
            *sel = if len == 0 { 0 } else { (*sel).min(len - 1) };
        }
    }

    pub fn selected_session(&self) -> Option<&SessionRow> {
        self.filtered_sessions()
            .get(self.selected[Screen::Sessions.index()])
            .map(|&i| &self.sessions[i])
    }

    pub fn selected_finding(&self) -> Option<&FindingRow> {
        self.filtered_findings()
            .get(self.selected[Screen::Findings.index()])
            .map(|&i| &self.findings[i])
    }

    // ------------------------------------------------------------ scrollback

    pub fn push_scrollback(&mut self, text: &str) {
        for line in sanitize_text(text).split('\n') {
            self.scrollback.push(line.to_string());
        }
        if self.scrollback.len() > self.scrollback_cap {
            let excess = self.scrollback.len() - self.scrollback_cap;
            self.scrollback.drain(..excess);
        }
    }

    // ------------------------------------------------------------ update

    pub fn update(&mut self, event: UiEvent) -> Vec<Effect> {
        match event {
            UiEvent::Resize(w, h) => {
                // Resize preserves all state, including modal arming.
                self.size = (w, h);
                Vec::new()
            }
            UiEvent::Data(patch) => {
                self.apply_patch(patch);
                Vec::new()
            }
            UiEvent::Approval(prompt, now_ms) => {
                let mut prompt = prompt;
                if self.approvals.is_empty() {
                    prompt.opened_at_ms = Some(now_ms);
                    prompt.focus = ApprovalChoice::Deny;
                }
                self.approvals.push_back(prompt);
                Vec::new()
            }
            UiEvent::ApprovalTimeout(id, now_ms) => {
                if self.current_approval().is_some_and(|p| p.id == id) {
                    self.decide(ApprovalDecision::Deny, now_ms)
                } else {
                    // Queued prompt timed out before display: deny it
                    // in place so the bridge never hangs.
                    if let Some(pos) = self.approvals.iter().position(|p| p.id == id) {
                        self.approvals.remove(pos);
                        return vec![Effect::ApprovalDecision {
                            id,
                            decision: ApprovalDecision::Deny,
                        }];
                    }
                    Vec::new()
                }
            }
            UiEvent::Signal(now_ms) => {
                // Fail closed: deny a pending approval, then quit.
                let mut effects = Vec::new();
                if self.current_approval().is_some() {
                    effects.extend(self.decide(ApprovalDecision::Deny, now_ms));
                }
                self.should_quit = true;
                effects.push(Effect::Quit);
                effects
            }
            UiEvent::Paste(text, _now_ms) => self.on_paste(&text),
            UiEvent::Mouse(mouse, _now_ms) => self.on_mouse(mouse),
            UiEvent::Key(key, now_ms) => self.on_key(key, now_ms),
        }
    }

    fn apply_patch(&mut self, patch: DataPatch) {
        match patch {
            DataPatch::Dashboard(d) => self.dashboard = d,
            DataPatch::Sessions(s) => self.sessions = s,
            DataPatch::Findings(f) => self.findings = f,
            DataPatch::Tools(t) => self.tools = Some(t),
            DataPatch::Report(r) => {
                self.report = r;
                self.scroll[Screen::Report.index()] = 0;
            }
            DataPatch::SessionDetail(d) => self.session_detail = Some(d),
            DataPatch::Error(msg) => {
                self.status_msg = Some(format!("refresh failed: {}", sanitize_line(&msg)));
                return;
            }
            DataPatch::Notice(msg) => {
                self.status_msg = Some(sanitize_line(&msg));
                return;
            }
        }
        self.status_msg = None;
        self.clamp_selection();
    }

    fn decide(&mut self, decision: ApprovalDecision, now_ms: u64) -> Vec<Effect> {
        let Some(prompt) = self.approvals.pop_front() else {
            return Vec::new();
        };
        // Next queued prompt arms from when it becomes visible.
        if let Some(next) = self.approvals.front_mut() {
            next.opened_at_ms = Some(now_ms);
            next.focus = ApprovalChoice::Deny;
        }
        vec![Effect::ApprovalDecision {
            id: prompt.id,
            decision,
        }]
    }

    fn on_paste(&mut self, text: &str) -> Vec<Effect> {
        // Paste is discarded wholesale while a modal or help is open
        // (D9-6: untrusted text must never approve anything).
        if self.current_approval().is_some() || self.help_open {
            return Vec::new();
        }
        let flat = sanitize_text(text).replace('\n', " ");
        let flat: String = flat.chars().take(4_000).collect();
        match self.input_mode {
            InputMode::AgentPrompt => {
                for c in flat.chars() {
                    self.insert_prompt_char(c);
                }
            }
            InputMode::ScopeTest => self.scope_input.push_str(flat.trim()),
            InputMode::Filter => {
                self.filter.push_str(flat.trim());
                self.clamp_selection();
            }
            InputMode::Normal => {}
        }
        Vec::new()
    }

    fn on_mouse(&mut self, mouse: MouseEvent) -> Vec<Effect> {
        // Mouse can never approve, even when enabled (D9-6).
        if !self.mouse_enabled || self.current_approval().is_some() || self.help_open {
            return Vec::new();
        }
        match mouse.kind {
            MouseEventKind::ScrollDown => self.move_selection(1),
            MouseEventKind::ScrollUp => self.move_selection(-1),
            MouseEventKind::Down(crossterm::event::MouseButton::Left) => {
                // Tab bar is row 1 (header row 0); labels laid out
                // exactly as render::tab_labels.
                if mouse.row == 1 && self.input_mode == InputMode::Normal {
                    let mut x = 0u16;
                    for screen in Screen::ALL {
                        let width = tab_label(screen).chars().count() as u16;
                        if mouse.column >= x && mouse.column < x + width {
                            return self.switch_screen(screen);
                        }
                        x += width;
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn switch_screen(&mut self, screen: Screen) -> Vec<Effect> {
        self.screen = screen;
        self.detail_open = false;
        self.input_mode = if screen == Screen::Agent {
            InputMode::AgentPrompt
        } else {
            InputMode::Normal
        };
        // Lazy-load tools doctor on first entry (version probes).
        if screen == Screen::Tools && self.tools.is_none() {
            return vec![Effect::Refresh(Screen::Tools)];
        }
        Vec::new()
    }

    fn move_selection(&mut self, delta: isize) -> Vec<Effect> {
        let idx = self.screen.index();
        match self.screen {
            Screen::Sessions | Screen::Findings | Screen::Tools => {
                let len = self.list_len(self.screen);
                if len > 0 {
                    let cur = self.selected[idx] as isize;
                    self.selected[idx] = (cur + delta).clamp(0, len as isize - 1) as usize;
                }
            }
            _ => {
                let cur = self.scroll[idx] as isize;
                self.scroll[idx] = (cur + delta).max(0) as usize;
            }
        }
        Vec::new()
    }

    fn on_key(&mut self, key: KeyEvent, now_ms: u64) -> Vec<Effect> {
        if key.kind == KeyEventKind::Release {
            return Vec::new();
        }
        // Approval modal captures everything.
        if self.current_approval().is_some() {
            return self.on_approval_key(key, now_ms);
        }
        if self.help_open {
            match key.code {
                KeyCode::Esc => self.help_open = false,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.should_quit = true;
                    return vec![Effect::Quit];
                }
                KeyCode::Char(c) if self.keymap.action_for(c) == Some(Action::Help) => {
                    self.help_open = false;
                }
                _ => {}
            }
            return Vec::new();
        }
        match self.input_mode {
            InputMode::Filter => self.on_filter_key(key),
            InputMode::AgentPrompt => self.on_prompt_key(key),
            InputMode::ScopeTest => self.on_scope_key(key),
            InputMode::Normal => self.on_normal_key(key),
        }
    }

    fn on_approval_key(&mut self, key: KeyEvent, now_ms: u64) -> Vec<Effect> {
        let prompt = self.current_approval().expect("checked by caller");
        // Arming window: every key is discarded (type-ahead, repeats).
        if !prompt.armed(now_ms) {
            return Vec::new();
        }
        let session_offered = prompt.session_offered;
        match key.code {
            // Enter/Space never approve, whatever has focus.
            KeyCode::Enter | KeyCode::Char(' ') => Vec::new(),
            KeyCode::Esc => self.decide(ApprovalDecision::Deny, now_ms),
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.decide(ApprovalDecision::Deny, now_ms)
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                match c {
                    approval::ONCE => self.decide(ApprovalDecision::Once, now_ms),
                    approval::SESSION if session_offered => {
                        self.decide(ApprovalDecision::Session, now_ms)
                    }
                    approval::SESSION => Vec::new(), // not offered: no-op
                    approval::DENY => self.decide(ApprovalDecision::Deny, now_ms),
                    approval::ABORT => self.decide(ApprovalDecision::Abort, now_ms),
                    _ => Vec::new(),
                }
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab => {
                // Visual focus only; activation stays letter-key-only.
                let choices = [
                    ApprovalChoice::Once,
                    ApprovalChoice::Session,
                    ApprovalChoice::Deny,
                    ApprovalChoice::Abort,
                ];
                if let Some(p) = self.approvals.front_mut() {
                    let cur = choices.iter().position(|c| *c == p.focus).unwrap_or(2);
                    let next = if matches!(key.code, KeyCode::Left | KeyCode::BackTab) {
                        (cur + choices.len() - 1) % choices.len()
                    } else {
                        (cur + 1) % choices.len()
                    };
                    p.focus = choices[next];
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn insert_prompt_char(&mut self, c: char) {
        let byte = self
            .agent_prompt
            .char_indices()
            .nth(self.agent_cursor)
            .map(|(b, _)| b)
            .unwrap_or(self.agent_prompt.len());
        self.agent_prompt.insert(byte, c);
        self.agent_cursor += 1;
    }

    fn on_prompt_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true;
                vec![Effect::Quit]
            }
            KeyCode::Esc => {
                // Leave input focus; number/q/j/k navigation resumes.
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Enter => {
                let prompt = self.agent_prompt.trim().to_string();
                if prompt.is_empty() {
                    return Vec::new();
                }
                self.agent_prompt.clear();
                self.agent_cursor = 0;
                self.push_scrollback(&format!("you: {prompt}"));
                self.push_scrollback(
                    "[part 1 placeholder: agent wiring lands in part 2; no provider call made, zero tokens spent]",
                );
                self.scroll[Screen::Agent.index()] = usize::MAX / 2; // pin to bottom
                vec![Effect::SubmitPrompt(prompt)]
            }
            KeyCode::Backspace => {
                if self.agent_cursor > 0 {
                    self.agent_cursor -= 1;
                    let byte = self
                        .agent_prompt
                        .char_indices()
                        .nth(self.agent_cursor)
                        .map(|(b, _)| b)
                        .unwrap_or(0);
                    self.agent_prompt.remove(byte);
                }
                Vec::new()
            }
            KeyCode::Delete => {
                if self.agent_cursor < self.agent_prompt.chars().count() {
                    let byte = self
                        .agent_prompt
                        .char_indices()
                        .nth(self.agent_cursor)
                        .map(|(b, _)| b)
                        .unwrap_or(self.agent_prompt.len());
                    if byte < self.agent_prompt.len() {
                        self.agent_prompt.remove(byte);
                    }
                }
                Vec::new()
            }
            KeyCode::Left => {
                self.agent_cursor = self.agent_cursor.saturating_sub(1);
                Vec::new()
            }
            KeyCode::Right => {
                self.agent_cursor = (self.agent_cursor + 1).min(self.agent_prompt.chars().count());
                Vec::new()
            }
            KeyCode::Home => {
                self.agent_cursor = 0;
                Vec::new()
            }
            KeyCode::End => {
                self.agent_cursor = self.agent_prompt.chars().count();
                Vec::new()
            }
            KeyCode::Tab => self.switch_screen(Screen::from_index(self.screen.index() + 1)),
            KeyCode::BackTab => self.switch_screen(Screen::from_index(
                self.screen.index() + Screen::ALL.len() - 1,
            )),
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if self.agent_prompt.chars().count() < 4_000 {
                    self.insert_prompt_char(c);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_filter_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true;
                vec![Effect::Quit]
            }
            KeyCode::Esc => {
                self.filter.clear();
                self.input_mode = InputMode::Normal;
                self.clamp_selection();
                Vec::new()
            }
            KeyCode::Enter => {
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Backspace => {
                self.filter.pop();
                self.clamp_selection();
                Vec::new()
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if self.filter.chars().count() < 200 {
                    self.filter.push(c);
                    self.selected[self.screen.index()] = 0;
                    self.clamp_selection();
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_scope_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true;
                vec![Effect::Quit]
            }
            KeyCode::Esc => {
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Enter => {
                let target = self.scope_input.trim().to_string();
                self.scope_verdict = Some(match &self.scope {
                    None => "no scope file loaded; network-active work is blocked".to_string(),
                    Some(data) if target.is_empty() => "enter a target to test".to_string(),
                    Some(data) => {
                        let verdict = data.scope.verdict(&target);
                        let domain = data.scope.domain_query_verdict(&target);
                        format!(
                            "{} -> {} (domain query: {}); scope is enforcement, not legal permission",
                            sanitize_line(&target),
                            verdict.as_str(),
                            domain.as_str()
                        )
                    }
                });
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Backspace => {
                self.scope_input.pop();
                Vec::new()
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if self.scope_input.chars().count() < 512 {
                    self.scope_input.push(c);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_normal_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true;
                vec![Effect::Quit]
            }
            KeyCode::Tab => self.switch_screen(Screen::from_index(self.screen.index() + 1)),
            KeyCode::BackTab => self.switch_screen(Screen::from_index(
                self.screen.index() + Screen::ALL.len() - 1,
            )),
            KeyCode::Down => self.move_selection(1),
            KeyCode::Up => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(self.page_size() as isize),
            KeyCode::PageUp => self.move_selection(-(self.page_size() as isize)),
            KeyCode::Home => {
                self.selected[self.screen.index()] = 0;
                self.scroll[self.screen.index()] = 0;
                Vec::new()
            }
            KeyCode::End => {
                let len = self.list_len(self.screen);
                if len > 0 {
                    self.selected[self.screen.index()] = len - 1;
                }
                self.scroll[self.screen.index()] = usize::MAX / 2;
                Vec::new()
            }
            KeyCode::Esc => {
                if self.detail_open {
                    self.detail_open = false;
                } else if !self.filter.is_empty() {
                    self.filter.clear();
                    self.clamp_selection();
                }
                Vec::new()
            }
            KeyCode::Enter => match self.screen {
                Screen::Sessions => {
                    self.detail_open = !self.detail_open;
                    if self.detail_open
                        && let Some(s) = self.selected_session()
                    {
                        let id = s.id.clone();
                        if self
                            .session_detail
                            .as_ref()
                            .is_none_or(|d| d.session_id != id)
                        {
                            return vec![Effect::LoadSessionDetail(id)];
                        }
                    }
                    Vec::new()
                }
                Screen::Findings | Screen::Tools => {
                    self.detail_open = !self.detail_open;
                    Vec::new()
                }
                Screen::Scope => {
                    self.input_mode = InputMode::ScopeTest;
                    Vec::new()
                }
                Screen::Agent => {
                    self.input_mode = InputMode::AgentPrompt;
                    Vec::new()
                }
                _ => Vec::new(),
            },
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if ('1'..='7').contains(&c) {
                    let idx = c as usize - '1' as usize;
                    return self.switch_screen(Screen::from_index(idx));
                }
                if let Some(action) = self.keymap.action_for(c) {
                    return self.on_action(action);
                }
                // Screen-local keys (after configurable actions, so a
                // user binding always wins).
                match (self.screen, c) {
                    (Screen::Report, 'f') => {
                        const FORMATS: [&str; 5] = ["md", "json", "html", "csv", "sarif"];
                        let cur = FORMATS
                            .iter()
                            .position(|f| *f == self.report_format)
                            .unwrap_or(0);
                        self.report_format = FORMATS[(cur + 1) % FORMATS.len()].to_string();
                        return vec![Effect::Refresh(Screen::Report)];
                    }
                    (Screen::Report, 't') => {
                        const TYPES: [&str; 6] = [
                            "findings",
                            "session",
                            "project",
                            "bug-bounty",
                            "audit",
                            "executive",
                        ];
                        let cur = TYPES
                            .iter()
                            .position(|t| *t == self.report_type)
                            .unwrap_or(0);
                        self.report_type = TYPES[(cur + 1) % TYPES.len()].to_string();
                        return vec![Effect::Refresh(Screen::Report)];
                    }
                    (Screen::Scope, 'i') => {
                        self.input_mode = InputMode::ScopeTest;
                    }
                    (Screen::Agent, 'i') => {
                        self.input_mode = InputMode::AgentPrompt;
                    }
                    _ => {}
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_action(&mut self, action: Action) -> Vec<Effect> {
        match action {
            Action::Quit => {
                self.should_quit = true;
                vec![Effect::Quit]
            }
            Action::Help => {
                self.help_open = true;
                Vec::new()
            }
            Action::Refresh => vec![Effect::Refresh(self.screen)],
            Action::Filter => {
                if matches!(
                    self.screen,
                    Screen::Sessions | Screen::Findings | Screen::Tools
                ) {
                    self.input_mode = InputMode::Filter;
                }
                Vec::new()
            }
            Action::Down => self.move_selection(1),
            Action::Up => self.move_selection(-1),
            Action::PageDown => self.move_selection(self.page_size() as isize),
            Action::PageUp => self.move_selection(-(self.page_size() as isize)),
            Action::Top => {
                self.selected[self.screen.index()] = 0;
                self.scroll[self.screen.index()] = 0;
                Vec::new()
            }
            Action::Bottom => {
                let len = self.list_len(self.screen);
                if len > 0 {
                    self.selected[self.screen.index()] = len - 1;
                }
                self.scroll[self.screen.index()] = usize::MAX / 2;
                Vec::new()
            }
        }
    }
}

/// Tab label as rendered (shared by render + mouse hit-testing).
pub fn tab_label(screen: Screen) -> String {
    format!(" {} {} ", screen.index() + 1, screen.label())
}

/// Free-function form of the state machine (plan §5.3).
pub fn update(state: &mut App, event: UiEvent) -> Vec<Effect> {
    state.update(event)
}
