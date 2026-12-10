//! RustySec terminal UI (Phase 9, FR-CLI-4; plan D9-1..D9-16).
//!
//! Part 1: crate + `rustysec tui` entry, terminal lifecycle, pure
//! App state machine, read-only screens (Dashboard/Usage, Sessions,
//! Findings, Tools doctor, Scope viewer + matcher test, Report
//! preview), Agent placeholder prompt/scrollback, help overlay, and
//! the approval modal state machine with its safety rules.
//!
//! Part 2 wires the live agent screen, the `ApprovalHandler`
//! bridge, and actions (session/finding/report) to the same core
//! APIs the CLI uses. The TUI is a renderer, not a second core:
//! no policy logic, no provider calls while browsing (zero tokens).

pub mod app;
pub mod data;
pub mod keys;
pub mod render;
pub mod sanitize;
pub mod theme;

pub use app::{App, ApprovalPrompt, Effect, Header, Screen, UiEvent, update};
pub use data::{DataPatch, Loader, Snapshot};
pub use keys::Keymap;
pub use theme::{Theme, ThemeKind};

use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use rustysec_core::Config;
use rustysec_tools::external::ExternalSettings;
use rustysec_tools::scope::NetworkScope;
use std::io::{IsTerminal, Stdout, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Everything the CLI resolves before handing over: validated
/// config, parsed scope, budget/model header facts from global
/// flags. The TUI never re-derives policy from raw flags.
pub struct TuiOptions {
    pub config: Config,
    pub db_path: PathBuf,
    pub external: ExternalSettings,
    pub scope: Option<NetworkScope>,
    pub scope_source: Option<String>,
    pub header: Header,
    pub report_type: String,
    pub report_format: String,
}

/// No-TTY discipline (D9-10): stdin and stdout must both be TTYs.
/// Pure so the exit-2 path is unit-testable without a terminal.
pub fn check_tty(stdin_is_tty: bool, stdout_is_tty: bool) -> Result<(), String> {
    if stdin_is_tty && stdout_is_tty {
        Ok(())
    } else {
        Err(
            "rustysec tui requires an interactive terminal (stdin and stdout must be TTYs); \
             use the CLI instead: usage, chat, session list, findings list, tools doctor, report"
                .to_string(),
        )
    }
}

static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOUSE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Restore the terminal: mouse/paste off, leave alternate screen,
/// raw mode off, cursor shown. Idempotent; safe from panic hook,
/// signal path, error return, and normal exit (§9.3).
pub fn restore_terminal() {
    if !TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let mut stdout = std::io::stdout();
    if MOUSE_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = execute!(stdout, DisableMouseCapture);
    }
    let _ = execute!(stdout, DisableBracketedPaste, LeaveAlternateScreen);
    let _ = disable_raw_mode();
    let _ = execute!(stdout, crossterm::cursor::Show);
    let _ = stdout.flush();
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let original = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            original(info);
        }));
    });
}

fn enter_terminal(mouse: bool) -> Result<Terminal<CrosstermBackend<Stdout>>, String> {
    install_panic_hook();
    enable_raw_mode().map_err(|e| {
        format!(
            "cannot enable raw terminal mode ({e}); use the CLI instead: usage, chat, session list, findings list, tools doctor, report"
        )
    })?;
    TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
    let mut stdout = std::io::stdout();
    let mut setup = || -> std::io::Result<()> {
        execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
        if mouse {
            execute!(stdout, EnableMouseCapture)?;
            MOUSE_ACTIVE.store(true, Ordering::SeqCst);
        }
        Ok(())
    };
    if let Err(e) = setup() {
        restore_terminal();
        return Err(format!("cannot initialize terminal ({e})"));
    }
    Terminal::new(CrosstermBackend::new(stdout))
        .map_err(|e| format!("cannot initialize terminal ({e})"))
}

/// Run the TUI until quit. Returns the process exit code (0 on
/// normal quit; usage problems are `Err` for the CLI to map to 2).
pub fn run(options: TuiOptions) -> Result<u8, String> {
    check_tty(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    )?;
    let started = Instant::now();
    let theme = Theme::new(ThemeKind::from_env(&options.config.tui.theme));
    let keymap = Keymap::from_config(&options.config.tui.keys);
    let loader = Loader {
        config: options.config.clone(),
        db_path: options.db_path.clone(),
        external: options.external.clone(),
        scope: options.scope.clone(),
        scope_source: options.scope_source.clone(),
        mode: options.header.mode.clone(),
    };
    let snapshot = loader.load_initial(&options.report_type, &options.report_format);
    let mut app = App::new(
        options.header.clone(),
        theme,
        keymap,
        options.config.tui.mouse,
        options.config.tui.approval_timeout_secs,
        options.config.tui.scrollback_lines as usize,
        options.report_type.clone(),
        options.report_format.clone(),
        snapshot,
    );
    if let Ok((w, h)) = crossterm::terminal::size() {
        app.size = (w, h);
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start async runtime ({e})"))?;
    let result = runtime.block_on(event_loop(
        &mut app,
        &loader,
        options.config.tui.mouse,
        started,
    ));
    restore_terminal();
    if std::env::var_os("RUSTYSEC_TUI_TIMING").is_some() {
        // Measurement aid only (D9-13); printed after restore.
        if let Ok(ms) = result.1 {
            eprintln!("rustysec tui: first frame in {ms} ms");
        }
    }
    result.0
}

/// Returns (exit result, first-frame milliseconds).
async fn event_loop(
    app: &mut App,
    loader: &Loader,
    mouse: bool,
    started: Instant,
) -> (Result<u8, String>, Result<u128, ()>) {
    let mut terminal = match enter_terminal(mouse) {
        Ok(t) => t,
        Err(e) => return (Err(e), Err(())),
    };
    let _guard = TerminalGuard;
    let mut first_frame_ms = Err(());
    let draw =
        |terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &App| -> Result<(), String> {
            terminal
                .draw(|frame| render::draw(frame, app))
                .map(|_| ())
                .map_err(|e| format!("terminal draw failed ({e})"))
        };
    if let Err(e) = draw(&mut terminal, app) {
        return (Err(e), first_frame_ms);
    }
    first_frame_ms = Ok(started.elapsed().as_millis());

    // Input via crossterm EventStream (event-stream feature) on a
    // forwarding task; signals via Tokio. No tick timer (D9-11):
    // the loop wakes only on input, signal, or effect results.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Event>();
    // Detached std thread, not spawn_blocking: runtime drop waits
    // for blocking-pool tasks, and this reader blocks on stdin
    // indefinitely — that would hang process exit after quit.
    // Crossterm's internal reader multiplexes stdin + resize +
    // paste. The EventStream feature is enabled for the part-2
    // async bridge; part 1 keeps input off the UI task either way.
    std::thread::spawn(move || {
        while let Ok(event) = crossterm::event::read() {
            if tx.send(event).is_err() {
                break;
            }
        }
    });
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();

    let now_ms = |started: Instant| started.elapsed().as_millis() as u64;
    loop {
        let event = tokio::select! {
            biased;
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => UiEvent::Signal(now_ms(started)),
            _ = async {
                match sigint.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => UiEvent::Signal(now_ms(started)),
            maybe = rx.recv() => match maybe {
                Some(Event::Key(key)) => UiEvent::Key(key, now_ms(started)),
                Some(Event::Paste(text)) => UiEvent::Paste(text, now_ms(started)),
                Some(Event::Mouse(mouse)) => UiEvent::Mouse(mouse, now_ms(started)),
                Some(Event::Resize(w, h)) => UiEvent::Resize(w, h),
                Some(_) => continue,
                None => break,
            },
        };
        let mut effects = app.update(event);
        // Execute effects; data patches fold back through update.
        // Bounded loop: refresh effects produce patches, not effects.
        let mut rounds = 0;
        while !effects.is_empty() && rounds < 8 {
            rounds += 1;
            let mut next = Vec::new();
            for effect in effects {
                match effect {
                    Effect::Quit => {}
                    Effect::Refresh(screen) => {
                        let patch = refresh_patch(loader, app, screen);
                        next.extend(app.update(UiEvent::Data(patch)));
                    }
                    Effect::LoadSessionDetail(id) => {
                        let patch = match loader.load_session_detail(&id) {
                            Ok(detail) => DataPatch::SessionDetail(detail),
                            Err(e) => DataPatch::Error(e),
                        };
                        next.extend(app.update(UiEvent::Data(patch)));
                    }
                    Effect::SubmitPrompt(_) => {
                        // Part 1 placeholder: App already noted in
                        // scrollback that no provider call was made.
                    }
                    Effect::ApprovalDecision { .. } => {
                        // Part 2 bridge delivers this to the gate;
                        // part 1 has no approval producer.
                    }
                }
            }
            effects = next;
        }
        if app.should_quit {
            break;
        }
        if let Err(e) = draw(&mut terminal, app) {
            return (Err(e), first_frame_ms);
        }
    }
    (Ok(0), first_frame_ms)
}

fn refresh_patch(loader: &Loader, app: &App, screen: Screen) -> DataPatch {
    match screen {
        Screen::Dashboard => match loader.load_dashboard() {
            Ok(d) => DataPatch::Dashboard(d),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Sessions => match loader.load_sessions() {
            Ok(s) => DataPatch::Sessions(s),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Findings => match loader.load_findings() {
            Ok(f) => DataPatch::Findings(f),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Tools => DataPatch::Tools(loader.load_tools()),
        Screen::Report => match loader.load_report(&app.report_type, &app.report_format) {
            Ok(r) => DataPatch::Report(r),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Agent => DataPatch::Dashboard(loader.load_dashboard().unwrap_or_default()),
        Screen::Scope => {
            // Scope file is operator-authored; reload is a no-op in
            // part 1 (restart to pick up edits, like config).
            DataPatch::Notice(
                "scope is read at startup; restart to pick up scope file edits".to_string(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_tty_is_usage_error_with_cli_pointer() {
        assert!(check_tty(true, true).is_ok());
        for (stdin, stdout) in [(false, true), (true, false), (false, false)] {
            let err = check_tty(stdin, stdout).unwrap_err();
            assert!(err.contains("TTY"), "{err}");
            assert!(err.contains("session list"), "{err}");
        }
    }
}
