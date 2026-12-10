# Decision 0010 — Phase 9 TUI part 1 (defaults approved, deviations)

Date: 2026-12-10. Rizky approved the Phase 9 plan defaults
D9-1…D9-16 and build ("oke gas build"). This record covers
**part 1 of 2**: crate + entry + state machine + read-only
screens + approval modal state machine. Part 2 (live agent
wiring, approval bridge, actions, hardening/docs/live-smoke)
remains; Phase 9 is not done until it lands.

## As built (part 1)

- New crate `rustysec-tui` (PRD §28), dependency direction
  `cli → tui → (core, storage, tools, report)`; presentation and
  input state only, no provider/agent dependency, no policy logic.
  `rustysec-cli` depends on it behind the default-on `tui` cargo
  feature (D9-3); `--no-default-features` builds stay TUI-free and
  `tui` remains in help, reporting no TUI support (exit 2).
- `rustysec tui` subcommand (D9-2): global flags apply as in
  `chat` (config/model/tier/mode/autonomy/scope/budget resolved by
  the CLI and handed over as `TuiOptions`/`Header`);
  `--json`/`--quiet` are usage errors (exit 2); no stdin+stdout
  TTY exits 2 with a CLI pointer (D9-10), checked before config
  load.
- Pure App state machine `update(state, event) -> effects`
  (plan §5.3): screens Dashboard/Usage, Agent (placeholder
  prompt/scrollback; submit is labeled in-screen and makes no
  provider call), Sessions, Findings, Tools doctor, Scope viewer
  + matcher test (gate's `NetworkScope::verdict`), Report preview
  (rustysec-report assemble/render, completeness + redaction gate
  shown), help overlay. Header/footer/tab chrome; `1`–`7`/`Tab`
  navigation, `j`/`k`/arrows/paging/`g`/`G`, `/` filter, `r`
  refresh, `q` quit idle, `Esc` back. No tick polling; redraw on
  state change; scrollback capped by config.
- Data read models reuse storage/report/tools APIs exactly as the
  CLI does (usage latest-vs-all-time labeling, sessions/findings
  lists with disclosed caps 200/500, tools doctor detection lazy
  on first Tools entry, scope, report). Browsing is zero tokens /
  no provider construction; a missing DB is shown empty and is
  **not** created by browsing. No new read APIs were needed in
  owning crates.
- Terminal lifecycle: raw mode, alternate screen, bracketed
  paste, mouse off unless `[tui] mouse = true`; restore on exit,
  error, panic hook, SIGINT/SIGTERM (signal denies a pending
  approval first, fail-closed). Input runs on a detached reader
  thread into the UI task (a `spawn_blocking` reader hung process
  exit after quit — found by PTY smoke, fixed).
- Theme: `NO_COLOR`/`TERM=dumb` force mono; `default` /
  `high-contrast` / `mono` from `[tui] theme`; severity/status
  always text labels. `[tui]` config (theme/mouse/
  approval_timeout_secs/scrollback_lines/`[tui.keys]` navigation
  overrides) in rustysec-core with validation; approval keys
  fixed and unrebindable by action or value (D9-9); unknown keys
  warn via existing config behavior; example config updated.
- Hostile text: ANSI/control stripped, bidi/zero-width removed,
  single-line and per-line caps with visible ellipsis (§8.3).
  Small terminals: <80×24 single pane, <60×15 too-small notice;
  resize preserves state including modal arming.
- Approval modal state machine (D9-6): default Deny focus,
  300 ms arming discards early keys, Enter/Space never approve,
  paste discarded, Esc/`n` deny, `y` once, `s` session only when
  offered (forced off for intrusive/filesystem-write), `a`
  abort, mouse cannot approve, queue count, timeout/signal deny.
  Designed for the part-2 bridge: `UiEvent::Approval(ApprovalPrompt)`
  in, `Effect::ApprovalDecision { id, decision }` out,
  `UiEvent::ApprovalTimeout(id)` for auto-deny.

## Dependencies (D9-4, verified docs.rs 2026-12-10)

Two new direct dependencies, exact-pinned:

- `ratatui =0.30.2`, `default-features = false`, features
  `crossterm`, `crossterm_0_29`, `layout-cache` (resolved feature
  set also `std`). No `all-widgets`/calendar, `palette`, `serde`,
  `macros`, or `underline-color`.
- `crossterm =0.29.0`, `default-features = false`, features
  `event-stream`, `bracketed-paste`. Note feature unification:
  `ratatui-crossterm` depends on crossterm with default features,
  so the resolved set also includes `default`, `events`,
  `derive-more`, `windows` (Windows crates are in the lockfile
  but not built on Linux).

Transitive surface: `Cargo.lock` 247 → 300 entries (+53, incl.
`rustysec-tui`; +52 external incl. other-platform). Linux normal
dependency tree for the CLI: +42 external crates (ratatui-core/
-widgets/-crossterm, unicode-width/-segmentation/-truncate,
compact_str, kasuari, lru, strum, line-clipping, instability,
derive_more, signal-hook/-mio, rustix, parking_lot, etc., incl.
proc-macros). `cargo audit` clean: 300 crate dependencies, 1,640
advisories, zero vulnerabilities. The TUI crate declares
`rust-version = 1.88` (ratatui 0.30.2 MSRV); the rest of the
workspace stays at 1.85. No other new direct dependencies
(tokio/serde_json are existing workspace deps).

## Measurements (D9-13; this VM, release, `-j 2`)

- Binary, Phase 8 baseline: 14,929,656 bytes (14.24 MiB).
- Binary, TUI on: 15,523,704 bytes (**+594,048 bytes, +0.57 MiB**;
  budget ≤ +2.5 MiB — met).
- Binary, TUI off (`--no-default-features`): 14,954,232 bytes
  (+24,576 bytes vs baseline; see deviation 2).
- First frame: <1 ms measured in a PTY at 80×24 with an empty DB
  (release; excludes CLI config load; `RUSTYSEC_TUI_TIMING=1`).
  Budget ≤ 100 ms — met for the empty-DB case; a large findings
  store will add report-assembly time, to re-measure in part 2.
- Tests: 240 workspace tests passing (208 baseline + 32: 30 TUI,
  1 core config, 1 CLI), including TestBackend snapshots per
  screen at 80×24 and 200×60 mono, approval-safety suite,
  hostile-text fixtures, no-TTY exit, small terminal, keymap
  override rejection. fmt clean; clippy workspace all-targets
  `-D warnings` clean with the `tui` feature on and off for the
  CLI. PTY smoke (script, 80×24): dashboard renders, `3`
  navigates, `q` quits exit 0, terminal restored.

## Deviations / interpretations

1. **Input path**: the `event-stream` feature is enabled per
   D9-4, but part 1 reads input on a blocking reader thread
   feeding the UI task, because polling `EventStream` needs the
   `futures-core` `Stream` trait in scope and adding it would be
   a third new direct dependency. Part 2's async bridge may
   revisit; behavior (no polling, redraw on change) is identical.
2. **Feature-off size** grew +24 KiB, not the plan's literal 0:
   the `[tui]` config model in rustysec-core and the subcommand
   stub are always compiled so config validation and help behave
   identically. No ratatui/crossterm code is in the feature-off
   build.
3. **Approval args overflow**: long redacted args are capped to
   the modal with a disclosed "N more lines not shown; deny and
   inspect via CLI if unsure" line. The plan's `v` full-view
   (§7.2) is part 2; truncation is never silent.
4. **Scope refresh** needs a restart in part 1 (scope is parsed
   once at startup like config); `r` on the Scope screen says so.
5. **Report preview caps**: findings load cap 500 and preview
   render cap 2,000 lines, both disclosed; exact rendered size
   and redaction-gate result are always shown. Export is part 2.
6. **Ctrl-C in the approval modal denies** (does not quit);
   signal-driven exit denies first, then quits (D9-16 idle
   semantics preserved for non-modal screens).

## Part 2 API notes

- Agent wiring: consume `Effect::SubmitPrompt`, feed agent events
  back as new `UiEvent` variants (delta coalescing, envelope
  cards, budget), set `App::agent_running`, cancellation via
  Esc/Ctrl-C semantics per D9-16. `App::push_scrollback` enforces
  the cap and sanitization.
- Approval bridge: implement `ApprovalHandler` by sending
  `UiEvent::Approval(ApprovalPrompt::new(id, request,
  session_offered, budget_remaining))` and blocking on a oneshot
  for `Effect::ApprovalDecision`; channel close or
  `approval_timeout_secs` expiry must deny (send
  `UiEvent::ApprovalTimeout`). `session_offered` must come from
  gate semantics; the modal additionally forces it off for
  never-preapprovable classes.
- Actions: session resume/rename/archive/delete/export, finding
  status/export, report export — all through existing storage/
  report APIs with destructive-confirm modal reuse (§7.4); every
  action needs its CLI parity entry (plan §6.3).
- Hardening: SSH/tmux/small-terminal manual checklist,
  `docs/live-smoke-phase-9.md`, RSS/idle-CPU measurement, usage
  parity mock test vs CLI. Live verification needs a fresh key
  via env, lab-only targets; the exposed Groq key is not reused.
