# RustySec TUI (Phase 9, part 1)

`rustysec tui` is a terminal UI over the same core as the CLI
(FR-CLI-4): the same storage, tools, scope matcher, and report
APIs, with no TUI-only logic. Browsing spends **zero tokens** and
makes no provider calls. Part 1 ships the read-only screens, the
Agent prompt/scrollback placeholder, and the approval modal state
machine; part 2 wires the live agent loop, the approval bridge,
and actions (session resume/rename/archive/delete/export, finding
status/export, report export) through the existing CLI/core paths.

```sh
rustysec tui                       # needs stdin+stdout TTY
rustysec --mode audit --scope scope.toml tui   # global flags apply, as in chat
cargo build --release --no-default-features    # TUI-free minimal build
```

- `--json` / `--quiet` with `tui` are usage errors (exit 2).
- Without a TTY, `tui` exits 2 and points at the CLI equivalents;
  it never half-renders into a pipe.
- A build without the default-on `tui` cargo feature still lists
  `tui` in help and reports that it was built without TUI support
  (exit 2).

## Screens

| # | Screen | CLI equivalent | Notes |
|---|--------|----------------|-------|
| 1 | Dashboard / Usage | `usage` | Latest session/task vs caps, all-time separate, phase gauges, cache, recent sessions, findings counts |
| 2 | Agent | `chat` / `scan` / `audit` | Part 1: prompt + scrollback state only; submitting makes no provider call (labeled in-screen). Live wiring is part 2 |
| 3 | Sessions | `session list/show` | List + detail (tasks, summaries); actions in part 2 |
| 4 | Findings | `findings list/show` | Severity/status text labels, detail with evidence IDs/CVSS; status/export in part 2 |
| 5 | Tools | `tools doctor` | Five adapters (detection + version probes, lazy on first entry) + built-in fs/git tools; `r` re-probes |
| 6 | Scope | scope matcher via `scan` validation | Read-only viewer + test-target input using the gate's matcher; editing stays in your editor |
| 7 | Report | `report` | Deterministic preview via rustysec-report; `t` type, `f` format; completeness + redaction-gate result shown; export in part 2 |

Data loads on entry and on `r` refresh only. There is no polling
timer; an idle TUI consumes ~0 CPU and stays quiet over SSH.

## Keys

| Key | Action |
|-----|--------|
| `1`–`7`, `Tab`/`Shift-Tab` | Switch screen |
| `j`/`k`, arrows | Move / scroll |
| `d`/`u`, `PgUp`/`PgDn` | Page down/up |
| `g`/`G`, `Home`/`End` | Top/bottom |
| `/` | Filter current list (Sessions/Findings/Tools) |
| `Enter` | Open detail / focus input / send prompt (Agent) |
| `Esc` | Back one level (detail → list, input → navigation) |
| `r` | Refresh current screen |
| `t` / `f` | Report type / format (Report screen) |
| `?` | Help overlay |
| `q` | Quit (idle, navigation mode) |
| `Ctrl-C` | Quit when idle; deny in the approval modal |

On the Agent screen the prompt has focus first (typing goes to the
prompt, including `q`); `Esc` returns to navigation, `Enter`/`i`
refocuses. The same applies to the scope test input.

### Approval modal (fixed keys)

Approvals are the safety-critical surface (SEC-5, NFR-USE-1). The
modal shows tool, risk class with plain-language meaning, target,
exact redacted parameters, scope verdict, cache status, and
session/budget figures. Interaction rules are not configurable:

- Focus starts on **Deny**; there is no default-approve path.
- Decision keys arm **300 ms** after the modal opens; earlier
  keystrokes (type-ahead, repeats) are discarded.
- `y` approve once · `s` approve class+target for the session
  (only when offered; intrusive/filesystem-write never offer it) ·
  `n`/`Esc` deny · `a` abort task.
- `Enter`/`Space` never approve, whatever has focus.
- Paste events are discarded while a modal is open; mouse clicks
  cannot approve even when mouse capture is enabled.
- One modal at a time; queued requests serialize with a count.
- `[tui] approval_timeout_secs` (default 0 = wait) auto-**denies**
  on timeout. Auto-approve on timeout is never an option.

## Config

```toml
[tui]
theme = "default"          # default | high-contrast | mono
mouse = false              # off preserves terminal text selection
approval_timeout_secs = 0  # 0 = wait; timeout always denies
scrollback_lines = 2000    # in-memory cap, not a transcript store

[tui.keys]
quit = "q"
help = "?"
refresh = "r"
filter = "/"
down = "j"
up = "k"
page_down = "d"
page_up = "u"
top = "g"
bottom = "G"
```

Navigation keys may be rebound; approval keys (`y`/`s`/`n`/`a`,
`Esc`) cannot — config validation rejects approval actions and
approval/digit key values. Unknown `[tui]` keys warn like other
config sections. `NO_COLOR` (any value) and `TERM=dumb` force the
mono theme; severity/status are always text labels, never color
alone.

## Terminal behavior

- Raw mode + alternate screen + bracketed paste; mouse capture
  only with `[tui] mouse = true`.
- The terminal is restored on normal exit, error, panic (panic
  hook), SIGINT, and SIGTERM. A crash must never leave your shell
  in raw mode.
- Minimum viable layout is 80×24; below that screens collapse to a
  single pane, and under 60×15 a too-small notice replaces the UI.
  Resize preserves state, including approval arming.
- Untrusted text (finding titles, hostnames, model output) is
  sanitized before rendering: ANSI/control sequences stripped,
  bidi/zero-width spoofing removed in single-line fields, lengths
  capped. Model output is plain text, never interpreted.
- Screen-reader support in raw-mode TUIs is inherently limited;
  the CLI remains the accessible interface and loses no capability
  (every TUI screen names its CLI equivalent above).

## Part 2 (planned, not in this build)

Live agent screen (streaming deltas with coalescing, envelope
cards, budget gauge, guided scan/audit launch, cancellation,
session resume), the `ApprovalHandler` bridge (sync gate →
modal → decision, channel-close denies), destructive-action
confirms, report export through the Phase 8 path, and the
SSH/tmux manual checklist (`docs/live-smoke-phase-9.md`, to be
written with part 2). Live verification needs a fresh provider key
via environment and lab-only targets, like Phases 5–8.
