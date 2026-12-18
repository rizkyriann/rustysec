# RustySec TUI (Phase 9)

`rustysec tui` is a terminal UI over the same core as the CLI
(FR-CLI-4): the same agent loop, policy gate, storage, tools,
scope matcher, and report APIs, with no TUI-only logic. Browsing
spends **zero tokens** and constructs no provider; the provider is
constructed only when you submit on the Agent screen. Every action
below names its CLI equivalent — the CLI loses no capability and
remains the accessible interface.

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

## Screens and CLI parity

| # | Screen | CLI equivalent | Actions |
|---|--------|----------------|---------|
| 1 | Dashboard / Usage | `usage` / `findings coverage` / `findings prioritize` | Guided first run inside the existing Provider/Scope/Overview panels (Enter opens the next step; Budget/Tools/Engagement detail hidden until setup is done), latest session/task vs caps, all-time separate, phase gauges, cache, recent sessions, findings counts, deterministic coverage gaps + top prioritized next steps |
| 2 | Agent | `chat` / `scan --tool` / `audit --tool` | Persistent safety banner (program/mode/scope/research headers/network state); live chat prompt with [TYPING]/[NAVIGATION] focus; web scan/local audit forms; conversation pane (user/assistant + envelope cards only), separate stats pane, Ctrl-O task details, cancellation |
| 3 | Sessions | `session list/show/resume/rename/archive/delete/export` | Auto-refreshes on entry and after an Agent task finishes/fails; `R` resume into Agent, `e` rename, `A` archive/unarchive, `D` delete (confirm modal), `x` export bundle (0600) |
| 4 | Findings | `findings list/show/status/validate/prioritize/coverage/export` | Candidates section below the list (hypothesis/signal state, class, signal, next step — not findings yet, proof required); knowledge CWE/CVE mapping + priority score/next step in detail; `t` status change (Tab cycles), `v` validate (intrusive confirm modal = approve-each), `x` export JSON (0600) |
| 5 | Tools | `tools doctor` | Grouped READY (built-in + installed external) first, OPTIONAL missing below; beginner recommendation: install httpx, katana, nuclei first (never auto-installed); 37 adapters (detection + version probes, lazy on first entry) + built-in fs/git tools; `r` re-probes |
| 8 | Auth | `auth list/show/forget` | Profiles label/kind/expiry/hosts only (values never rendered); `D` forget (destructive confirm); add via CLI `auth add` (material never typed into the TUI) |
| 6 | Scope | scope matcher via `scan` validation | Read-only viewer + test-target input using the gate's matcher; `s` opens Scope Setup (staged form, preview + diff, backup before save) |
| 7 | Report | `report` | Deterministic preview via rustysec-report; `t` type, `f` format, `x` export (Phase 8 path: atomic 0600, audit event, redaction gate blocks) |
| 9 | Engage | `graph chains\|prioritize`, `intent approve\|skip`, `engagement pushback\|deep-coverage` | Coverage matrix summary, budget gauge, proof/chain counts, prioritized intent queue with transparent scores; bb-methodology header (engagement_type, define/select/route, phase + asset phases, effort guidance, interest pause, rotation prompts, negatives), Wave F pushback/deep-coverage state, triage gate verdicts, honest manual/gap coverage line; `Enter` proof viewer, `A` approve / `S` skip intent, `c`/`x`/`l` interest-pause decision, `p` pushback plan, `D` deep-coverage offer/accept, `X` decline (all confirm modal; intrusive still approve-each), `[`/`]` switch engagement |

Data loads on entry and on `r` refresh only (Sessions also
auto-refresh after an Agent task finishes/fails). When model
pricing is not configured, every cost surface reads
`cost n/a (pricing not configured)` instead of `$0`. There is no polling
timer; an idle TUI consumes ~0 CPU and stays quiet over SSH.
Actions are unavailable while an agent task is running (browsing
stays available); destructive confirms reuse the approval-modal
discipline (default keep/deny, 300 ms arming, Enter/Space/paste/
mouse can never confirm).

### First run

The Dashboard guides first run inside its existing panels instead of
adding step windows: the **Provider** panel carries the
endpoint/token/model instructions until filled, the **Scope** panel
carries the `scope.toml` instructions until one exists, and **Overview**
names the next step, including the first target. Until Provider + Scope
are ready (and no history exists yet) the Budget, Tools, and Engagement
panels stay hidden so the screen stays quiet. `Enter` opens the next
incomplete step; completing
provider setup chains to scope setup for a new user, and completing
scope setup opens Agent with an example prompt derived from the
scope allowlist shown as a **placeholder only** (never actual input
text; Enter on the empty box sends nothing). If a scope file was
found nearby but is not active, the Scope panel says so plainly:
**Enter** (on the onboarding Scope step) or **`e`** activates it for
the next submit, while **`s`** still means Scope Setup
(create/edit). A found scope is never auto-activated or enforced
before that explicit action. Provider Setup step 1 offers presets —
**Alt+1** Groq, **Alt+2** OpenAI, **Alt+3** OpenRouter, **Alt+4**
Ollama (local), Shift-Tab cycles — which fill only the endpoint
(plus a recommended-model note/preselection); you still supply the
key and pick the model. Existing users
with sessions are not redirected when they later edit provider/scope.
Empty screens name the next step instead of only saying “none”.

### Agent screen

- `Enter` sends the prompt through the same budgeted agent loop as
  `chat` (same context assembly, budgets, gate, accounting; a mock
  test asserts identical recorded usage vs the CLI for the same
  scripted task). Submitting without an API key is a clean error
  in the conversation and spends zero tokens.
- From navigation mode (`Esc` first): `w` opens the web scan
  form (in-scope target; Tab cycles tool toggles for
  subfinder/httpx/nuclei/nmap/katana/ffuf/whatweb/dalfox — none
  selected = default pipeline — then an optional auth-profile
  label field; dalfox remains intrusive approve-each through the
  gate) and `a` the guided audit form (local path;
  gitleaks/semgrep/trivy toggles).
  Both run the deterministic pinned-tool paths of `scan --tool` /
  `audit --tool` (decision 0007): tools execute in Rust through the
  policy gate, then one synthesis call. Scope is enforcement, not
  legal permission — only scan targets you are authorized to test.
- A persistent two-line safety banner sits above the conversation:
  program, mode/autonomy, scope allow/exclusion counts, research
  headers ON/OFF (names only), and network in-scope-only vs BLOCKED.
- Layout is two windows plus a chat input: the conversation pane
  shows only user/assistant messages and compact tool-result
  envelope cards (tool, target, status, summary/counts, evidence
  ID, cache age, approval decision); a separate stats pane (side
  on wide terminals, compact strip on narrow ones) shows state,
  session/model/scope, task/session token gauges, last-call
  in/out/cached tokens and estimated cost, context size,
  classification/routing, and last-task tool/blocked/cache counts.
  Session/classification/routing/context/usage/termination
  metadata never enters the conversation; `Ctrl-O` swaps the
  stats pane for the bounded task-detail log and back. The
  message input is always visible at the bottom with the example
  prompt as a placeholder when empty (placeholder text is never
  sent); typed text appears there (horizontally scrolled to the
  cursor) before `Enter` sends it. Readline-style editing:
  `Ctrl-A`/`Ctrl-E` start/end, `Ctrl-U` delete before cursor,
  `Ctrl-K` delete after cursor. Streaming
  assistant text is coalesced before redraw and wraps to the
  conversation width. Raw tool output never reaches the TUI.
- Cancellation: first `Esc`/`Ctrl-C` cancels the running task
  (provider stream, guided pins, and tool subprocesses via the gate
  cancel flag), second exits. `q` does not quit mid-task.
- Resume: `R` on Sessions pre-checks offline (session exists,
  scope-hash vs supplied scope, prior tokens), lands on the Agent
  screen, and full resume validation repeats on submit before any
  provider call. Approvals never carry over; a scoped session
  resumed without its scope file is local-only (network-active
  tools blocked), exactly as `session resume`.
- Transcript policy is unchanged (summary by default, full opt-in
  per session); TUI scrollback is in-memory only, capped by
  `[tui] scrollback_lines`, and is not a second transcript store.

## Keys

| Key | Action |
|-----|--------|
| `1`–`9`, `Tab`/`Shift-Tab` | Switch screen (8 = Auth, 9 = Engage) |
| `j`/`k`, arrows | Move / scroll |
| `d`/`u`, `PgUp`/`PgDn` | Page down/up |
| `g`/`G`, `Home`/`End` | Top/bottom |
| `/` | Filter current list (Sessions/Findings/Tools) |
| `Enter` | Dashboard: open next first-run step · detail / focus input / send prompt (Agent) / apply form |
| `Esc` | Back one level; cancel running task (again to exit); deny modal |
| `r` | Refresh current screen |
| `t` / `f` / `x` | Report type / format / export (Report screen) |
| `R` / `e` / `A` / `D` / `x` | Sessions: resume / rename / archive / delete / export |
| `s` | Scope Setup (Dashboard/Scope/Agent navigation); approval modal only: session approval |
| `e` | Dashboard/Scope: activate a found-but-inactive scope file (Enter on the onboarding Scope step does the same) |
| `Alt+1`–`Alt+4` / Shift-Tab | Provider Setup step 1: Groq / OpenAI / OpenRouter / Ollama preset (endpoint only) |
| `Ctrl-A`/`Ctrl-E`/`Ctrl-U`/`Ctrl-K` | Agent input: start / end / delete before cursor / delete after cursor |
| `w` / `a` | Agent (nav): web scan form / local audit form |
| `t` / `v` / `x` | Findings: status / validate (confirm) / export |
| `D` | Auth: forget profile (confirm) |
| `A` / `S` / `[` `]` | Engage: approve intent / skip intent (confirm) / switch engagement; `Enter` proof viewer |
| `c` / `x` / `l`, `p`, `D` / `X` | Engage: interest-pause continue/skip/later, pushback plan (BM-22), deep-coverage offer/accept / decline (BM-23) — confirm modal |
| `Ctrl-O` | Agent: toggle stats pane / task details |
| `?` | Help overlay |
| `q` | Quit (idle, navigation mode) |
| `Ctrl-C` | Quit when idle; cancel running task (again to exit); deny in modal |

On the Agent screen the input title and footer always say
**[TYPING]** or **[NAVIGATION]**. In typing mode letters go to the
prompt (including `q`); `Esc` returns to navigation, where letters are
shortcuts, and `Enter`/`i` refocuses. The same applies to the scope test input and forms
(`Esc` cancels a form; Tab cycles status or moves to tool toggles,
`j`/`k` + `Space` toggles).

### Approval modal (fixed keys)

Approvals are the safety-critical surface (SEC-5, NFR-USE-1). The
modal starts with a one-line plain decision summary (tool, risk,
target, impact) and “if unsure, press n”, then shows tool, risk class
with plain-language meaning, target, exact redacted parameters, scope
verdict with meaning, cache status, and session/budget figures. Interaction rules are not configurable:

- Focus starts on **Deny**; there is no default-approve path.
- Decision keys arm **300 ms** after the modal opens; earlier
  keystrokes (type-ahead, repeats) are discarded. After a decision,
  repeated `y`/`s`/`n`/`a` keys are drained for 300 ms so they
  cannot leak into the screen underneath (e.g. `s` opening Scope
  Setup or `a` an audit form).
- `y` approve once · `s` approve class+target for the session
  (only when offered; intrusive/filesystem-write never offer it) ·
  `n`/`Esc` deny · `a` abort task · `v` full-args view (`j`/`k`
  scroll; long args are never silently elided).
- `Enter`/`Space` never approve, whatever has focus.
- Paste events are discarded while a modal is open; mouse clicks
  cannot approve even when mouse capture is enabled.
- One modal at a time; queued requests serialize with a count.
- `[tui] approval_timeout_secs` (default 0 = wait) auto-**denies**
  on timeout. Auto-approve on timeout is never an option. If the
  UI channel closes, the gate denies (fail-closed).
- Audit events are the gate's, identical to the CLI prompt path
  (asserted by test against a direct handler).

Scope Setup shows only the current step's validation errors (the
empty allowlist is a step-2 matter, not a step-1 error). Step 3
explains that an empty risk-class selection means **all** classes
are allowed by scope — approvals, scope, and rate limits still
apply; it is not auto-approve — and offers presets while the risk
list is focused: `1` safe (read-only + network-passive), `2`
standard (+ network-active), `3` all, `0` clear. Step 4 headers
and User-Agent are labeled **optional**: leave them blank unless
the program requires a research header.

## Config

```toml
[ui]
language = "auto"          # en | id | auto (see Language below)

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
approval/digit key values. Screen action keys (`R`/`e`/`A`/`D`/
`x`/`s`/`w`/`a`/`t`/`f`/`v`) are fixed screen-local keys; outside the
approval modal, `s` consistently means Scope Setup. Unknown
`[tui]` keys warn like other config sections. `NO_COLOR` (any
value) and `TERM=dumb` force the mono theme; severity/status are
always text labels, never color alone.

## Language (English / Indonesian)

The TUI renders in English or Indonesian. Selection, highest
precedence first: `--lang en|id|auto` flag, `RUSTYSEC_LANG`
environment variable, `[ui] language` in config, the
`tui.language` alias, then `auto` — which follows the POSIX
locale (`LC_ALL`, then `LANG`; `id_ID.UTF-8` → Indonesian) and
falls back to English for anything else. English is therefore
the default on a non-Indonesian locale:

```sh
rustysec --lang id tui     # Indonesian TUI
RUSTYSEC_LANG=id rustysec tui
```

Localized surfaces: tabs, header/footer, Dashboard panels,
Agent empty state/safety banner/stats/placeholder,
Sessions/Findings/Tools/Scope/Report/Auth/Engage titles and
empty states, the help overlay, the approval modal
(decision/impact/risk/scope summaries and choices), and the
Provider/Scope/Engage form steps. Anything not yet translated
— deep detail views, backend/status messages, tool/finding/
session data, report preview content, and all CLI output —
stays in English. Identifiers, commands, config keys, tool
names, risk-class slugs, and status values are never
localized, so TUI text still matches CLI output, config files,
and audit records exactly. Language is presentation only: it
cannot change scope, approvals, budgets, or any policy.

## Terminal behavior

- Raw mode + alternate screen + bracketed paste; mouse capture
  only with `[tui] mouse = true`.
- The terminal is restored on normal exit, error, panic (panic
  hook), SIGINT, and SIGTERM (a pending approval is denied and a
  running task cancelled first). A crash must never leave your
  shell in raw mode.
- Minimum viable layout is 80×24; below that screens collapse to a
  single pane, and under 60×15 a too-small notice replaces the UI.
  Resize preserves state, including approval arming.
- Untrusted text (finding titles, hostnames, model output) is
  sanitized before rendering: ANSI/control sequences stripped,
  bidi/zero-width spoofing removed, lengths capped. Model output
  is plain text, never interpreted.
- Screen-reader support in raw-mode TUIs is inherently limited;
  the CLI remains the accessible interface and loses no capability
  (every TUI screen names its CLI equivalent above).
- SSH/tmux: the TUI is a byte stream with no animation timers and
  coalesced streaming redraws, so slow links stay usable; mouse
  off by default preserves tmux copy mode and text selection.
  Manual checklist: `docs/live-smoke-phase-9.md`.

## Not in the TUI (CLI-only, by design)

Config editing beyond Provider/Scope Setup, skill/memory authoring, `data` destructive
ops (wipe/prune-apply/restore), report narrative generation
(spends tokens; needs its own confirmation UX), findings
merge/delete/cvss/cite, session import, and any shell. If a
feature cannot be expressed as a CLI/core call, it does not ship
in the TUI either.


Tools screen fuzzing readiness: ffuf + SecLists are required for fuzzing. If no autodetected SecLists/dirb or config/custom wordlist is found, the Tools summary says NOT READY and gives distro-aware guidance (`sudo apt install seclists ffuf` on Kali/Ubuntu; on stock Debian, which has no `seclists` apt package, install ffuf/git and clone the official SecLists repository to `/usr/share/seclists`) or setting `tools.ffuf_wordlist`. RustySec bundles no fallback wordlist and never downloads one. Invalid lines in an operator/SecLists wordlist are filtered per-line with count/sample disclosure and never executed. Discover fuzzing hybrid-merges the base with bounded deterministic target-derived additions and optional AI suggestions (max 100, approval-shown); `tools.ffuf_hybrid_wordlist = false` disables additions.
