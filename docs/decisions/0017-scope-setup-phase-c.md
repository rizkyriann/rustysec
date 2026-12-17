# Decision 0017 — Scope Setup Phase C (TUI Scope Setup)

Implements Phase C (SS-8) of the Scope Setup plan, 2026-12-18, on
top of Phase A (decision 0015) and Phase B+D (decision 0016).
Zero new dependencies (SS-15), zero LLM calls (SS-16); the form
mirrors the Dashboard Provider Setup pattern (modal form, ACTION
NEEDED strip, backend worker thread + spinner).

## Dashboard panel + staged form

- Dashboard shows Provider Setup and Scope Setup strips side by
  side. Scope Setup is `ACTION NEEDED (s)` when mode is
  bug-bounty/lab and no scope is loaded; otherwise it shows
  name/hash/allow-excl counts/rate/source. Key `s` on Dashboard
  or the Scope screen opens the form; the read-only Scope panel
  shows the result (name, source, hash, type/platform, required
  header names, allowlist/exclusions, matcher test).
- Five steps: (1) name/platform/engagement type (←→ cycles type),
  (2) allowlist/exclusions one entry per line with live Phase A
  validation (per-entry errors block advancing; in+out conflict
  warns, exclusion wins; allow-all refused unless type is lab),
  (3) rate + risk-class toggles (none selected = all),
  (4) required research headers (`Name: value` per line) +
  User-Agent, (5) preview TOML + semantic diff (header names
  only in the diff), Enter saves. Tab/Ctrl-N advances, Esc goes
  back or cancels on step 1 (nothing written), paste keeps line
  breaks in multiline fields. The scope-is-not-permission line
  (SS-13) is on every step.
- Editing prefills from the loaded scope. Program fields the form
  does not expose (ineligible classes, prohibited techniques,
  RoE/testing-window notes) are merged from the existing file on
  preview/save, never silently dropped.
- Save path: the loaded scope's source (`--scope` >
  `[scope] scope_file` > `security.default_scope_path`), else
  `./scope.toml` (SS-11). Preview and save run on the backend
  worker thread through the Phase A writer: Enter on the preview
  is the explicit confirmation, overwrite makes a `.toml.bak`
  backup and atomically replaces at 0600 (SS-3). Audit records
  `scope_setup_write` with source `tui-scope-setup` and header
  names only (SS-14).

## Active without restart

- On save the App updates the Scope panel, header scope label,
  and save path immediately. The backend binds the saved path
  into its CLI flags and drops the prepared chat context, so the
  next submit re-prepares under the new scope as a fresh session
  (the previous session stays in storage with its original
  scope-hash binding, SS-14). No manual restart.

## Known gaps

- The form has no file-path field and no project-config write
  offer (SS-11 second half stays CLI `--write-project-config`);
  saving to `./scope.toml` still activates in-session, but a
  later CLI run needs `--scope ./scope.toml` or the config entry.
- External edits to the scope file while the TUI runs are not
  reloaded live (refresh on the Scope screen says so); Scope
  Setup itself always reads the current file for preview/merge.
