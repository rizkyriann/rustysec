# Decision 0016 — Scope Setup Phase B + D (CLI init/import + chat guidance)

Implements Phase B (SS-9, SS-11, SS-12, SS-14) and Phase D
(SS-10 = SC-1..SC-12 + research headers) of the Scope Setup plan,
2026-12-18, on top of the Phase A shared writer (decision 0015).
Phase C (TUI Scope Setup form, Dashboard `s`) is still not built;
chat guidance already names `s` per SS-12, so that step becomes
true when Phase C lands. Zero new dependencies (SS-15), zero LLM
calls in setup/import/guidance (SS-16).

## Phase B — `rustysec scope init`

- Wizard prompts (name, platform, type, allowlist, exclusions,
  rate, required headers, UA) on a TTY; flags for scripting:
  `--name --allow --exclude --rate --header "Name: value" --ua
  --platform --type --risk --out --dry-run --yes --expect-hash
  --write-project-config --lab`.
- Non-interactive without `--allow` fails closed (exit 2);
  non-interactive write without `--yes` fails with the preview
  hash (exit 3). `--expect-hash` implements the SC-3/SS-3 rule
  for scripting: `--yes` is only safe for a previously approved
  hash, and a mismatch writes nothing.
- Preview/diff/confirm via the Phase A writer; cancel leaves the
  old file byte-identical. Broad entries need explicit `--lab`
  (SS-13). The scope-is-not-permission line is shown in the
  wizard, preview, and chat guidance.
- SS-11: default `./scope.toml`; `.rustysec/config.toml`
  `scope_file` is spliced (comments/other keys preserved, backup
  + atomic 0600) only with `--write-project-config` or an
  interactive yes. Non-interactive runs print a hint instead.
- SS-14: each write inserts a `scope_setup_write` audit event
  (source, path, old→new hash, required-header names only,
  import provenance). Audit failure after a successful write is
  a printed warning, not a silent drop.

## Phase D — `rustysec scope import <scope.md> [--targets target.csv]`

- Deterministic hand-written parser (`rustysec-tools::scope_import`).
  Compiles only explicit patterns: in/out-of-scope sections and
  `Allow:`/`Exclude:` lines (English + Indonesian headings/lines,
  list + table rows), `Name/Platform/Type/Rate/Risk classes`,
  `Header: Name: value` / `Header wajib: ...`, `User-Agent: ...`.
  Everything else is reported as unenforced prose (redacted);
  "must use header X" without a value and "all subdomains" prose
  become confirmation items, never guesses (SS-10/SC-5).
- Exact in+out conflicts: exclusion wins, disclosed (SC-4).
  Wildcards are not expanded (SC-5). Invalid explicit entries are
  per-line errors and fail the import closed.
- CSV (SC-6/SC-7): comma/semicolon, quoted cells, flexible
  case-insensitive headers (`target|host|url|domain|asset|aset`,
  `port`, `scheme`, `priority`, `notes`, `auth_label`) or
  headerless first-column targets. Rows validate against the
  compiled scope; out-of-scope/excluded/malformed rows are
  rejected with line + reason, duplicates noted, rows never widen
  scope. Credential columns or credential-looking values refuse
  the whole import (SC-10). Limits: scope.md 256 KiB, CSV 4 MiB /
  10,000 data rows (SC-11).
- Provenance (SC-9): SHA-256 of scope.md, target.csv, and the
  compiled scope hash are printed in the report and recorded in
  the audit event. Mid-engagement source-change re-approval
  (SC-9 second half) is not wired: engagements bind the compiled
  scope hash already; re-import + `--expect-hash` is the manual
  check.
- Known gap (SC-8): accepted CSV assets are reported (line,
  target, port/scheme/priority/notes/auth_label) but not yet
  persisted as engagement assets/coverage seeds.

## SS-12 — deterministic chat guidance

- Engine-side, zero-LLM: a network-intent prompt (recon/scan/
  hunt markers EN+ID, or action verb + extracted target) with no
  scope, or with a target the scope verdict rejects, is answered
  deterministically naming the target, `rustysec scope init`,
  `scope import`, TUI Dashboard `s`, and `--scope <path>`, plus a
  research-header reminder when a program/platform is mentioned
  and the scope-is-not-permission line. Exit 3.
- Wired in three places: one-shot CLI chat before provider
  construction (works without an API key), `run_agent_task`
  (REPL + TUI agent, with audit event + checkpoint), and the TUI
  backend's first submit before `prepare_chat`. Guided
  scan/engage/audit and explicit `--no-tools` keep existing
  paths; learn/plan-shaped prompts are not blocked.
- Detection is deliberately conservative: no target + no strong
  network marker, or all targets in scope, falls through to the
  model as before.
