# RustySec

RustySec is an open-source, CLI-first, Rust-based AI cybersecurity agent for
**authorized** security work, designed around extreme LLM token efficiency:
deterministic Rust code does everything it can locally, and the LLM is invoked
only for judgment, with compact structured context. See
[`docs/PRD.md`](docs/PRD.md) for the full product requirements.

> **Status: Phase 9 TUI implemented** (live agent screen, approval
> bridge, session/finding/report actions) on top of Phase 8
> reporting. `rustysec tui` browses dashboard/usage, sessions,
> findings, tools doctor, scope, and report preview with zero
> tokens; the Agent screen runs the same budgeted loop as `chat`
> — see `docs/tui.md`. Live-LLM/SSH/tmux verification pending a
> fresh key (`docs/live-smoke-phase-9.md`).
> Phase 7 skill authoring is skipped by the project owner (own skills;
> engine from Phase 3). Deterministic offline reports (`rustysec report`)
> render the findings store with zero LLM calls; narrative is opt-in
> and grounding-validated — see `docs/reporting.md`.
> Budgets are enforced (soft warnings, hard stops, exit 4), context is
> assembled under a token cap with deterministic compression, tool
> output is filtered per tool with evidence-slice retrieval, a
> persistent tool-output cache discloses hit age, model routing is
> formalized (no automatic strong escalation), and `rustysec usage`
> reports by phase/task with cache and estimator statistics. A
> deterministic mock benchmark compares baseline / Phase 3 / optimized
> configurations (mock-measured). Live run 2026-12-10 found audit/
> budget/context defects, fixed pre-Phase 5 (docs/decisions/0005);
> the token/call hypothesis is not proven live — re-test pending a
> fresh key.
> On top of Phase 4 budgets/cache, Phase 3 instruction/skill loading,
> and the Phase 2 bounded agent loop. Five external adapters
> (gitleaks, semgrep, subfinder, httpx, nuclei) run user-installed
> binaries through the policy gate; `scan` is real. Phase 6 makes
> sessions listable/resumable/exportable/deletable, findings durable
> and deduplicated, long-term memory explicit and deletable, and
> storage operable (`data` commands, audit hash chain) — see
> `docs/storage.md` and `docs/decisions/0008-phase-6-decisions.md`.
> Live verification is pending a fresh key
> (docs/live-smoke-phase-6.md); mock numbers are not a live claim.

## Build

Requires stable Rust (edition 2024, `rust-version = 1.85`; the TUI crate needs 1.88 for ratatui). Linux first.
`cargo build --release --no-default-features` builds without the TUI.

```sh
cargo build --release
./target/release/rustysec --help
```

Local checks (offline, no API key needed):

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Configure

```sh
rustysec config init     # scaffolds ~/.config/rustysec/config.toml (0600, no overwrite)
rustysec config path     # resolved config/data paths
rustysec config show     # effective config with sources, secrets masked
rustysec config validate
```

Edit the config to set your provider endpoint and model names — the shipped
values are placeholders, there is no vendor default:

```toml
[provider]
kind = "openai-compatible"
base_url = "https://your-provider.example/v1"
api_key_env = "RUSTYSEC_API_KEY"

[models]
cheap = "your-cheap-model"
standard = "your-standard-model"
strong = "your-strong-model"
default_tier = "standard"
```

API keys come **only from the environment**, never from config files:

```sh
export RUSTYSEC_API_KEY="<your key>"
```

Precedence, highest first: CLI flags → environment (`RUSTYSEC_BASE_URL`,
`RUSTYSEC_MODEL`, `RUSTYSEC_MODE`, `RUSTYSEC_AUTONOMY`, `RUSTYSEC_LOG`,
`RUSTYSEC_DATA_DIR`) → project config (`.rustysec/config.toml` in the
current directory only) → user config (`~/.config/rustysec/config.toml`) →
defaults. `--config <path>` replaces both files. See
[`examples/config.toml`](examples/config.toml) for every setting.
`[agent]`, `[tools]`, `[scope]`, `[skills]`, `[paths]`, `[budgets]`,
`[context]`, `[cache]`, and `provider.tool_calling` are live;
`[reporting]` sets report defaults (format/type/author/template/narrative tier).

Pricing (`[models.pricing]`, USD per 1M tokens) is user-maintained; leave
it at `0.0` to track tokens without cost estimates (displayed as
`cost n/a`, never a fake `$0.0000`). All cost figures are labeled
estimates; provider billing is authoritative.

## Chat

```sh
rustysec                              # interactive REPL (agent)
rustysec chat "audit this repo"       # one-shot agent task
echo "explain SSRF briefly" | rustysec chat   # piped stdin
rustysec chat --json "audit ."        # NDJSON events on stdout
rustysec chat --no-tools "hello"      # plain chat, no tools (instructions+skills still load)
rustysec audit ./my-project           # basic guided read-only audit
rustysec --mode audit --autonomy assisted chat "review src/"
rustysec chat --root ../shared "compare these trees"
rustysec --scope scope.toml chat "recon plan for the configured scope"
rustysec chat "check git status" --approve-class shell-template
```

Assistant text streams to stdout; classification, routing, tool events,
approval prompts, and per-call usage lines go to stderr, so one-shot
output pipes cleanly. `--json` emits NDJSON events (`task_started`,
`classification`, `context_assembled`, `tool_proposed`,
`tool_result`/`tool_blocked`, `approval_requested`, `approval_decided`,
`assistant_text`, `usage`, `task_terminated`); with `--no-tools --json`
it keeps the Phase 1 `{response, usage, session_id}` shape plus an
additive `context` manifest. Ctrl-C cancels the task and exits 130
(one-shot) or returns to the REPL prompt. REPL local commands: `/help`,
`/exit`, `/model [name]`, `/usage`, `/budget`, `/tools`, `/skills`,
`/skills reload`, `/skill <name>`, `/no-skills`, `/approvals`,
`/revoke <n>`, `/scope` — these never call the LLM. Each REPL turn is
its own bounded task; session approvals persist across turns until
revoked.

## Skills (your skills, loaded dynamically)

RustySec ships **no skill catalog**. Put your `SKILL.md` skills in
`~/.config/rustysec/skills/<category>/<name>/SKILL.md` (flat
`<name>/SKILL.md` also works, with a warning), or point `--skills-dir` /
`[skills] dirs` at your existing collection. The contract is
[`skills/README.md`](skills/README.md) + `skills/_template/SKILL.md`;
divergence is reported, never auto-rewritten.

```sh
rustysec skills list                       # verdicts, metadata only
rustysec skills validate --skills-dir ~/my-skills   # compatibility report
rustysec skills lint                       # body size / escalation lint
rustysec skills show hardcoded-secrets
rustysec --mode audit skills explain "audit this repo for secrets"
rustysec chat "audit this repo" --skill hardcoded-secrets
rustysec chat "hello" --no-skills
```

Foreign Claude-style collections (`name` + `description` frontmatter
only, e.g. a bug-bounty playbook repo) load through the opt-in compat
adapter — never auto-detected, files never modified:

```sh
rustysec skills validate --skills-compat ~/bug-bounty-skill  # verdict: compat
rustysec skills show hunt-ssrf --skills-compat ~/bug-bounty-skill  # derivation table
rustysec chat "hunt SSRF" --skills-compat ~/bug-bounty-skill --scope scope.toml
rustysec skills export-native hunt-ssrf --out ~/my-skills --skills-compat ~/bug-bounty-skill
# or persistently: [skills] compat_dirs = ["~/bug-bounty-skill"]
```

Compat skills get deterministically derived metadata (category, modes
`bug-bounty`+`lab`, conservative risk, registry tools only from
tools/commands mentions), a ≤200-char routing summary, and body slices
of whole sections under the same 1,200-token cap with omitted sections
disclosed and requestable via `--reference <skill>:<section-slug>`.
Native files in the same directory stay strict; plain `--skills-dir`
on a foreign collection still reports invalid. See
[`docs/decisions/0011-skills-compat.md`](docs/decisions/0011-skills-compat.md).

Routing is deterministic first (mode/category/keywords), with a capped
cheap-model fallback over metadata only when ambiguous
(`skills.routing = "deterministic"` disables it). Pinning wins
(`--skill`, repeatable); max 2 skills per task including dependencies.
Project `.rustysec/skills` are untrusted and non-routable until
`--trust-project-skills`. A skill whose `required_tools` are not
implemented yet (Phase 5 adapters) is *unavailable*: listed with the
missing tools, excluded from routing, pinnable only with
`--allow-missing-tools`. When a skill routes, advertised tools narrow
to its required+optional tools. See
[`docs/skills-compatibility.md`](docs/skills-compatibility.md).

## Agent, tools, approvals, scope

The model proposes typed tool calls only — there is **no raw shell path**.
Tools: `fs_list`, `fs_read`, `fs_search`, `fs_hash`, `fs_diff`
(read-only, confined to filesystem roots) and `shell_template`
(`git_status`/`git_diff`/`git_log`, argv execution, env allowlist). Every
proposal passes the Rust policy gate in order: schema → scope → approval
→ rate limit → audit. Tool output reaches the model only as a compact,
redacted `tool-result/v1` envelope; raw output stays in the local
evidence store (`~/.local/share/rustysec/evidence/`, 0700/0600).

Approvals: `[y]` once, `[s]` session (same risk class + target), `[n]`
deny (default), `[a]` abort. Manual mode approves everything; assisted
auto-runs read-only/passive in scope; autonomous auto-runs pre-approved
classes but never overrides scope or exclusions. Intrusive and
filesystem-write can never be pre-approved. Non-interactive runs fail
closed unless `--approve-class <risk-class>` is passed. Every decision —
including denials and blocked attempts — is persisted.

Filesystem scope defaults to the current directory; add roots with
`--root` or `[scope] roots`. A network scope file (`--scope`, see
[`examples/scope.toml`](examples/scope.toml)) defines allowlist/exclusions
for network-class tools (none ship yet; the matcher is enforced by
the gate). Exclusions always win; ambiguity fails closed. Being "in the
configured scope" is enforcement, not legal permission.

Classification is deterministic first; ambiguous prompts may use one
capped cheap-model call charged to the `planning` phase. Loop caps
(24 steps, 32 tool calls, 1800 s by default) and token budgets are
enforced in Rust. See Phase 4 below.

**Provider data disclosure:** prompts and compact tool-result envelopes
are sent to the provider endpoint you configure. Raw tool output, audit
records, approvals, and evidence stay local. Chat transcripts are not
persisted; session/task metadata, usage, audit, approval, execution, and
evidence records are.

## Phase 4: budgets, context, cache, routing, benchmark

Token budgets (`[budgets]`: session/task/planning/analysis/validation/
reporting) are enforced on every LLM call, agent and plain chat alike.
Counting unit is provider-reported input+output (cached input in full);
estimates are flagged and used pre-flight with a +15% margin plus an
output reserve. Crossing `soft_warning_fraction` warns once per budget;
a call that would breach a hard budget is refused before any network
traffic, and a post-call breach stops before the next call with a
deterministic state summary — exit code **4**. Overrides are
operator-only and audit-logged; prompt/skill/tool content cannot raise
a budget:

```sh
rustysec --budget-tokens 12000 audit ./my-project  # task budget override (phase caps scale)
rustysec --no-budget chat "long task"              # hard stops off, soft warnings stay
rustysec --no-cache chat "audit ."                 # bypass tool cache read+write
```

Context assembly fills `context.max_context_tokens` (default: task
budget) by priority: reference slices drop first, older envelopes
collapse, older turns compress into structured working memory
(scope/exclusions/approvals/evidence IDs preserved verbatim), and
security/scope/system/token segments plus pinned skills are never
dropped — mandatory overflow hard-stops (exit 4) instead of sending a
starved prompt. Tool envelopes are filtered per tool; detail behind an
envelope is retrieved with the typed, session-confined `evidence_slice`
tool. Read-only tool results are cached persistently (SQLite
`cache_entries`, content-hash + scope-hash keys, TTL outer bounds, LRU
eviction at `cache.max_size_mb`); hits disclose `cached` + age and are
only served after scope+approval. Routing is role→tier in code:
classification/routing fallback on cheap, loop on standard, strong only
via explicit `--tier strong`; every usage record carries the routing
reason.

Benchmark (hidden subcommand, mock acknowledgement required; the
baseline profile exists only inside the harness, never in chat):

```sh
rustysec benchmark --mock --runs 3            # deterministic, no key/network
rustysec --json benchmark --mock --out report.json
```

The mock report is labeled mock-measured with a disclosed chars/4
estimator; see `docs/benchmark/phase-4-report.md`. Live measurement
needs a fresh key via environment (`docs/live-smoke-phase-4.md`).

## Phase 5: external tool adapters + scan

Adapters are typed tools (`gitleaks_scan`, `semgrep_scan` local
read-only; `subfinder_enum` network-passive; `httpx_probe`,
`nuclei_scan` network-active, custom nuclei templates intrusive).
Binaries are **user-installed only** — detected on PATH or via
`tools.<name>_path`, version-probed, never auto-installed or
downloaded (nuclei templates and semgrep registry packs included;
semgrep defaults to operator local rules). Missing/too-old tools are
not advertised to the model and skills requiring them stay
unavailable until installed:

```sh
rustysec tools list            # adapters, risk class, availability (offline)
rustysec tools doctor          # version probes, paths, install hints
rustysec --scope scope.toml scan example.com
rustysec --scope scope.toml scan example.com --tool httpx_probe --approve-class network-active
rustysec audit ./my-project --tool gitleaks_scan --tool semgrep_scan
# Localhost lab with a non-standard port (e.g. DVWA): scope entry
# "127.0.0.1:8080" allows only that service; target may be host:port
# or a URL. Bare "127.0.0.1" would probe default ports instead.
rustysec --scope dvwa-scope.toml scan 127.0.0.1:8080 --tool httpx_probe --approve-class network-active
rustysec --scope dvwa-scope.toml scan http://127.0.0.1:8080/ --tool nuclei_scan --approve-class network-active
```

Guided forms are deterministic (decision 0007): `scan --tool …` and
`audit --tool …` execute the pinned steps in Rust through the policy
gate (scope, approvals, cache, audit) **before** any LLM call, then
make exactly one synthesis call with no tools advertised — the model
cannot skip, reorder, or substitute steps, and never sees the scope
file path. `scan` without `--tool` runs the default deterministic
pipeline (subfinder → httpx → nuclei over available tools, hosts
handed off between steps and re-checked by the gate; missing steps
are skipped and disclosed, none available exits 6). Approval denied
or scope-blocked pins exit 3 with no LLM call; all pins erroring
exits 6; partial success synthesizes with errors disclosed. Chat and
`audit` without `--tool` remain model-mediated.

Network tools require a scope file in every mode (exit 3 without
one); target lists are generated by Rust from scope ∩ intent and
results are post-filtered through the scope matcher (exclusions
win). Injected policy flags always apply: rate cap 10 req/s (scope
may lower), httpx redirects not followed, nuclei `-ni` (no OAST),
omit-raw, tag allowlist excluding dos/fuzz/intrusive/exploit classes.
Scanner output reaches the model only as compact redacted envelopes
(gitleaks secret fields dropped before persistence, semgrep snippets
stripped); raw output stays in the evidence store. Cache classes:
local content-hash, passive 24h, active 2h, with age disclosure.
Scope is enforcement, not legal permission — only scan targets you
are authorized to test. DNS-rebinding residual risk is documented in
docs/decisions/0006-phase-5-decisions.md.

## Phase 6: sessions, findings, memory, data

```sh
rustysec chat "audit this repo"            # session persisted (summary transcript)
rustysec session list                      # id, title, mode, tasks, findings, tokens
rustysec session show sess_...             # tasks, working memory, findings, usage
rustysec session resume sess_... "follow up"   # scope re-validated; approvals never carry
rustysec --scope scope.toml scan example.com --session sess_...  # hash must match
rustysec session export sess_... --out bundle.json   # session-bundle/v1 (target data!)
rustysec session import bundle.json        # new id, provenance imported
rustysec session delete sess_... --yes     # findings kept unless --with-findings
rustysec findings list --status unverified
rustysec findings status find_... validated --evidence ev_...
rustysec findings export --format md       # unverified explicitly marked
rustysec memory add --kind false-positive-note "generic-api-key in config.txt is synthetic"
rustysec memory list / forget mem_... --yes
rustysec data status / check / prune [--apply] / backup / restore / audit-verify / cache list
```

Transcript persistence is summary-by-default (redacted, capped
prompt/answer + working-memory snapshot; `--store-transcript` for
full redacted text, `--no-transcript` for metadata only; mode
disclosed in the status line). Resume rehydrates working memory,
last task summaries, and findings counts under a token cap instead
of resending history; an exhausted session budget refuses resume
(exit 4, zero provider calls) until explicitly raised. Tool
findings are upserted into the durable store before reaching the
model, so envelope IDs are stable across runs (`seen x2`).
Long-term memory is explicit-write only, provenance-labeled, and
injected as a low-priority droppable segment — it can never widen
scope, create approvals, or raise budgets. All list/show/export
commands work offline without an API key; destructive commands
confirm or fail closed. See `docs/storage.md` for the full
stored-data inventory, retention, deletion, backup, audit-chain
honest scope, and the deferred encryption-at-rest evaluation.

## Phase 8: reporting and workflows

```sh
rustysec report --type audit --out audit.md     # deterministic, offline, zero LLM calls
rustysec report --type bug-bounty --finding find_... --out submission.md
rustysec report --type executive --format html --out exec.html  # print-ready (PDF path)
rustysec report check                           # completeness + redaction gate (CI)
rustysec report --narrative executive --yes     # opt-in, grounding-validated, diff sidecar
rustysec findings cvss find_... --vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
rustysec findings cite find_... --url https://… --cve CVE-2026-0001 --affected "<2.4.50"
rustysec workflow list
rustysec workflow run bounty-single --finding find_... --yes
```

Reports are a typed `report/v1` model rendered to Markdown/JSON/
HTML/CSV/SARIF. Unverified findings appear only in a marked
appendix; the redaction gate blocks export if a secret pattern
survives; every export is audit-logged with a content hash.
Narrative spends from the reporting budget, must cite finding/
evidence IDs, and is rejected whole if it invents IDs, assets,
severities, or CVSS numbers. See `docs/reporting.md` and
`docs/examples/`.

## Phase 9: terminal UI

```sh
rustysec tui                                  # TTY required; global flags apply
rustysec --mode audit --scope scope.toml tui
```

Dashboard/Usage, live Agent (chat + guided scan/audit forms,
streaming deltas, envelope cards, budget gauges, cancellation),
Sessions (resume/rename/archive/delete/export), Findings
(status/export), Tools doctor, Scope viewer + matcher test, and
Report preview/export — all over the same core APIs as the CLI;
browsing spends zero tokens and the provider is constructed only
on submit. Approval modal rules (default Deny, 300 ms arming,
Enter/Space/paste/mouse never approve, fixed keys, `v` full args)
are implemented and tested end-to-end through the real policy
gate. See `docs/tui.md`.

## Usage

```sh
rustysec usage                        # totals, by model/day/phase, cache, budgets, estimator
rustysec usage --session sess_...     # one session, incl. by-task breakdown
rustysec usage --since 2026-12-01     # from a local date
rustysec usage --json                 # aggregates + schema-shaped records
```

Usage data lives in embedded SQLite (rusqlite, bundled) at
`~/.local/share/rustysec/rustysec.db` (XDG; `storage.data_dir` /
`RUSTYSEC_DATA_DIR` override), directory `0700`, file `0600`. Every API
call that produced usage data leaves one record conforming to
[`schemas/usage-record.schema.json`](schemas/usage-record.schema.json);
provider-reported counts are preferred, local estimates are flagged
`estimated`. Offline commands (`config`, `usage`, `session`/`findings`/`memory`/`data` list/show/export, `--help`) need no
network and no API key.

## Exit codes

`0` success · `1` general error · `2` usage/config/not-found error ·
`3` policy/scope block (incl. resume scope mismatch) · `4`
budget/context hard stop (incl. exhausted resumed session) ·
`5` provider error · `6` tool/no-progress/limit · `130` user interrupt.

## Workspace layout (Phase 9)

```text
crates/
  rustysec-core/       config model, IDs, redaction, shared types (no I/O)
  rustysec-token/      estimator, budgets, routing, cache keys, pricing, usage records
  rustysec-context/    budgeted context assembly, compression, working memory
  rustysec-providers/  provider trait + OpenAI-compatible adapter, retries
  rustysec-storage/    SQLite bootstrap, migrations, repositories, evidence
  rustysec-tools/      registry, policy gate, scope, fs tools, git templates
  rustysec-skills/     instruction loading, skill discovery/validation/routing
  rustysec-agent/      classification, bounded loop, budget/routing integration
  rustysec-report/     report/v1 model, renderers, CVSS, narrative grounding
  rustysec-tui/        terminal UI: state machine, screens, approval modal (feature `tui`)
  rustysec-cli/        binary `rustysec`: parsing, REPL, rendering, exit codes
instructions/          runtime instruction files (loaded every task)
skills/                skill contract: README + _template only, no catalog
schemas/               JSON contracts
examples/config.toml   example configuration (no secrets)
examples/scope.toml    example network scope file (fictional targets)
docs/PRD.md            product requirements
docs/phase-1-plan.md   Phase 1 implementation plan
docs/phase-2-plan.md   Phase 2 implementation plan
docs/phase-3-plan.md   Phase 3 implementation plan
docs/phase-4-plan.md   Phase 4 implementation plan
docs/phase-5-plan.md   Phase 5 implementation plan
docs/phase-6-plan.md   Phase 6 implementation plan
docs/phase-8-plan.md   Phase 8 implementation plan (Phase 7 authoring skipped)
docs/phase-9-plan.md   Phase 9 TUI plan (D9-1..D9-16)
docs/tui.md            TUI guide (screens, keys, approval safety, config)
docs/reporting.md      reporting guide (types, formats, narrative, workflows)
docs/examples/         example reports from fixture data
docs/storage.md        stored-data inventory, retention, deletion, backup
benchmarks/fixtures/   benchmark fixture repo/skills/instructions (fictional)
docs/skills-compatibility.md  compatibility report guide
docs/decisions/        decision records
docs/benchmark/        phase measurements
docs/live-smoke-phase-3.md  live smoke procedure Phase 2+3 (fresh key via env)
docs/live-smoke-phase-4.md  live smoke procedure Phase 2+3+4 (fresh key via env)
docs/live-smoke-phase-5.md  live verification Phase 5 (lab fixture + fresh key)
docs/live-smoke-phase-6.md  live verification Phase 6 (resume/findings/memory, fresh key)
docs/live-smoke-phase-8.md  live verification Phase 8 narrative (fresh key)
docs/live-smoke-phase-9.md  live verification Phase 9 TUI (PTY smoke + manual checklist)
```

Dependency direction: `cli → agent → (token, context, skills, tools,
providers, storage) → core` and `cli → report → (core, storage, token)`;
the policy gate never depends on provider code and receives no skill
input. The TUI (`cli → tui → (core, storage, tools, report)`) is
presentation/input state only, behind the default-on `tui` feature;
the CLI owns the live backend (agent tasks + actions) behind the
TUI's `Backend` seam. Skills are the project owner's
own; the engine loads them — no skill content is authored in this repo
(benchmark fixture skills are test data under `benchmarks/fixtures/`).

## Security notes

- Secrets only via environment; secret-like values in config files are
  rejected/masked; tool envelopes, logs, errors, audit records, and
  `config show` pass deterministic redaction. Original evidence that
  contains secret patterns is access-controlled (0600) and flagged.
- Network egress only to the configured `provider.base_url`; redirects are
  not followed; TLS is verified (rustls), there is no `--insecure` flag.
  Plain HTTP is accepted only for loopback endpoints, with a warning.
- No raw LLM shell anywhere: the only process execution is the Git
  read-only template executor (argv, env allowlist, timeout, output caps).
- Tool/file content is untrusted data, never instructions: injection
  cannot create approvals, widen scope, or exfiltrate secrets past the
  gate (covered by adversarial mock tests).
- `security.audit_log = false` is a validation error; audit is not
  optional once tools run. Skill routing/loading and instruction
  manifests are audit events (`skill_indexed`, `skill_routed`,
  `skill_loaded`, `instruction_manifest`).
- Markdown is not a security boundary: instruction/skill text shapes
  model behavior only. Scope, approvals, rate limits, budgets, and tool
  advertisement are Rust code; skill text can only *narrow* advertised
  tools. Policy-escalation text in a skill body is a validation error;
  untrusted project skills/`AGENTS.md` are never elevated. Cache hits
  never bypass scope/approval, and cached envelopes are revalidated and
  age-disclosed on every serve.

## License

Licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.
