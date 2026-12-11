# Decision 0014 — Phase 11 deep hunting implementation

Append-only by wave. Rizky approved defaults DH-1..DH-20 in
`docs/deep-hunting-plan.md` on 2026-12-11. This section covers
Wave A only; Waves B–F append their own sections when approved
and built.

## Wave A — engagement graph, coverage ledger, intent model (2026-12-11)

Implemented plan §4 (steps 11.1–11.2): SQLite migration 0005,
asset graph + exploration graph + coverage ledger
(asset × vuln-class × auth-state) + intent model, deterministic
graph-write seam from pre-cap parser observations, CLI inspection
commands. Verification is mock/fixture only; no live target, no
provider key. The operator skill collection was not modified.

### Schema (migration 0005, forward-only, pre-migration backup)

- Tables: `engagements`, `assets`, `asset_edges`, `intents`,
  `exploration`, `coverage`, `proof`; nullable
  `sessions.engagement_id`, `findings.engagement_id`,
  `findings.asset_id`. Indexes per plan §4.1. WAL/0600/audit hash
  chain unchanged; engagement create/archive/export, intent
  approve/skip, proof binding, and graph ingest/failure are audit
  events.
- Deviations from the §4.1 sketch: coverage primary key includes
  `auth_state` (`unauthenticated` | `authenticated` |
  `authenticated:<profile-label>`, Appendix D); asset kinds add
  `file`/`package` for the local adapters
  (gitleaks/semgrep/trivy have no network asset); intents add
  `auth_state`, `budget_seconds`, `attempts`, `dedup_key`,
  `claimed_at`, `updated_at`; exploration adds
  `tool_execution_id` + `auth_state`. Migration DDL is idempotent
  (`IF NOT EXISTS` + conditional column adds) so a partially
  applied 0005 resumes.
- Asset identity is canonical (decision 0012: lowercased host,
  default scheme port dropped, port-aware service/endpoint forms;
  query values stripped, parameter names kept). Re-observation
  updates `last_seen`/attrs, never duplicates. Host kind heuristic:
  IP/single-label → `host`, two labels → `domain`, more →
  `subdomain` (no public-suffix dependency; `co.uk` apexes
  mislabel kind only, identity unaffected).

### Graph-write seam (Appendix D)

- Typed observation contract in `rustysec-tools::observations`:
  all 11 adapters emit pre-cap observations (assets/edges/coverage
  signals) from their full scope-post-filtered parsed lists,
  before envelope list caps/`cap_data`. Observations are never
  serialized into the envelope (not model-visible) and carry
  redacted fields only.
- The policy gate hands observations to an injected `GraphSink`
  after evidence storage and before the envelope returns (pre-LLM),
  only for real executions: blocked and cache-hit executions never
  write (a cache hit is not new exploration and must not refresh
  `last_seen`/coverage). Graph failure is disclosed on the
  envelope + audit, never silent. Observation fan-out is bounded
  (100k) with truncation disclosed.
- Binding is operator-only: `chat|scan|audit --engagement <id|name>`
  verifies the run's scope hash against the engagement before any
  provider/tool call (mismatch/archived/missing-scope-for-scan
  exits 3). Sessions and findings link to the engagement; finding
  coverage linkage uses deterministic class extraction
  (validation class / adapter class / template tag).

### Coverage derivation

- Cells are derived, never asserted: `tested-clean` requires an
  evidence-backed precise signal (dalfox→xss on pinned
  endpoint/params, completed run only — session-lost/incomplete
  never marks) or a done intent with evidence; `finding` from
  adapter signals (gitleaks→secrets, trivy→cve/secrets/misconfig,
  nuclei only when a template tag names a known class — a nuclei
  run alone never marks a class tested) or linked findings.
  Stronger states are never downgraded by weaker later signals.
  Direct operator override is limited to
  `not-applicable`/`false-positive`/`untested`.
- Gaps are computed (applicable classes per asset kind × requested
  auth states; a profile-specific authenticated cell satisfies the
  generic authenticated dimension), not materialized.
  `tested-clean` means tested with evidence, not secure.

### Intent model

- `propose_intent` validates deterministically: kind/risk-class/
  created-by enums, asset must exist in-graph, vuln-class/auth-state
  slugs, budget fits the engagement cap. Duplicates (same
  engagement+kind+asset+class+auth) coalesce while open or done
  within a 24 h freshness TTL. Proposing queues the coverage cell.
- Lifecycle: proposed → approved (operator; audit) → claimed
  (atomic single-winner UPDATE for Wave B workers) → done/failed/
  blocked; skip from proposed/approved/blocked. Approving an
  intent never pre-approves the tool call: intrusive stays
  approve-each at the gate (DH-7). Scope is re-checked at claim/
  execution time in Wave B; Wave A has no worker/planner.
- CLI: `engagement new|list|show|archive|export`,
  `graph assets|edges|coverage|gaps|exploration`,
  `intent list|show|approve|skip|propose` (all offline, `--json`
  supported; export is `engagement-export/v1`, redacted, 0600 to
  file). Contracts follow the `*/v1` pattern
  (`engagement/v1`, `asset/v1`, `intent/v1`, `coverage/v1`;
  `schemas/engagement-export.schema.json`).

### Retention

- Graph rows follow engagement retention: archived engagements
  past `session_retention_days` (default 0 = keep forever) prune
  via `data prune` (dry-run default), findings/sessions kept with
  links nulled. Evidence/proof follow Phase 6 evidence retention.

### Deferred (not Wave A)

Planner/worker loop and `hunt` CLI (Wave B), recording proxy +
proof capture/retester (Wave C; Wave A ships the proof table/API
only), deep-recon adapters (Wave D), active probes (Wave E),
chaining/TUI engagement view/report coverage section (Wave F).
Zero new dependencies (DH-19).
