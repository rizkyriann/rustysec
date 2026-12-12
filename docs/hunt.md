# Planner–worker hunt loop (Phase 11 Waves B + F; bb-methodology Waves A+B)

Plan: `docs/deep-hunting-plan.md` §5. Decision:
`docs/decisions/0014-phase-11-deep-hunting.md` (Wave B section).
State model: `docs/graph.md` (Wave A).

```sh
# bb-methodology Wave A: type gate + Define/Select/Execute first
# (docs/methodology.md). Unset type refuses active intents and asks
# once, proposing bug-bounty; widening needs --widen-reason.
rustysec engagement new --name example --scope-file scope.toml \
  --type bug-bounty --platform hackerone
# Deterministic planner (default): zero LLM tokens, no API key needed
rustysec hunt --scope scope.toml --engagement example \
  --define checkout --impact ato --select idor,xss --route wide \
  --approve-class network-passive --approve-class network-active
rustysec hunt --scope scope.toml --engagement example --plan-only \
  --define checkout --impact ato --select idor,xss --route wide
rustysec hunt resume example --scope scope.toml   # reuses definition
# Opt-in LLM planner (budgeted; proposals validated by Rust)
rustysec hunt --scope scope.toml --engagement example --planner llm \
  --planning-budget-tokens 4000 --skills-compat ~/bug-bounty-skill
rustysec hunt --scope scope.toml --engagement example --auth alice --auth-b bob
rustysec intent list --engagement example --status proposed   # awaiting approval
rustysec intent approve <intent-id>                            # intrusive, approve-each
rustysec graph chains --engagement example       # Wave F correlation, proof-per-link
rustysec graph prioritize --engagement example   # transparent intent scores
# bb-methodology Wave B: 5-phase state, rotation timers, interest pause
rustysec engagement phase example                # phase + transitions + effort guidance
rustysec engagement timers example               # rotation clocks + due prompts
rustysec engagement pause example                # interest pauses (decide + resume)
rustysec engagement negatives example            # tested-clean coverage evidence
rustysec hunt --scope scope.toml --engagement example --interest-threshold 20
```

## How it works

Each round: planner reads graph + coverage gaps + unverified
findings and proposes typed intents → Rust validates/dedups them
(storage) → workers (≤3) claim approved intents atomically and
execute exactly one typed adapter per intent through the full
policy gate (scope re-checked at execution, approvals, rate limit,
audit, evidence, graph write, findings upsert) → deterministic
summary (`hunt-summary/v1` with `--json`) and a resumable state.

- **Deterministic planner (DH-3, default).** Priority order:
  unverified findings → validation; untested surface →
  enumerate (passive) / fingerprint / crawl; Wave D deep recon
  adds archive + certs on domains (passive), dns
  (subdomain-takeover) on subdomains/hosts, js (secrets) on JS
  endpoints, and GET params on other endpoints (intent kinds
  `archive|certs|dns|js|params`, see `docs/deep-recon.md`); Wave E
  active-validation gaps (ssrf/ssti/sqli/idor/race/cache/
  smuggling, see `docs/active-validation.md`) become intrusive
  `validate` intents (idor only with `--auth-b`; sqli maps to
  sqlmap when installed, else nuclei `sqli` tags); adapter-backed
  coverage gaps → vuln-class intents (skill-routed `hunt-*` when
  present in `--skills-compat`, names only, files never modified);
  stale assets → re-enumeration. Routine next-step decisions cost
  **0 provider tokens** and need no API key.
- **LLM planner (opt-in).** `--planner llm` sends a compact graph
  digest (≤2,500 est. tokens, DH-20) and accepts only strict-JSON
  intent proposals. Proposals are untrusted: asset must be in the
  graph, kind/class enums, risk class must equal the Rust-mapped
  execution risk, scope re-checked, and any tool/command/target
  field rejects the proposal — the model cannot name tools or
  arguments. Spend is capped by `--planning-budget-tokens`
  (pre-flight estimate + reserve; refused before any provider
  call) and recorded as `planning` usage. Nothing valid proposed
  → deterministic fallback, disclosed.
- **Workers (DH-4/DH-5).** Typed adapters only; the intent→tool
  mapping and all arguments are built in Rust. An intent whose
  mapped risk exceeds its declared risk class is blocked
  (under-classified proposals never execute). `chain` intents have
  no executor until Wave F; `report` intents are deterministic
  summaries. Coverage is marked tested-clean by completion only
  for class-precise adapters (dalfox→xss, gitleaks/js_analyze→
  secrets, dns_resolve→subdomain-takeover, Wave E probes→their
  class); a nuclei default-profile run never marks a class tested
  (sqli/ssti tag profiles mark via parser signals), and gap
  classes without an adapter (csrf/cors/oauth/jwt/graphql/xxe/
  business-logic/ato/deserialization/rce/lfi — honest
  manual-only/gap status in `engagement coverage-vocab`) are
  disclosed in the hunt summary, never fake-tested. Pushback
  (`engagement pushback`) and deep coverage
  (`engagement deep-coverage`) are the structured follow-ups;
  see `docs/methodology.md` Wave F.
- **Noise governor.** Shared token buckets (global + per-host) at
  the effective rate: ceiling 10 req/s, scope/config may only
  lower; adapter-internal rate flags are divided across workers.
  429/5xx/WAF envelope signals pause the host (30s doubling to
  300s) and block the intent with disclosure.
- **Approvals (DH-7).** Non-intrusive planner intents auto-approve
  as queue state in assisted/autonomous mode; the policy gate
  still prompts per risk class unless `--approve-class` covers it.
  Intrusive intents stay `proposed` until `intent approve`, then
  still approve-each at the gate in assisted mode; in autonomous
  mode intrusive intents wait unclaimed. Prompts are serialized
  through one approval queue — concurrent workers never interleave
  prompts. Manual mode auto-approves nothing.
- **Budgets (DH-6).** Per-intent caps (tokens/tools/seconds;
  planner default 2,500/1/900, clamped to the engagement cap) and
  the engagement cap (`--budget-tokens`, stored on the
  engagement). Counted spend = cumulative provider tokens across
  engagement sessions + this run's envelope context estimate;
  budget hard stop exits 4 with the summary. `--max-intents`,
  `--max-seconds`, and `--coverage-target` are additional stop
  conditions; Ctrl-C stops between intents.
- **Resume.** `hunt resume` re-validates the scope hash (mismatch
  exits 3, zero provider calls), requeues claimed/running/blocked intents
  from a dead run (blocked intrusive returns to proposed;
  a transient tool-unavailable block must not stall the
  engagement), and builds a fresh gate — approvals are never
  carried. Done and finally-failed intents coalesce within the
  24h freshness TTL, so
  resume does not re-execute finished work. Failed intents retry
  at most twice (attempt cap, disclosed).
- **Auth.** `--auth <profile>` binds the vault profile; intents
  carry `authenticated:<label>` and a run/intent auth-state
  mismatch blocks instead of mislabeling coverage.

- **bb-methodology Wave B (BM-6…BM-9).** Durable 5-phase state per
  engagement/asset (`session-start|recon|map|find|prove|
  validate-report`) with evidence-driven back-edges between batches
  (new API → map, WAF block in prove → recon, low-impact → prove,
  confirmed → sibling hunt, early Critical → validate-report);
  methodology intent kinds `map-auth|map-flows|map-js|hypothesis|
  sibling-hunt|triage|evidence|report-draft` (manual ones typed +
  budgeted, never shell; read-only kinds execute as deterministic
  inventories); rotation timers 5/20/45/20 min + 4 h candidate +
  20 min sibling prompt rotate/continue/stop and record negatives
  (non-interactive: prompt recorded, work never auto-killed);
  interest pause at score ≥20 (`--interest-threshold`) asks
  continue/skip/later interactively and stops cleanly
  (`interest_pause`) non-interactively; effort guidance by
  engagement type in the summary; per-intent skill slices ≤1,200
  est. tokens across ≤3 skills with `bb-methodology` as workflow
  authority. See `docs/methodology.md`.
- **Wave F prioritization + chaining.** Stored intent priority is
  a transparent score (asset value + coverage gap + signal +
  cost efficiency; `docs/synthesis.md`), recomputed by Rust for
  deterministic and LLM proposals alike — model priority is only
  the signal input. With ≥2 unverified findings the planner
  proposes a read-only `chain` intent; the LLM planner may also
  propose `chain` (read-only only). Chain execution is
  deterministic correlation over graph+findings+proof (zero
  tokens, no tool call, no coverage assertion); a chain is
  validated only with proof per finding link (DH-18). The hunt
  summary (text and `--json` graph.synthesis) reports coverage %,
  chains validated/unverified, proof-bound validated counts, and
  top scored intents.

Exit codes: 0 normal stop (including `awaiting_approval` /
`interest_pause` /
`no_valid_intents` / coverage target), 2 usage, 3 scope/engagement
block, 4 budget exhausted, 5 provider construction error.
