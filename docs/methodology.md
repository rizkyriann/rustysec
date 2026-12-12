# bb-methodology alignment — Wave A (engagement mode, program model, session definition)

Plan: `docs/bb-methodology-alignment-plan.md` §3 (BM-1…BM-5, approved).
Methodology source is the operator's own `bb-methodology` skill; skill
files are read-only inputs and are never modified. Safety precedence
(plan §2): written program scope/RoE first, then RustySec invariants;
minimum sufficient non-destructive proof overrides maximum-impact
escalation. Waves B–F are not built yet.

## Engagement type gate (BM-1/BM-2)

Every engagement carries an `engagement_type`:
`bug-bounty | red-team | pentest | internal-audit | lab | learn`
(migration 0007; legacy rows stay unset, never guessed).

```sh
rustysec engagement new --name example --scope-file scope.toml \
  --type bug-bounty --platform hackerone
rustysec engagement set-type example --type bug-bounty   # confirm later
```

- Hunt (and storage intent proposals) **refuse active intents**
  (network-active/intrusive/shell-template/filesystem-write) until the
  type is set. Passive/read-only work is still allowed.
- If the type cannot be determined, RustySec asks once. Ambiguous or
  mixed instructions propose bug-bounty discipline (most
  validation-strict) but still ask — the proposal is never applied
  silently.
- The first line of hunt notes/summary is `engagement_type: <type>`.

## Program model (migration 0007)

Structured fields on the engagement, set at creation, via
`engagement program`, or from a `[program]` table in the scope file
(CLI flags overlay the scope file; the scope hash includes Wave A
fields only when present, so existing scope files keep their hash):

```sh
rustysec engagement program example --platform hackerone \
  --ineligible open-redirect,clickjacking \
  --prohibited sqlmap,brute-force \
  --required-header "X-Bug-Bounty: researcher" \
  --required-user-agent "researcher-agent" \
  --test-account-rules "two test accounts only" \
  --severity-reward "critical=5000,high=2000" \
  --disclosure "90-day embargo" \
  --testing-window-start 2026-12-01 --testing-window-end 2026-12-31 \
  --roe "no DoS, no social engineering"
```

Enforcement fields are read by the planner, storage, and policy gate
(never by the model as authority):

- **Ineligible classes** — planner/storage/policy refuse intents and
  tool calls naming them.
- **Prohibited techniques** — slug-matched against intent kind/class/
  skill and tool identifiers/arguments.
- **Required headers / User-Agent** — active network tool calls are
  blocked before approval unless the operator auth profile
  (`--auth`) carries each required header, so adapters actually send
  it. Header values are never audit-logged.
- **Testing window** — active work outside the window is refused.

Platform (`hackerone|bugcrowd|intigriti|immunefi|vdp|private|none`),
test-account rules, severity/reward, disclosure, and free-text RoE are
recorded context for later reporting waves.

Scope-file form:

```toml
engagement_type = "bug-bounty"
[program]
platform = "hackerone"
ineligible_classes = ["open-redirect"]
prohibited_techniques = ["sqlmap"]
required_user_agent = "researcher-agent"
[[program.required_headers]]
name = "X-Bug-Bounty"
value = "researcher"
```

## Hygiene classification (BM-3)

Hygiene observations (missing security headers, version/banner
disclosure, SPF/DKIM/DMARC, GraphQL introspection alone, permissive
CSP, stack traces, EoL banners, clickjacking, cookie flags, …) are
classified by engagement type when a finding links to an engagement:

- **bug-bounty / lab / learn** — recorded as *context*
  (`engagement context <name>`), never findings; excluded from
  finding counts, planner validation, and coverage `finding` cells;
  cannot be promoted to validated/reported.
- **red-team / pentest (WAPT)** — findings per SoW.
- **internal-audit** — held as `needs-control-mapping` until the
  operator sets a control reference:
  `rustysec findings control-mapping <id> NIST SC-8`.

## Define/Select/Execute session record (BM-4/BM-5)

Each hunt session records target/feature, intended impact
(`confidentiality|integrity|availability-app-level|ato|rce` — app-level
availability only), 1–2 selected vuln classes, and Wide/Deep route:

```sh
rustysec hunt --scope scope.toml --engagement example \
  --define checkout --impact ato --select idor,race --route deep
rustysec hunt resume example --scope scope.toml   # reuses definition
rustysec engagement sessions example              # recorded sessions
```

- Planner intents are constrained to the selected classes (classless
  surface recon is allowed on Wide; on Deep it must be on the defined
  target). Storage re-enforces the same constraint for LLM/operator
  proposals.
- Changing the definition is a widening/redefinition: it requires an
  explicit `--widen-reason "<why>"` and is recorded in the exploration
  graph (`session-redefined`) plus the session record.
- `--plan-only` validates type/definition and shows the constrained
  plan without writing.

## TUI

The Engage screen header shows `engagement_type`, the latest
Define/Select/route line, and platform; the dashboard engagement
panel shows type + definition. Browsing stays zero-token.

## Limits (honest)

- Required-header enforcement checks the auth-profile header channel;
  adapters without a header channel cannot carry program headers and
  their active calls block (fail closed, disclosed).
- Hygiene detection is a deterministic title/rule/class classifier,
  not impact analysis; a hygiene-looking observation with demonstrated
  impact should be recorded as a new impact finding.
- Waves B–F (5-phase planner, timers, interest pause, discipline
  gates, triage/reporting gates, tool routing, pushback/deep
  coverage) are not implemented in Wave A.
