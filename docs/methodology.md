# bb-methodology alignment — Waves A+B+C+D+E+F (mode/program/session; 5-phase planner, timers, interest pause; discipline gates; triage/evidence/platform reporting; tool routing; pushback, deep coverage, escalation)

Plan: `docs/bb-methodology-alignment-plan.md` §3–§8 (BM-1…BM-24, approved).
Methodology source is the operator's own `bb-methodology` skill; skill
files are read-only inputs and are never modified. Safety precedence
(plan §2): written program scope/RoE first, then RustySec invariants;
minimum sufficient non-destructive proof overrides maximum-impact
escalation. All waves A–F are built.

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

## 5-phase non-linear planner (BM-6, migration 0008)

Phase state is durable per engagement **and per asset**:
`session-start → recon → map → find → prove → validate-report`.
Movement is evidence-driven and non-linear, evaluated between intent
batches and recorded in `phase_transitions` (from/to/event/reason,
back-edges flagged):

- session defined → `recon`; new surface in recon → `map`;
  mapping intents done → `find`.
- **Back-edges:** new API endpoint in find/prove → `map`; WAF/storm
  block in prove → `recon`; validation failure / report done → `find`.
- Low-impact primitive → `prove` (chain; minimum sufficient proof,
  §2 precedence); confirmed (validated) bug → `find` sibling hunt;
  Critical found in any phase → `validate-report` immediately, then
  resume.
- Per-asset phase follows the latest intent for that asset.
  `rustysec engagement phase <name>` shows state, asset-phase counts,
  effort guidance, and transitions; `--move <phase> --reason <why>`
  records an explicit operator move. Hunt plan/summary and the TUI
  Engage screen show phase + effort guidance.

Effort heuristics by engagement type are planning guidance in the
summary, never quotas: SaaS bug-bounty 10/70/20, red-team 40/30/30,
WAPT (pentest) 0/60/40, on-prem/audit 5/50/45
(recon+map / find / prove+validate-report). Lab/learn show a balanced
20/60/20 guidance split (disclosed as guidance, not methodology
figures).

## Methodology intent kinds; manual intents

New intent kinds: `map-auth`, `map-flows`, `map-js` (map phase),
`hypothesis`, `sibling-hunt` (find), `triage`, `evidence`,
`report-draft` (validate-report). The deterministic planner proposes
map/sibling/triage/evidence/report-draft intents from surface and
findings; `hypothesis` is operator/LLM-authored only. Mapping and
sibling work execute as typed crawl / JS analysis through the full
policy gate (network-active, fixed risk class); hypothesis/triage/
evidence/report-draft are read-only deterministic inventories (zero
tokens, no tool call, no coverage assertion, no invented narrative).

Manual (operator) methodology intents are **typed and budgeted,
never free-form shell**:

```sh
rustysec intent propose --engagement example --kind hypothesis \
  --asset <asset_id> --vuln-class idor --risk-class read-only \
  --note "order id in path may lack ownership check" \
  --budget-tokens 1200 --budget-tools 0 --budget-seconds 1200
```

Storage refuses shell-shaped notes, missing/over-range budgets,
wrong risk class for the kind, and classless hypothesis/sibling
intents. The note is recorded data; it is never executed or sent as
tool arguments.

## Rotation timers + negatives (BM-7)

Clocks sync from graph timestamps (first-seen / first-reported) and
prompt with a progress summary — they never auto-kill work or expand
scope: host-recon 5 min, endpoint 20 min, parameter 45 min
(rabbit hole), class/session rotation 20 min, candidate
unreproduced 4 h (drop + document), sibling hunt 20 min after a
find. Interactive hunts ask `rotate / continue / stop`; continue
re-arms for one more interval. Non-interactive hunts record the
prompt in the summary disclosures and keep hunting.
`rustysec engagement timers <name>` lists clocks + due prompts and
records decisions (`--kind … --key … --decision rotate|continue|stop`).

Negative results are coverage evidence: tested-clean completions and
rotation closures write `negative_results` rows and count on matching
timers (`rustysec engagement negatives <name>`).

## Interest pause (BM-8)

When a **newly observed** asset scores ≥ threshold (default 20,
`--interest-threshold`) on the deterministic interest scorer, the
hunt pauses between intent batches: "interesting [score] host —
reasons; continue testing / skip / mark for later". Interactive CLI
prompts; TUI Engage shows the pending pause with `c`/`s`/`l`
decision keys (confirm modal). Skip/later excludes the asset from
the planner (this run and later runs until decided otherwise);
continue proceeds and the asset never re-pauses. **Non-interactive
runs record the pause point and stop cleanly**
(`stop_reason: interest_pause`), never auto-continuing intrusive
work; decide offline and resume:

```sh
rustysec engagement pause example            # list pauses
rustysec engagement pause example --asset <asset_id> --decision continue
rustysec hunt resume example --scope scope.toml
```

## Skill slices per intent (BM-9)

With `--skills-compat`, each planned intent routes at most 3
topic-matched skills, `bb-methodology` first as workflow authority
(competing orchestrators such as `optional/bug-bounty` are refused
as slice refs), sharing one **≤1,200 est.-token** slice budget per
intent (authority slice bounded to 400 when other skills load).
Slices load per intent only (compat section slicing, re-validated,
redacted; native bodies truncate with disclosure), feed the
LLM-planner context/plan display, and only refs + token total are
stored on the intent row. Skill files are never modified.

## Discipline gates (Wave C, BM-10…BM-14, migration 0009)

False-positive discipline is Rust code (`rustysec-core::discipline`),
enforced in the validation engine, the active-validation probes,
storage, and the hunt summary — not prompt advice. Rejecting a
candidate continues coverage; it never expands scope or raises
request volume.

### Unique markers (BM-10)

All reflection/cache/param-pollution/OOB probes use Rust-generated
random alphanumeric markers (16 chars, ≥8 minimum, mixed
letter/digit) with a forbidden English/protocol word list enforced
(`test`, `admin`, `script`, `sleep`, `http`, `rustysec`, … — a
marker containing one is regenerated). The no-marker baseline
response is fetched and searched first; a marker occurring
naturally regenerates before any marker probe is sent (bounded,
max volume disclosed at approval). OOB callback tokens are
sub-tagged per sink (`<marker>-ssrf-param-<name>`), so a callback
identifies its source parameter. Offline checks:

```sh
rustysec discipline marker --baseline-file baseline.html --sink ssrf-param-url
rustysec discipline marker --check <marker>   # refused if it breaks BM-10
```

### Body-diff rule (BM-11)

Bypass/authz claims require a normalized body differential vs
baseline: volatile spans (timestamp/correlation/trace/nonce/csrf
key values, UUIDs, ISO-8601 datetimes, epoch s/ms, long hex) are
normalized away, everything else is content. Byte-identical or
volatile-only bodies are **not a bypass regardless of status**;
small diffs are classified (`small-content`) and shown. Baseline
and test hashes (raw + normalized), lengths, and changed-byte
counts are retained in evidence. Wired into IDOR (same-object
decision), SSRF/smuggling differentials, exposed-file soft-404,
XSS reflection, and the new `bypass_probe`.

```sh
rustysec discipline body-diff --baseline-file a.json --test-file b.json --candidate <id>
```

### Statistical timing (BM-12)

Timing claims (user-enum, blind SQLi/NoSQLi, side channels) need
n ≥ 10 interleaved trials per group in randomized order;
mean/median/σ are recorded per group and a signal requires the
suspect mean ≥ 2σ above control (median also above). Single
outliers are labelled **jitter**, never findings; blocked
(non-interleaved) batches are refused as insufficient. Request
volume is disclosed pre-approval and the rate ceiling still
applies. `timing_probe` is the typed intrusive probe (operator
control/suspect values, trials 10–30/group, never auto-routed by
the hunt planner); offline analysis:

```sh
rustysec discipline timing --samples control:101,suspect:305,... --candidate <id>
```

### Layer-ordering trap

Validation errors from malformed bodies do not prove auth bypass.
`bypass_probe` runs unauthenticated well-formed baseline →
malformed body → simplest well-formed (`{}`) retest, classifies
which layer answered (parser/sanitizer vs domain-field vs
edge/WAF vs auth-denied vs success), and only lets a claim proceed
when the retest reaches domain/success **and** the body-diff gate
passes. Hunt routes `auth` validate intents to `bypass_probe`.

```sh
rustysec discipline layer --malformed-status 400 --malformed-file m.txt \
  --well-formed-status 401 --well-formed-file w.txt
```

### Typed iteration accounting (BM-13)

Every multi-item probe (validation plans, IDOR ids, SSTI families,
race burst, cache/smuggling steps, timing trials, bypass arms)
records expected vs actual counts with per-item results in the
envelope/evidence. Silent zero-iteration success is impossible: a
shortfall is disclosed (`expected N, actual M …`) and blocks a
clean-success verdict. The hunt summary carries the same
accounting for intents (`iteration_expected/actual/shortfall`).

### Candidate state machine (BM-14)

```sh
rustysec candidate new --title "IDOR on /orders" --class idor --signal "B got 200 on A order"
rustysec candidate advance <id> signal --evidence ev_123
rustysec candidate advance <id> reproduced --evidence ev_124
rustysec candidate reject <id> --reason "body-identical, volatile-only diff"
rustysec candidate retract <id> --disproving-evidence "ev_999 login page" --why "status-only check"
rustysec candidate show <id>   # history + persisted gate records
```

States: `hypothesis → signal → reproduced → chain-proven →
7q-passed → report-ready`, one step at a time, evidence reference
required per forward step (storage enforces; no caller can skip).
`rejected` needs a reason; `retracted` is a first-class record
(original signal, disproving evidence, why it looked like a bug,
date) — there is no delete, and terminal states never resurrect
(a revived idea is a new candidate). Gate verdicts persisted with
`--candidate/--finding` land in `discipline_records`
(`rustysec discipline records`). Wave D maps candidate states to
finding statuses and enforces `7q-passed`/`report-ready` against
recorded triage gate verdicts (below).


## Triage, evidence hygiene, platform reporting (Wave D, BM-15…BM-18, migration 0010)

Phase 5 gates block submittable status until validation passes.
Failures kill or downgrade the finding, never the engagement;
coverage continues. All checks are deterministic Rust, offline,
zero LLM calls (`rustysec-core::triage`, `rustysec-report::platform`).

```sh
rustysec triage seven-question --file answers.json --candidate <id>
rustysec triage gates --file gates.json --candidate <id>
rustysec triage pre-severity --file presev.json --candidate <id>
rustysec triage classify --class open-redirect --title "Open redirect on /login"
rustysec triage hygiene --file evidence.txt --out evidence.redacted.txt --keep attacker@example.com
rustysec triage har --file capture.har --out capture.sanitized.har
rustysec triage filename --finding 4 --step 2 --description "idor orders response"
rustysec triage steps --present pre,bug,post-negative,post-positive,out-of-band
rustysec triage report --platform hackerone --file report.json --out report.md
rustysec triage submittable --file bundle.json --candidate <id>
rustysec triage records --candidate <id>
```

- **7-Question Gate** as structured fields, asked in order with
  short-circuit (a Q1 kill never evaluates Q2–Q7; the verdict
  lists evaluated questions). Q1 is the attacker template
  (setup / exact HTTP request / result / impact / cost; 5-minute
  time-box prompt, >2 simultaneous preconditions kill). Q6
  failure downgrades one band where lesser proven impact
  remains, kills otherwise (30-minute PoC rabbit-hole signal).
  Q7 consults the never-submit classification.
- **Four pre-submission gates** in sequence, all must pass:
  Reality (30 s), Impact (2 min), Deduplication (5 min), Report
  Quality (10 min), each a typed checklist with named missing
  items.
- **Pre-Severity Gate + multi-tool reproduction** for
  Critical/High: full chain validated, one concrete
  attacker-gain sentence (theoretical phrasing refused), chain
  reproduced ≥2 times on ≥2 independent stacks (two curl runs
  are one stack), paste-ready commands (placeholders refused;
  Python alternative required when curl is fragile, generated
  with the session read from the triager's environment),
  remaining gates checked, program severity caps applied.
  Failure downgrades the claim below High (capped at Medium) —
  it never invites more impact to earn the label back.
- **Never-submit / chain-required table**, mode/program aware:
  program ineligible classes always win; chain-required classes
  (open redirect, clickjacking, CORS, CSRF, DNS-only SSRF,
  self-XSS, host-header, GraphQL introspection, …) are held as
  context until the required chain is proven end-to-end with a
  recorded description; standalone hygiene is never-submit in
  bug-bounty, a finding per SoW in red-team/pentest, blocked
  pending control mapping in internal-audit, context in
  lab/learn.
- **Evidence hygiene gate** before export, extending the
  existing redaction gate: session cookies, CSRF tokens,
  Authorization/Bearer/JWT, session-bearing Set-Cookie, and
  other users' PII (email local part, phone, SSN shape) are
  redacted; trace IDs, timestamps, endpoint/method, field
  shapes, and kept test-account IDs/emails survive. The result
  is verified by search before anything is written. HAR
  sanitization strips Cookie/Set-Cookie/Authorization/CSRF
  headers, cookie arrays, and secret query/post params, redacts
  bodies, and verifies no original secret value remains.
  Numbered filenames (`04-step2-idor-orders.png`) and the
  five-step state-change pattern (pre, bug, post-negative,
  post-positive, out-of-band) are checked in order.
- **Platform-shaped reports**: HackerOne narrative, Bugcrowd
  VRT + severity-request section, Intigriti severity/video note,
  Immunefi PoC-first. Title
  `[Class] in [Endpoint] allows [role] to [impact] [victim scope]`,
  impact-first first sentence, exact request/response,
  quantified impact (a number is required), CVSS recomputed and
  band-matched to the claimed severity, remediation 1–2
  sentences, <600 words, banned theoretical phrasing
  ("could potentially", "may allow", …) blocked
  deterministically. Independent chains are separate reports;
  a genuine chain is one report listing its links (shared-link
  report sets are refused).
- **Submittable aggregate** (`triage submittable`): 7Q + four
  gates + Pre-Severity + class + hygiene + platform shape.
  Verdicts persist in `triage_records` (migration 0010) when
  linked; candidate `7q-passed` requires a passing recorded
  7-Question verdict and `report-ready` a passing submittable
  aggregate — a later failing record supersedes an earlier pass.
- **Finding lifecycle extension**: `duplicate`, `needs-info`,
  `triaged`, `accepted`, `paid`, `disclosed`, `retracted` join
  `candidate → unverified → validated → reported → resolved`
  (`findings status <id> <status> --notes …`; duplicate/
  needs-info/retracted require notes, post-report states
  require linked evidence, duplicate/retracted are terminal).
  Candidate↔finding map: hypothesis/signal→candidate,
  reproduced/chain-proven→unverified, 7q-passed/report-ready→
  validated, rejected→rejected-false-positive,
  retracted→retracted; post-report platform states map back to
  report-ready and duplicate to rejected. The map is
  correspondence, not promotion: `validated` still requires
  bound proof (DH-10). Reports summarize duplicate/retracted
  with their notes (retraction appendix) instead of detailing
  them as live findings.


## Tool routing (Wave E, BM-19…BM-21)

37 adapters total (25 pre-Wave-E + 12). All external tools are
user-installed, detected/version-probed, never bundled — GPL/AGPL
tools are external subprocesses only. Missing binary =
registered-but-unavailable (not advertised, typed `tool-missing`).
Constrained tools are Intrusive class, so every run is
approve-each (never session/pre-approved) and uncached.

### Adopt (normal routing)
- `naabu_ports` (naabu, MIT): breadth stage subfinder → dnsx →
  naabu → httpx → nmap. CONNECT unprivileged only (SYN/root has
  no argv path), top-100 (default) / top-1000 or ≤100 pinned
  ports, `-exclude-cdn` always, rate ≤10 pps class ceiling
  (scope/config may lower), ≤32 hosts, scope-generated targets,
  exclusions removed at target generation and post-filtered
  per host:port (naabu aborts on unresolvable `-exclude-hosts`
  entries, live-verified), handoff targets for httpx. Planner proposes a
  `ports` intent for hosts/subdomains when naabu is available.
  Host discovery is skipped (`-Pn`): CONNECT probes are the
  check and ICMP/ARP discovery hangs unprivileged in restricted
  netns (live-verified naabu 2.8.0 on localhost).
- `wafw00f_fingerprint` (wafw00f, BSD-3): once per host after
  httpx/whatweb; result is routing context (rate, payload
  profile, 403 interpretation per BM-11), never a finding.
  Redirects not followed; auth via 0600 header file.

### Native (no new dependency)
- `reflection_triage`: kxss-style marker probe per pinned
  parameter (≤10, 1 baseline + 1 probe each, paced), reports
  unescaped vs entity-encoded XSS-significant characters and
  reflection context; candidate-only shortlist for `dalfox_xss`.
- `url_dedup`: uro-style structural dedup (numeric/UUID/long-hex
  path segments folded, query names kept, values stripped,
  static assets optionally dropped); every removal counted by
  reason — dedup decisions are never silent. Shared as the
  mandatory pipeline inside `waymore_archive`.

### Constrained (deep / approve-each / evidence-triggered)
- `interactsh_oob`: blind-proof listener, unique payload per
  asset/class with OOB sub-tag (BM-10), bounded wait 5–300 s.
  Self-hosted `tools.interactsh_server` preferred; public OAST
  only with `use_public_oast` + `acknowledge_public_oast`
  (warning in the approval prompt). Token via env-var name
  (`tools.interactsh_token_env`), never in config; optional
  `tools.interactsh_session_file` resume.
- `waymore_archive`: deep archive, keyless source allowlist
  (wayback/commoncrawl default; otx/urlscan opt-in;
  virustotal/intelx/ghostarchive excluded), URLs only (archived
  responses never downloaded), hard `max_urls`/`max_requests`
  caps, mandatory dedup/scope pipeline with counts.
- `arjun_params` (AGPL, external only): hidden-parameter
  discovery on interest-scored endpoints, GET default,
  POST/JSON/XML disclosed state-changing, built-in wordlist
  profiles (small default), threads=1, rate capped, redirects
  off, auth headers via argv (disclosed, scrubbed).
- `nomore403_bypass`: 401/403 parser-differential matrix on one
  discovered endpoint (baseline status checked and disclosed),
  GET-first technique allowlist (verbs need
  `acknowledge_non_get`; `raw-desync`/`raw-*` denied),
  `--strict-calibrate`, host-delay pacing, candidates require
  replay + normalized body-diff proof (BM-11); no
  default-credential testing.
- `amass_enum`: passive-only (`enum -passive`, empty controlled
  config), root pinned to scope, candidates scope post-filtered
  and never auto-promoted into the graph.
- `puredns_resolve` (GPL-3.0, external only): bruteforce with
  operator wordlist/resolvers from config (provenance pinned,
  ≤100k words), recorded justification (why dnsx wildcard
  filtering was insufficient), rate caps, wildcard roots
  disclosed. Requires massdns (puredns dependency).
- `s3scanner_buckets`: only bucket names discovered from an
  in-scope asset (`discovered_from` required and scope-checked),
  ≤50 names, permission metadata only — enumeration/download
  and wordlist guessing have no argv path.
- `trufflehog_scan` (AGPL, external only): filesystem/git
  artifacts confined to filesystem roots, `--no-verification`
  default; verification is a separate approve-each action
  requiring `acknowledge_verification` with an explicit warning
  (credentials sent to third-party APIs). Secret values dropped
  pre-persist; gitleaks remains the default.

### Reject (BM-21)
No adapters for ghauri (duplicates sqlmap), mantra (duplicates
js_analyze+gitleaks), subzy (duplicates takeover+nuclei),
byp4xx (unverified licence; prefer nomore403), cewl
(password-attack routing out of scope), paramspider (subset of
archive routing). Enforced by test: none is registered.

Config: `tools.<tool>_path` overrides for every Wave E binary,
plus `tools.interactsh_server`, `tools.interactsh_token_env`,
`tools.interactsh_session_file`, `tools.puredns_wordlist`,
`tools.puredns_resolvers`, `tools.puredns_resolvers_trusted`.
Guided `scan --tool` pins exist for adopted/constrained
target-shaped tools; corpus/typed-input tools refuse the pin
rather than inventing inputs. Hunt intent kinds `ports`/`waf`/
`reflect` map to naabu/wafw00f/reflection; constrained tools are
never planner-routed.

## Pushback, deep coverage, escalation (Wave F, BM-22…BM-24, migration 0011)

Deterministic Rust (`rustysec-core::wave_f`), storage-enforced
state machines (`wave_f_records`), CLI first, TUI Engage mirrors.

```sh
rustysec engagement pushback <eng> --note "find more" [--loaded hunt-xss] [--skills-compat <dir>]
rustysec engagement pushback <eng> --report
rustysec engagement deep-coverage <eng> [--offer --stopping-point|--accept|--decline|--complete]
rustysec engagement escalate <eng> --class xss [--clicks 1 --affected-sampled 2 --affected-total 5000 --basis "…"]
rustysec engagement siblings <eng> --class idor --finding <id> [--propose]
rustysec engagement coverage-vocab <eng>
```

- **Pushback protocol (BM-22).** "Find more / look harder"
  (EN + ID phrases detected deterministically) triggers structured
  expansion, never an immediate defensive summary: 3 additional
  surface-matched `hunt-*` skills (ranked by gap breadth, selected
  classes weighted; already-loaded and competing orchestrators
  excluded; shortfall disclosed, never padded), re-attack
  checklists per class on the same surface, and queued typed
  hypothesis intents (budgeted, read-only records; class outside
  the session selection is refused with the BM-4 widening reason,
  disclosed). `--report` is gate-blocked until re-attack intents
  close, negatives are documented since the plan, and the concrete
  tested list (coverage cells + negatives, by class) is carried.
  Storage enforces the same gate for every caller.
- **Deep coverage opt-in (BM-23).** Offered only after the standard
  stopping point (`--stopping-point` or validate-report phase) or
  with documented material gap cells; the offer explains the deeper
  pass and its bounds. Acceptance is explicit and acknowledges
  that scope/accounts/techniques/rate/RoE never broaden — any
  broadening flag is refused in core and storage. The gap map
  groups cells by trust boundary (auth-flow/admin/payment/
  file-transfer/api/authenticated-user/unauthenticated-public) ×
  class with honest support status; ranked hypotheses put
  passive/existing evidence first, then disclosed impact/boundary/
  breadth scores. The high-impact stop gate fires on validated
  Critical/High or a confirmed high-impact primitive: validate/
  report before pressing deeper. Declining records a limitations
  statement; re-offering requires a recorded material change
  (`--material-change`), never repetition.
- **Escalation/chaining (BM-24).** Fourteen methodology paths
  (XSS→ATO session + CSRF-token variants, IDOR→PII scale,
  IDOR→ATO, SSRF→internal proof, redirect→OAuth code theft,
  CSRF→ATO, CORS→credentialed PII, JWT→auth bypass,
  GraphQL→IDOR/authz, XXE→bounded SSRF, business-logic→financial,
  deserialization→sink detection, OAuth flow→ATO), each with
  prerequisites, minimum sufficient non-destructive proof, stop
  condition, explicitly prohibited escalation, click count, and
  quantification basis. Deterministic chains carry the path fields
  (`graph chains`); proof-per-link still decides chain validation,
  and new rules cover XSS+auth surface and redirect+OAuth surface.
  Quantification requires sampled evidence: `--affected-sampled`
  ≥1, extrapolation beyond the sample requires `--basis`; invented
  totals are refused in core, CLI, and storage.
- **A→B sibling clusters.** Anchor finding/asset → template
  (numeric/UUID segments fold to `{id}`, query names kept) →
  bounded sibling list (truncation disclosed) with the
  confirm-A → map → test (20-min timer) → chain → quantify steps;
  `--propose` queues sibling-hunt intents through the same gates.
- **Coverage vocabulary.** csrf/cors/oauth/jwt/graphql/xxe/
  business-logic/ato/deserialization join the ledger with narrow
  relevance detectors (OAuth authorize surface, token/JWT surface,
  `/graphql`, XML-consuming import/soap, transactional flow,
  login/reset/OTP surface, serialized-input sink; CORS on
  parameterized/auth responses) and honest status per class:
  `adapter` / `manual-only` / `gap` with the reason
  (`engagement coverage-vocab`). Manual/gap cells are disclosed in
  hunt summaries and the Engage screen; no scanner run marks them
  tested. Business-logic counts authenticated cells only;
  ato/oauth/jwt/graphql count both auth states.

## TUI

The Engage screen header shows `engagement_type`, the latest
Define/Select/route line, and platform; Wave B adds phase +
asset-phase counts, effort guidance, pending interest pause
(`c`/`s`/`l` decide via confirm modal), due rotation prompts, and
negative count. Wave F adds pushback state (`p` queues the
3-skill re-attack plan), deep-coverage state (`D` offer/accept,
`X` decline — storage state machine decides), the honest
manual/gap coverage line, and the latest triage gate verdicts for
the engagement's findings. The dashboard engagement panel shows
type + definition. Browsing stays zero-token.

## Limits (honest)

- Required-header enforcement checks the auth-profile header channel;
  adapters without a header channel cannot carry program headers and
  their active calls block (fail closed, disclosed).
- Hygiene detection is a deterministic title/rule/class classifier,
  not impact analysis; a hygiene-looking observation with demonstrated
  impact should be recorded as a new impact finding.
- Wave F limits: pushback skill availability is verified only
  with `--skills-compat` (otherwise routing candidates are
  disclosed as unverified); re-attack intents are typed hypothesis
  records — the checklist walk itself is operator/hunt work, and
  the report gate counts documented negatives, not effort claims.
  Deep-coverage hypotheses are deterministic rankings over the gap
  ledger, not impact predictions. Escalation paths are methodology
  bounds, not exploit automation: no path executes anything.
- Wave E limits: constrained adapters whose binaries are not
  installed are registered-but-unavailable (fixture-tested parsers
  only); interactsh payloads are not reusable after the bounded
  listen window unless `tools.interactsh_session_file` enables
  resume; arjun has no upstream `--version` (probe is `-h`,
  version reported unknown); puredns bruteforce only (no resolve
  mode) and needs massdns; nomore403 JSONL schema is young, so
  parsing is defensive/alias-based.
- Wave D limits: gate answers are operator-supplied structured
  fields — Rust enforces order, completeness, consistency, and
  blocking, but cannot verify that a claimed search or
  reproduction actually happened beyond its recorded evidence
  reference; hygiene/PII detection is a disclosed pattern set
  (headers, JWT shape, email/phone/SSN shapes), not semantic
  PII analysis, so screenshots still need the black-bar
  discipline; platform shapes are templates, not platform API
  submission (nothing is submitted automatically).
- Wave C limits: body-diff normalization is a disclosed heuristic
  rule set (volatile keys/UUID/datetime/epoch/long-hex), not
  semantic equivalence; layer classification is signature-based;
  timing σ is the control group's sample σ; `timing_probe` is
  operator-invoked only (planner never invents control/suspect
  values).
- Wave B phase derivation is deterministic heuristics over
  before/after batch snapshots (new assets/findings, storm blocks,
  mapping completion), one transition per batch; it does not infer
  proof sufficiency beyond validated/critical finding states.
- Interest pause fires once per asset (first threshold crossing);
  a decided asset never re-pauses even if its score later rises.
- Skill slice text feeds plan display / LLM-planner context; the
  deterministic workers themselves spend no tokens on slices.
