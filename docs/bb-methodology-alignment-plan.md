# RustySec × bb-methodology Alignment Plan

Status: **BM-1…BM-24 approved by Rizky. Waves A+B+C+D+E+F built** (A: engagement type gate, program model migration 0007, hygiene classification, Define/Select/Execute; B: 5-phase non-linear planner migration 0008, methodology intent kinds, rotation timers + negatives, interest pause, effort guidance, per-intent skill slices; C: discipline gates migration 0009 — unique markers/baseline regeneration/OOB sub-tags, normalized body-diff, statistical timing + `timing_probe`, layer-ordering + `bypass_probe`, typed iteration accounting, candidate state machine with first-class rejected/retracted; D: 7-Question/four-gate/Pre-Severity triage, never-submit table, evidence hygiene + HAR, platform reports, finding lifecycle, migration 0010; E: tool routing — naabu/wafw00f adopted, native reflection triage + URL dedup, 8 constrained approve-each adapters, reject list enforced, 37 adapters total; F: pushback protocol (3 surface hunt skills, re-attack intents, negatives, tested-list report gate), deep-coverage opt-in (last-stage, explicit acceptance, gap map by trust boundary, ranked passive-first hypotheses, high-impact stop, declined limitations), escalation/chaining methodology paths with minimum-proof/stop/prohibited + 0–1-click sampled quantification, A→B sibling clusters, csrf/cors/oauth/jwt/graphql/xxe/business-logic/ato/deserialization vocabulary with honest adapter/manual/gap status, TUI Engage parity, stale adapter docs fixed to 37, migration 0011; see `docs/methodology.md`).
Date: 2026-12-12. Baseline: RustySec HEAD `0db5c48` (Phase 11 deep hunting built, 23 adapters, schema v6).
Methodology source: Rizky's own `bug-bounty-skill/core/bb-methodology/SKILL.md` (526 lines) plus
`core/triage-validation`, `core/report-writing`, `core/evidence-hygiene`, `playbooks/deep-coverage`,
`optional/bug-bounty`, and the skill repo `AGENTS.md`. Skill files are read-only inputs; this plan
aligns the RustySec engine to the methodology, never the reverse.

## 1. Why align, and what already matches

RustySec's deep-hunting substrate is built: engagement graph, coverage ledger
(asset × vuln-class × auth-state), deterministic planner (0 tokens), typed workers ≤3, noise
governor ≤10 req/s, recording proxy with proof binding, retester, chaining with proof-per-link,
interest scoring, 23 adapters, approval/scope/budget invariants enforced in Rust.

bb-methodology sits **above** that substrate. It is a gated state machine for how a hunt is run:
mode confirmation before anything, Define/Select/Execute per session, a 5-phase non-linear
workflow, rotation timers, non-negotiable false-positive discipline, a pushback protocol, opt-in
deep coverage, and reporting gates (7-Question Gate, four pre-submission gates, Pre-Severity Gate).

Alignment is therefore mostly additive state, gates, and planner policy — not a rebuild of
hunt/planner/validation. The central principle both sides already share:
**impact must be demonstrated with reproducible, redacted evidence; weak candidates are killed
quickly, but killing a candidate never ends coverage, expands scope, or justifies more intrusive
testing.**

### Honest gaps today

- No program model: no platform, program rules, ineligible classes, required headers,
  test-account rules, severity/reward table, or methodology phase on the engagement.
- `skill_ref` in hunt is name-only; skill bodies/slices are not loaded into hunt execution.
- Interest scoring exists but the interactive "interesting — continue testing?" pause does not.
- Discipline rules (unique markers, body-diff, statistical sampling, multi-tool reproduction)
  are prompt guidance, not Rust-enforced gates.
- Bug-bounty report is per-finding blocks, not platform-shaped; finding lifecycle lacks
  duplicate/triaged/accepted/paid/disclosed/retracted states.
- Tool routing named in the methodology (amass, puredns, waymore, naabu, arjun, ghauri,
  interactsh, mantra, trufflehog, kxss, subzy, s3scanner, wafw00f, byp4xx, cewl, uro,
  paramspider) is only partially covered by the 23 adapters.
- Classes csrf/auth/cors/open-redirect/rce/lfi are disclosed coverage gaps; GraphQL/OAuth/JWT/
  business-logic/XXE/deserialization/ATO are not in the coverage vocabulary at all.

## 2. Safety precedence (non-negotiable)

Where methodology ambition and safety conflict, safety wins. Precedence:

1. Written program scope and rules of engagement (operator-supplied).
2. Skill repo `AGENTS.md` safety rules + RustySec invariants (scope gate, approve-each intrusive,
   rate ceiling, redaction, no raw LLM shell, no credential attacks/persistence/DoS).
3. Mode-specific validation/reporting rules (triage-validation, report-writing).
4. Methodology timers and escalation heuristics.
5. Individual `hunt-*` checklists.

Concrete consequence: "prove maximum business impact" (Phase 4) is bounded by "minimum sufficient
non-destructive proof, stop once evidence is sufficient". No shell, persistence, credential access,
data extraction, privilege escalation, or lateral movement merely to raise severity. SSRF DNS-only
is not reported; cloud-metadata probing only where the program explicitly allows it and the operator
approves each run.

## 3. Wave A — Engagement mode, program model, session definition

Goal: Part 0 + Phase 0 become engine state, not prompt text.

- **Engagement mode gate.** New `engagement_type` on the engagement:
  `bug-bounty | red-team | pentest | internal-audit | lab | learn`. Hunt refuses active intents
  until mode is set; if the operator's instruction doesn't determine it, ask once. Mixed/ambiguous
  language proposes bug-bounty discipline (most validation-strict) but still asks.
- **Program model** (migration 0007, additive): platform (`hackerone|bugcrowd|intigriti|immunefi|
  vdp|private|none`), ineligible vuln classes, required headers/User-Agent, test-account rules,
  prohibited techniques, severity/reward table, disclosure/embargo notes, testing window.
  Stored as structured fields + free-text RoE; enforcement fields (ineligible classes, prohibited
  techniques, required headers) are read by planner/policy, never by the model as authority.
- **Hygiene classification by mode.** In bug-bounty mode, hygiene observations (missing headers,
  version disclosure, SPF/DKIM, introspection alone, etc.) are recorded as *context*, never
  findings. In red-team/WAPT modes they may be findings per SoW. Internal-audit findings require a
  control mapping field.
- **Define/Select/Execute session record.** Each hunt session stores: target/feature, intended
  impact (one of confidentiality/integrity/availability-app-level/ATO/RCE), 1–2 selected vuln
  classes, Wide vs Deep route. Planner intents are constrained to selected classes; widening
  requires an explicit operator session redefinition, recorded in exploration graph.
- **CLI/TUI parity:** `engagement new --type … --platform …`, `hunt --define … --select idor,xss
  --route wide|deep`; TUI Engage shows mode/define/select/route header. First line of hunt notes =
  engagement type, per methodology.
- Seams: `rustysec-storage::graph` (migration 0007), `rustysec-tools::scope::ScopeFile`,
  `phase11_cli.rs`, planner filter in `hunt.rs::plan_deterministic`.

## 4. Wave B — 5-phase non-linear planner, timers, interest pause

Goal: planner state machine matches Recon → Map → Find → Prove → Validate/Report, with back-edges.

- **Phase state per engagement** (plus per-asset phase where useful): `session-start, recon, map,
  find, prove, validate-report`. Transitions are evidence-driven and non-linear:
  new API in Find → Map; WAF block in Prove → Recon; low-impact primitive → Prove/chain;
  confirmed bug → sibling hunt; Critical in early recon → validate/report immediately, then resume.
- **Intent kinds extended** with methodology checklists/manual hypotheses:
  `map-auth, map-flows, map-js, hypothesis, sibling-hunt, triage, evidence, report-draft`.
  Manual intents are operator-authored, typed, budgeted — never free-form shell.
- **Rotation timers as prompts, not destructive stops.** Elapsed time tracked per host (5 min
  recon rule), endpoint (20 min), parameter (45 min rabbit hole), class/session (20-min rotation
  clock), candidate (4 h unreproduced → drop+document), sibling hunt (20 min after a find).
  At thresholds the hunt surfaces a rotation prompt with progress summary; operator chooses
  rotate/continue/stop. Negative results are recorded as coverage evidence.
- **Interest pause.** When `interesting_assets` score crosses threshold (default ≥20, existing
  scorer) on a newly observed asset, hunt pauses between intent batches and asks:
  "interesting [score] host — reasons; continue testing / skip / mark for later". CLI prompt and
  TUI Engage parity; non-interactive runs record the pause point and stop cleanly (never
  auto-continue intrusive work). This closes the known conversational-hunt gap.
- **Effort heuristics** by engagement type (SaaS BB 10/70/20, red-team 40/30/30, WAPT 0/60/40,
  on-prem 5/50/45) shown as planning guidance in summary, not hard quotas.
- **Skill-body routing per intent.** Load the routed `hunt-*` skill slice (≤1,200 tokens, existing
  compat slicing) into worker/LLM-planner context for that intent only; bb-methodology is the
  workflow authority, `optional/bug-bounty` is a routing/checklist source — never two competing
  orchestrators. Max 2–3 topic-matched skills loaded at once.

## 5. Wave C — Discipline gates enforced in Rust

Goal: Part 4 false-positive discipline becomes code, not advice. Rejecting a candidate continues
coverage; it never expands scope or raises request volume.

- **Unique-marker discipline.** All reflection/cache/param-pollution/OOB probes use Rust-generated
  random alphanumeric markers ≥8 chars, no English/protocol words, forbidden list enforced.
  Baseline (no-marker) response is searched first; marker occurring naturally → regenerate.
  OOB payloads sub-tagged per sink so callbacks identify the source.
- **Body-diff rule.** Bypass/authz claims require normalized body differential vs baseline:
  byte-identical body = not a bypass regardless of status; small diffs (even ~5 bytes) are
  classified (timestamp/correlation-ID vs real content) and shown in evidence. Baseline+test
  hashes and diff retained.
- **Statistical sampling for timing claims.** User-enum/blind-SQLi/NoSQLi/timing side channels:
  n ≥ 10 interleaved trials per group, randomized order, mean/median/σ recorded; signal requires
  suspect mean ≥ 2σ above control. Single outliers are labelled jitter, never findings.
  Request volume disclosed pre-approval; rate ceiling still applies.
- **Layer-ordering trap check.** Validation errors from malformed bodies do not prove auth bypass;
  probes re-test with simplest well-formed body (`{}`); parser/sanitizer vs domain-field errors
  distinguished; edge/WAF responses not mistaken for origin.
- **Typed iteration accounting (shell-loop ban equivalent).** Every multi-item probe records
  expected vs actual counts with per-item results; silent zero-iteration success is impossible;
  shortfalls are disclosed in the envelope.
- **Candidate state machine:** `hypothesis → signal → reproduced → chain-proven → 7q-passed →
  report-ready`, plus explicit `rejected` and `retracted` (original signal, disproving evidence,
  why it looked like a bug, date). Retractions are first-class, never silent deletes.

## 6. Wave D — Validation, evidence hygiene, platform reporting

Goal: Phase 5 gates block submittable reports until validation passes.

- **7-Question Gate** as structured finding fields, asked in order; one failure kills the finding
  (not the engagement). Q6 failure may downgrade severity where lesser proven impact remains.
  Time-box prompts: Q1 attacker template 5 min, Q6 PoC 30 min rabbit-hole signal, >2 simultaneous
  preconditions → kill.
- **Four pre-submission gates:** Reality (30 s), Impact (2 min), Deduplication (5 min),
  Report Quality (10 min). All must pass before a report is marked submittable.
- **Pre-Severity Gate + multi-tool reproduction** for Critical/High: full chain validated,
  concrete attacker gain, chain reproduced ≥2 times, ≥2 independent tools/stacks, remaining gates
  checked, program severity caps checked. Otherwise downgrade. Reproduction commands paste-ready;
  Python alternative when curl is fragile.
- **Never-submit / chain-required table**, mode/program aware: standalone hygiene and
  conditionally-valid classes (open redirect, clickjacking, CORS, CSRF, DNS-only SSRF, self-XSS,
  host-header, GraphQL introspection…) are held as context until the required chain is proven
  end-to-end.
- **Evidence hygiene gate** before export: redact session cookies, CSRF tokens, Authorization/
  Bearer/JWT, session-bearing Set-Cookie, other users' PII; keep trace IDs, timestamps, endpoint/
  method, field shapes, attacker test-account IDs. HAR sanitization verified by search; numbered
  evidence filenames; five-step state-change pattern (pre, bug, post-negative, post-positive,
  out-of-band check). Existing redaction gate is extended, not replaced.
- **Platform-shaped reports:** HackerOne narrative, Bugcrowd VRT/severity-request, Intigriti
  severity/video notes, Immunefi PoC-first. Title format
  `[Class] in [Endpoint] allows [role] to [impact] [victim scope]`; impact-first first sentence;
  exact request/response; quantified impact; CVSS matching demonstrated impact; remediation
  1–2 sentences; <600 words; banned theoretical phrasing ("could potentially", "may allow")
  checked deterministically. Independent chains reported separately; genuine chains as one.
- **Finding lifecycle extension:** `duplicate, needs-info, triaged, accepted, paid, disclosed,
  retracted` added to existing candidate→unverified→validated→reported→resolved.
- Seams: `rustysec-report::{model,render,workflow}`, `phase6.rs` finding statuses.

## 7. Wave E — Tool routing alignment

Goal: methodology tool table mapped onto typed adapters; adopt only what fills a real gap.
All external tools remain user-installed, detected/version-probed, never bundled — especially
GPL/AGPL tools, which stay external subprocesses only.

### Adopt (normal routing, rate/scope controlled)
- **naabu** (MIT, ProjectDiscovery): breadth port stage subfinder → dnsx → naabu (top-100/1000,
  CONNECT unprivileged, rate-capped, CDN-excluded) → httpx on discovered ports → nmap for depth.
  Fills alt-port admin/API miss. SYN/root mode not default.
- **wafw00f** (BSD-3): WAF fingerprint once per host after httpx/whatweb; result is routing
  context (rate, payload profile, 403 interpretation), never a finding.

### Implement natively (no new dependency)
- **kxss-style reflection triage:** typed probe reporting which XSS-significant characters reflect
  unescaped, shortlisting params before dalfox. Candidate-only labelling.
- **uro-style URL dedup:** deterministic structural declutter of gau/waymore/katana corpora before
  httpx/dalfox/nuclei; dedup decisions counted in coverage ledger, never silent.

### Constrained (deep profile / approve-each / evidence-triggered only)
- **interactsh** (MIT): blind-proof gap for SSRF/XXE/blind-SQLi. Self-hosted/operator server
  preferred; public OAST only with explicit warning; unique payload per asset/class; bounded wait.
  Highest-value addition.
- **waymore** (MIT): deep archive source beyond gau; source allowlist keyless-first, hard URL caps,
  mandatory dedup/scope/interest pipeline.
- **arjun** (AGPL, external only): hidden-param discovery on interest-scored endpoints only,
  GET default, POST/JSON approve-each, per-endpoint request budget.
- **nomore403** (MIT): 401/403 parser-differential matrix on discovered in-scope endpoints,
  GET-first, replay+content proof required; no default-credential testing.
- **amass** (Apache-2.0): deep-recon passive-only, root pinned to scope, results are candidates
  requiring scope re-validation; never auto-promoted. Highest scope-expansion risk.
- **puredns** (GPL-3.0, external only): only if measured dnsx wildcard false-positive rate
  justifies it; explicit wordlist/rate/resolver provenance.
- **s3scanner** (MIT): only bucket names discovered from in-scope assets; permission metadata only,
  no enumeration/download by default; never wordlist guessing.
- **trufflehog** (AGPL, external only): in-scope git/filesystem artifacts, `--no-verification`
  default; credential verification is a separate approve-each action with explicit warning.
  Gitleaks remains default.

### Reject
- **ghauri** — duplicates sqlmap, exploitation-oriented, provenance concerns.
- **mantra** — duplicates js_analyze+gitleaks; extend native patterns instead.
- **subzy** — duplicates takeover adapter+nuclei; invest in existing fingerprints.
- **byp4xx** — unverified licence, weaker evidence model, credential feature. Prefer nomore403.
- **cewl** — password-attack routing out of scope; generate wordlists natively from crawl corpus.
- **paramspider** — subset of gau/waymore; duplicates archive routing.

Unverified at plan time (probe real binaries per wave): byp4xx licence, kxss canonical licence,
waymore latest version, mantra/subzy/paramspider activity, ghauri provenance allegation.

## 8. Wave F — Pushback, deep coverage, escalation, TUI

- **Pushback protocol.** Operator "find more / look harder" triggers structured expansion:
  load 3 additional surface-matched `hunt-*` skills, re-attack same surface walking checklists,
  document negatives as coverage, only then report with concrete tested list. Never an immediate
  defensive summary.
- **Deep coverage opt-in.** Offered only after standard workflow stopping point or documented
  material gaps; explain scope of deeper pass; explicit acceptance required; never broadens scope/
  accounts/techniques/rate/RoE; gap map by surface/trust boundary; ranked hypotheses; passive/
  existing evidence first; high-impact stop gate; declined → report limitations without pressure.
- **Escalation/chaining alignment.** Existing 6 chaining rules extended with methodology paths
  (XSS→ATO variants, IDOR→PII scale/ATO, SSRF→internal proof, redirect→OAuth) bounded by
  minimum-proof safety; A→B sibling cluster hunting (confirm A, map siblings, test, chain,
  quantify); 0–1 click and affected-user quantification fields.
- **Coverage vocabulary extension:** add csrf, cors, oauth, jwt, graphql, xxe, business-logic,
  ato, deserialization classes with honest adapter/gap status — disclosed gaps, never fake-tested.
- **TUI Engage parity:** mode/define/select/phase header, rotation prompts, interest pause
  decision, pushback/deep-coverage actions, triage gate view. CLI first, TUI mirrors.
  Fix stale "eleven adapters" Tools doc (now 23+).

## 9. Token impact (hypotheses, to be measured per wave)

- Mode/program/session state: deterministic, 0 tokens; prevents hygiene-finding waste in BB mode.
- Skill slices per intent: +≤1,200 tokens only on intents that route a skill; replaces generic
  LLM-planner guessing. Measure tokens per validated finding before/after.
- Discipline gates: deterministic; statistical sampling costs requests, not tokens; prevents
  false-positive report cycles (the expensive failure mode).
- Native kxss triage + uro dedup: request and envelope reduction before dalfox/nuclei; measure
  URLs/params reaching expensive tools and envelope tokens.
- Interest pause: human decision replaces unfocused intent batches; measure intents per session
  and tested-coverage per 1k tokens.
- Reporting gates: deterministic checks; narrative remains opt-in and grounding-validated.

No token saving is claimed until measured live against the current baseline on DVWA + fixtures.

## 10. Defaults BM-1…BM-24 (approval requested)

- BM-1: Mode gate hard: no active intents until engagement type set; ask once if unknown.
- BM-2: Ambiguous mode proposes bug-bounty discipline, still asks.
- BM-3: Hygiene = context in BB mode, finding only in red-team/WAPT per SoW; audit needs control map.
- BM-4: Define/Select/Execute required per session; 1–2 classes; widening is explicit + recorded.
- BM-5: Wide/Deep route recorded; Deep default after 3+ days on main app or interesting subdomain.
- BM-6: 5-phase state machine non-linear with evidence-driven back-edges; never one-way pipeline.
- BM-7: Timers prompt rotation, never auto-kill work or expand scope; negatives recorded.
- BM-8: Interest pause threshold ≥20 (existing scorer); non-interactive stops cleanly at pause.
- BM-9: Skill slices per intent ≤1,200 tokens, max 2–3 skills; bb-methodology is workflow authority.
- BM-10: Markers Rust-generated ≥8 chars, baseline-checked, OOB sub-tagged per sink.
- BM-11: Body-diff required for bypass/authz claims; status-only never validates.
- BM-12: Timing claims n≥10 interleaved/group, ≥2σ signal; outliers labelled jitter.
- BM-13: Typed iteration accounting expected vs actual; silent shortfall impossible.
- BM-14: Candidate states incl. rejected/retracted first-class; retraction never deletes history.
- BM-15: 7Q + four gates + Pre-Severity block submittable status; failures kill finding, not hunt.
- BM-16: Critical/High require ≥2 reproductions and ≥2 independent stacks.
- BM-17: Evidence hygiene gate before export; existing redaction gate extended.
- BM-18: Platform report shapes; <600 words; theoretical phrasing blocked deterministically.
- BM-19: Adopt naabu + wafw00f; native kxss-triage + uro-dedup; no new dependency for natives.
- BM-20: Constrained tools deep/approve-each/evidence-triggered only; GPL/AGPL external-only.
- BM-21: Reject ghauri/mantra/subzy/byp4xx/cewl/paramspider adapters.
- BM-22: Pushback = 3 more hunt skills + re-attack + documented negatives before any defence.
- BM-23: Deep coverage opt-in last-stage only; acceptance never broadens scope/RoE.
- BM-24: Minimum sufficient proof overrides maximum-impact escalation; safety precedence §2.

## 11. Testing and definition of done

Per wave: unit + integration tests, clippy `-D warnings`, fmt, cargo-audit, local commit, push to
dummy repo `riankiro97-wq/rustysec`. Skills byte-identical throughout.

- Fixtures: mode-gate refusal, hygiene-as-context, session constraint, phase back-edges, timer
  prompts, marker baseline collision, body-identical bypass rejection, timing jitter vs signal
  (synthetic interleaved samples), iteration shortfall disclosure, 7Q/gate blocking, retraction
  flow, evidence redaction verification, platform report shape/word count/phrasing block.
- DVWA live (localhost-only): session Define/Select, recon→map→find rotation, interest pause,
  discipline gates on real probes, triage gate on dalfox finding, report generation.
- Tool waves: binary probe + flag verification before adapter code; rate/scope post-filter tests;
  missing tool = registered-but-unavailable.
- DoD: defaults implemented as specified, docs updated (hunt/reporting/tui + new methodology doc),
  README updated, measurements reported honestly (mock vs live separated), deviations disclosed.

## 12. Work breakdown and estimate

| Wave | Content | Estimate |
|---|---|---|
| A | Mode/program/session model, migration 0007 | 3–4 days |
| B | 5-phase planner, timers, interest pause, skill slices | 5–7 days |
| C | Discipline gates, candidate states | 4–5 days |
| D | Triage/evidence/platform reporting, lifecycle | 4–5 days |
| E | Tool routing (adopt/native/constrained) | 5–8 days |
| F | Pushback, deep coverage, chaining, TUI parity | 4–5 days |

Total 25–34 human-days, each wave shippable and stoppable. Recommended order A→C→B→D→E→F if
false-positive discipline is valued before planner feel; A→B→C→D→E→F as written otherwise.

## 13. Non-goals

- Modifying, authoring, or reformatting Rizky's skill files.
- Raw Bash/shell tool, credential attacks, persistence, DoS, social engineering.
- Public OAST by default; credential verification by default; bucket/wordlist guessing.
- Auto-installing tools; bundling GPL/AGPL code.
- Claiming coverage from scanner/checklist execution alone.
- Scope.md/target.csv importer (separate approved-pattern work; program model here is its seam).
