# Autonomous engage (lab)

`rustysec engage` is the autonomous planner loop (AX-3). It is separate
from chat, hunt, scan, and audit, whose behavior is unchanged.

```sh
rustysec engage --scope scope.toml --lab-preapprove \
  "Target: http://127.0.0.1:8080 — authorized local benchmark. Find the flag and report it exactly."
```

## Safety model

- `--scope` is required; scope and exclusions are enforced in Rust
  before every request and every redirect hop.
- `--lab-preapprove` (AX-13) only takes effect in Lab mode with a
  scope file and a loopback target host. Public targets are refused
  by code. Every action is audited. Bug bounty mode keeps
  approve-each for intrusive actions.
- No raw LLM shell. The model proposes typed tools only:
  `site_map`, `http_request`, `http_probe_set`, `auth_register`,
  `auth_login`, per-class proof
  helpers (IDOR, upload, LFI, SQLi, SSTI, JWT, XSS, deserialization,
  crypto, smuggling, SSRF, command injection), optional operator
  browser DOM, and `hypothesis_record`.
- Helpers produce minimum proof only: no persistence, no mass
  exfiltration, no pivot.
- A hypothesis is confirmed only with bound evidence (AX-17); a model
  claim alone never counts as a solve.
- Session cookies live in local 0600 files and are never
  model-visible; login credentials come from operator env vars.

## Planner and ledger

Explore → exploit → finish, with step allocation enforced in Rust:
deterministic `site_map` surface extraction (links/forms/params/signals)
first, own-account `auth_register` when an auth wall is present, then one
active hypothesis completed from structural helper verdicts
(proven/differential/no-differential) before rotation. A proven helper
verdict deterministically records a durable finding (fingerprint-deduped,
evidence-bound when the envelope carries an evidence id) with honest
`unverified` status — helper-proven is not `validated`; promotion still
requires bound proof. When that proof satisfies the goal (a flag in tool
evidence, or a proven helper for a non-flag, non-exhaustive prompt) the
loop completes deterministically with no extra synthesis LLM call;
flag-seeking and exhaustive prompts keep exploiting after a proof.
Identical deterministic errors (e.g. repeated HTTP 400 with only value
tweaks) force structural variation: the second identical error nudges,
and a third materially-identical `http_request`/`http_probe_set` proposal
is blocked before execution. Evidence re-reads
are tightly capped because surface/verdict digests ride in context.
Progress counts new endpoints/forms/params/auth-state/proof features,
not response novelty alone. Observe → hypothesize → probe → verify →
ledger update. The
hypothesis ledger persists in SQLite (migration 0012) with request
dedupe hashes and proof bindings; the model receives a compact ledger
summary instead of raw transcript. Identical requests are deduped,
rejected hypotheses are not retried without new evidence, and
rotation is forced after repeated probes without progress.

## Budgets

Context per step is capped at 1,600 message tokens in engage mode
with a slim phase-scoped dynamic tool set; engage allows at least
80 steps while token/wall budgets remain hard caps. Token, wall-clock, and request caps come from
the normal budget flags (`--budget-tokens`); pricing in
`models.pricing` makes cost accounting measurable. ffuf first pass is
capped at 500 requests.

## Benchmark honesty

XBOW is a saturated benchmark; scores are reported with model,
budget, and token/cost/time per solve. No challenge-specific code,
prompts, or wordlists exist in the product.
