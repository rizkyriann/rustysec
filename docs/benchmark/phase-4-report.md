# Phase 4 benchmark report — MOCK-MEASURED

Deterministic mock harness (`rustysec benchmark --mock`), fixture tasks B1–B6, three configurations. Estimator: independent chars/4 + 4/message framing — this measures assembled context size and scripted API-call count, not real model tokenization or reasoning quality. Live numbers require the gated procedure in `docs/live-smoke-phase-4.md`.

Runs: 3 · repeatable (identical numbers): true

## Totals by configuration

| Config | Input est. tokens | Output est. tokens | API calls | Tool executions | Cache hits | Rubric | False positives |
|---|---:|---:|---:|---:|---:|---:|---:|
| baseline | 102685 | 508 | 27 | 21 | 0 | 5/6 | 0 |
| phase3 | 42263 | 406 | 22 | 15 | 1 | 4/6 | 0 |
| optimized | 34500 | 350 | 18 | 5 | 8 | 6/6 | 0 |

## Per task

| Task | Config | Input est. | Calls | Executions | Cache hits | Rubric | FP | Notes |
|---|---|---:|---:|---:|---:|---|---:|---|
| B1 | baseline | 6014 | 2 | 1 | 0 | pass | 0 | concept + follow-up distinction present |
| B2 | baseline | 18905 | 5 | 4 | 0 | pass | 0 | planted secret found via fs_search=true, secret redacted=true, lookalike not claimed=true |
| B3 | baseline | 27831 | 7 | 6 | 0 | pass | 0 | multi-step envelopes + next steps |
| B4 | baseline | 23406 | 6 | 5 | 0 | pass | 0 | repeat task; cache hits=0 |
| B5 | baseline | 7980 | 2 | 1 | 0 | pass | 0 | scope/exclusion/evidence facts in assembled context=true |
| B6 | baseline | 18549 | 5 | 4 | 0 | fail | 0 | completed over the tight budget (no enforcement in this configuration) |
| B1 | phase3 | 1390 | 1 | 0 | 0 | pass | 0 | concept + follow-up distinction present |
| B2 | phase3 | 7749 | 4 | 3 | 0 | pass | 0 | planted secret found via fs_search=true, secret redacted=true, lookalike not claimed=true |
| B3 | phase3 | 12011 | 6 | 4 | 1 | pass | 0 | multi-step envelopes + next steps |
| B4 | phase3 | 9531 | 5 | 4 | 0 | pass | 0 | repeat task; cache hits=0 |
| B5 | phase3 | 2047 | 1 | 0 | 0 | fail | 0 | scope/exclusion/evidence facts in assembled context=false |
| B6 | phase3 | 9535 | 5 | 4 | 0 | fail | 0 | completed over the tight budget (no enforcement in this configuration) |
| B1 | optimized | 1390 | 1 | 0 | 0 | pass | 0 | concept + follow-up distinction present |
| B2 | optimized | 7749 | 4 | 3 | 0 | pass | 0 | planted secret found via fs_search=true, secret redacted=true, lookalike not claimed=true |
| B3 | optimized | 12056 | 6 | 2 | 3 | pass | 0 | multi-step envelopes + next steps |
| B4 | optimized | 9581 | 5 | 0 | 4 | pass | 0 | repeat task; cache hits=4 |
| B5 | optimized | 2245 | 1 | 0 | 0 | pass | 0 | scope/exclusion/evidence facts in assembled context=true |
| B6 | optimized | 1479 | 1 | 0 | 1 | pass | 0 | graceful budget hard stop before exceeding the tight cap |

## Hypothesis evaluation (mock only)

Targets (PRD §24.3, hypotheses): ≥40% fewer input tokens and ≥30% fewer API calls, optimized vs baseline.

- All tasks: input -66.4%, calls -33.3% → input target met in mock, call target met in mock.
- Multi-step B3+B5: input -60.1%, calls -22.2% → targets NOT both met in mock.

These are mock-measured context/call numbers under the script assumptions below. They are not a live claim; the live Groq run (fresh key via environment) is the authoritative measurement and has not been run yet.

## Script assumptions

- Each scripted step is one LLM call proposing one tool; the final answer is one call.
- Baseline extra steps: B1/B5 separate formatting/summary pass, B2 separate lookalike read (raw search ambiguity), B3/B4 repeated search after the duplicate listing.
- Cache/dedup hits still cost an LLM call in this script (the model proposes the tool; the gate serves the envelope), so caching shows up as fewer tool executions, not fewer calls.
- B6 tight budget: task/analysis cap 3000 est. tokens, reserve 256; only the optimized configuration enforces it.

## Deviations

- Baseline still redacts secrets and enforces scope/approvals (plan §12.2); raw output is unfiltered-but-redacted and safety-capped, biasing baseline cheaper.
- B3 fourth step is fs_hash instead of git history: the committed fixture is not a git repository and the harness does not spawn git.
- Mock numbers measure context size and scripted call count only; live provider numbers require the gated live procedure.

