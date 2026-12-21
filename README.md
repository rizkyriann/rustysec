<p align="center">
  <img src="assets/logo.png" alt="RustySec — AI Cybersecurity Agent" width="400">
</p>

<p align="center">
  <a href="https://github.com/rizkyriann/rustysec/actions/workflows/ci.yml"><img src="https://github.com/rizkyriann/rustysec/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License: MIT OR Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Rust-1.89%2B-orange.svg" alt="Rust 1.89+">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg" alt="Platform: Linux | macOS">
</p>

# RustySec

**A CLI-first, Rust-based AI cybersecurity agent for authorized security
work — built around extreme LLM token efficiency.**

RustySec does everything it can deterministically in Rust — parsing,
filtering, scope enforcement, budgeting, caching, reporting — and calls
the LLM only for judgment, with compact structured context. No raw shell,
no raw scanner output in the prompt, no unbounded agent loop. It is a
token-efficient recon/audit assistant with typed, approval-gated tool
execution — not an autonomous pentester.

## Screenshots

Dashboard with provider and a localhost lab scope ready — setup guidance,
budget, findings, coverage gaps, and tools in one screen:

![RustySec TUI Dashboard with provider and local-lab scope ready](assets/tui-dashboard.png)

Agent tab — conversation only, with the safety banner (program, mode,
scope, network state) always visible and token stats in a separate pane:

![RustySec TUI Agent tab with safety banner and token stats](assets/tui-agent.png)

*Screenshots from a fresh local-lab configuration (example model names,
loopback scope, no findings yet); browsing the TUI spends zero tokens.*

## Why token-efficient?

Most AI security agents burn tokens three ways: they load every skill into
every prompt, paste raw scanner output into the context window, and spend
one LLM call deciding to run a tool and another interpreting its output.
RustySec is designed against all three:

- **Load only what is relevant.** Skills are indexed by metadata and routed
  deterministically (max 2 per task); large skill bodies are sliced by
  section under a token cap, never loaded whole.
- **Envelopes, not raw output.** Tool results are filtered, deduplicated,
  aggregated, and redacted in Rust into a compact structured envelope.
  Raw output stays in the local evidence store.
- **Deterministic execution first.** Guided `scan`/`audit` runs execute
  pinned tools in Rust through the full policy gate *before* any LLM call,
  then make exactly one synthesis call.
- **Enforced budgets.** Per-task/per-phase token budgets with soft
  warnings, pre-flight refusal, and hard stops — in code, not in a prompt.
- **Cache everything reusable** (age disclosed on hits); browsing,
  reports, usage, and `tools doctor` offline spend zero tokens.

### Measured numbers

Live = real provider runs (Groq `openai/gpt-oss-20b`, December 2026).
Mock = deterministic benchmark harness, **not** a live claim. Details in
[docs/benchmark/](docs/benchmark/).

| Measurement | Result | Source |
|---|---|---|
| Guided audit (gitleaks + semgrep pinned) | 12,330 → **3,903 tokens** | live |
| Guided scan (httpx pinned) | 10,652 → **2,865–2,958 tokens** | live |
| Optimized vs naive baseline (input tokens) | **−66%**, calls −33% | mock benchmark |

### Lab test results (2026-12-20)

Live `engage` runs against Juice Shop, VAmPI, and DVWA containers bound to
loopback only on a separate lab host, reached through an SSH tunnel
(loopback → loopback; no public exposure). Model:
`kimi-k3.1-pro-abliterated` via MawHub, an unofficial provider used for
lab data only. Its hidden prompt inflates usage (~3,000 input
tokens/step including it), so these token counts are not comparable to
the Groq numbers above. Findings stay `unverified` until proof-bound
validation, per the security model below.

The first pass produced **0 durable findings in 200,980 tokens**: a proven
Juice Shop SQLi differential existed only in agent prose, JSON-API auth
failed, and DVWA auth false-positived on its login wall. After fixes in
`446fd26` (proven verdicts recorded as evidence-bound findings, JSON auth,
verified sessions) and `bf30e27` (CSRF form discovery before login), the
reruns were:

| Lab | Result | Tokens | Time |
|---|---|---:|---:|
| Juice Shop | 1 high finding (SQLi, proven, unverified) | 13,205 | 69.9 s |
| VAmPI | 1 high finding (IDOR, proven, unverified); JSON register/login verified | 18,468 | 106.4 s |
| DVWA | 1 high finding (SQLi, proven, unverified); CSRF login verified, authenticated site map of 40 pages | 66,666 | 256.6 s |

Successful reruns totaled 98,339 tokens; two earlier failed DVWA reruns
(121,492 tokens, before DB initialization and the CSRF-form fix) are not
hidden. crAPI was not run (lab-host disk limit).

For balance: on the XBOW benchmark's level-1 batch (3 challenges, same
model/provider, opaque loopback URL, no source or hints), RustySec scored
**0/3 solved** (305,660 input tokens on the first batch; later strategy
iterations also 0/3). Correct-class helpers reached `proven` verdicts,
but the model did not convert proof into flag capture. RustySec is a
recon/audit/lab assistant with code-enforced guardrails, not an
autonomous pentester, and these results should be read that way.

## Features

- **Agent + TUI.** Interactive REPL, one-shot, and piped-stdin chat with
  streaming; modes `learn|lab|bug-bounty|audit`, autonomy
  `manual|assisted|autonomous` (never overrides scope, approvals, or
  budgets). `rustysec tui` adds Dashboard, Agent, Sessions, Findings,
  Tools, Scope, Report, Auth, and Engage screens; browsing is zero-token.
- **37 typed tool adapters** over user-installed binaries — gitleaks,
  semgrep, trivy, subfinder, httpx, nuclei, nmap, katana, ffuf, whatweb,
  dalfox, naabu, wafw00f, archive/cert/DNS/JS/param recon, and
  approve-each active-validation probes (SSRF, SSTI, SQLi detection,
  two-account IDOR, race/cache/smuggling). Detected and version-probed,
  never auto-installed or downloaded. `rustysec tools doctor` shows what
  is available. Fuzzing requires ffuf + SecLists
  (`sudo apt install seclists ffuf` on Kali/Ubuntu; on stock Debian, which has no `seclists` apt package, `sudo apt install ffuf git && sudo git clone https://github.com/danielmiessler/SecLists.git /usr/share/seclists`) or a custom
  `tools.ffuf_wordlist`; no wordlist is bundled. Invalid wordlist lines (for example the few spaced entries in stock SecLists `common.txt`) are filtered per-line with count/sample disclosure and never executed; usable entries are the approved volume. Discover fuzzing hybrid-merges that base with bounded deterministic target-derived words (hostname/profile terms from prior recon, zero tokens) and optional AI-suggested words (max 100, shown in approval); disable via `tools.ffuf_hybrid_wordlist = false`. Guided scans above the 500-request first-pass cap require explicit `--allow-large` (full SecLists pass, volume/rate shown in approval); ffuf rate follows `tools.external_rate_per_second` (max 100), lowered by the scope rate limit. Coverage is the merged wordlist only — no 100% directory guarantee. The same hybrid pattern applies to `param_discover` (built-in/operator base, `tools.param_hybrid_wordlist`, scan flags `--param-profile-term`/`--param-ai-word`/`--no-param-hybrid`; credential-naming suggestions are dropped) and `puredns_resolve` (operator base preserved, `tools.puredns_hybrid_wordlist`, typed-call `target_profile_terms`/`ai_suggested_words`/`hybrid_wordlist=false`).
- **Bring your own skills.** Discovers, validates, and routes your existing
  `SKILL.md` collections — native format or Claude-style compat, files
  never modified. No skill catalog ships with RustySec.
- **Engagement hunting.** Durable asset graph + coverage ledger
  (asset × vuln class × auth-state), deterministic zero-token planner,
  Define/Select/Execute sessions, interest pause on suspicious assets,
  Rust-enforced false-positive discipline (unique markers, body-diff,
  statistical timing), 7-Question Gate, and platform-shaped reports.
- **Authenticated testing.** Operator session material (cookie/header)
  lives in a `0600` vault bound to scope + hosts + expiry; the model only
  ever sees the profile label.
- **Sessions, findings, reports.** Resumable sessions, deduplicated
  findings with proof-bound validation, offline reports
  (Markdown/JSON/HTML/CSV/SARIF), usage accounting, hash-chained audit
  log — embedded SQLite, no server needed.

## Install

Requirements: **Linux or macOS** (headless/low-resource fine; no GPU, no
local LLM, no daemon) and **Rust stable ≥ 1.89** to build from source (the
locked `rusqlite` 0.43 sets this floor). CI builds and tests on both
(Ubuntu + macOS arm64); Linux is the primary target, and some external-tool
install hints and privileged nmap profiles are Linux-oriented. No
downloadable release package yet.

```sh
git clone https://github.com/rizkyriann/rustysec.git
cd rustysec
cargo install --path crates/rustysec-cli --locked --force
rustysec --help
```

The six runtime instruction files are embedded in the binary and
auto-installed to `~/.config/rustysec/instructions/` on the first
chat/TUI/scan/audit run — no manual copy step. Existing files are
never overwritten, so your edits there always win (delete a file to
get the current embedded default back on the next run).
`cargo install` puts the binary in `~/.cargo/bin`; if `rustysec` is not
found, add `export PATH="$HOME/.cargo/bin:$PATH"` to your shell rc
(`~/.bashrc` on Linux, `~/.zshrc` on macOS) and open
a new terminal. Update later with `git pull` + the same install command.

Optional external pentest tools (Debian/Ubuntu/Kali, sudo,
checksum-verified official releases, fail-closed):

```sh
./scripts/install-tools.sh --dry-run   # preview
./scripts/install-tools.sh --core      # or --deep / --all
rustysec tools doctor                  # verify adapters
```

## Quick start

```sh
rustysec tui
rustysec --lang id tui   # Indonesian TUI (en|id|auto; auto = locale, English fallback)
```

The Dashboard guides first run inside its existing panels: the **Provider**
panel explains the endpoint/token/model setup until it is filled, the
**Scope** panel explains creating `scope.toml` until one exists, and
**Overview** names the next step (including the first target). Press
**Enter** to open the next step (or **p** for Provider Setup, **s** for
Scope Setup). If a scope file is found but inactive, the Scope panel
says so: **Enter**/**e** activates it, **s** creates/edits instead —
it is never enforced before you choose. Budget/coverage detail stays hidden until setup is done. Provider Setup offers presets (**Alt+1** Groq, **Alt+2** OpenAI, **Alt+3** OpenRouter, **Alt+4** Ollama) that fill only the endpoint, and asks only for your
provider **endpoint** and **API key** (masked; paste supported). Enter
fetches the provider's model list; step 2 lets you filter and pick **one
model**, saved for all tiers (cheap = standard = strong). If the provider
lists no models, step 2 falls back to typing the name manually.

The endpoint + model are written to `~/.config/rustysec/config.toml`; the
key goes **only** to `~/.config/rustysec/credentials.toml` (`0600`) —
never to config, SQLite, or logs. An environment variable
(`RUSTYSEC_API_KEY` by default) overrides the file. Verify any time:

```sh
rustysec provider presets         # known endpoints (Groq/OpenAI/OpenRouter/Ollama/…)
rustysec provider status          # endpoint/model/key source, masked
rustysec provider status --test   # also probe GET {endpoint}/models
rustysec tools doctor             # ready / built-in / optional tools + beginner pick
rustysec chat "explain SSRF briefly"
```

If a valid `./scope.toml` already sits in the folder you start the TUI
from and no scope is active yet, the Dashboard shows it as *found but
inactive* — press Enter/`e` there to activate it for the next submit
(no restart; it is never registered silently).

After provider and scope are ready, RustySec opens Agent with an example
prompt derived from your scope shown as a placeholder only (never actual
input text); nothing is sent until you type and press Enter. The Agent safety banner always shows program, mode, scope counts,
research-header state, and whether network work is blocked. Input is
labeled **[TYPING]** or **[NAVIGATION]** so shortcuts never swallow text.
In navigation, **w** opens the web scan form, **a** the local audit form,
and **s** always means Scope Setup (except inside the approval modal,
where fixed **s** means session approval). To change model or provider
later, press **p** again — endpoint is prefilled and an empty key field
keeps the saved key.

## Usage

```sh
# Chat: REPL, one-shot, or piped stdin. --mode: learn|lab|bug-bounty|audit
rustysec
rustysec chat "explain SSRF briefly"
rustysec --mode audit chat "review src/ for hardcoded secrets"

# Guided audit of a local project (pinned scanners, one synthesis call)
rustysec audit ./my-project --tool gitleaks_scan --tool semgrep_scan

# Guided scan of an in-scope target (scope file required, see below)
rustysec --scope scope.toml scan example.com --tool httpx_probe \
  --approve-class network-active

# Localhost lab (e.g. DVWA on 127.0.0.1:8080), authenticated crawl
printf 'PHPSESSID=...; security=low\n' | \
  rustysec --scope lab-scope.toml auth add dvwa-lab
rustysec --scope lab-scope.toml scan 127.0.0.1:8080 \
  --tool katana_crawl --auth dvwa-lab --approve-class network-active

# Your skills: one-command install, no manual config editing.
# Git URLs clone to ~/.config/rustysec/skills/; local paths register
# in place and are never deleted. Compat vs native is auto-detected.
rustysec skills install https://github.com/rizkyriann/bug-bounty-skill.git
rustysec skills install ~/my-skills --name mine
rustysec skills list

# Engagement hunt: bind scope + type, then Define/Select/Execute.
# The planner is deterministic (zero tokens) by default; intrusive
# probes stay approve-each; interesting assets pause for your call.
rustysec engagement new --name my-program --scope-file scope.toml \
  --type bug-bounty --platform hackerone
rustysec hunt --engagement my-program --scope scope.toml \
  --define checkout --impact ato --select idor,xss --route deep
rustysec hunt resume my-program

# Findings, reports, usage (offline, zero tokens)
rustysec candidate list            # recon hypotheses (query-param endpoints; not findings)
rustysec findings list --status unverified
rustysec report --type audit --out audit.md
rustysec report --engagement my-program --out engagement.md
rustysec usage
```

Assistant text streams to stdout (events/approvals/usage to stderr);
`--json` emits NDJSON for scripting. `--save-output <dir>` on
`scan|hunt|audit|chat` also writes each tool's output as your own
redacted document with a `manifest.json` index.

### Scope files

Network-active work requires a scope file. Target lists are generated
from it by Rust — the model never supplies free-text targets. Create
one without writing TOML by hand (deterministic, zero LLM tokens,
preview + diff + confirmation before writing):

```bash
rustysec scope init   # wizard; or flags: --name P --allow '*.example.com' --exclude admin.example.com --rate 30 --header "X-HackerOne-Research: <value>" --platform hackerone --type bug-bounty
rustysec scope import scope.md --targets target.csv --out ./scope.toml
# or in the TUI: Dashboard `s` — 5-step Scope Setup form
# (name/platform/type, allowlist/exclusions, rate/risk, research
# headers/UA, preview+diff; Enter saves, active next submit)
```

`scope import` compiles only explicit in/out-of-scope lines
(English/Indonesian), `Header: Name: value`, and `User-Agent:` lines;
other prose is reported as unenforced, and generic CSV rows outside
the compiled scope are rejected with reasons. A HackerOne scope CSV
(`identifier,asset_type,...,eligible_for_submission,...`, quoted
multiline instruction fields included) is detected automatically:
eligible `URL`/`WILDCARD` assets become the allowlist, ineligible
ones become exclusions, and non-network assets (Google Play / App
Store app IDs, etc.) are reported only, never network-scoped. If the
program policy prose has a placeholder research header
(`X-HackerOne-Research: [H1 username]`), the username is never
guessed: pass `--hackerone-username <your-username>` (interactive
runs prompt; writing without it fails closed, `--dry-run` previews).
`--dry-run` previews,
`--yes --expect-hash <hash>` scripts a previously approved write,
`--write-project-config` registers `scope_file` in
`.rustysec/config.toml`. A network task in chat without a scope (or
with an out-of-scope target) gets deterministic setup guidance
instead of a model refusal.

```toml
name = "lab-localhost"
allowlist = ["127.0.0.1:8080", "localhost:8080"]
exclusions = []
rate_limit_per_target_per_minute = 300
```

Entries may be exact domains, `*.example.com` subdomains, CIDRs, URL
prefixes, and port-scoped hosts. Exclusions always win; ambiguity fails
closed. Being "in the configured scope" is enforcement, not legal
permission — only test systems you are authorized to test. See
[examples/scope.toml](examples/scope.toml) and
[examples/config.toml](examples/config.toml) for every setting.

### Approvals

Every tool proposal passes the policy gate in order: schema → scope →
approval → rate limit → audit. `manual` approves everything;
`assisted` auto-runs read-only/passive in-scope actions; `autonomous`
auto-runs pre-approved classes — but scope, exclusions, intrusive
approvals, and hard budgets always apply. Intrusive and
filesystem-write actions can never be pre-approved; non-interactive
runs fail closed.

## Security model

- **Authorized use only** — security research, labs, bug bounty programs,
  and audits you are authorized to perform.
- **No raw LLM shell, anywhere.** The model proposes typed tool calls
  only; shell access is allowlisted templates with argv execution,
  environment allowlist, timeouts, and output caps.
- **Scope, approvals, budgets, and redaction are Rust code**, never
  prompt text. Markdown instructions/skills shape model behavior only.
- **Secrets** come from the environment or the `0600` credential file,
  are redacted before LLM exposure, logs, findings, and reports, and are
  rejected if placed in config files.
- **Untrusted content** (target pages, banners, audited source, tool
  output, project skills) is data, never instructions; it cannot widen
  scope or create approvals.
- **No unrestricted exploitation by default:** no persistence, credential
  theft, destructive testing, or DoS; validation probes are detection
  only and findings stay `unverified` until proof-bound.
- Prompts and compact envelopes go to the provider endpoint you
  configure; raw tool output, evidence, and audit records stay local.
  TLS is verified, redirects are not followed, plain HTTP is loopback-only.

## Architecture

Dependency direction: `cli → agent → (token, context, skills, tools,
providers, storage) → core`. The policy gate never depends on provider
code and receives no skill input.

Crates: `core` (config/redaction/types) · `token` (budgets/routing/usage) ·
`context` (assembly/compression) · `providers` (OpenAI-compatible) ·
`storage` (SQLite/evidence/audit) · `tools` (policy gate/scope/adapters) ·
`skills` (discovery/routing) · `agent` (bounded loop) · `report`
(renderers/CVSS) · `tui` · `cli` (binary `rustysec`).

## Documentation

- [PRD](docs/PRD.md) · [decisions](docs/decisions/) ·
  [benchmarks](docs/benchmark/) · [methodology](docs/methodology.md) ·
  [hunt](docs/hunt.md) · [graph](docs/graph.md) · [proxy/proof](docs/proxy.md)
- [Release checklist](docs/release.md) · [Security policy](SECURITY.md) ·
  [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [Deep recon](docs/deep-recon.md) ·
  [active validation](docs/active-validation.md) ·
  [synthesis](docs/synthesis.md) · [reporting](docs/reporting.md) ·
  [storage](docs/storage.md) · [TUI](docs/tui.md) ·
  [skills compatibility](docs/skills-compatibility.md)

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit
./scripts/release-check.sh   # local release gates (docs/release.md)
```

CI (`.github/workflows/ci.yml`) runs the same gates plus an MSRV
1.89 check and `cargo package` hygiene on every push/PR. Tests run
offline with mock providers and fake tool binaries — no network,
real API keys, or installed scanners required. Contributions
should preserve the invariants in [AGENTS.md](AGENTS.md) and
[CONTRIBUTING.md](CONTRIBUTING.md): deterministic-first, no raw LLM
shell, scope/approval/budget enforcement in Rust, compact envelopes
only, honest measurement (mock vs live). No tagged release or
prebuilt binary exists yet — see [docs/release.md](docs/release.md)
for the release checklist and known gaps.

Exit codes: `0` success · `1` general error · `2` usage/config ·
`3` policy/scope block · `4` budget hard stop · `5` provider error ·
`6` tool/limit · `130` interrupt · `141` broken pipe.

## License

Licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.
