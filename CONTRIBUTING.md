# Contributing to RustySec

Thanks for helping. RustySec is a CLI-first, Rust-based AI
cybersecurity agent for **authorized** security work, built
around extreme LLM token efficiency: deterministic Rust code
parses, filters, scope-checks, budgets, and stores evidence
locally, and the LLM is called only for judgment with compact
structured context.

[AGENTS.md](AGENTS.md) is the contributor/developer guide —
architecture boundaries, security invariants, token-efficiency
rules, Rust conventions, and the definition of done. This file
is the short version; AGENTS.md wins where they differ.

## Ground rules

- **Authorized use only.** Contributions must not add
  unrestricted exploitation, persistence, credential theft,
  destructive testing, DoS, or unauthorized-access capability
  as a default. Validation stays safe, minimal, scope-bound,
  and approval-gated.
- **Security invariants are release-blocking.** No raw LLM
  shell; scope/approval/redaction/budgets enforced in Rust,
  never in prompt text; untrusted content is data, not
  instructions; secrets redacted before LLM/logs/reports;
  external tools user-installed only, never auto-downloaded.
  A change that weakens one is wrong even if tests pass — add
  the missing test instead.
- **Deterministic first.** Parsing, filtering, scope matching,
  budgeting, caching, and report templating are Rust code with
  unit tests, never prompt text. Never load all skills or raw
  tool output into context.
- **Honest measurement.** Token-efficiency numbers are
  hypotheses until measured; label live vs mock results and
  never present a mock benchmark as a live claim.
- **No real data in the repo.** Fixtures use fictional targets
  (`example.com`, lab IPs) and synthetic secrets only. Never
  commit real targets, keys, cookies, or captured traffic.
- **Skills are user files.** RustySec discovers/validates/routes
  existing `SKILL.md` collections; it never rewrites them and
  ships no skill catalog.

## Development setup

Requirements: Linux or macOS (CI tests Ubuntu + macOS arm64;
Linux is the primary target) and Rust stable ≥ 1.89 (the locked
`rusqlite` 0.43 sets this floor). No GPU, local LLM, database
server, or Docker needed; SQLite is embedded.

```sh
git clone https://github.com/rizkyriann/rustysec.git
cd rustysec
cargo build --locked
cargo test --workspace --locked
```

Tests run offline with mock providers and fake tool binaries —
no network, real API keys, or installed scanners required.
Live/tool tests are opt-in and clearly gated; do not make the
default suite depend on them.

## Before you push

Run the same gates CI runs:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit   # if installed; CI runs it as a separate job
```

For release/packaging changes, also run
`./scripts/release-check.sh` (see [docs/release.md](docs/release.md)).

## Making changes

- Keep changes scoped to one concern; reference requirement
  IDs (`FR-*`, `SEC-*`, `TOK-*`, …) from the PRD where a
  change implements or tests one.
- Add tests for deterministic logic you touch, and security
  regression tests for any gate you touch (scope matrix,
  redaction corpus, injection fixtures, approval discipline).
  Assert policy outcomes, not model politeness.
- Update docs in the same change (README, `docs/`,
  `examples/config.toml`, schemas as applicable). Record
  assumptions in `docs/decisions/` instead of silently
  inventing requirements.
- New dependencies need a one-line justification: purpose, why
  not existing deps/std, and minimal feature flags. Every
  crate is supply-chain surface in a security tool.
- Warnings are fixed, not blanket-allowed; `#[allow(...)]`
  needs a reason comment.
- User-facing TUI strings: add both English and Indonesian
  (`app.t("…", "…")`); untranslated surfaces fall back to
  English. Never localize identifiers, commands, config keys,
  tool names, or status values.

## Reporting bugs and vulnerabilities

- Bugs: open an issue with the commit/version, OS, exact
  command, expected vs actual behavior, and redacted output.
  Never paste API keys, cookies, or real target data.
- Vulnerabilities in RustySec itself: follow
  [SECURITY.md](SECURITY.md) — privately, not in a public
  issue.

## License

By contributing, you agree that your contributions are
dual-licensed under MIT OR Apache-2.0, matching the project
license (see [LICENSE-MIT](LICENSE-MIT) and
[LICENSE-APACHE](LICENSE-APACHE)).
