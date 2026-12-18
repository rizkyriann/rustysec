# Changelog

All notable changes to RustySec are documented here. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and RustySec aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html)
once it reaches a tagged release. Until then, everything is
under **Unreleased** and the version in `Cargo.toml` (0.1.0)
is not yet a published release.

## [Unreleased]

### Added

- Indonesian TUI localization: `--lang en|id|auto` flag,
  `RUSTYSEC_LANG` environment variable, and `[ui] language`
  config (`tui.language` accepted as an alias). `auto` follows
  the POSIX locale (`LC_ALL`/`LANG`) with an English fallback.
  Tabs, Dashboard, Agent, help, approval modal, form steps, and
  empty states are localized; identifiers, commands, config
  keys, tool names, and CLI output stay canonical English.
- GitHub Actions CI: `cargo fmt --check`, clippy with
  `-D warnings`, workspace tests, an MSRV 1.89 check job, a
  `cargo package` hygiene job, and a separate `cargo audit`
  job. A manually/tag-triggered release-build workflow produces
  a Linux x86_64 tarball + SHA-256 as an artifact (publishing
  stays a manual maintainer step).
- Release-readiness documents: `SECURITY.md`,
  `CONTRIBUTING.md`, this changelog, and a release checklist
  in `docs/release.md`, plus `scripts/release-check.sh`.
- Package metadata for every crate (repository, readme,
  keywords, license files) and version requirements on internal
  path dependencies, so `cargo package --list` is clean for
  the whole workspace; embedded instruction/config assets are
  symlinked into their crates so packaged sources are complete.

### Notes

- No tagged release or prebuilt binary exists yet; install is
  from source with Rust stable ≥ 1.89 (see README).
- RustySec is a token-efficient recon/audit assistant with
  typed, approval-gated tool execution — not an autonomous
  pentester. Token numbers in the README label live vs mock
  measurements; mock numbers are not live claims.
