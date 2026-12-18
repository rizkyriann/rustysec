# Release readiness and checklist

RustySec has **no tagged release and no prebuilt binary yet**.
The version in `Cargo.toml` (0.1.0) is the unreleased
development version; installation is from source (README
"Install"). This document is the checklist for cutting the
first release and every release after it, plus an honest list
of what is still missing.

## What exists now

- CI (`.github/workflows/ci.yml`): fmt, clippy `-D warnings`,
  workspace tests, MSRV 1.89 check, `cargo package` hygiene,
  and a separate `cargo audit` job — on push to `main` and on
  pull requests, `contents: read` only, no secrets.
- Release build (`.github/workflows/release.yml`): manual
  (`workflow_dispatch`) or `v*` tag; tests, builds the Linux
  x86_64 binary, and uploads a tarball + SHA-256 as a workflow
  artifact. It does **not** create a GitHub Release or publish
  to crates.io — publishing is a manual maintainer decision.
- `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` (Keep a
  Changelog; everything under Unreleased until the first tag).
- Package metadata on every crate (description, repository,
  readme, keywords, license files) and version requirements on
  internal path dependencies, so `cargo package --list` is
  clean workspace-wide. Embedded assets (the six instruction
  files, the example config) are symlinked into their owning
  crates; cargo copies their content into the `.crate` file,
  so packaged sources are self-contained.
- `scripts/release-check.sh`: the local, offline subset of the
  release gates (see below).

## Known gaps / manual blockers

These are decisions or one-time manual steps, not code:

1. **Publish decision.** Whether/when to tag a release, create
   a GitHub Release, and announce it is the maintainer's call.
   Positioning must stay honest: token-efficient recon/audit
   assistant, not an autonomous pentester.
2. **GitHub repository settings** (manual, web UI): enable
   private vulnerability reporting (SECURITY.md points at it),
   set About description/topics, and confirm Actions is enabled
   so CI actually runs — the workflows have not run on GitHub
   until they are pushed and the first run is checked.
3. **crates.io publishing is not set up.** Internal crates
   depend on each other; `cargo package` verify-builds only
   succeed for crates whose internal dependencies are already
   published (today: `rustysec-core` verifies; the rest list
   cleanly but cannot verify until published in dependency
   order: core → token → providers/storage/tools/skills →
   context/report → agent → tui → cli). Decide whether
   crates.io is even wanted; a GitHub tarball/binary release
   does not need it. Check name availability before promising
   `cargo install rustysec-cli` in docs — the README currently
   (correctly) documents source install only.
4. **Prebuilt binaries** beyond the CI tarball (other
   architectures, signing, checksums page) are future work.
   The tarball is unsigned; publish its SHA-256 alongside it.
5. **First-release content**: move CHANGELOG Unreleased into a
   dated `0.1.0` section, bump the workspace version if the
   release is not 0.1.0 (internal dependency `version =`
   pins in each `crates/*/Cargo.toml` must match), and add a
   real TUI screenshot if the README/release notes want one
   (use a fresh screenshot from a real terminal, not a mock).

## Release checklist

### Before tagging

- [ ] `main` is green in CI (fmt/clippy/test/MSRV/package/audit).
- [ ] `./scripts/release-check.sh` passes locally.
- [ ] CHANGELOG: Unreleased → dated version section; version in
      workspace `Cargo.toml` and internal dependency pins agree.
- [ ] README install/release wording matches reality (source
      vs tarball vs crates.io; Rust ≥ 1.89; no stale claims).
- [ ] `cargo audit` clean, or advisories explicitly accepted
      and noted in the release notes.
- [ ] Fresh-machine smoke: clone, `cargo install --path
      crates/rustysec-cli --locked`, `rustysec --help`,
      `rustysec tui` first-run (provider/scope guidance),
      `rustysec --lang id tui` renders Indonesian.
- [ ] No secrets, real targets, or captured traffic in the
      tree (`git grep` for key patterns; fixtures are fictional).

### Tag and build

- [ ] Tag `vX.Y.Z` on the exact commit CI tested; push the tag.
- [ ] Release-build workflow succeeds; download the tarball +
      `.sha256` artifact and verify the checksum locally.
- [ ] Smoke the tarball binary on a clean-ish machine/VM:
      `--help`, `--version` matches the tag, `tools doctor`,
      TUI first run.

### Publish (manual)

- [ ] Create the GitHub Release from the tag; paste the
      CHANGELOG section; attach tarball + SHA-256.
- [ ] State platform (Linux x86_64), Rust ≥ 1.89 for source
      builds, and the honest positioning line.
- [ ] If publishing to crates.io (separate decision): publish
      in dependency order, verify each crate, and only then
      document `cargo install` from crates.io.
- [ ] Post-release: bump workspace version to the next
      development version, reopen CHANGELOG Unreleased.

## Local release check

```sh
./scripts/release-check.sh           # fmt, clippy, test, package lists, core verify
./scripts/release-check.sh --quick   # fmt + package lists only
```

The script is offline-friendly (`--offline`/`--locked` where
applicable) and never publishes, tags, or pushes anything.
MSRV is checked by CI's pinned 1.89 job; locally the script
only reports your toolchain version.
