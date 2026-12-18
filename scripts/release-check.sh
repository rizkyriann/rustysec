#!/bin/sh
# Local release gates (offline subset of CI + packaging hygiene).
# Never tags, publishes, or pushes. See docs/release.md.
#
# Usage: scripts/release-check.sh [--quick]
#   --quick  fmt check + package lists only (skip clippy/test/verify)
set -eu
cd "$(dirname "$0")/.."

quick=0
[ "${1:-}" = "--quick" ] && quick=1

echo "== toolchain (MSRV is 1.89; CI pins it, this only reports)"
rustc --version
cargo --version

echo "== cargo fmt --check"
cargo fmt --all -- --check

if [ "$quick" -eq 0 ]; then
    echo "== cargo clippy (workspace, all targets, -D warnings)"
    cargo clippy --workspace --all-targets --locked --offline -- -D warnings
    echo "== cargo test (workspace)"
    cargo test --workspace --locked --offline
fi

echo "== version consistency (workspace vs internal dep pins)"
version="$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)"/\1/')"
echo "workspace version: $version"
bad="$(grep -h 'path = "../rustysec-' crates/*/Cargo.toml | grep -v "version = \"$version\"" || true)"
if [ -n "$bad" ]; then
    echo "internal dependency pins not matching $version:" >&2
    echo "$bad" >&2
    exit 1
fi

echo "== cargo package --list (all crates, must be warning-free)"
# --allow-dirty: a release check on a dirty tree should still
# validate packaging; the checklist requires a clean, CI-green
# tree before tagging.
for crate in core token providers storage tools context agent skills report tui cli; do
    echo "-- rustysec-$crate"
    out="$(cargo package --list -p "rustysec-$crate" --locked --offline --allow-dirty 2>&1 >/dev/null)"
    if [ -n "$out" ]; then
        echo "$out" >&2
        echo "package list for rustysec-$crate produced warnings/errors" >&2
        exit 1
    fi
done

echo "== embedded assets present in package lists"
cargo package --list -p rustysec-skills --locked --offline --allow-dirty \
    | grep -q 'assets/instructions/system.md'
cargo package --list -p rustysec-cli --locked --offline --allow-dirty \
    | grep -q 'assets/config.toml'

if [ "$quick" -eq 0 ]; then
    echo "== cargo package verify (rustysec-core; dependent crates"
    echo "   cannot verify until internal crates are published —"
    echo "   see docs/release.md)"
    cargo package -p rustysec-core --locked --offline --allow-dirty
fi

echo "== release documents present"
for f in SECURITY.md CONTRIBUTING.md CHANGELOG.md docs/release.md \
         .github/workflows/ci.yml .github/workflows/release.yml; do
    [ -f "$f" ] || { echo "missing $f" >&2; exit 1; }
done

echo "release-check: OK"
