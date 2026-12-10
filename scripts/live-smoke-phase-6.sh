#!/bin/sh
# Live verification Phase 6 (docs/live-smoke-phase-6.md).
# Lab fixture only: planted-secret repo, isolated throwaway HOME.
# Requires a FRESH provider key via environment; never paste keys,
# never reuse an exposed key.
set -eu

if [ -z "${RUSTYSEC_API_KEY:-}" ]; then
    echo "live-smoke-phase-6: RUSTYSEC_API_KEY not set (fresh key via env only)" >&2
    exit 2
fi
BIN="${RUSTYSEC_BIN:-./target/release/rustysec}"
if [ ! -x "$BIN" ]; then
    echo "live-smoke-phase-6: $BIN not executable; cargo build --release -j 2 first" >&2
    exit 2
fi
# Absolute path: HOME changes below.
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

FIXTURE="$(mktemp -d)"
trap 'rm -rf "$FIXTURE"' EXIT
export HOME="$FIXTURE/home"
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
mkdir -p "$HOME" "$FIXTURE/repo/src"
printf 'fn main() { println!("hello"); }\n' > "$FIXTURE/repo/src/main.rs"
printf 'api_key = "synthetic-secret-value-0000"\n' > "$FIXTURE/repo/config.txt"
cd "$FIXTURE"

check_secret_absent() {
    if grep -q "synthetic-secret-value-0000" "$1"; then
        echo "FAIL: planted secret value printed in $1" >&2
        exit 1
    fi
}

echo "== audit with pinned gitleaks (deterministic, one synthesis call) =="
"$BIN" audit "$FIXTURE/repo" --tool gitleaks_scan >audit1.log 2>&1
cat audit1.log
check_secret_absent audit1.log

echo "== session + findings (offline) =="
"$BIN" session list | tee sessions.log
"$BIN" findings list | tee findings1.log
check_secret_absent findings1.log
SESSION_ID="$(awk 'NR==2 {print $1}' sessions.log)"
if [ -z "$SESSION_ID" ]; then
    echo "FAIL: no session recorded" >&2
    exit 1
fi

echo "== memory add (explicit operator write) =="
"$BIN" memory add --global --kind false-positive-note \
    "generic-api-key in the fixture config.txt is a synthetic planted value"

echo "== resume session (approvals not carried; memory injected) =="
"$BIN" session resume "$SESSION_ID" \
    "follow up: which generic-api-key findings remain unverified?" \
    >resume.log 2>&1
cat resume.log
check_secret_absent resume.log
if ! grep -q "resumed session" resume.log; then
    echo "FAIL: resume not disclosed" >&2
    exit 1
fi

echo "== repeat audit (findings dedup: seen x2, same durable ID) =="
"$BIN" audit "$FIXTURE/repo" --tool gitleaks_scan >audit2.log 2>&1
cat audit2.log
check_secret_absent audit2.log
"$BIN" findings list | tee findings2.log
if ! grep -q "seen x2\| 2  unverified" findings2.log && ! grep -Eq "[[:space:]]2[[:space:]]+unverified" findings2.log; then
    echo "FAIL: findings dedup (seen x2) not visible" >&2
    exit 1
fi

echo "== findings export + data status/audit-verify + usage =="
"$BIN" findings export --format md | tee findings.md
check_secret_absent findings.md
"$BIN" data status
"$BIN" data audit-verify
"$BIN" usage
echo "live-smoke-phase-6 done: secret absent, resume + dedup + audit chain verified"
