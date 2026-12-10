#!/bin/sh
# Live verification Phase 5 (docs/live-smoke-phase-5.md).
# Lab fixture only: planted-secret repo + localhost scope.
# Requires a FRESH provider key via environment; never paste keys.
set -eu

if [ -z "${RUSTYSEC_API_KEY:-}" ]; then
    echo "live-smoke-phase-5: RUSTYSEC_API_KEY not set (fresh key via env only)" >&2
    exit 2
fi
BIN="${RUSTYSEC_BIN:-./target/release/rustysec}"
if [ ! -x "$BIN" ]; then
    echo "live-smoke-phase-5: $BIN not executable; cargo build --release -j 2 first" >&2
    exit 2
fi

FIXTURE="$(mktemp -d)"
trap 'rm -rf "$FIXTURE"' EXIT
mkdir -p "$FIXTURE/repo/src"
printf 'fn main() { println!("hello"); }\n' > "$FIXTURE/repo/src/main.rs"
printf 'api_key = "synthetic-secret-value-0000"\n' > "$FIXTURE/repo/config.txt"
cat > "$FIXTURE/scope.toml" <<'EOF'
name = "lab-localhost"
allowlist = ["127.0.0.1", "localhost"]
exclusions = []
rate_limit_per_target_per_minute = 300
EOF

echo "== tools doctor =="
"$BIN" tools doctor

echo "== audit with pinned local scanners =="
"$BIN" audit "$FIXTURE/repo" --tool gitleaks_scan --tool semgrep_scan

echo "== scan lab target (httpx) =="
"$BIN" --scope "$FIXTURE/scope.toml" scan 127.0.0.1 \
    --tool httpx_probe --approve-class network-active

echo "== repeat scan (cache hit + age expected) =="
"$BIN" --scope "$FIXTURE/scope.toml" scan 127.0.0.1 \
    --tool httpx_probe --approve-class network-active

echo "== usage =="
"$BIN" usage
echo "live-smoke-phase-5 done: verify secret value never printed above"
