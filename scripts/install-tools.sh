#!/usr/bin/env bash
# RustySec external tools installer for Debian/Ubuntu.
# Downloads only from official upstream GitHub releases / PyPI / apt.
# Every downloaded archive is verified against the upstream-published
# SHA-256 checksums file for that exact release; if the checksums file
# or the asset entry is missing, the tool is NOT installed (fail closed).
# No curl|bash. sudo is used only for apt and writing /usr/local/bin.
set -euo pipefail

MODE="all"          # core | deep | all
DRY_RUN=0
BIN_DIR="/usr/local/bin"

# Pinned versions (match the verified RustySec VM toolchain).
GITLEAKS_VERSION="8.30.1"
SEMGREP_VERSION="1.189.0"
SUBFINDER_VERSION="2.17.0"
HTTPX_VERSION="1.13.1"
NUCLEI_VERSION="3.11.1"
KATANA_VERSION="1.9.0"
FFUF_VERSION="2.3.0"
DALFOX_VERSION="3.3.0"
TRIVY_VERSION="0.77.0"
GAU_VERSION="2.2.4"
DNSX_VERSION="1.3.1"
SQLMAP_VERSION="1.10.12"
NAABU_VERSION="2.8.0"
WAFW00F_VERSION="2.4.2"

usage() {
  cat <<'EOF'
Usage: rustysec-install-tools.sh [--core|--deep|--all] [--dry-run]

  --core     subfinder, httpx, nuclei (+templates), katana, nmap,
             gitleaks, semgrep, naabu, wafw00f
  --deep     ffuf, whatweb, trivy, dalfox, gau, dnsx, sqlmap
  --all      core + deep (default)
  --dry-run  print what would happen, change nothing

Installs binaries to /usr/local/bin (sudo). Debian/Ubuntu only.
Archives are SHA-256 verified against upstream release checksums;
a tool whose checksum cannot be verified is skipped with an error.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --core) MODE="core" ;;
    --deep) MODE="deep" ;;
    --all) MODE="all" ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

log()  { printf '[*] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
run() {
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

# --- platform -------------------------------------------------------------
if [[ ! -r /etc/os-release ]]; then
  echo "cannot detect OS; Debian/Ubuntu required" >&2; exit 1
fi
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}" in
  debian|ubuntu|kali) ;;
  *)
    case " ${ID_LIKE:-} " in
      *" debian "*) ;;
      *) echo "unsupported distro: ${ID:-unknown} (Debian/Ubuntu required)" >&2; exit 1 ;;
    esac
    ;;
esac

case "$(uname -m)" in
  x86_64|amd64)  ARCH="amd64"; GITLEAKS_ARCH="x64";   DALFOX_ARCH="x86_64";  TRIVY_ARCH="64bit" ;;
  aarch64|arm64) ARCH="arm64"; GITLEAKS_ARCH="arm64"; DALFOX_ARCH="aarch64"; TRIVY_ARCH="ARM64" ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
log "distro=${ID} arch=${ARCH} mode=${MODE} dry_run=${DRY_RUN}"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

# --- apt dependencies -------------------------------------------------------
apt_install() {
  local pkgs=("$@")
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] sudo apt-get update && sudo apt-get install -y %s\n' "${pkgs[*]}"
    return 0
  fi
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
}

CORE_APT=(ca-certificates curl unzip tar pipx nmap)
DEEP_APT=(whatweb)
case "$MODE" in
  core) apt_install "${CORE_APT[@]}" ;;
  deep) apt_install ca-certificates curl unzip tar pipx "${DEEP_APT[@]}" ;;
  all)  apt_install "${CORE_APT[@]}" "${DEEP_APT[@]}" ;;
esac

# --- generic verified archive install --------------------------------------
# install_archive <name> <version> <archive_url> <checksums_url> <binary_in_archive>
# checksums_url may be a checksums.txt (multi-entry) or a .sha256 sidecar.
FAILURES=()
install_archive() {
  local name="$1" version="$2" archive_url="$3" checksums_url="$4" inner="$5"
  local archive="${archive_url##*/}"
  local checksums="${checksums_url##*/}"

  if command -v "$name" >/dev/null 2>&1 && \
     "$name" --version 2>/dev/null | grep -qF "$version"; then
    log "$name $version already installed, skipping"
    return 0
  fi
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] download %s\n[dry-run] verify sha256 against %s\n[dry-run] sudo install -m 0755 %s %s/%s\n' \
      "$archive_url" "$checksums_url" "$inner" "$BIN_DIR" "$name"
    return 0
  fi

  log "installing $name $version"
  local dir="$TMPDIR_WORK/$name"
  mkdir -p "$dir"
  if ! curl -fsSL --retry 3 -o "$dir/$archive" "$archive_url"; then
    warn "$name: download failed: $archive_url"; FAILURES+=("$name"); return 0
  fi
  if ! curl -fsSL --retry 3 -o "$dir/$checksums" "$checksums_url"; then
    warn "$name: checksums file unavailable ($checksums_url); refusing unverified install"
    FAILURES+=("$name"); return 0
  fi
  # Extract the expected hash for exactly this asset (or sidecar first field).
  local expected
  expected="$(awk -v a="$archive" '$2 == a || $2 == "*"a {print $1; exit}' "$dir/$checksums")"
  if [[ -z "$expected" && "$checksums" == *.sha256 ]]; then
    expected="$(awk 'NR==1 {print $1}' "$dir/$checksums")"
  fi
  if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
    warn "$name: no valid sha256 entry for $archive in $checksums; refusing install"
    FAILURES+=("$name"); return 0
  fi
  if ! (cd "$dir" && printf '%s  %s\n' "$expected" "$archive" | sha256sum -c - >/dev/null); then
    warn "$name: SHA-256 MISMATCH for $archive; refusing install"
    FAILURES+=("$name"); return 0
  fi
  case "$archive" in
    *.zip)    unzip -o -q "$dir/$archive" -d "$dir/extract" ;;
    *.tar.gz) mkdir -p "$dir/extract" && tar -xzf "$dir/$archive" -C "$dir/extract" ;;
    *) warn "$name: unknown archive type $archive"; FAILURES+=("$name"); return 0 ;;
  esac
  local bin_path
  bin_path="$(find "$dir/extract" -type f -name "$inner" | head -n1)"
  if [[ -z "$bin_path" ]]; then
    warn "$name: binary '$inner' not found in archive"; FAILURES+=("$name"); return 0
  fi
  sudo install -m 0755 "$bin_path" "$BIN_DIR/$name"
  log "$name $version installed to $BIN_DIR/$name (sha256 verified)"
}

# ProjectDiscovery-style release: <tool>_<ver>_linux_<arch>.zip
# Most PD tools publish <tool>_<ver>_checksums.txt, but katana publishes
# <tool>-<ver>-checksums.txt (dashes) — pass it explicitly for katana.
install_pd() {
  local repo="$1" name="$2" version="$3"
  local checksums_name="${4:-${name}_${version}_checksums.txt}"
  local base="https://github.com/projectdiscovery/${repo}/releases/download/v${version}"
  install_archive "$name" "$version" \
    "${base}/${name}_${version}_linux_${ARCH}.zip" \
    "${base}/${checksums_name}" \
    "$name"
}

install_pipx() {
  local name="$1" version="$2"
  if command -v "$name" >/dev/null 2>&1 && \
     "$name" --version 2>/dev/null | grep -qF "$version"; then
    log "$name $version already installed, skipping"
    return 0
  fi
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=%s pipx install --force %s==%s\n' \
      "$BIN_DIR" "$name" "$version"
    return 0
  fi
  log "installing $name $version via pipx (PyPI, hash-checked by pip)"
  if ! sudo env PIPX_HOME=/opt/pipx PIPX_BIN_DIR="$BIN_DIR" \
        pipx install --force "${name}==${version}"; then
    warn "$name: pipx install failed"; FAILURES+=("$name")
  fi
}

# --- core -------------------------------------------------------------------
install_core() {
  install_pd subfinder subfinder "$SUBFINDER_VERSION"
  install_pd httpx httpx "$HTTPX_VERSION"
  install_pd nuclei nuclei "$NUCLEI_VERSION"
  install_pd katana katana "$KATANA_VERSION" "katana-${KATANA_VERSION}-checksums.txt"
  # naabu publishes naabu-checksums.txt (no version in the name).
  install_pd naabu naabu "$NAABU_VERSION" "naabu-checksums.txt"

  local gl="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
  install_archive gitleaks "$GITLEAKS_VERSION" \
    "${gl}/gitleaks_${GITLEAKS_VERSION}_linux_${GITLEAKS_ARCH}.tar.gz" \
    "${gl}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
    gitleaks

  install_pipx semgrep "$SEMGREP_VERSION"
  install_pipx wafw00f "$WAFW00F_VERSION"

  # nuclei templates: per-user, never sudo.
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] nuclei -update-templates\n'
  elif command -v nuclei >/dev/null 2>&1; then
    log "updating nuclei templates (user-level)"
    nuclei -update-templates -silent || warn "nuclei template update failed; run 'nuclei -update-templates' manually"
  fi
}

# --- deep -------------------------------------------------------------------
install_deep() {
  local ff="https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}"
  install_archive ffuf "$FFUF_VERSION" \
    "${ff}/ffuf_${FFUF_VERSION}_linux_${ARCH}.tar.gz" \
    "${ff}/ffuf_${FFUF_VERSION}_checksums.txt" \
    ffuf

  local df="https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}"
  local df_asset="dalfox-v${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz"
  install_archive dalfox "$DALFOX_VERSION" \
    "${df}/${df_asset}" \
    "${df}/${df_asset}.sha256" \
    dalfox

  local tr="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"
  install_archive trivy "$TRIVY_VERSION" \
    "${tr}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" \
    "${tr}/trivy_${TRIVY_VERSION}_checksums.txt" \
    trivy

  local gau="https://github.com/lc/gau/releases/download/v${GAU_VERSION}"
  install_archive gau "$GAU_VERSION" \
    "${gau}/gau_${GAU_VERSION}_linux_${ARCH}.tar.gz" \
    "${gau}/gau_${GAU_VERSION}_checksums.txt" \
    gau

  install_pd dnsx dnsx "$DNSX_VERSION"
  install_pipx sqlmap "$SQLMAP_VERSION"
  log "note: trivy vulnerability DB is not downloaded here; provision it as a separate operator step"
  log "note: ffuf needs an operator-supplied wordlist"
}

case "$MODE" in
  core) install_core ;;
  deep) install_deep ;;
  all)  install_core; install_deep ;;
esac

# --- summary ----------------------------------------------------------------
echo
echo "== version probe =="
probe() {
  local name="$1"; shift
  if command -v "$name" >/dev/null 2>&1; then
    # PD tools (httpx/dnsx/katana) print a blank line + ASCII banner before
    # the version; pick the first line that actually carries a version
    # number. sqlmap pip builds print e.g. 1.10.12#pip — strip the suffix.
    local out line
    out="$("$@" </dev/null 2>&1 || true)"
    line="$(printf '%s\n' "$out" | grep -m1 -Ei 'version|v?[0-9]+\.[0-9]+' || true)"
    [[ -z "$line" ]] && line="$(printf '%s\n' "$out" | grep -m1 -v '^[[:space:]]*$' || true)"
    line="${line%%#pip*}"
    printf '%-12s %s\n' "$name" "${line:-installed (no version output)}"
  else
    printf '%-12s NOT INSTALLED\n' "$name"
  fi
}
if [[ "$MODE" != "deep" ]]; then
  probe subfinder subfinder -version
  probe httpx httpx -version
  probe nuclei nuclei -version
  probe katana katana -version
  probe nmap nmap --version
  probe gitleaks gitleaks version
  probe semgrep semgrep --version
  probe naabu naabu -version
  probe wafw00f wafw00f --version
fi
if [[ "$MODE" != "core" ]]; then
  probe ffuf ffuf -V
  probe whatweb whatweb --version
  probe trivy trivy --version
  probe dalfox dalfox --version
  probe gau gau --version
  probe dnsx dnsx -version
  probe sqlmap sqlmap --version
fi

if [[ "${#FAILURES[@]}" -gt 0 ]]; then
  warn "failed/refused (unverified or download error): ${FAILURES[*]}"
  exit 1
fi
log "done. Verify with: rustysec tools doctor"
