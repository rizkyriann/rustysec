# Decision 0013 — Phase 10 expansion implementation

This record is append-only by wave. Rizky approved defaults DX-1..DX-18
in `docs/expansion-plan.md` on 2026-12-11. Waves B, C, and D append
their own sections; this section covers Wave A only.

## Wave A — auth vault, nmap, katana (2026-12-11)

Implemented steps 10.1–10.3: the auth-session vault, `nmap_scan`, and
`katana_crawl`. Verification is mock/fake-binary only: no real nmap or
katana was installed, no live provider key was used, and no live target
was contacted. Live verification remains the opt-in procedure in
`docs/live-smoke-phase-10-wave-a.md`.

### Auth-session vault (DX-12, DX-13)

- CLI: `rustysec auth add|list|show|forget`. `add` accepts material
  only from stdin or `--from-file`; there is no argv/chat/model path for
  header names or values. A scope is required (`--scope`, configured
  scope file, or default scope path). Hosts come from repeatable
  `--host` or are derived from the scope allowlist.
- Storage: `<data-dir>/auth/<label>.toml`, directory `0700`, profile
  `0600`, atomic temp-file-plus-rename writes, symlink and
  loose-permission refusal on load. Profiles are not stored in SQLite
  or `config.toml`, are excluded from backups/exports, and do not carry
  over session resume; the operator re-supplies `--auth <label>` per
  run.
- Binding: every profile is bound to a scope hash and host allowlist
  (exact host/IP or `*.suffix`) with mandatory expiry (default 12 h,
  allowed 1–168 h). Scope mismatch, out-of-allowlist target, and expiry
  fail closed before approval; execution never silently downgrades to
  unauthenticated.
- Selection is operator authority: `--auth <label>` on `scan`/`chat`.
  The model sees only label/kind/expiry (for example, auth profile
  "dvwa-lab" (cookie, expires in …)). Normalized approval/audit args
  carry `auth_profile: <label>` only. Audit events carry label, kind,
  target host where relevant, and hash prefix — never header names or
  values.
- Injection: httpx, nuclei, and katana receive a `0600` header file in
  the adapter temp directory and only its path in argv (`-H <path>`).
  Tool stdout/stderr and parse-failure evidence are scrubbed for exact
  header/cookie values before parsing or persistence, in addition to
  the generic redaction corpus. Cookie/Set-Cookie values are now
  redacted as whole header values, including JSON-quoted forms.
- Cache keys include the full auth-profile hash component for
  auth-capable adapters; only a hash prefix is ever disclosed.
- Session loss is disclosed heuristically where the tool output can
  support it: httpx/katana set `data.auth.session_lost` and warn when
  all shown results look like login/401/redirect-to-login. Nuclei
  discloses the profile used but makes no session-state claim from
  findings alone.
- At-rest protection is `0600` plus the operator's disk encryption.
  No passphrase-encrypted vault is claimed in v1.

Deviation: nmap does not inject auth. Nmap has no safe header-file
channel, and NSE `http.cookie` script arguments would place material
in argv and potentially XML. When `--auth` is selected, nmap discloses
the profile as unused and warns instead of leaking material. Guided
scan and chat still pre-validate profile scope/expiry; per-target host
binding is gate-enforced for adapters that actually inject material.

Deviation: the TUI auth screen with add/forget is deferred to the
cross-cutting step 10.9. Wave A provides the CLI and label/kind/expiry
presence in `tools doctor`; TUI tool rows gain nmap/katana through the
shared descriptors. Values are never rendered.

### nmap adapter (`nmap_scan`) (DX-2, DX-3, DX-4, DX-16–DX-18)

- User-installed binary only (`nmap -V`, floor 7.0.0, PATH or
  `tools.nmap_path`); RustySec never bundles nmap (NPSL) and never
  downloads it. Missing/too-old/disabled tools are not advertised and
  a pinned missing tool exits 6 with an install hint.
- Typed profiles only: `connect` default (`-sT -sV --version-light`,
  unprivileged), and intrusive approve-each `syn`, `udp`, `os`, and
  `scripts-safe`. Privileged profiles are refused before approval when
  the effective UID is not root; there is no silent fallback.
- NSE is allowlist-only (`safe`, `version`, `banner`, `dns-recursion`,
  `http-headers`, `http-methods`, `http-robots.txt`, `http-title`,
  `rpcinfo`, `smb-os-discovery`, `snmp-info`, `ssh-hostkey`,
  `ssl-cert`, `ssl-enum-ciphers`). Scripts require `scripts-safe`.
  Banned flags (`-iR`, `-b`, `-D`, `-S`, `--spoof-mac`, `-f`,
  `--badsum`, `--proxies`, `--data*`, `--script=all`, user script
  paths, `-A`, `-iL`, `--script-args`) are unreachable from typed args.
- Targets are concrete Rust-generated hosts from scope ∩ intent, cap
  256; CIDR intent is refused rather than expanded. Port specs are
  validated/canonicalized with expanded cap 1024; `ports` and
  `top_ports` are mutually exclusive. Rate is clamped to at most
  10/s; host timeout and retries are injected. Plain exclusions use
  `--exclude`; port-scoped exclusions and scope are post-filtered from
  parsed XML, exclusions winning.
- Parser: streaming `quick-xml` over `-oX <tempfile>`, with depth,
  host, and per-host port caps. DOCTYPE entities are refused;
  malformed/truncated/non-nmap XML is a parse failure with sanitized
  raw evidence and no fabricated structure. `nmaprun@args` is scrubbed
  before persistence. Evidence is a sanitized summary, never raw XML.
- Envelope: at most 25 hosts shown, extraports aggregated, exposed
  services as informational findings (at most 10 shown), HTTP/HTTPS
  `handoff_targets` for httpx/katana/nuclei. Cache class is
  active-network (2 h TTL through existing settings).
- Sole new dependency: `quick-xml = "=0.42.0"`, default features off,
  no serde feature. Justification: streaming, bounded parsing of nmap
  XML without loading a DOM; std/existing deps have no XML parser.
  Exact pin because the crate is pre-1.0. `cargo audit` is a gate.

### katana adapter (`katana_crawl`) (DX-5, DX-6, DX-16–DX-18)

- User-installed binary only (`katana -version`, floor 1.0.0, PATH or
  `tools.katana_path`); never downloaded or updated by RustySec.
- Standard crawl is network-active; `js_crawl`, `known_files`,
  `form_extraction`, and `headless` opt-ins are intrusive
  approve-each. Seeds are generated from scope ∩ intent and
  scheme-normalized. Injected argv forces `-jsonl -omit-raw
  -omit-body -field-scope fqdn`, depth 1–3, crawl-duration cap,
  rate ≤10/s, concurrency 5, timeout 10, retry 0, response-size cap,
  `-silent`, and `-disable-update-check`. Plain-host exclusions become
  crawl-out-scope regexes; anything not expressible is post-filtered
  and disclosed. `-no-scope`, `-automatic-form-fill`,
  `-chrome-ws-url`, `-no-sandbox`, arbitrary headless options, and
  `-update` are unreachable.
- Headless requires approval, refuses root, and uses only an operator
  system Chrome/Chromium (`tools.chrome_path` or PATH lookup). Missing
  Chrome is a typed missing-tool outcome; RustySec never downloads a
  browser.
- Parser handles nested `request`/`response` and flat endpoint JSONL
  shapes. Headers/body/raw are dropped by construction. Endpoints are
  normalized to scheme/host/path plus sorted query parameter names
  only — query values never persist. Dedup is by method + normalized
  URL + parameter names; scope post-filtering drops and counts
  out-of-scope, malformed, and capped records. Classes are
  page/api/js/form; parameterized endpoints are shown first (max 40)
  and handed off (max 50). Cache class is active-network; auth hash is
  in the key.

### Registry, skills, and pipeline integration

- `external::DEFS` descriptors drive detection, `tools list|doctor`,
  config path validation, disabled-tool validation, and skill
  availability. New config keys: `tools.nmap_path`,
  `tools.katana_path`, `tools.chrome_path`.
- Guided scan pins accept `nmap_scan` and `katana_crawl` with
  deterministic Rust execution before one synthesis call. The default
  scan pipeline remains subfinder → httpx → nuclei; it does not grow
  silently.
- Compat derivation maps skill mentions `nmap → nmap_scan` and
  `katana → katana_crawl` into `required_tools`; operator skill files
  are never rewritten. The gated corpus check passed read-only
  (184 found, 184 compat) and the aggregate `SKILL.md` hash was
  unchanged.
- Agent hand-off extraction also reads `data.handoff_targets[]`.

### Measured mock results (not live)

Mock benchmark (`benchmark --mock --runs 1`), generated fixtures only:

| tool | records | raw est. tokens | envelope est. tokens | cap | within cap |
|---|---:|---:|---:|---:|---|
| nmap_scan | 100 hosts | 7,178 | 1,189 | 1,200 | yes |
| katana_crawl | 100 deduped endpoints from 1,000 records | 33,448 | 1,180 | 1,200 | yes |

These are mock measurements of parser/envelope behavior, not live
provider or live tool results. DX-18 remains a cap to re-check against
real tool output in the live procedure.

Offline gates on 2026-12-11: `cargo fmt --all -- --check`;
`cargo clippy --workspace --all-targets -- -D warnings`;
`cargo test --workspace -j2` — 287 passed (baseline 272);
`TMPDIR=~/workspace/.tmp cargo build --release -j2` — binary
16,520,440 bytes; `cargo audit` — 301 crate dependencies scanned
against 1,640 advisories, no vulnerabilities reported; release
`tools doctor` smoke in a hermetic HOME (exit 0) —
gitleaks/subfinder/httpx/nuclei detected, semgrep version probe timed
out in the hermetic HOME, nmap/katana missing with install hints, auth
profiles none. The gated
skill-corpus compat test passed read-only (184 found, 184 compat) with
the aggregate `SKILL.md` hash unchanged.

### Interfaces for Waves B/C/D

- Auth material: `rustysec_tools::auth::{AuthVault, AuthMaterial,
  AuthProfileMeta, AuthKind}`. `AuthVault::{new, add, list, meta,
  load, forget, dir}`; `AuthMaterial::{meta, label, kind, hash_prefix,
  cache_key_component, model_label, disclosure, validate_binding,
  write_header_file, scrub, scrub_bytes}`.
  `AuthMaterial::header_pairs()` is `pub(crate)` for later argv-only
  channels (ffuf/dalfox) and must be paired with audit/evidence
  redaction plus `scrub`/`scrub_bytes`. Prefer `write_header_file`
  whenever the tool supports a header file.
- Settings: `ExternalSettings.auth: Option<Arc<AuthMaterial>>` is
  operator-selected material resolved by the CLI; adapters must not
  accept profile selection or header material from model tool args.
  `ExternalSettings.chrome_path` is the system-browser path.
  `assume_privileged` is a test seam only and must never be set from
  operator config.
- Gate contract: `PreparedCall.auth: Option<AuthBinding>` and
  `PreparedCall.requires_privilege: bool`. The policy gate validates
  auth scope/host/expiry and privilege after the scope verdict and
  before approval, emitting secret-free `auth-used`/`auth-blocked`
  audit records. New adapters that inject auth must set `auth` with
  the concrete target hosts; adapters that cannot inject safely must
  disclose non-use rather than placing material in argv.
- Adapter pattern: add a descriptor to `external::DEFS`, implement a
  typed `Tool` in a wave module, register it from
  `register_adapters`, add cache kind/TTL mapping, config path key +
  known-leaf entry, compat `REGISTRY_TOOLS` mapping, and guided-scan
  pin handling only where deterministic pinning is intended. Shared
  `pub(crate)` helpers in `external.rs` (`Adapter`, `TempDir`,
  `descriptor`, `finding`, `cap_data`, `clean_field`, `parse_jsonl`,
  `validate_targets`, failure constructors, `with_auth_label`,
  `add_auth_disclosure`) are the reuse surface.
- Envelope auth shape: `data.auth = {profile, kind, hash_prefix,
  expires_at, session_lost?, heuristic?}` with warnings for
  session-lost or non-injection. Add disclosure after parsing/scrubbing;
  keep the total envelope within its DX-18 cap.

### Unverified against real binaries

Flag spellings and output shapes below are implemented from the plan
and documentation, fake-binary fixtures, and installed-tool help where
available. They must be verified in the live procedure before any
live claim:

- httpx `-H <file>` semantics (installed help lists `-H` headers but
  does not state file support); nuclei `-H` file support was verified
  from installed help on 2026-12-11.
- Katana `-H <file>`, `-omit-raw`/`-omit-body`, `-field-scope`,
  `-crawl-duration` units, `-max-response-size` units,
  `-known-files all`, `-form-extraction`/`-xhr`, `-system-chrome`,
  JSONL nesting/source/tag/attribute shapes, and Chrome
  auto-download behavior. Katana was not installed during Wave A.
- Nmap XML attribute completeness against a real binary; the fixture
  follows the documented shape. Nmap was not installed during Wave A.
- Minimum versions nmap 7.0.0 and katana 1.0.0 are pinned floors, not
  live-verified compatibility claims.
- Katana headless root/Chrome checks currently run at execute time
  after approval; missing Chrome therefore surfaces as a typed tool
  outcome rather than a pre-approval refusal.
