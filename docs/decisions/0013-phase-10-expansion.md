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

## Wave B — ffuf, whatweb, trivy (2026-12-11)

Implemented steps 10.4–10.5: `ffuf_discover`,
`whatweb_fingerprint`, and the local `trivy_scan`. Verification is
mock/fake-binary only: no real ffuf, whatweb, or trivy was
installed, no live provider key was used, and no live target was
contacted. Live verification remains the opt-in procedure in
`docs/live-smoke-phase-10-wave-b.md`.

### ffuf adapter (`ffuf_discover`) (DX-7, DX-8, DX-13, DX-16–DX-18)

- User-installed binary only (`ffuf -V`, floor 2.0.0, PATH or
  `tools.ffuf_path`); version parsing anchors on the
  `ffuf version:` label so `git-…` source-build hashes are never
  read as a version. Missing/too-old/disabled tools are not
  advertised and a pinned missing tool exits 6 with an install
  hint.
- Wordlist is operator authority: `tools.ffuf_wordlist` local file
  only (URL refused in config validation and pre-flight), never
  model/skill-supplied, never downloaded. Pre-flight (bounded
  streaming read of the operator path in `prepare`, so the
  estimate is part of the approval prompt) counts entries, bytes,
  and the content SHA-256; caps are entries ≤100,000
  (`tools.ffuf_max_wordlist_entries` may only lower), file
  ≤32 MiB, estimated requests ≤100,000. Entries with
  whitespace/control/backslash, absolute URLs, `//` prefixes,
  `..` segments, or `FUZZ` are refused so discovery stays under
  the approved target prefix. Execution re-pre-flights and
  refuses if the wordlist hash changed since approval — the
  approved volume is the executed volume.
- Volume estimate in normalized/approval args and the envelope:
  entries × (extensions+1), auto-calibration probes 0
  (calibration is off; soft-404 clustering is deterministic in
  Rust), rate cap ≤10/s (scope may lower), estimated seconds,
  maxtime cap 600s, and a may-truncate flag. Guided-scan pins
  pre-check wordlist configuration/pre-flight before any provider
  call (exit 2 with hint).
- Modes: `discover` GET path discovery is network-active
  (approve class); `param`, `body` (POST/PUT/PATCH), and
  `header` fuzzing are intrusive approve-each, never
  pre-approvable. Exactly one `FUZZ` in the mode-appropriate
  place; FUZZ in the authority/host is refused. Credential
  parameter/body keys (`password`, `passwd`, `credential`,
  `secret`, `otp`, `pwd`) are refused — credential attacks are a
  non-goal. Routing/framing/auth headers cannot be fuzzed.
  Clusterbomb/pitchfork multi-wordlist modes and recursion are
  denied v1 (single list only).
- Injected argv: `-json` stdout streaming (never `-o` file JSON,
  which embeds `commandline`), `-s`, `-rate` ≤10 (scope-lowered),
  `-t 5`, `-timeout 10`, `-maxtime`/`-maxtime-job` always,
  fixed `-mc` matcher set, explicit controlled `-config` file in
  the adapter temp dir so a stray `ffufrc` cannot inject
  options, `-X` method, `-e` extensions (discover only). Banned
  and unreachable: `-input-cmd`, `-replay-proxy`, `-od`, `-o`,
  `-recursion`, `-ac`, `-r` (redirects never followed), `-x`,
  `-request`.
- Auth (DX-13): ffuf has no header-file channel, so the operator
  profile is injected via `header_pairs()` (`pub(crate)`) as
  `-b <cookie>` / `-H "Name: value"`. This argv visibility is
  disclosed in the approval prompt (`auth_injection`), the
  envelope (`data.auth.injection = "argv"` plus
  `argv_visible_disclosure`), and a warning; values are redacted
  from audit/evidence/envelope/model context and scrubbed from
  stdout/stderr before parsing/persistence. The residual —
  visible in the local process list during execution — is stated,
  not hidden. Header fuzzing that would overwrite an auth header
  is refused. Session-loss heuristic as in Wave A.
- Parser: JSONL records (whole-object `{"results":[…]}` accepted
  defensively); `commandline`/config fields dropped by
  construction, evidence is the sanitized result inventory, query
  values stripped (parameter names only), results post-filtered
  through scope (exclusions win, port-aware), out-of-scope
  redirect targets counted and never shown, dedup by
  input+URL+status, deterministic soft-404 clustering (identical
  status/length/words/lines in bulk flagged suspect, sorted last,
  never dropped), sensitive-path findings (`.git`, `.env`,
  `wp-config`, `credentials`, `backup`, `phpinfo`, `admin`,
  `config`) as unverified, `handoff_targets` for follow-up tools.
  Envelope cap 1,000 est. tokens; cache class active-network
  (2h), key includes wordlist hash + auth hash.

### whatweb adapter (`whatweb_fingerprint`) (DX-9, DX-16–DX-18)

- User-installed binary only (`whatweb --version`, floor 0.5.0,
  PATH or `tools.whatweb_path`); never bundled (GPL-2.0), Ruby
  runtime probed indirectly through the version probe.
- Single Rust-validated target (host, host:port, or http(s) URL;
  CIDR/target files refused), scheme-normalized like katana
  seeds, scope-checked before approval and again on the seed URL.
  `-a 1` default network-active; `-a 3` intrusive approve-each;
  `-a 4` (and any other value) is a validation error. Plugin
  allowlist is bare names only (≤20), never paths/flags.
- Injected argv: `-a <1|3> -t 1 --wait=<1/rate>
  --max-redirects=3 --log-json=<tempfile>` plus optional
  `--plugins=…`. Honest containment (plan §6.2): WhatWeb has no
  global req/s limiter and no exclusion flag — single-target
  generation, threads=1, injected wait from the ≤10/s rate
  policy, pinned redirects, and post-filtering are the
  containment; redirect targets are post-filtered and disclosed.
- Parser: `--log-json` array (single-object/JSONL defensively),
  plugin name/version/evidence capped and redacted, request
  config/cookie material dropped by construction, technologies
  deduplicated within the envelope (cross-tool dedup with httpx
  happens at synthesis), version-bearing plugins as
  informational/UNVERIFIED findings. Envelope cap 600 est.
  tokens; cache class active-network (2h).

Deviation: auth is not injected into whatweb. Its header/cookie
channel spelling is Appendix-C unverified, so material is never
guessed into argv; when `--auth` is selected the profile is
disclosed as unused with a warning that the fingerprint is
unauthenticated (same posture as nmap in Wave A). Verify the
channel in the live procedure before enabling injection.

### trivy adapter (`trivy_scan`, local) (DX-10, DX-17, DX-18)

- User-installed binary only (`trivy --version`, floor 0.50.0,
  PATH or `tools.trivy_path`); local `fs`/`config` profiles only
  — remote `repo`, `k8s`, image/registry pulls are denied v1 by
  construction (typed profile enum, URL paths refused).
  Read-only risk class (auto in assisted mode), filesystem-root
  confinement through the gate.
- Scanners `vuln,misconfig` default; `secret` and `license` are
  explicit typed opt-ins (gitleaks remains the primary secret
  scanner). `config` profile is misconfig-only. Severity filter
  is a typed subset; `--ignore-unfixed` opt-in.
- Mandatory offline profile in every argv: `--skip-db-update
  --skip-java-db-update --skip-check-update --offline-scan
  --skip-version-check --disable-telemetry`, explicit
  `--cache-dir` (`tools.trivy_cache_dir` or `~/.cache/trivy`),
  explicit controlled `--config`, `--format json --output
  <tempfile>`, `--list-all-pkgs=false`, `--timeout`, `--quiet`.
  No download path exists in a scan; DB provisioning
  (`trivy --download-db-only`) is a separate explicit operator
  step.
- DB lifecycle: metadata probe only (`db/metadata.json` +
  `trivy.db`, `java-db/` presence) in `prepare`, so DB
  presence/age/staleness is part of the approved/audited call and
  the envelope (`data.db`). Age is disclosed always; stale
  (>3 days or past `NextUpdate`) warns; age-unknown warns;
  missing DB is a typed tool-missing error with a provisioning
  hint. A DB that changes between approval and execution refuses
  rather than scanning under a different disclosed age.
  Target-local `trivy.yaml`/`.trivyignore` presence is disclosed
  as untrusted suppression risk.
- Parser: JSON `Results[]` → normalized findings (CVE id,
  package, installed/fixed version, severity, primary URL,
  remediation from fixed version; misconfig rule/resource/line;
  secret rule/line with match/code dropped before persistence;
  license name/package), dedup across targets with target counts,
  severity-ordered, asset paths relativized against the scanned
  root (absolute paths collapsed so home layout never leaks),
  `contains_secret_patterns` set when secret findings exist.
  Evidence is the sanitized findings inventory. Envelope cap
  1,500 est. tokens; cache is local-content (24h) with the DB
  metadata/version/age component in the key (DX-17), so content
  or DB changes invalidate.
- Auth is never injected (local scan); a selected profile is
  disclosed as unused.

### Registry, config, skills, and pipeline integration

- `external::DEFS` descriptors drive detection, `tools
  list|doctor`, config path validation, disabled-tool validation,
  and skill availability. New config keys: `tools.ffuf_path`,
  `tools.whatweb_path`, `tools.trivy_path`,
  `tools.ffuf_wordlist`, `tools.ffuf_max_wordlist_entries`,
  `tools.trivy_cache_dir`. `tools doctor` (text and `--json`)
  additionally reports ffuf wordlist pre-flight and trivy DB
  presence/age/staleness. TUI tool rows gain the three adapters
  through the shared descriptors (10 adapters + built-ins).
- Guided pins: `scan --tool ffuf_discover|whatweb_fingerprint`
  (deterministic Rust execution before one synthesis call;
  single-target, so no hand-off list replacement; ffuf discovers
  under the scan target or an operator FUZZ template) and
  `audit --tool trivy_scan`. The default scan pipeline remains
  subfinder → httpx → nuclei; it does not grow silently. TUI
  guided-scan/audit forms still list the Phase 5 tools only
  (cross-cutting step 10.9, consistent with Wave A).
- Compat derivation maps skill mentions `ffuf → ffuf_discover`,
  `whatweb → whatweb_fingerprint`, `trivy → trivy_scan` into
  required/optional tools (`ffuf` removed from the unmapped list);
  operator skill files are never rewritten. The gated corpus
  check passed read-only (184 found, 184 compat) and the
  aggregate `SKILL.md` hash was unchanged
  (`ca50f6f6…ab333` before and after).
- Cache: ffuf/whatweb active-network 2h TTL; trivy local-content
  24h with DB component. `content_hashes_for` now also returns
  the empty network set for nmap/katana (previously relied on
  extra hashes alone; no behavior change).

### Measured mock results (not live)

Mock benchmark (`benchmark --mock --runs 1`), generated fixtures
only:

| tool | records | raw est. tokens | envelope est. tokens | cap | within cap |
|---|---:|---:|---:|---:|---|
| ffuf_discover | 1,000 results | 35,945 | 817 | 1,000 | yes |
| whatweb_fingerprint | 100 plugins | 1,435 | 486 | 600 | yes |
| trivy_scan | 100 results | 5,082 | 1,330 | 1,500 | yes |

These are mock measurements of parser/envelope behavior, not live
provider or live tool results. DX-18 remains a cap to re-check
against real tool output in the live procedure.

Offline gates on 2026-12-11: `cargo fmt --all -- --check`;
`cargo clippy --workspace --all-targets -- -D warnings`;
`cargo test --workspace -j2` — 298 passed (baseline 287);
`TMPDIR=~/workspace/.tmp cargo build --release -j2` — binary
16,851,320 bytes; `cargo audit` — 301 crate dependencies scanned
against 1,640 advisories, no vulnerabilities reported; release
`tools doctor` smoke in a hermetic HOME (exit 0) — all ten
adapters missing with install hints under a hermetic PATH, ffuf
wordlist not configured, trivy DB not provisioned, auth profiles
none. The gated skill-corpus compat test passed read-only (184
found, 184 compat) with the aggregate `SKILL.md` hash unchanged.
No new dependencies in Wave B.

### Interfaces for Waves C/D

- Wordlist/volume: `rustysec_tools::wave_b::{preflight_wordlist,
  WordlistPreflight, ffuf_volume_estimate,
  ffuf_wordlist_status}`. Any future volume-multiplying adapter
  (dalfox parameter mining, validation probes) should reuse the
  pre-flight-in-`prepare` pattern so the estimate is inside the
  approval prompt, and re-check at execution.
- Trivy DB: `wave_b::{trivy_db_info, trivy_db_status,
  trivy_cache_dir, TrivyDbInfo::{disclosure, component}}` — the
  knowledge layer (Wave D) can read DB age/version from the same
  probe for CVE-mapping freshness disclosure.
- Parsers: `wave_b::{parse_ffuf, parse_whatweb, parse_trivy}` are
  public for benchmark/validation reuse. ffuf `handoff_targets`
  and sensitive-path findings are the Wave C validation inputs;
  trivy findings carry `cve_id`/`package`/`installed_version`/
  `fixed_version`/`class` fields for Wave D CWE/CVE mapping.
- Auth argv pattern: ffuf is the first `header_pairs()` consumer.
  Dalfox (Wave C) must follow the same contract — disclosure in
  approval args + envelope, scrub before parse/persist, process-
  list residual stated — or use a header file if dalfox supports
  one (verify first).
- Settings: `ExternalSettings::{ffuf_wordlist,
  ffuf_max_wordlist_entries, trivy_cache_dir}` are operator-only;
  adapters must not accept wordlist/DB paths from model args.

### Unverified against real binaries (Wave B)

Flag spellings and output shapes below are implemented from the
plan and documentation and fake-binary fixtures. None of
ffuf/whatweb/trivy was installed during Wave B. They must be
verified in the live procedure before any live claim:

- ffuf `-V` output format, `-json` + `-s` stdout record shape and
  exit codes, `-config` format and ffufrc-suppression semantics,
  `-mc` matcher syntax, `-e` extension multiplier semantics,
  `-b`/`-H` auth behavior, `-maxtime` units.
- WhatWeb `--version` format, `-a/-t/--wait/--max-redirects/
  --log-json/--plugins` spellings and units, JSON log shape,
  redirect/cookie/header channels (auth injection disabled until
  verified), exit codes, Ruby runtime behavior.
- Trivy `--version` and DB metadata fields
  (`UpdatedAt`/`NextUpdate`/`Version`, `db/` + `java-db/`
  layout), offline flag spellings, `--config` format,
  `--list-all-pkgs=false` completeness (including on the `config`
  subcommand), `--scanners`/`--severity`
  values, JSON result shapes, missing/stale-DB behavior.
- Minimum versions ffuf 2.0.0, whatweb 0.5.0, and trivy 0.50.0
  are pinned floors, not live-verified compatibility claims.
