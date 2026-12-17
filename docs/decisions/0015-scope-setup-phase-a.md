# Decision 0015 — Scope Setup Phase A (scope writer + header injection)

Implements Phase A of the Scope Setup plan (defaults SS-1..SS-18)
and the required-headers fix plan (RH-1..RH-8), 2026-12-18.
Phases B (CLI `scope init` + chat guidance), C (TUI Scope Setup),
and D (md/csv import) are not built yet; they must consume the
shared writer below rather than writing TOML themselves (SS-1).

## Shared scope writer (`rustysec-tools::scope_writer`)

- `ScopeDraft` mirrors the scope-file schema. Validation is
  fail-closed per entry with the gate's own entry parser: empty
  allowlist cannot save, allow-all entries (`*`, `0.0.0.0/0`,
  `::/0`) are refused outside explicit lab mode (SS-13), in+out
  conflicts warn with exclusion winning, duplicate required-header
  names and UA conflicts are errors.
- Rendering is deterministic commented TOML, fixed field order,
  allowlist/exclusions/risk classes sorted + deduplicated.
  Round-trip: `NetworkScope::parse(render(normalized draft))` is
  semantically and hash-identical. Program list order is preserved
  because program JSON is part of the audit hash.
- `preview_scope` returns rendered TOML + semantic diff (header
  names only, never values; unpreserved existing comments are
  disclosed, not silently dropped). `write_scope` requires
  explicit confirmation to overwrite a different file, writes a
  `.toml.bak` backup, and replaces atomically at 0600. Symlink
  targets are refused. Legacy scope files keep their hash (SS-17);
  the hash function is unchanged.

## Required-header injection (SS-5..SS-7, RH-1..RH-5)

- The scope file's `[program]` is loaded into the policy gate in
  every path (chat/scan/hunt/engage/TUI share gate construction);
  an engagement program overlays it (`merge_program`) and an empty
  engagement program can never erase scope headers. Operator auth
  profiles are session material only again — no duplication.
- Injection is central: native HTTP (`http_request`,
  `http_probe_set`, `auth_login`, class helpers) and
  `typed_fetch` (deep-recon/active-validation/methodology native
  probes) inject after the per-hop scope verdict, so redirects
  out of scope and passive third-party fetches (crt.sh) never
  carry the headers. Model/auth/extra headers colliding by name
  lose; attempts are audited by name and warned on the envelope.
  Fuzzing a required header (ffuf header mode, jwt header arg) is
  blocked. The validation-engine transport and the recording
  proxy/replay inject the same way.
- External adapters use their existing channels, merged with auth
  (required wins): 0600 header file (httpx, nuclei, katana,
  wafw00f), argv `-H` (ffuf, dalfox, arjun, nomore403 — DX-13
  disclosure; research identity is not a credential), 0600
  request file (sqlmap).
- Support map (`required_headers::header_support`, shown by
  `tools doctor`): native / header-file-0600 / argv /
  request-file-0600 / unsupported (nmap, whatweb, naabu,
  browser_visit) / not-applicable (local, DNS, passive
  third-party sources, OOB — headers must not leak there).
  Unknown tools fail closed as unsupported. Under required
  headers, unsupported adapters are not advertised (agent, hunt
  planner, `/tools`) and are blocked by the gate, unless the
  operator passes `--allow-unsupported-header-adapters`; every
  override use is audit-logged with header names only.
- Values never enter the model prompt (scope summary lists names
  only), envelope, audit, evidence, graph observations, or cache
  (cache identity includes a hash of the required set). Target
  echoes are scrubbed exact-value before persistence.

## Known limits

- Existing operator comments in a scope file are not spliced into
  the rendered file yet; the diff discloses the count and the
  backup preserves them (SS-2 partial, revisit in Phase B/C).
- httpx/katana/wafw00f `-H <file>` semantics remain as previously
  documented (decision 0013: unverified against live binaries for
  httpx/katana); required headers ride the same channel as auth.
- No live-target verification; local-server and fake-binary tests
  only.
