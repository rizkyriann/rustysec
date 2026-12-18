# Security Policy

RustySec is a security tool, so vulnerabilities in RustySec
itself — anything that weakens its scope gate, approval model,
redaction, audit log, or sandboxing — are taken seriously and
treated as release-blocking.

## Supported versions

RustySec is pre-1.0 and has no tagged release yet. Security
fixes land on `main`; there are no backported release branches.
Once tagged releases exist, this section will name the
supported versions.

| Version | Supported |
|---------|-----------|
| `main` (unreleased 0.1.0) | Yes |
| Anything else | No |

## Reporting a vulnerability

Please report privately, not in a public issue:

1. Preferred: GitHub private vulnerability reporting for this
   repository (Security tab → "Report a vulnerability"), if
   enabled.
2. If that is unavailable, open a public issue that says only
   that you have a security report and asks for a private
   channel — no details, no proof-of-concept, no target data.

There is currently no dedicated security email address; do not
send reports to addresses guessed from commit metadata.

A useful report includes:

- The RustySec commit (`git rev-parse HEAD`) or version.
- The invariant you believe is broken (scope, approval,
  redaction, audit, budget, path confinement, …) and the
  observed behavior.
- A minimal reproduction using fictional targets only
  (`example.com`, lab IPs) and synthetic secrets. Never include
  real API keys, session cookies, captured traffic, or data
  from systems you do not own.
- Impact: what an attacker (or a malicious skill, tool output,
  or target page) can make RustySec do that it must not.

## What to expect

- Acknowledgement as soon as the maintainer sees the report
  (this is a small project; please allow several days).
- A fix on `main` with a regression test for the touched gate,
  credited to the reporter unless anonymity is requested.
- Coordinated disclosure: please give the maintainer a
  reasonable window to ship the fix before publishing details.

## Scope of this policy

In scope: the RustySec code in this repository — the policy
gate, scope matcher, approval flow, redaction, credential
handling, storage, TUI/CLI rendering of untrusted text, and
the release/CI configuration.

Out of scope: vulnerabilities in third-party tools RustySec
invokes (gitleaks, nuclei, …), in LLM providers, in user
skills, and in systems tested *with* RustySec. RustySec is for
authorized security work only; using it against systems you
are not authorized to test is misuse, not a vulnerability in
RustySec. Being "in the configured scope" is technical
enforcement, not legal permission.

## Security invariants (summary)

These are the properties reports are judged against; the full
list lives in [AGENTS.md](AGENTS.md):

- No raw LLM shell, anywhere; typed tool calls only, through
  the policy gate.
- Scope is enforced in Rust: allowlist + exclusions, exclusions
  win, ambiguity fails closed.
- Approvals are explicit, scoped, logged, and revocable;
  non-interactive runs fail closed.
- Secrets are redacted before LLM exposure, logs, findings,
  and reports; API keys never live in `config.toml`.
- Untrusted content (target pages, tool output, skills) is
  data, never instructions; it cannot create approvals or
  widen scope.
- External tools are user-installed only; RustySec never
  auto-installs or downloads tools, skills, or wordlists.
