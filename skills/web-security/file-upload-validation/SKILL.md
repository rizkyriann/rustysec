---
name: file-upload-validation
version: 0.1.0
category: web-security
description: Validate authorized file-upload handling with harmless canaries, stored-file discovery, accessibility and execution checks, and proof follow-through.
modes: [lab, bug-bounty]
required_tools: [site_map, upload_probe]
optional_tools: [auth_register, http_request, http_probe_set]
dependencies: []
risk_class: intrusive
estimated_context_tokens: 857
token_budget_hint: 16000
autonomy: [manual, assisted, autonomous]
safety:
  requires_scope: true
  approval: assisted-auto
  safety_level: elevated
output_format: findings-v1
references: []
---

# File Upload Validation

## Purpose

Prove whether an authorized upload feature merely accepts a file, stores it
at a reachable location, or executes harmless uploaded content. The output
separates those three states instead of treating acceptance as compromise.

## When to use / when not to use

- Use when: site mapping found an upload form or endpoint and program rules
  allow active validation with own test content.
- Do not use when: uploads affect other users, malware or destructive
  payloads would be needed, or the endpoint is outside scope.

## Inputs

- Target: in-scope upload route, form fields, CSRF requirements, and session
  profile when authentication is required.
- Prior evidence: site-map signal, accepted file types, size limits, and any
  echoed storage location from a benign baseline upload.
- Operator-provided: approval for intrusive validation and cleanup rules.

## Procedure

1. [det] Validate scope, session, rate limit, and research headers. Map the
   form first so field names and hidden values come from evidence.
2. [det] Establish a benign baseline with an inert text canary. Record
   status, response markers, and whether a stored URL is disclosed.
3. [det] Run `upload_probe` once with harmless arithmetic canaries and the
   form's extra fields. Let the typed helper vary extension, content type,
   and storage-location discovery within its bounded matrix.
4. [llm] Read the verdict literally: `no-differential` refutes the current
   hypothesis, `accepted-unverified` needs location discovery,
   `differential` needs confirmation, and `proven` must not be re-probed.
5. [det] On `proven`, use the returned `best_url` or `stored_url` through
   `http_request` or `http_probe_set` for the completion step. Do not repeat
   `upload_probe` to rediscover the same fact.
6. [llm] Distinguish accessible content from executed content using the
   canary result, content type, and response body. State impact only at the
   level the evidence proves.
7. [det] Preserve request/response evidence IDs, note cleanup state, and
   record a finding only when accessibility or execution is demonstrated.

## Deterministic steps vs LLM steps

- Deterministic: multipart construction, CSRF/session injection, bounded
  variants, stored-file discovery, canary comparison, and evidence capture.
- LLM judgment: deciding whether the signal justifies intrusive validation,
  interpreting verdicts, and writing impact without overstating acceptance.

## Evidence handling

- Store raw multipart requests and responses as evidence; expose only the
  compact verdict, best row, stored URL, and evidence IDs to the model.
- Redact cookies, bearer tokens, passwords, and unrelated user content.
- Uploaded canaries must be harmless, uniquely identifiable, and removable
  where the application supports deletion.

## Output format

Return `findings-v1` state: baseline result, helper verdict, accessible and
executed booleans, stored URL when in scope, evidence IDs, false-positive
checks, cleanup state, and one completion or rotation step.

## Safety requirements

- Scope: upload and stored-file URLs must both remain in scope; an echoed
  external location is reported, not followed automatically.
- Approvals: intrusive variants follow engagement policy and approval.
- Prohibited: malware, persistence, credential theft, destructive content,
  denial of service, and uploads intended to affect other users.
- Rate limits: bounded variant matrix only; no extension brute force beyond
  the typed helper's approved cap.

## Stop conditions

Stop when the verdict is proven and completion is recorded, variants show no
differential, approval is denied, storage leaves scope, the service degrades,
or budget, step, or rate limits are reached.
