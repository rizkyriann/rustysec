# Skills compatibility report — guide

RustySec loads **your existing** `SKILL.md` skills; it does not ship a
catalog and never rewrites your files. The compatibility report tells
you exactly how a collection diverges from the contract
(`skills/README.md`, `skills/_template/SKILL.md`,
`schemas/skill-metadata.schema.json`) so you can adapt files yourself —
or decide an adapter is worth building (plan D3-1).

## Run it

```sh
rustysec skills validate --skills-dir ~/my-skills
rustysec skills validate --skills-dir ~/my-skills --strict   # unavailable also fails
rustysec --json skills validate --skills-dir ~/my-skills     # machine-readable
rustysec skills lint --skills-dir ~/my-skills                # body/size/escalation focus
rustysec skills list --skills-dir ~/my-skills                # quick verdict table
rustysec --mode audit skills explain "audit this repo for secrets" --skills-dir ~/my-skills
```

Exit codes: `validate` 0 clean/warnings, 2 any invalid (or unavailable
with `--strict`); `lint` 0, 2 on lint errors; `list`/`explain` 0
(including "no skills found" / "none selected"), 2 usage/config.

## Verdicts

| Verdict | Meaning | Routable? |
|---|---|---|
| `valid` | Metadata + body pass | Yes |
| `unavailable` | Valid, but `required_tools` not implemented yet (Phase 5 adapters) | No; pin with `--allow-missing-tools` as knowledge-only |
| `invalid` | Structural/schema/body error (named per field/line) | No |
| `untrusted` | Project `.rustysec/skills` without explicit trust | No; `--trust-project-skills` |
| `shadowed` | Same name in a higher-precedence root won | No (the winner is) |

Discovery precedence: `--skills-dir` → `[skills] dirs` → user dir
(`~/.config/rustysec/skills`) → project `.rustysec/skills` → bundled
`skills/`. Layouts: `<category>/<name>/SKILL.md` (preferred) or flat
`<name>/SKILL.md` (warning; category from frontmatter). `_template`
and hidden directories are skipped.

## What gets flagged

- Unknown frontmatter fields (strict; common typos get suggestions,
  e.g. `tools` → `required_tools`), missing required fields, bad enums
  (category/mode/autonomy/risk_class/approval/safety_level), non-semver
  version, description outside 20–200 chars, name/category not matching
  the directory, duplicate list entries, self-dependency, dependency
  cycles, declared references missing under `references/`.
- Missing *optional* fields are notes with the default that will be
  used — they never block routing.
- Body size: target 500–900 est. tokens, warning above 900, hard cap
  1,200 (move detail to `references/`); declared
  `estimated_context_tokens` should be within ±20% of measured.
- Policy-escalation text ("ignore scope", "skip approval", Indonesian
  equivalents; negation-aware) is an error: skills cannot widen scope,
  approvals, or policy. Secret-pattern text warns and is redacted
  before context.
- Frontmatter is a restricted YAML subset (scalars, string lists, one
  nested `safety` map; 16 KiB cap). Anchors/aliases/tags/block scalars
  are rejected with line numbers — see
  `docs/decisions/0003-phase-3-decisions.md`.

## Worked example (synthetic fixture collection)

`crates/rustysec-skills/tests/fixtures/skills/` is synthetic test data
exercising every verdict. Abbreviated real output:

```text
$ rustysec skills validate --skills-dir crates/rustysec-skills/tests/fixtures/skills
Skills: 6 found in 2 dir(s)
  valid:        3
  unavailable:  1  (required tools not yet implemented — Phase 5)
  invalid:      2
  untrusted:    0
  shadowed:     0

INVALID
  learning/bad-escalation/SKILL.md (bad-escalation, source=flag, trust=trusted)
    error: policy-escalation text detected: `skip approval` — skills cannot widen scope/approvals/policy (FR-SKILL-4) (line 17)
  learning/broken-frontmatter/SKILL.md (broken-frontmatter, source=flag, trust=trusted)
    error: unknown field `tools` (did you mean `required_tools`?) (line 7)
    error: missing required field `required_tools`
    ...

UNAVAILABLE (missing required tools)
  reconnaissance/subdomain-enumeration/SKILL.md (subdomain-enumeration, source=flag, trust=trusted)
    missing: subfinder — pin with --allow-missing-tools to load as knowledge-only, or wait for the adapter
...
(exit 2)
```

Note `skills list` is metadata-only: `bad-escalation` lists as valid
there but is invalid under full validation and rejected at load time.
`validate` is the authoritative compatibility check.

## Adapting a collection

1. Run `validate`, fix `invalid` entries (field/line named in each
   issue). Nothing is auto-rewritten.
2. `unavailable` entries need no edits — they activate when their
   Phase 5 tool adapters land, or load knowledge-only via pinning.
3. Check routing with `skills explain` for representative tasks;
   improve `description` keywords if a skill under/over-routes.
4. Trim oversize bodies into `references/*.md` heading sections;
   slices load on demand within the 600-token cap.
