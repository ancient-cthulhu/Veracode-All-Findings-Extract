# ADR 0005: Dependency Audit Scope in CI

Date: 2026-12-01
Status: Accepted

## Context
CI installs the project with `pip install --no-deps -r requirements.txt`
and then audits dependencies by freezing the environment and running
`pip-audit` against that freeze, rather than auditing `requirements.txt`
directly.

The reason: `veracode-api-signing` (a transitive dependency this project
relies on for HMAC request signing) declares `httpie` and other extras in
its own metadata that this script never imports or executes. Auditing
`requirements.txt` as declared would pull those unused extras into the
vulnerability scan and produce noise/false positives unrelated to what is
actually installed and run. Installing with `--no-deps` and then freezing
the real environment audits exactly what ends up on disk.

## Decision
Keep the CI dependency-audit step scoped to `pip freeze` output from a
`--no-deps` install, not the raw `requirements.txt` declaration.

## Consequences
- Adding a new direct dependency requires adding it explicitly to
  `requirements.txt` (no transitive extras ride along silently).
- The audit stays focused on what this script actually imports and runs.
