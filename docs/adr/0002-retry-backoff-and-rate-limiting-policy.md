# ADR 0002: Retry, Backoff, and Rate-Limiting Policy

Date: 2026-12-01
Status: Accepted

## Context
This is a community tool that talks to the Veracode Findings/Applications
APIs at volume, so it has to be a good citizen of Veracode's documented
limits while staying resilient to transient network issues. Several
non-obvious constraints drove the retry/backoff/timeout design (previously
recorded as scattered inline comments):

- Veracode documents a 250 request/minute guidance; the rate limiter warns
  above this rather than hard-failing, since bursts are sometimes fine.
- A server-supplied `Retry-After` above a sane cap is not honored verbatim:
  sleeping for it would stall every worker for hours, so it is treated as a
  `FetchError` instead.
- Some request errors (bad TLS trust / `--ca-cert`, malformed URL or header)
  will never succeed on retry; retrying them only burns the backoff budget.
  `SSLError` subclasses `ConnectionError` in `requests`, so it must be
  checked before the generic connection-error retry path.
- `requests` has no default timeout, so a stalled socket would hang a
  worker forever; both a connect and a read timeout are always set, the
  former short (to fail fast on an unreachable host/proxy) and the latter
  longer (to tolerate large pages).
- The attempt budget is resolved inside the retry function rather than as a
  default argument, because default arguments bind once at import time and
  would silently ignore `--max-attempts` passed on the CLI.
- When a credential expires mid-run, the code mints a new one and retries
  that exact request once before giving up, rather than failing the whole
  worker.
- A detected rate-limit or auth stall pauses every worker, not just the one
  that hit it, because the limit is tenant-wide.
- The rate limiter's sleep happens without holding its lock, so one slow
  sleeping thread doesn't block every other thread's rate check.

## Decision
Centralize all of the above in the request/retry layer and the rate
limiter, rather than re-deriving them ad hoc at each call site.

## Consequences
- Call sites stay simple; they call the shared fetch helper and trust it to
  handle backoff, timeouts and the credential-refresh race.
- Future API changes to documented limits only need updates here.
