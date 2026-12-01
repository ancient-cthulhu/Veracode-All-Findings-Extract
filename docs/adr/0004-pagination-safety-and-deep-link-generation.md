# ADR 0004: Pagination Safety, Reconciliation, and Deep-Link Generation

Date: 2026-12-01
Status: Accepted

## Context
This community tool walks paginated Veracode API results at scale and
builds deep links back into the Veracode Platform UI. A number of edge
cases in the Findings/Applications APIs required deliberate handling,
previously documented only as inline comments:

- A later page vanishing mid-walk is not "no data": earlier pages already
  said more existed, so the context is failed rather than silently
  truncated.
- Pagination stops only when none of the available stop signals (next link,
  total_pages, empty page) claims more data remains; an API that advertises
  more but keeps returning nothing would otherwise spin forever, so two
  consecutive empty pages end the walk even if a signal still promises more
  — that case is reported as a reconciliation MISMATCH, not a silent stop.
- A hard record cap backstops an endpoint that advertises a next page
  forever; at the default page size that is 5,000,000 records in one
  context, far beyond any real application.
- Reconciliation compares the unfiltered walk against `total_elements`;
  the `--status`/`--violates-policy` filters are applied client-side
  afterwards, same as the policy filter, so filtering never hides a
  reconciliation mismatch.
- `scan_type` values are requested one at a time rather than comma-joined,
  because only single values are documented; this costs a few extra calls
  per app but removes the risk of a comma-joined value being partially or
  silently ignored by the server.
- A DYNAMIC or MANUAL findings request for an app whose scan list has no
  scan of that type can only return an empty page (observed on ~39% of
  calls on a benchmark tenant) — these calls are skipped up front; STATIC
  and SCA are always requested since every app can have them.
- Veracode's `status` query parameter is not a documented Findings API
  filter and silently returns unfiltered data if sent, so status filtering
  is always done client-side.
- The scan-url deep-link params and an app's build list describe POLICY
  scans only, so a sandbox finding would otherwise deep-link to the policy
  build; sandbox findings instead get the application-level module list
  (or the specific build's params when the finding's own build is known).
- A single-app run must not export every IaC asset in the tenant; IaC
  assets are matched to the resolved app name to scope the export.
- Concurrent fetches use a bounded sliding window rather than submitting
  every task up front: `as_completed` holds completed results until
  consumed, so draining all futures at once would still hold the whole
  tenant in memory. A small in-flight window caps live findings at roughly
  window x findings-per-app while keeping the worker pool saturated.

## Decision
Treat "more data than expected" conditions as hard failures/reconciliation
mismatches rather than best-effort continuations, and keep scan-type /
sandbox-vs-policy routing logic centralized rather than duplicated at each
call site.

## Consequences
- Large or inconsistent tenants fail loudly (as a MISMATCH) instead of
  silently exporting a partial dataset.
- Deep links degrade gracefully (to a generic module list) rather than
  pointing at the wrong build, when a sandbox finding's own build isn't
  resolvable.
