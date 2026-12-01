# ADR 0003: Finding Identity, Deduplication, and Output Integrity

Date: 2026-12-01
Status: Accepted

## Context
The Veracode Findings API's `issue_id` is only unique inside one
application, and the same `issue_id` is reported once per context (policy
and each sandbox). IaC findings have no platform `issue_id` at all — their
exported "Issue ID" is a rule or CVE id that repeats across files and scans.
Several pieces of the export pipeline were built around these quirks, and
the rationale previously lived only as inline comments:

- A finding UID unique across the whole tenant needs application GUID |
  context (POLICY or sandbox GUID) | scan type | issue_id. The sandbox GUID
  is used instead of its name because sandboxes can be renamed; the raw API
  `scan_type` enum is used instead of the display label because display
  labels can change independently of the API contract.
- For IaC, identity is built from every file path, the line span, rule id,
  finding id and type — deliberately excluding `scan_id` so the same finding
  keeps the same UID across scans.
- Only findings with a real `issue_id` are compared for duplicates; SCA
  findings can carry `issue_id=null`, and keying on `None` would make every
  null-id finding collide as a "duplicate" of the first.
- UID collisions for API findings are tracked per application batch (exact,
  since a collision can only happen inside one app's batch); IaC collisions
  are tracked across the whole run, since one IaC asset can span several
  scan records (batches), and IaC volume is small enough to afford it.
- Output is written as JSON Lines, not one indented JSON array, for constant
  memory and to keep the file readable if the run is interrupted.
- The `--dedup` key includes app, context and scan type, so a true duplicate
  is the same finding written twice. A repeated API page (the usual cause of
  a dup) has already failed its context during pagination, so it is not
  double-counted here.
- CSV cells are sanitized against characters that make Excel / LibreOffice /
  Sheets treat them as formulas (CSV injection); tab and CR are included
  because some importers strip them before evaluating what follows.
- Output files are written via an atomic temp-file-then-`os.replace`
  pattern. `os.replace` on Windows can fail with `PermissionError` while the
  destination is open in Excel (no `FILE_SHARE_DELETE`), so replace is
  retried a few times before giving up.
- CSV output defaults to plain UTF-8, not UTF-8 with BOM: a BOM makes Excel
  happier but prefixes the first header cell, silently breaking
  `csv.DictReader` and any downstream code keying on "Application Name".
- The Finding UID is the final sort tie-breaker because IaC rows share
  Issue IDs (rule/CVE id), so relative order was otherwise non-deterministic.

## Decision
Keep a single UID scheme per finding type (API vs. IaC) and apply it
consistently across identity, dedup, sort order and collision tracking,
rather than deriving ad hoc keys in each consumer.

## Consequences
- Anyone adding a new output column or dedup rule must reuse the shared UID
  helpers rather than reinventing key composition.
- The UID scheme is a compatibility surface: changing it changes dedup and
  sort behavior for existing downstream consumers of the CSV.
