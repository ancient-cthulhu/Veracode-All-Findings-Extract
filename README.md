# Veracode Findings API Export

Exports Veracode findings for all scan types (SAST, DAST, SCA and SCA Agent, Manual Pen Test, IaC/Container Security) into one CSV.

## Features

- **Concurrent:** thread pool with a bounded window, so memory stays flat on any tenant size
- **Rate limited:** shared token bucket. A 429 on any thread pauses all threads
- **Retries:** exponential backoff with jitter, honours `Retry-After` (up to 300 s; a longer one fails the request without pausing other workers), on 429/5xx/timeouts and dropped connections (including a TLS EOF). Certificate, URL and header errors fail at once
- **Completeness checks:** every run ends `COMPLETE` or `INCOMPLETE` and exits non-zero if data is missing, including repeated or duplicated API pages, pages that come back empty while the API says more exist, a `total_elements` that changes during a walk, an unexpected 404 (a 404 on a never-scanned context is a visible `NO_SCAN` row instead), and two rows sharing a Finding UID
- **Reconciliation CSV:** expected vs retrieved count per app/context/scan type, per sandbox list problem and per IaC scan
- **Safe output:** atomic write, deterministic row order, a malformed finding never kills the export, spreadsheet formulas in cells are neutralised
- **Finding UID:** tenant-wide unique, stable ID per finding
- **Filters:** app, scan type, severity, CWE, status, policy, sandboxes

## Prerequisites

**Python:** 3.9 or newer.

**Credentials** (one of):
- API Service Account with **Results API** role. Team-scoped: it sees its teams' apps only, unless the account also has **No Team Restrictions**
- User Account with **Reviewer** or **Security Lead** role (Reviewer: assigned teams only)
- **Container Security / IaC (included by default):** requires Container Security access and outbound HTTPS to `ui.analysiscenter.veracode.<tld>` (internal UI API authenticated via `/api/authn/v2/principal`). If your tenant does not use Container Security or your API account lacks access, pass `--scan-type STATIC,DYNAMIC,MANUAL,SCA` or the run will fail on IaC with HTTP 401/403 (exit 1)

```ini
# Mac/Linux: ~/.veracode/credentials   Windows: C:\Users\<username>\.veracode\credentials
[default]
veracode_api_key_id = YOUR_API_KEY_ID
veracode_api_key_secret = YOUR_API_KEY_SECRET
```

Or set environment variables `VERACODE_API_ID` and `VERACODE_API_KEY` (the older `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` names also work).

**Region:** detected from the API ID (US `api.veracode.com`, EU `api.veracode.eu`, FedRAMP `api.veracode.us`). Override with `VERACODE_API_BASE` (and `VERACODE_IAC_API_BASE` if routing IaC traffic through a custom proxy).

**Python packages:**
```bash
pip install --no-deps -r requirements.txt
```
`requirements.txt` lists every package the script imports, with minimum versions. `--no-deps` stops `veracode-api-signing` from pulling in `httpie` (and its dependencies), which the script never imports. If a future package release adds a transitive dependency, run `pip install -r requirements.txt` instead.

## Quick Start

```bash
python script.py                                              # everything (policy scans + IaC)
python script.py --app-name "App1,App2"                       # specific apps
python script.py --include-sandbox                            # add sandbox findings
python script.py --severity-gte 4 --status OPEN               # open High/Very High only
python script.py --scan-type IAC                              # one scan type
python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA        # exclude IaC
python script.py --max-apps 5 --output test.csv               # quick connectivity test
python script.py --include-sandbox --output full-export.csv   # full tenant audit
echo "Exit code: $?"                                          # 0 = complete, 1 = incomplete
```

After any run, check the reconciliation CSV for rows where Status is `MISMATCH`, `FAILED`, `NOT_FOUND`, `DUPLICATE` or `UID_COLLISION`, and the FAILURES list in the summary (it also names causes without a row, e.g. an unreadable IaC `scanned_at`). `NO_SCAN` and `SKIPPED` rows are not failures.

## Arguments

### Scope and Filtering

|Argument           |Default |Description                                          |
|-------------------|--------|-----------------------------------------------------|
|`--output`         |`veracode_findings_api.csv`|Output CSV filename               |
|`--app-name`       |None    |Comma-separated app names (case-insensitive exact match; mutually exclusive with `--app-guid`; use `--app-guid` if an app name contains a comma)|
|`--app-guid`       |None    |Single application GUID (IaC limited to that app; mutually exclusive with `--app-name`)|
|`--scan-type`      |All     |STATIC, DYNAMIC, MANUAL, SCA, IAC (comma-separated)  |
|`--severity`       |None    |Exact severity (0-5; mutually exclusive with `--severity-gte`). IaC: applied to the mapped severity |
|`--severity-gte`   |None    |Minimum severity (0-5; mutually exclusive with `--severity`). IaC: applied to the mapped severity|
|`--cwe`            |None    |Numeric CWE ID(s), comma-separated (optional `CWE-` prefix accepted). Single CWE is sent server-side; multiple CWEs are filtered client-side. Excludes IaC rows (IaC is not fetched)|
|`--status`         |None    |OPEN or CLOSED (applied client-side; `CLOSED` skips IaC since IaC findings are always OPEN)|
|`--violates-policy`|False   |Only findings that fail policy (SCA: filtered client-side, the parameter is not valid for SCA). Excludes IaC rows (no policy result; IaC is not fetched)|
|`--include-sandbox`|False   |Include sandbox findings                             |
|`--max-apps`       |None    |Limit apps processed (testing; also scopes IaC to those apps). Must be 1 or more|
|`--iac-all-scans`  |False   |IaC: export every historical scan per asset (default: latest scan only)|

### Output

|Argument           |Default |Description                                          |
|-------------------|--------|-----------------------------------------------------|
|`--excel-bom`      |False   |UTF-8 BOM for Excel. Do not use if a script reads the CSV|
|`--raw-json`       |False   |Also write the API finding records as JSON Lines next to `--output` (large on big tenants; see Output Files)|
|`--raw-cells`      |False   |Write cells verbatim. By default a text cell starting with `=` `+` `-` `@` (or whitespace followed by one), tab, CR or LF gets a leading `'` so spreadsheets do not run it as a formula. **Required for machine consumers / BI / VM imports** (without it, scoped npm packages like `@angular/core` become `'@angular/core`)|
|`--dedup`          |False   |Drop duplicate findings that reach the export batch (e.g. identical same-page SCA records; cross-page paging duplicates already fail their context during pagination). Always reported either way; kept duplicates make the run INCOMPLETE|
|`--no-annotations` |False   |Skip annotations (Mitigation Comments will be blank) |

### Performance and Reliability

|Argument           |Default |Description                                          |
|-------------------|--------|-----------------------------------------------------|
|`--rate-limit`     |3.5     |Requests/sec (210/min, under Veracode's 250/min). Any number above 0, e.g. 0.5|
|`--max-workers`    |8       |Concurrent threads. The rate limit still caps requests/sec; 8 keeps 3.5 req/s saturated up to ~2.3 s per page|
|`--page-size`      |500     |Records per page (1-500)                             |
|`--max-attempts`   |6       |Attempts per request (1 or more)                     |
|`--sleep`          |0.0     |Extra delay between pages (rarely needed)            |
|`--combine-scan-types`|False|One call for STATIC,DYNAMIC,MANUAL. Undocumented by Veracode, verify counts|
|`--request-all-scan-types`|False|Request policy DYNAMIC/MANUAL findings for every app. By default they are requested only when the app's `scans` list has that scan type (see How It Works)|
|`--ignore-failures`|False   |Exit 0 even on failures (not recommended)            |
|`--ca-cert`        |None    |CA bundle (.pem) for SSL inspection (e.g. Zscaler)   |

## Severity Mapping

|Numeric|5        |4   |3     |2  |1       |0            |
|-------|---------|----|------|---|--------|-------------|
|Label  |Very High|High|Medium|Low|Very Low|Informational|

IaC: critical=5, high=4, medium=3, low=2, negligible=1, unknown=0.

## Exit Codes

|Code|Meaning                                                          |
|----|-----------------------------------------------------------------|
|0   |Complete: all findings requests succeeded and all findings are in the CSV (link-lookup failures are WARNINGS; 404s read as no scan are `NO_SCAN` rows)|
|1   |Incomplete: check the reconciliation CSV and the FAILURES list in the summary. Do not treat as authoritative. Also used when the finished CSV could not replace a locked file (the temp file path is printed)|
|2   |Invalid arguments, or `--output` is a folder / in a missing or read-only folder (checked before any request)|
|130 |Interrupted (Ctrl-C): queued apps are cancelled, running requests stop, previous output file left untouched (temp files are listed)|

Use the exit code to gate pipelines. Auth failures (401/403) are fatal, never retried, and never produce an empty CSV marked as success.

## IaC (Container Security)

Fetched on every run unless excluded with `--scan-type` (or `--cwe`, `--violates-policy`, `--status CLOSED`). No browser cookies needed: the script exchanges your HMAC credentials for a short-lived token (`/api/authn/v2/principal`) and refreshes it automatically if it expires mid-run. Note that the IaC endpoint (`ui.analysiscenter.veracode.<tld>/container-scan-query/v1`) is an internal UI API rather than a versioned public REST API; allowlist that host in egress firewalls (or set `VERACODE_IAC_API_BASE`). IaC assets are matched to applications by name (case-insensitive). Unmatched assets are still exported with `Application Name` = asset name and blank `Application ID` / `Business Unit`.

The scan list is the full scan history, so by default only the latest scan per asset (asset ID, or name when a record has no ID, asset type, scan type, by `scanned_at`; ties go to the highest scan ID, numeric IDs compared as numbers) is exported; older scans would repeat every finding as OPEN. If an asset has a `scanned_at` the script cannot read, all its scans are exported and the run is INCOMPLETE (it never guesses). `--iac-all-scans` keeps the history. Each IaC scan gets a reconciliation row (`Context` = `iac-scan:<scan id>`, expected = `pagination.total_elements` when the API reports it); a failed scan list gets an `iac-scans` row, and a 404 scan list an `iac-scans` `NO_SCAN` row (read as no IaC scans, not a failure). `--severity`/`--severity-gte` apply to IaC rows (filtered rows are noted in the IaC row's Detail). `--cwe`/`--violates-policy` exclude every IaC row, so IaC is not fetched with them (an `iac-scans` `SKIPPED` row says so). IaC rows are ordered by asset name and scan ID.

## Output Files

|File                                        |Contents                                       |
|--------------------------------------------|-----------------------------------------------|
|`<output>.csv`                              |One row per finding, sorted deterministically so runs can be diffed. Written to a private temp file (`mkstemp`, mode 0600) in the same folder and moved into place atomically, so a failed run never leaves a partial file. If the destination is locked (open in Excel) the move is retried a few times, then the run exits 1 and prints the temp file path|
|`<output>_reconciliation_<timestamp>.csv`   |Per app/context/scan type and per IaC scan: expected vs retrieved count, Status `OK`/`MISMATCH`/`FAILED`/`NOT_FOUND`/`SKIPPED`/`NO_SCAN`/`DUPLICATE`/`UID_COLLISION`. `SKIPPED` = request not sent because it could only be empty (reason in Detail). `NO_SCAN` = HTTP 404 read as nothing scanned: a sandbox's findings, a sandbox list, the IaC scan list, or a policy scan type with no published scan in the app's `scans` list; counts as OK. `NOT_FOUND` = HTTP 404 where findings may exist. `Context=sandboxes` = the app's sandbox list failed, was short, repeated a GUID or had a sandbox without a GUID (or 404, `NO_SCAN`). `Sandbox GUID` (last column) identifies the sandbox of a `sandbox:<name>` row. `Context=duplicates` (`DUPLICATE`) and `Context=uid-collisions` (`UID_COLLISION`) count an app's rows written twice or sharing a Finding UID with a different record. Any `MISMATCH`, `FAILED`, `NOT_FOUND`, `DUPLICATE` or `UID_COLLISION` row means that context is incomplete. The run summary counts rows per status|
|`<output>_raw_<timestamp>.jsonl`            |Only with `--raw-json`, next to `--output`. One line per API finding: the API record plus the script's `_app_*` / `_sandbox_*` keys (including the full app profile). Written before `--status`, `--dedup` and SCA `--violates-policy` filtering, so it can have more lines than the CSV has rows; records rejected as not requested are left out. IaC lines are the normalised CSV rows, not API records|

Text cells starting with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` (CSV formula injection); numbers are never changed. Pass `--raw-cells` when a program, not a spreadsheet, reads the CSV.

## CSV Columns

|Column              |Description                                                      |
|--------------------|-----------------------------------------------------------------|
|Application Name / ID|App name and GUID                                               |
|Sandbox Name        |Blank for policy scans and IaC. A sandbox with no name: `<unnamed sandbox GUID>`|
|Custom Severity Name|Label of the numeric Severity: Very High, High, Medium, Low, Very Low, Informational. Not the policy custom severity (the Findings API has no such field)|
|Severity            |5 to 0, matching the above. IaC: mapped from critical/high/medium/low/negligible/unknown|
|CVE ID              |SCA and IaC vulnerabilities. SCA can hold non-CVE IDs (e.g. `SRCCLR-SID-…`)|
|Description         |HTML stripped; block tags (`<p>`, `<br>`, `<li>`...) become spaces|
|Vulnerability Title |SCA: CVE or flaw name. IaC: finding type                         |
|CWE ID              |CWE number. IaC: rule ID (e.g. CIS-DI-0001)                      |
|Flaw Name           |CWE name, else the category name. IaC: finding ID or title       |
|First Found Date    |ISO 8601 as the API sends it. SCA: may be the CVE publication date. IaC: blank (the API has none). Days to Resolve reads any fraction length, `Z` or an offset the same way on Python 3.9-3.13|
|Filename/Class      |File (STATIC), URI path (DYNAMIC; the full URL is in Location Detail), component file name (SCA; blank if none), file and lines (IaC)|
|Finding Status      |OPEN or CLOSED. IaC: always OPEN                                 |
|Fixed Date / Days to Resolve|Last seen date of a closed, fixed finding (CLOSED with resolution UNRESOLVED or blank). The API has no fix date, so this is the last scan in which the flaw was still present. Blank for mitigated and false-positive closures|
|Team Name           |All teams the application belongs to, joined with `; `           |
|Scan Type           |STATIC, DYNAMIC, MANUAL, SCA, SCA Agent, IAC. DYNAMIC covers Dynamic Analysis and legacy DAST (the Veracode Link tells them apart)|
|CVSS                |v3 score when the record has one, else v2 (SCA `cve.cvss`); no version column, so check the CVE when it matters|
|Resolution Status   |Mitigation review state, e.g. NONE, PROPOSED, APPROVED, REJECTED (the spec gives no list)|
|Resolution          |e.g. UNRESOLVED, MITIGATED, POTENTIAL_FALSE_POSITIVE (the spec gives no list)|
|Mitigation Comments |Every annotation as `date [action] user: comment`, oldest first, joined with ` \| `; an action without a comment (e.g. an approval) is kept. IaC: suggested fix|
|Veracode Link       |Deep link to the finding or scan. Sandbox findings link to the application's module / dynamic / SCA page (the build and Dynamic Analysis links describe policy scans only). MANUAL and DYNAMIC fallback links use the app GUID route (not verified against the UI)|
|IAC File Path / Start Line / End Line|IaC only (blank for other scan types)           |
|Issue ID            |Veracode finding ID. Only unique per app and context, use Finding UID as a key|
|Violates Policy     |Fails assigned policy                                            |
|Export Notes        |Set only when a row could not be fully parsed or enriched, or held text the CSV encoding cannot store (written as backslash escapes, run WARNING); the row is kept and the reason given|

### Finding Identity and Location (appended at the end, existing column positions unchanged)

|Column              |Description                                                      |
|--------------------|-----------------------------------------------------------------|
|Finding UID         |Unique, stable ID, e.g. `SAST-3f9a1c2b7d4e8a10`. **Use as primary key**|
|Finding Key         |Readable form of what the UID is built from                      |
|Module              |STATIC, MANUAL                                                   |
|Line Number         |STATIC, IaC (start line)                                         |
|Procedure           |STATIC                                                           |
|Vulnerable Parameter|DYNAMIC                                                          |
|Component ID        |SCA                                                              |
|Location Detail     |e.g. `app.war \| src/UserDao.java:42 \| in findUser`, `https://host/search \| param=q`|
|Business Unit       |Application business unit (blank when Not Specified)            |
|Last Seen Date      |`last_seen_date` from the API for every finding. IaC: scan date (epoch values written as ISO 8601)|

**How the UID is built:** `<prefix>-` + first 16 hex chars of SHA-256 over:

```
Application GUID | POLICY or Sandbox GUID | Scan Type | Issue ID
```
 
- **Application GUID:** Issue ID is only unique within one app.
- **Context:** the same Issue ID appears in the policy scan and each sandbox. GUID is used, not name, so renaming a sandbox does not change it. A recreated sandbox (same name, new GUID, e.g. time-to-live auto-recreate) gives its findings new UIDs.
- **Scan Type:** raw API value (STATIC, DYNAMIC, MANUAL, SCA), so display labels like "SCA Agent" never affect it.
- **Issue ID:** Veracode keeps it across rescans, so the UID is stable between exports and safe to upsert on.
- **SCA:** uses `component ID ~ CVE` instead of the Issue ID, which SCA findings often lack. Without a CVE: the CWE plus a hash of the description as the CSV shows it (HTML stripped, whitespace collapsed). Agent findings add `~agent`, so an agent and an upload finding of the same library and CVE stay apart; an agent record without a component ID uses `lib:<file name>@<version>`. Paths are not used: upload paths embed a per-upload file ID, and an agent record lists every manifest, so adding a manifest keeps the UID. If two agent records of one app and context share a UID with different manifest paths (one record per manifest), their paths are added (`~agent:<paths>`) so the UIDs stay unique. Without a component ID (upload) the location is used.
- **IaC:** has no Issue ID. The app part is `iac-asset:<asset name>` (exact case; never the matched application, so creating or renaming an app profile does not re-key it), then `asset type ~ scan type ~ file path(s) ~ start-end line ~ rule ID ~ finding ID ~ type`, plus `library@version` and `resource` when the finding has them. Scan ID is excluded to keep it stable.
- **No Issue ID (non-SCA, not expected):** CWE, CVE, location, plus `attack_vector`, `relative_location` and a hash of the description (as the CSV shows it) when present. A record without `scan_type` takes the requested type.
- **Prefix:** SAST, DAST, MPT, SCA or IAC.
- **Changed in this version:** UIDs of SCA Agent rows, SCA rows without a CVE, every IaC row, and rows without an Issue ID. Re-key those after the first export.

Rows sharing a UID are listed in the run summary. Two different records with one UID make the run INCOMPLETE (counted per app as `uid-collisions[...]`, a `UID_COLLISION` reconciliation row, and the app counts as FAILED). The same record twice (any scan type, SCA included) is a duplicate: it makes the run INCOMPLETE (`duplicates[...]`, a `DUPLICATE` row) unless `--dedup` drops it (a repeated API page already fails its context). With `--iac-all-scans`, one IaC finding repeated across scans shares a UID by design.

**Columns that are blank by design:** CVE ID (SCA/IaC only), Sandbox Name (sandbox rows only), Fixed Date and Days to Resolve (closed, fixed findings only), CVSS (mostly SCA), Resolution fields (not for IaC).

**Not exported:** grace-period (fix-by) date, `new`, mitigation review status, `count`, SCA EPSS / exploit observed / licenses, policy name and compliance, CVSS version and vector. Most are in the `--raw-json` lines (the grace-period date is not requested).

## How It Works

1. **Setup:** validates credentials, creates pooled HTTP sessions, starts the rate limiter.
2. **Lookups:** fetches all application profiles (paginated; a 404 on the list is fatal, never an empty export), SCA workspace/project mappings and Dynamic Analysis mappings (both used for deep links only, never for which findings are retrieved or for the Scan Type; a failed lookup is a WARNING and leaves the run COMPLETE; skipped when `--scan-type` excludes SCA / DYNAMIC; Dynamic Analysis pages use size 100, the service maximum; the per-workspace and per-analysis walks run on `--max-workers` threads under the shared rate limit and are merged in list order). Applies `--app-name` / `--app-guid`.
3. **Findings per app (concurrent):**
   - Policy scan: one request per scan type (STATIC, DYNAMIC, MANUAL). Single values are the only documented form. DYNAMIC and MANUAL are requested only when the app's `scans` list from the Applications API has a scan of that type (no scan means the request can only be empty); each skipped request is a `SKIPPED` row in the reconciliation CSV. STATIC and SCA are always requested, and nothing is skipped when the `scans` list is missing or malformed. `--request-all-scan-types` turns the skipping off.
   - SCA: always a separate request (Veracode does not support combining it). Parameters the spec marks invalid for SCA (`include_annot`, `violates_policy`, `finding_category`, `mitigated_after`) are not sent; `--violates-policy` is applied to SCA rows client-side.
   - With `--include-sandbox`: repeats both for every sandbox (paginated). Sandboxes always get every scan type: the Veracode docs describe sandboxes as Static Analysis / SCA ([Scan code in a sandbox](https://docs.veracode.com/r/c_about_sandbox)) but do not state that they cannot hold Dynamic or Manual results, and the sandbox list carries no per-type scan data. A failed or short sandbox list, a sandbox without a GUID, or a GUID listed twice (fetched once) is a `Context=sandboxes` reconciliation row and the app counts as FAILED; a 404 sandbox list is a `NO_SCAN` row (no sandboxes).
   - `--status` is filtered client-side because it is not a documented API parameter.
   - Pagination continues while `_links.next`, `total_pages` or `total_elements` says more data exists (or a full page came with no paging info), with a hard page cap that is reported if hit. A context fails (reconciliation `FAILED`) when a page repeats records already seen (SCA records, which have no issue_id, are matched on their whole content, so two records sharing a Finding UID across a page boundary are exported and reported as a UID collision; apps and sandboxes on GUID), when `total_elements` changes between pages, when pages come back empty while the API still advertises more, or when a response is not a JSON object or has neither `_embedded` nor `page` (an error body from a gateway, never read as an empty list; for the application list this is FATAL).
   - A returned record whose `scan_type`, `context_type` or sandbox `context_guid` is not what was requested is not exported and fails its context (a server or proxy ignoring the filter would otherwise duplicate rows under the wrong label).
   - HTTP 404 on a findings request is `NO_SCAN` (not a failure) in a sandbox (a sandbox created but never scanned) and, in the policy context, when the app's `scans` list shows no published scan of that type (`status` `PUBLISHED*` or `PARTIAL_PUBLISH`; a blank status counts as published); otherwise it is `NOT_FOUND` and the run is INCOMPLETE (a 404 can also mean no permission or a deleted context).
4. **IaC:** gets the principal token, lists IaC scans, keeps the latest scan per asset, fetches findings per scan, matches assets to apps.
5. **Output:** normalises each row on its own (a bad record becomes a row with `Export Notes`, the rest of the app is kept), strips HTML, computes derived fields, deep links and Finding UID, streams rows per app to a temp file (each app's rows in one write: a failed write leaves none of them), then publishes atomically and prints the completeness summary. A malformed IaC record or links-only lookup record never aborts the export (FAILED recon row or WARNING), and console output escapes characters the console cannot print. Normalisation runs in the worker thread right after each scan-type request, so the raw API records of a context are freed before the next one is fetched; row order is unchanged.

## Performance

Veracode's guidance is under 250 requests/min. Default `--rate-limit 3.5` is 210/min. Above about 4/s causes 429s and slows the run.

- Default works for any tenant size: `--max-workers 8 --rate-limit 3.5`
- MISMATCH or FAILED in reconciliation: `--max-workers 3 --rate-limit 2`
- Slow run: the rate limit is the bottleneck, raising it past ~4/s makes it slower
- Fewer calls: `--combine-scan-types`. Veracode documents only single scan types, so a partially honoured combined value could silently drop a scan type. Verify counts first
- Proxy and CA settings (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, Windows proxy settings) are read once per host per session instead of on every request. An explicit `--ca-cert` takes precedence over `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE`. `~/.netrc` is not used

## Why counts differ from the UI

See [DASHBOARD_RECREATION.md](DASHBOARD_RECREATION.md) for a step-by-step guide to building an AppSec Veracode Analytics (Looker) dashboard that mirrors the default `script.py` extract.

Mostly Veracode behaviour, visible in the extract itself:

|Cause                                  |Effect on the extract vs the UI                                   |
|---------------------------------------|------------------------------------------------------------------|
|Sandboxes                              |Excluded unless `--include-sandbox`; with it, one flaw is one row per context (policy + each sandbox). Sandbox-only apps have no policy rows|
|Expired sandboxes                      |For up to 7 days after a time-to-live sandbox expires, the expired sandbox and its recreated twin are both listed, so one flaw can appear twice (two UIDs)|
|Latest policy scan only                |Older builds and promoted-scan history are not exported           |
|Closed and mitigated findings          |Exported (UI open counts exclude them). Use Finding Status and Resolution Status; whether an approved mitigation comes back OPEN or CLOSED is not documented|
|Severity 0 (Informational)             |Exported; UI summary tables omit it                               |
|SCA row granularity                    |One row per API record (component × vulnerability), not per library or per CVE|
|SCA Agent projects                     |Only projects linked to an app profile appear                     |
|IaC                                    |Not in the application profile UI; matched to apps by name, latest scan per asset|
|Fixed Date                             |The last scan the flaw was seen in, not the fix date (the API has none)|
|Team-scoped account                    |Only the account's teams' apps (see Prerequisites)                |
|Policy DYNAMIC/MANUAL `SKIPPED`        |Not requested when the app's `scans` list has no such scan; `--request-all-scan-types` sends them|

For a full tenant extract including closed and mitigated history, consider the Reporting API (FINDINGS report). Max six months per call, must be enabled by Veracode support.

## Troubleshooting

|Problem                     |Check                                                            |
|----------------------------|-----------------------------------------------------------------|
|401/403                     |Credentials file location and format, account role (see Prerequisites)|
|IaC auth failed             |Account has Container Security access. Token comes from `/api/authn/v2/principal` and auto-refreshes|
|0 applications              |Accounts are team-scoped unless they have No Team Restrictions (see Prerequisites). Check the `API Base` line in the banner matches your region (set `VERACODE_API_BASE` if not). A 404 on the application list stops the run (exit 1). Test with `--max-apps 5`|
|429s persist                |Lower `--rate-limit` and `--max-workers`, no parallel runs on the same account. A `Retry-After` above 300 s fails the request instead of waiting|
|Run INCOMPLETE              |Filter reconciliation CSV: `FAILED` = request failed after all retries or the API returned inconsistent pages (repeated records, `total_elements` changed mid-walk, empty pages while more was advertised), `MISMATCH` = API total differs from retrieved (data changed mid-run or throttling), `NOT_FOUND` = unexpected 404, `UID_COLLISION` / `DUPLICATE` = two records share a Finding UID / one record written twice (also `uid-collisions[...]` / `duplicates[...]` in FAILURES). Re-run with lower rate|
|"could not be published"    |The output CSV was open (e.g. in Excel). Close it, then rename the printed temp file or re-run|
|Cells start with `'`        |Formula neutralisation. Use `--raw-cells` for programmatic imports|
|Fewer findings than platform|`--include-sandbox`, reconciliation failures, Why counts differ from the UI above|
|Blank fields                |Many columns apply to specific scan types only (expected)        |
|Mitigation Comments blank   |Remove `--no-annotations`. SCA rows never have them (annotations are not available for SCA in the Findings API)|
|First header wrong in a script|Remove `--excel-bom`                                           |
|Recon `NOT_FOUND`            |HTTP 404 where findings may exist: no permission, deleted app, or a proxy rewriting paths. Sandbox 404s and policy types with no published scan in the app's `scans` list are `NO_SCAN` instead|
|Recon `NO_SCAN`              |HTTP 404 read as nothing scanned (never-scanned sandbox, no sandboxes, no IaC scans). Not a failure; counted in the summary|
|No sandboxes                |Use `--include-sandbox`, check sandbox permissions. Some apps have none. A `Context=sandboxes` recon row other than `NO_SCAN` means the list itself failed|
|SCA Agent links generic     |Workspace mapping failed (summary WARNINGS). Links only, findings are unaffected|
|`FATAL: Veracode API credentials`|No or invalid credentials (see Prerequisites)                |

## API References

- [Findings REST API](https://docs.veracode.com/r/c_findings_v2_intro)
- [Applications REST API](https://docs.veracode.com/r/c_apps_intro)
- [API Authentication](https://docs.veracode.com/r/t_install_api_authen)

*Community tool, not officially supported by Veracode.*
