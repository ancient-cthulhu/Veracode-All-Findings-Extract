# Recreating the Default Extract in a Veracode Analytics Dashboard

This guide walks through building **one actionable AppSec dashboard** in **Veracode Analytics (Looker)** that matches the data and counts exported by a default `python script.py` run—so your AppSec team can track the same portfolio posture interactively in the UI and export directly when needed.

---

## Before You Start

- **Platform & Refresh Cadence:** Veracode Analytics runs on **Looker**. The core AppSec data (`Applications`, `Scans`, `Findings`, `SCA`) refreshes every **6 hours** (IDE/CLI/Pipeline telemetry streams near real-time). Expect up to a 6-hour lag compared to the live Findings REST API used by `script.py`.
- **Workspace & Roles:**
  - Prototype in **My Personal Dashboards**, then publish to **My Organization's Dashboards** (requires the `Analytics Creator` role).
  - Viewers need `Security Insights`, `Security Lead`, or `Executive`.
- **Choose the Right Explore (Data Grain Rule):**
  - Always build finding counts and detail tables from the **Findings** Explore (grain: unique flaw ID within an application context—matches `script.py`).
  - **Do not** sum flaws in the **Scans** Explore (open flaws repeat on every scan submission and inflate totals).
  - Use the **Applications** Explore only for unscanned application inventory and portfolio compliance % cards.

---

## Default `script.py` Scope to Mirror

A default run (`python script.py`) exports:
- **Latest policy scan** per application (no sandboxes unless `--include-sandbox` is passed)
- **All AppSec scan types:** `STATIC`, `DYNAMIC`, `MANUAL`, `SCA` (linked to application profiles)
- **All statuses:** Open, Closed/Fixed, and Mitigated
- **All severities:** `0` (Informational) through `5` (Very High)
- **No date cutoff**
- *(Note: Container/IaC findings are also included in a bare `python script.py` run; they live on the **Container and IaC Analysis** page rather than Looker Explores. For exact 1-to-1 parity with Looker, compare against `python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA`.)*

---

## Step-by-Step: Build the AppSec Mirror Dashboard

### 1. Configure Global Dashboard Filters

Place these filters in the dashboard header, map each filter to every tile's Explore, and enable **Cross-Filtering**:

| Global Filter | Default Value (to Match Default `script.py`) | Purpose |
|---|---|---|
| **Application Name** | *Any value* | Drill into specific apps |
| **Business Unit / Team** | *Any value* | Slice by org/team ownership |
| **Severity** | `0, 1, 2, 3, 4, 5` (All) | Filter down to High/Very High (`4, 5`) during triage |
| **Resolution and Mitigation Status** | *All values* (`Open`, `Closed through Scan`, `Mitigated - Proposed`, `Mitigated - Accepted`, `Mitigated - Rejected`) | Match default export; filter to `Open`, `Mitigated - Proposed`, `Mitigated - Rejected` for active backlog |
| **Findings Policy Status** | *All values* (`Pass`, `Conditional Pass`, `Did Not Pass`) | Isolate overdue policy violations (`Did Not Pass`) vs. grace period (`Conditional Pass`) |
| **Application Custom Fields (`cfield1`–`cfield25`)** | *Any value* | Optional metadata filters under `Application > Application Custom Fields` (e.g., Cost Center, CMDB ID, PCI/SOX Scope, Internal Tier) |

> **Important:** Leave date filters **cleared / unrestricted** by default. Pre-built dashboards often default to a rolling window (e.g., last 90 days or 12 months), which hides older open findings that `script.py` includes.

---

### 2. Add Actionable AppSec Tiles

All finding tiles below use the **Findings** Explore and the policy-branch measure **`Total Number of Findings - Application`** (which excludes sandbox-only findings, matching the default `script.py` run).

#### Row 1 — Executive KPI Cards (Single Value Visualizations)
1. **Total Policy Findings (Parity Check):** Measure `Total Number of Findings - Application`, unfiltered by status/severity/date. This number should match the total AppSec row count from `python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA` (within the 6-hour refresh window).
2. **Open High & Very High Risk:** Measure `Total Number of Findings - Application`, filtered to `Severity >= 4` and `Resolution and Mitigation Status` in (`Open`, `Mitigated - Proposed`, `Mitigated - Rejected`).
3. **Active Policy Breaches:** Measure `Total Number of Findings - Application`, filtered to `Policy Rule Passed (Yes/No) = No`, `Findings Policy Status = Did Not Pass`, and `Resolution and Mitigation Status` in (`Open`, `Mitigated - Proposed`, `Mitigated - Rejected`).
4. **MTTR & Fix Rating:** Measures `Time to Resolve` (average days from discovery/reopen to resolution) and `Fix Rating` (% of open findings resolved/mitigated).
5. **Portfolio Policy Pass %** *(from the **Applications** Explore)*: Use the Compliance Percentage table calculation below.

#### Row 2 — Risk Distribution & Prioritization
6. **Open Findings by Business Unit & Severity (Stacked Bar Chart):**
   - X-axis: `Business Unit / Team` (or `Application Name`)
   - Stack / Pivot: `Severity` (`5` Very High -> `0` Informational)
   - Measure: `Total Number of Findings - Application`
   - Filter: `Resolution and Mitigation Status` in (`Open`, `Mitigated - Proposed`, `Mitigated - Rejected`)
7. **Top Weaknesses & Remediation Effort (Bar Chart or Table):**
   - Dimensions: `CWE ID & CWE Name`, `OWASP Category`, `SANS 25`, `Remediation Effort` (`Low`, `Medium`, `High`)
   - Measure: `Total Number of Findings - Application`
   - Sort descending by count to target high-volume, low-effort fixes first.

#### Row 3 — Remediation Velocity & Aging
8. **Remediation Trend (Line / Area Chart):**
   - X-axis: `Date [Month]`
   - Series: New findings vs. Fixed (`Closed through Scan`) findings over time.
9. **Aging vs. Severity (Scatterplot or Pivot Table):**
   - Dimensions: `Application Name`, `Severity`, `Flaw Age`, `Grace Period Expiration Date`
   - Highlights overdue and soon-to-expire policy items before grace periods lapse.

#### Row 4 — Exportable Findings Detail Table (1-to-1 Mirror of `script.py` CSV)
10. **Findings Detail Table (Table Visualization):**
    - Explore: **Findings**
    - Filter: Policy branch (`Unique to a Single Context (Yes/No)` / policy context so sandbox-only rows are excluded)
    - Dimensions (matching the `script.py` CSV schema):
      - `Application Name`
      - `Application ID` *(numeric in Looker; GUID in `script.py`)*
      - `Business Unit / Team`
      - `Finding ID` *(maps to `Issue ID`)*
      - `Severity` (`0`–`5`)
      - `CWE ID & CWE Name`
      - `Filename / Class`
      - `Function Name` *(maps to `Procedure`)*
      - `Most Recent Line Number` *(maps to `Line Number`)*
      - `Resolution and Mitigation Status`
      - `Policy Rule Passed (Yes/No)` *(maps to `Violates Policy` inverted)*
      - `Findings Policy Status` (`Pass`, `Conditional Pass`, `Did Not Pass`)
      - `First Found in Application Date` *(or `First Found Date`)*
      - `Last Found Date` *(maps to `Last Seen Date`)*
      - `Fixed Date / Resolved Date`
      - `Flaw Age` & `Grace Period Expiration Date`
    - **Row-limit safeguard:** Keep table row limits between **500 and 5,000 rows** to avoid browser latency and query timeouts.

---

### 3. Ready-to-Use Looker Table Calculations

- **Compliance Percentage** (`Applications` Explore):
  ```looker
  (${applications.count_passed_policy} / ${applications.count}) * 100
  ```
- **High Severity Flaw Ratio** (`Findings` Explore):
  ```looker
  (${findings.count_sev_4_and_5} / nullif(${findings.total_count}, 0)) * 100
  ```
- **Period-over-Period Delta** (`Findings` Explore):
  ```looker
  (${findings.count} - offset(${findings.count}, 1)) / nullif(offset(${findings.count}, 1), 0)
  ```

---

## Exporting Data from the Dashboard

1. Hover over the **Findings Detail Table** tile (Row 4), click the **ellipsis (`...`)** menu -> **Download data**.
2. Choose **CSV** and set the row limit up to **5,000 rows**, then click **Download**.
3. If the **Total Policy Findings** KPI card exceeds **5,000**, use `script.py` (or **Analytics > Reports > Data Exports** / the Reporting REST API) for the full row-level extract—Looker tile downloads cap at 5,000 rows.

---

## Quick Reconciliation Checklist (Dashboard vs. Default `script.py`)

If the **Total Policy Findings** KPI card differs from your default `script.py` CSV row count, check these items in order:

1. **6-hour refresh cadence:** Looker updates every 6 hours; scans, fixes, or mitigation approvals from the last 6 hours appear in `script.py` first.
2. **IaC rows:** Bare `python script.py` includes Container/IaC findings from **Container and IaC Analysis** (not in Looker). Filter `Scan Type != IAC` in the CSV—or run `--scan-type STATIC,DYNAMIC,MANUAL,SCA`—when comparing to Looker.
3. **Sandbox measure:** Verify tiles use `Total Number of Findings - Application` (policy only), not `Total Number of Findings - Including Sandbox` (which matches `--include-sandbox`).
4. **No rolling date filter:** Confirm no default date window is active on the dashboard or tile.
5. **Status & mitigation alignment:** In `script.py`, `OPEN` includes `Mitigated - Proposed` and `Mitigated - Rejected`, while `CLOSED` includes `Closed through Scan` and `Mitigated - Accepted`.
6. **MTTR (`Days to Resolve` vs. `Time to Resolve`):** `script.py` approximates `Fixed Date` with `last_seen_date` (the Findings API has no fix-date field), which under-reports MTTR. Trust Looker's `Time to Resolve` and `Fixed Date / Resolved Date` for SLA/MTTR reporting.
7. **Custom Severity & Grace Periods:** CSV `Custom Severity Name` is the standard numeric severity label (not Policy Custom Severity overrides), and `Violates Policy` is boolean without Looker's `Conditional Pass` grace-period state.
8. **Unlinked SCA Agent projects:** Unlinked SCA repos appear in the **SCA Agent-Based Scans & Issues** Explore (filter `Most Recent Scan (Yes/No) = Yes`; check `Projects Linked to Application Profiles Count`), but `script.py` only exports projects linked to an application profile.
9. **Team scoping:** Confirm the Looker user and the API credentials running `script.py` share the same team visibility (or **No Team Restrictions**).

