# Build a Veracode Analytics dashboard that matches the extract

This guide builds a Veracode Analytics (Looker) dashboard that shows the same findings as a default `python script.py` run. It follows the order the UI makes you work in:

1. Build the first tile in an Explore and save it as a new dashboard.
2. Build each remaining tile and save it to that dashboard.
3. Open the dashboard, arrange the tiles, then add the filters.
4. Share the dashboard.
5. Check its total against a script run.

## Before you start

- **Roles:** building needs the Analytics Creator role. Viewers need Security Lead or Executive (all teams) or Security Insights (their own teams only).
- **Data lag:** Analytics data is up to 4 hours old in the US Commercial region and up to 2 hours old in the EU ([refresh times](https://docs.veracode.com/r/Analytics#data-refresh-times)). The script reads the live Findings API, so recent scans and mitigations show up in the CSV first.
- **No IaC in Analytics:** container and IaC findings are not in Analytics. A bare `python script.py` includes them, so compare against `python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA`.
- **Which Explore:** count findings in the Findings explore. The Scans explore counts a flaw again on every scan, so its totals run high.
- **Field names:** these come from Veracode's [Findings explore data dictionary](https://docs.veracode.com/r/Findings_explore_data_dictionary), written as `View > Field`. If you can't spot one, type its name into the search box above the field picker.

## What the default run exports, and the matching Analytics setting

| Default `script.py` run | Analytics setting |
|---|---|
| Latest policy scan, no sandboxes | Filter `Findings > Policy or Sandbox Scan` is `Policy` on every Findings tile |
| STATIC, DYNAMIC, MANUAL, SCA (plus IaC, see above) | No `Scan Type` filter |
| Open, closed and mitigated findings | No `Finding Status` filter on tile 1 and tile 9 |
| Severity 0 (Informational) to 5 (Very High) | No `Severity` filter on tile 1 and tile 9 |
| No date cutoff | No date filter on the dashboard |

## Step 1: Build the first tile and create the dashboard

1. In the Veracode Platform, select **Analytics** > **Explore Your Data**, then select **Findings**.
2. In the field picker on the left, open the **Findings** view and select the measure `Total Number of Flaws - Application`. It sits under **Total Number of Findings**; Veracode's FAQ calls it Count of Flaws Application.
3. Hover `Policy or Sandbox Scan` in the same view, select its filter icon, and set the filter to **is** `Policy`.
4. Select **Run**. You get one number: every policy finding you can see.
5. Open the **Visualization** bar and select **Single Value**.
6. Select the gear icon at the top right, then **Save** > **As a new dashboard**. Title the tile `Total findings`, keep it in your personal folder, and name the dashboard (for example `AppSec findings`).

The dashboard now exists with one tile. Leave the Explore open for the next step.

## Step 2: Build the other tiles

The Explore keeps its fields and filters after you save, so each tile starts from the one before it. For each tile below:

1. Change the fields and filters to match the tile. Click a selected field again to remove it; select the **X** next to a filter to remove it.
2. Select **Run**, then pick the visualization.
3. Select the gear icon > **Save** > **To an existing dashboard**, pick your dashboard, and enter the tile title.

The Explore session times out after 30 minutes without a **Run**, so save each tile before moving on.

### Tile 2: Open High and Very High

- Measure: `Findings > Total Number of Flaws - Application`
- Filters: `Policy or Sandbox Scan` is `Policy`, `Finding Status` is `Open`, `Severity` is `4` or `5`
- Visualization: Single Value

### Tile 3: Open findings by business unit and severity

- Dimensions: `Applications > Business Unit`, `Findings > Severity`. Hover `Severity` and select its pivot icon so each severity becomes a series.
- Measure: `Findings > Total Number of Flaws - Application`
- Filters: `Policy or Sandbox Scan` is `Policy`, `Finding Status` is `Open` (remove the `Severity` filter from tile 2)
- Visualization: Bar. In **Edit** > **Plot**, set **Series Positioning** to **Stacked**.

Swap `Business Unit` for `Application Name` if you want one bar per application.

### Tile 4: Open policy violations by policy status

- Dimension: `Findings > Policy Status`
- Measure: `Findings > Total Number of Flaws - Application`
- Filters: `Policy or Sandbox Scan` is `Policy`, `Finding Status` is `Open`, `Policy Rule Passed (Yes/No)` is `No`
- Visualization: Pie

`Policy Status` splits violations into failed (past the grace period) and conditionally passed (still inside it).

### Tile 5: Grace period watch list

- Dimensions: `Applications > Application Name`, `Findings > Flaw ID`, `Findings > Severity`, `Findings > CWE ID`, `Findings > Policy Status`, `Findings > Grace Period Expiration Date`, `Findings > Flaw Age`
- Filters: same as tile 4
- Sort: click the `Grace Period Expiration Date` column header so the earliest dates come first
- Visualization: Table

### Tile 6: Top weaknesses

- Dimensions: `Findings > CWE ID`, `CWE > Remediation Effort`
- Measure: `Findings > Total Number of Flaws - Application`
- Filters: `Policy or Sandbox Scan` is `Policy`, `Finding Status` is `Open`
- Sort: click the measure column header until it sorts high to low. Set **Row Limit** to `25`.
- Visualization: Table

High counts with low remediation effort are the cheapest wins.

### Tile 7: Mean time to resolve

- Measure: `Findings > Time to Resolve`
- Filters: `Policy or Sandbox Scan` is `Policy`, `Finding Status` is `Closed`
- Visualization: Single Value

Open findings have no Time to Resolve yet, so the tile filters to `Closed`.

### Tile 8: New findings per month

- Dimensions: `Findings > First Found Date` > **Month**, `Findings > Finding Status` (pivot it)
- Measure: `Findings > Total Number of Flaws - Application`
- Filters: `Policy or Sandbox Scan` is `Policy`, `First Found Date` is in the past 12 months
- Visualization: Column, with **Series Positioning** set to **Stacked**

Each column shows how many findings were first found that month and how many of those are still open. The date filter belongs to this tile only.

### Tile 9: Findings detail (matches the CSV)

- Filters: `Policy or Sandbox Scan` is `Policy` only
- Row Limit: `5000` (the maximum)
- Visualization: Table
- Dimensions, in this order:

| Analytics field | CSV column | Note |
|---|---|---|
| `Applications > Application Name` | Application Name | |
| `Applications > Application ID` | Application ID | Numeric in Analytics, a GUID in the CSV, so don't match rows on it |
| `Applications > Business Unit` | Business Unit | |
| `Findings > Flaw ID` | Issue ID | |
| `Findings > Scan Type` | Scan Type | Labels differ: `Static`, `Dynamic`, `Manual Penetration Test` vs `STATIC`, `DYNAMIC`, `MANUAL` |
| `Findings > Severity` | Severity | |
| `Findings > CWE ID` | CWE ID, Flaw Name | One Analytics field holds both |
| `CVE > CVE ID` | CVE ID | |
| `Findings > Module Name` | Module | |
| `Findings > Static Findings - General > Filename/Class` | Filename/Class | |
| `Findings > Static Findings - General > Function Name` | Procedure | |
| `Findings > Static Findings - General > Most Recent Line Number` | Line Number | |
| `Findings > Finding Status` | Finding Status | |
| `Findings > Mitigation Status` | Resolution Status | Analytics `Accepted` / `Not Mitigated` = CSV `APPROVED` / `NONE` |
| `Findings > Policy Rule Passed (Yes/No)` | Violates Policy | Inverted: `No` = `True` |
| `Findings > First Found Date` | First Found Date | |
| `Findings > Last Found Date` | Last Seen Date | |
| `Findings > Fixed Date` | Fixed Date | The CSV uses the last date the flaw was seen, because the API has no fix date |

### Tile 10: Applications passing policy

This tile uses a different Explore: select **Analytics** > **Explore Your Data** > **Applications**.

- Dimension: `Applications > Application Passed Policy (Yes/No)`
- Measure: `Applications > Count`
- Visualization: Pie. In **Edit**, set the label type to show percentages.

## Step 3: Arrange the tiles and add the filters

Add the filters last. The filter window lists the dashboard's tiles, and you need to untick some of them.

1. Select **Analytics** > **My Personal Dashboards** and open your dashboard.
2. Select the three-dot menu at the top right, then **Edit dashboard**.
3. Drag tiles into rows: the single numbers (1, 2, 7, 10) on top, the charts (3, 4, 6, 8) next, and the tables (5, 9) at the bottom. Drag a tile's corner to resize it.
4. For each filter in the table below, select **Filters** > **Add Filter**, pick the field, and set the control on the **Settings** tab. Leave the default value empty so the dashboard opens with everything, the same as the default run. Then set the **Tiles To Update** tab as shown and select **Add**.
5. Optional: select **Filters** and turn on **Cross-filtering**. Clicking a bar or pie slice then filters the other tiles.
6. Select **Save**.

| Filter | Field | Control | Tiles To Update |
|---|---|---|---|
| Application | `Applications > Application Name` | Tag List | All tiles. For tile 10, set **Field to Filter** to `Application Name` from the Applications explore |
| Business Unit | `Applications > Business Unit` | Tag List | All tiles. For tile 10, pick `Business Unit` from the Applications explore |
| Severity | `Findings > Severity` | Checkboxes | All Findings tiles except tile 2 |
| Scan Type | `Findings > Scan Type` | Checkboxes | All Findings tiles |
| Finding Status | `Findings > Finding Status` | Button Group | Tiles 1 and 9 only |
| Custom field (optional) | `Applications > Application Custom Fields` > the field you use | Tag List | All tiles; for tile 10 pick the same field from the Applications explore |

Why untick tiles: a dashboard filter replaces a tile's own filter on the same field ([Looker override rules](https://cloud.google.com/looker/docs/filters-user-defined-dashboards#dashboard_filter_override_behavior)). If the Severity filter reached tile 2, picking `3` would turn "High and Very High" into Medium. Cross-filters override tile filters the same way.

Looker applies a new filter only to tiles from the same Explore. That's why tile 10 needs its field picked by hand.

Don't add a date filter. Pre-built Veracode dashboards default to a rolling window such as the past 12 months, which hides older open findings that the script exports.

## Step 4: Share the dashboard

Only you can see dashboards in **My Personal Dashboards**. To share it, copy it into the **Group** folder (see [Copy dashboards](https://docs.veracode.com/r/Use_analytics_dashboards#copy-dashboards)). Viewers then find it under **Analytics** > **My Organization's Dashboards**.

## Step 5: Check the total against the script

```bash
# Same scope as Analytics: no IaC
python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA
```

`Findings exported` in the run summary should equal tile 1. If it doesn't, break both sides down by scan type and status. In Analytics, use **Explore from here** on tile 1 and add `Scan Type` and `Finding Status`. For the CSV:

```bash
python -c "import csv,collections;r=csv.DictReader(open('veracode_findings_api.csv',encoding='utf-8',newline=''));print(collections.Counter((x['Scan Type'],x['Finding Status']) for x in r))"
```

Then check these causes:

| Cause | What to check |
|---|---|
| Data lag | Scans, fixes and mitigation decisions from the last 4 hours (2 in the EU) are in the CSV but not yet in Analytics. |
| IaC rows | The script ran without `--scan-type`, so `IAC` rows are in the CSV. |
| Sandbox rows | A tile is missing `Policy or Sandbox Scan` is `Policy`, or the script ran with `--include-sandbox`. |
| Date filter | A date filter is set on the dashboard or on tile 1. |
| Open vs closed split | The Findings API doesn't document whether an approved mitigation comes back OPEN or CLOSED. If totals match but the split doesn't, compare CSV Resolution Status with Analytics `Mitigation Status`. |
| Severity | CSV Severity is Veracode's base severity. Analytics' custom severity fields follow policy custom severities, so compare on `Severity`. |
| Grace period | CSV Violates Policy is only true or false. Analytics `Policy Status` also has conditionally passed (failing, but inside the grace period). |
| SCA agent projects | Both sides include only agent projects linked to an application profile. Unlinked projects are in the SCA Agent-Based Scans explores; leave them out. |
| Team visibility | Analytics shows the applications your user can see, and the script sees the API account's applications. Use accounts with the same team access, or No Team Restrictions. |
| Fixed Date and MTTR | CSV Fixed Date is the last scan the flaw was seen in, so Days to Resolve runs short. Use Analytics `Fixed Date`, `Resolved Date` and `Time to Resolve` for MTTR. |
| Matching single rows | Match on Application Name plus Flaw ID / Issue ID. Application ID differs (numeric vs GUID), and SCA rows often have no Issue ID. |

## Download data from the dashboard

1. Hover tile 9, select its three-dot menu, then **Download data**.
2. Pick **CSV** and select **Download**.

A tile holds at most 5,000 rows. When tile 1 is above 5,000, filter the dashboard by application or business unit and download in parts, or use the script, [Analytics data exports](https://docs.veracode.com/r/View_and_download_reports#analytics-reports) or the [Reporting API](https://docs.veracode.com/r/Reporting_REST_API).
