# Build a Veracode Analytics dashboard that matches the extract

This dashboard shows the same findings as a default `python script.py` run. Each tile breaks those findings down by one CSV column, and each dashboard filter does the same job as one script flag.

## Before you start

- You need the Analytics Creator role.
- Analytics has no container or IaC findings, so compare the dashboard with `python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA`.
- Analytics data can be up to 4 hours old ([refresh times](https://docs.veracode.com/r/Analytics#data-refresh-times)). The script reads live data.

## Step 1: Build the first tile and create the dashboard

1. In the Veracode Platform, select **Analytics** > **Explore Your Data** > **Findings**.
2. In the field picker, open the **Findings** view and select the measure `Total Number of Flaws - Application`.
3. Hover `Policy or Sandbox Scan` in the same view, select its filter icon, and set it to **is** `Policy`. A default run has no sandboxes.
4. Select **Run**, then open **Visualization** and pick **Single Value**.
5. Select the gear icon > **Save** > **As a new dashboard**. Name the tile `Total findings` and name the dashboard.

Keep the Explore open. The measure and the `Policy` filter stay in place for the next tiles.

## Step 2: Add the other tiles

For each row in the table:

1. Select the dimensions, then **Run**.
2. Pick the visualization.
3. Select the gear icon > **Save** > **To an existing dashboard**, pick your dashboard, and name the tile.
4. Click the dimensions again to remove them before you start the next tile.

| Tile | Dimensions | Visualization | CSV column it matches |
|---|---|---|---|
| By scan type | `Findings > Scan Type` | Column | Scan Type |
| By severity | `Findings > Custom Severity Name` | Bar | Custom Severity Name |
| By status | `Findings > Finding Status`, `Findings > Mitigation Status` | Table | Finding Status, Resolution Status |
| Policy violations | `Findings > Policy Rule Passed (Yes/No)` | Pie | Violates Policy (`No` = `True`) |
| By application | `Applications > Application Name`, `Applications > Business Unit` | Table, sorted by count, high to low | Application Name, Business Unit |
| Top CWEs | `Findings > CWE ID` | Table, sorted by count, high to low, **Row Limit** `25` | CWE ID and Flaw Name |

To sort a table, click the count column header until the arrow points down.

Veracode's field reference lists only `Static`, `Dynamic` and `Manual Penetration Test` as Scan Type values. If SCA findings don't get their own bar, count them with the Total findings setup plus the filter `SCA > Component ID` **is not null**.

### Last tile: Findings detail

1. Click `Total Number of Flaws - Application` to remove it. Keep the `Policy` filter.
2. Select the dimensions below, in this order.
3. Set **Row Limit** to `5000` (the maximum), select **Run**, pick **Table**, and save it to the dashboard.

| Dimension | CSV column | Note |
|---|---|---|
| `Applications > Application Name` | Application Name | |
| `Applications > Business Unit` | Business Unit | |
| `Findings > Flaw ID` | Issue ID | |
| `Findings > Scan Type` | Scan Type | Labels differ, for example `Static` vs `STATIC` |
| `Findings > Custom Severity Name` | Custom Severity Name | |
| `Findings > CWE ID` | CWE ID, Flaw Name | One field holds both |
| `CVE > CVE ID` | CVE ID | |
| `Findings > Module Name` | Module | |
| `Findings > Static Findings - General > Filename/Class` | Filename/Class | |
| `Findings > Static Findings - General > Function Name` | Procedure | |
| `Findings > Static Findings - General > Most Recent Line Number` | Line Number | |
| `Findings > Finding Status` | Finding Status | |
| `Findings > Mitigation Status` | Resolution Status | |
| `Findings > Policy Rule Passed (Yes/No)` | Violates Policy | `No` = `True` |
| `Findings > First Found Date` | First Found Date | |
| `Findings > Last Found Date` | Last Seen Date | |
| `Findings > Fixed Date` | Fixed Date | The CSV uses the last date the flaw was seen, because the API has no fix date |

## Step 3: Add the filters

1. Select **Analytics** > **My Personal Dashboards** and open your dashboard.
2. Select the three-dot menu at the top right > **Edit dashboard**.
3. Drag the tiles into place: Total findings at the top, the charts in the middle, and the detail table at the bottom.
4. For each row below, select **Filters** > **Add Filter**, pick the field, and select **Add**. Leave the value empty unless the table gives one. An empty filter shows everything, like a default run.
5. Select **Save**.

| Filter | Field | Script flag it matches |
|---|---|---|
| Application | `Applications > Application Name` | `--app-name` |
| Business Unit | `Applications > Business Unit` | None. Filter the CSV's Business Unit column |
| Scan Type | `Findings > Scan Type` | `--scan-type` |
| Severity | `Findings > Custom Severity Name` | `--severity`, `--severity-gte` |
| Finding Status | `Findings > Finding Status` | `--status` |
| Violates Policy | `Findings > Policy Rule Passed (Yes/No)` | `--violates-policy` (pick `No`) |
| CWE | `Findings > CWE ID` | `--cwe` |
| Policy or Sandbox | `Findings > Policy or Sandbox Scan`, value `Policy` | `--include-sandbox` (pick `Policy` and `Sandbox`) |

All the tiles come from the Findings explore, so Looker applies each filter to every tile on its own. You don't need to change **Tiles To Update**.

Don't add a date filter. A default run has no date cutoff.

## Step 4: Share the dashboard

Only you can see a dashboard in **My Personal Dashboards**. To share it, copy it into the **Group** folder ([Copy dashboards](https://docs.veracode.com/r/Use_analytics_dashboards#copy-dashboards)). Others then find it under **Analytics** > **My Organization's Dashboards**.

## Step 5: Check it against the script

```bash
python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA
```

`Findings exported` in the run summary should equal the Total findings tile. To check a breakdown tile, count the CSV by the column that tile matches (swap `Scan Type` for any other column name):

```bash
python -c "import csv,collections,sys;print(collections.Counter(r[sys.argv[1]] for r in csv.DictReader(open('veracode_findings_api.csv',encoding='utf-8',newline=''))))" "Scan Type"
```

If the numbers differ:

| Cause | What to check |
|---|---|
| Data lag | Scans, fixes and mitigations from the last 4 hours are in the CSV but not yet in Analytics |
| IaC rows | The script ran without `--scan-type`, so `IAC` rows are in the CSV |
| Sandboxes | A tile lost its `Policy` filter, or the script ran with `--include-sandbox` |
| Team access | Analytics shows what your user can see; the script sees what its API account can see. Use accounts with the same team access |
| Only Dynamic differs | Veracode notes that Analytics holds only part of the DAST data |
| Totals match, status split doesn't | Approved mitigations can land in Open in one place and Closed in the other. Compare the CSV's Resolution Status with `Mitigation Status` |

When you match single rows, use Application Name plus Flaw ID / Issue ID. Application ID is numeric in Analytics and a GUID in the CSV.

## Download data from the dashboard

1. Hover the Findings detail tile, select its three-dot menu > **Download data**.
2. Pick **CSV** and select **Download**.

A tile holds at most 5,000 rows. If Total findings is above 5,000, filter by application or business unit and download in parts, or use the script.
