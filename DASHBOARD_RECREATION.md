# Build a Veracode Analytics dashboard that matches the extract

This dashboard answers four questions about the findings a default `python script.py` run exports: how big and how serious the open backlog is, where it sits, what to fix first, and whether it is shrinking. Every tile lists the CSV rows it equals, so any number can be checked against the extract.

## Before you start

- You need the Analytics Creator role.
- Analytics has no container or IaC findings, so compare with `python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA`.
- Analytics data can be up to 4 hours old ([refresh times](https://docs.veracode.com/r/Analytics#data-refresh-times)). The script reads live data.

## What you'll build

| Row | Tiles |
|---|---|
| 1 | Open findings, Open Very High and High, Open policy violations, Mitigations to review |
| 2 | Very High and High by application, Open findings by scan type and severity |
| 3 | Open findings by year first found, Found per month by current status |
| 4 | Top open CWEs, Top vulnerable libraries |
| 5 | All findings, Findings detail |

"Open" means what the Veracode UI counts as open: not fixed and not an accepted mitigation.

## Step 1: Create the dashboard

1. In the Veracode Platform, select **Analytics** > **Explore Your Data** > **Findings**.
2. In the field picker, open the **Findings** view and select the measure `Total Number of Flaws - Application`.
3. Hover `Policy or Sandbox Scan`, select its filter icon, and set it to **is** `Policy`. A default run has no sandboxes.
4. Select **Run**, then pick **Single Value** in the **Visualization** bar.
5. Select the gear icon > **Save** > **As a new dashboard**. Name the tile `All findings` and name the dashboard.

Keep the Explore open. It keeps the measure and the `Policy` filter for the next tiles.

## Step 2: Add the open backlog tiles

Add two filters to the Explore. They stay on for every tile in this step:

- `Findings > Finding Status` **is** `Open`
- `Findings > Mitigation Status` **is not** `Accepted`

For each tile below: make the change, select **Run**, pick the visualization, then select the gear icon > **Save** > **To an existing dashboard** and name the tile. Undo the change before the next tile (click a dimension again to remove it; select the **X** next to a filter to remove it).

| Tile | Change | Visualization | Equals these CSV rows |
|---|---|---|---|
| Open findings | None | Single Value | `Finding Status` OPEN and `Resolution Status` not APPROVED |
| Open Very High and High | Filter `Custom Severity Name` **is** `Very High`, `High` | Single Value | Open, and `Custom Severity Name` Very High or High |
| Open policy violations | Filter `Policy Rule Passed (Yes/No)` **is** `No` | Single Value | Open, and `Violates Policy` True |
| Very High and High by application | Dimension `Applications > Application Name`. Filter `Custom Severity Name` **is** `Very High`, `High`. Sort by the count, high to low. **Row Limit** `20` | Bar | Open Very High and High, counted by `Application Name` |
| Open findings by scan type and severity | Dimensions `Custom Severity Name` and `Scan Type`. Pivot `Scan Type`, tick **Row Totals**, sort by the Total column, high to low | Table | Open, counted by `Custom Severity Name` and `Scan Type` |
| Open findings by year first found | Dimensions `First Found Date` > **Year** and `Custom Severity Name`. Pivot `Custom Severity Name`. Sort by the year, oldest first | Column, **Series Positioning** **Stacked** | Open, counted by the year of `First Found Date` |
| Top open CWEs | Dimension `Findings > CWE ID`. Sort by the count, high to low. **Row Limit** `10` | Bar | Open, counted by `CWE ID` |
| Top vulnerable libraries | Dimension `SCA > Component Name`, with a filter on it **is not null**. Sort by the count, high to low. **Row Limit** `10` | Bar | Open SCA rows, counted by `Filename/Class` |
| Mitigations to review | Change the Mitigation Status filter to **is** `Proposed` | Single Value | `Finding Status` OPEN and `Resolution Status` PROPOSED |

Change the visualization options in **Edit** (top right of the visualization). To sort, click the column header in the data table until the arrow points the right way.

If your SCA findings have no Scan Type value, they appear in the scan type tile as a ∅ column.

## Step 3: Add the trend and detail tiles

Remove the Finding Status and Mitigation Status filters. These tiles cover every finding, open or closed.

| Tile | Change | Visualization | Equals these CSV rows |
|---|---|---|---|
| Found per month by current status | Dimensions `First Found Date` > **Month** and `Finding Status`. Pivot `Finding Status`. Filter `First Found Date` **is in the past** `12` **months**. Sort by the month, oldest first | Column, **Series Positioning** **Stacked** | Counted by the month of `First Found Date` and by `Finding Status` |
| Findings detail | Remove the measure and the date filter. Add the dimensions in the table below, in order. **Row Limit** `5000` | Table | Every row of the CSV |

Each column in the monthly chart is the findings first seen that month, split into those still open and those closed since. A month whose column is mostly closed was dealt with; tall open columns are the backlog growing.

| Detail dimension | CSV column |
|---|---|
| `Applications > Application Name` | Application Name |
| `Applications > Business Unit` | Business Unit |
| `Findings > Flaw ID` | Issue ID |
| `Findings > Scan Type` | Scan Type |
| `Findings > Custom Severity Name` | Custom Severity Name |
| `Findings > CWE ID` | CWE ID and Flaw Name |
| `CVE > CVE ID` | CVE ID |
| `SCA > Component Name` | Filename/Class (SCA rows) |
| `Findings > Module Name` | Module |
| `Findings > Static Findings - General > Filename/Class` | Filename/Class |
| `Findings > Static Findings - General > Function Name` | Procedure |
| `Findings > Static Findings - General > Most Recent Line Number` | Line Number |
| `Findings > Finding Status` | Finding Status |
| `Findings > Mitigation Status` | Resolution Status |
| `Findings > Policy Rule Passed (Yes/No)` | Violates Policy (`No` = True) |
| `Findings > First Found Date` | First Found Date |
| `Findings > Last Found Date` | Last Seen Date |
| `Findings > Fixed Date` | Fixed Date (the CSV uses the last scan the flaw was seen in) |

## Step 4: Lay out the dashboard and add filters

1. Select **Analytics** > **My Personal Dashboards** and open the dashboard.
2. Select the three-dot menu at the top right > **Edit dashboard**.
3. Drag the tiles into the rows shown in [What you'll build](#what-youll-build).
4. For each filter below, select **Filters** > **Add Filter**, pick the field, leave the value empty unless one is given, set **Tiles To Update** as shown, and select **Add**.
5. Select **Filters** and turn on **Cross-filtering**. Clicking an application, CWE or library bar then narrows every tile to it.
6. Select **Save**.

| Filter | Field | Tiles To Update | Same as script flag |
|---|---|---|---|
| Application | `Applications > Application Name` | All | `--app-name` |
| Business Unit | `Applications > Business Unit` | All | None |
| Scan Type | `Findings > Scan Type` | All | `--scan-type` |
| Severity | `Findings > Custom Severity Name` | All except Open Very High and High, and Very High and High by application | `--severity` |
| Finding Status | `Findings > Finding Status` | Select **None**, then tick All findings and Findings detail | `--status` |
| Policy or Sandbox | `Findings > Policy or Sandbox Scan`, value `Policy` | All | `--include-sandbox` (pick `Policy` and `Sandbox`) |
| Your custom field (optional) | `Applications > Application Custom Fields` > the field, such as tier or cost center | All | None |

The Severity and Finding Status filters skip some tiles because a dashboard filter replaces a tile's own filter on the same field. Without the exclusion, picking `Medium` would turn "Open Very High and High" into a Medium count. Cross-filters replace tile filters the same way: if you click a status or severity, clear it with the **X** on its chip at the top of the dashboard.

Don't add a date filter. A default run has no date cutoff.

## Step 5: Share the dashboard

Only you can see a dashboard in **My Personal Dashboards**. To share it, copy it into the **Group** folder ([Copy dashboards](https://docs.veracode.com/r/Use_analytics_dashboards#copy-dashboards)). Others then find it under **Analytics** > **My Organization's Dashboards**.

## Step 6: Check it against the script

```bash
python script.py --scan-type STATIC,DYNAMIC,MANUAL,SCA
```

This prints the row 1 numbers and All findings from the CSV:

```bash
python -c "import csv;r=list(csv.DictReader(open('veracode_findings_api.csv',encoding='utf-8',newline='')));o=[x for x in r if x['Finding Status']=='OPEN' and x['Resolution Status']!='APPROVED'];print('All findings',len(r));print('Open findings',len(o));print('Open Very High and High',sum(x['Custom Severity Name'] in ('Very High','High') for x in o));print('Open policy violations',sum(x['Violates Policy']=='True' for x in o));print('Mitigations to review',sum(x['Resolution Status']=='PROPOSED' for x in o))"
```

This counts the CSV by any column (swap `Scan Type` for the column a tile uses):

```bash
python -c "import csv,collections,sys;print(collections.Counter(r[sys.argv[1]] for r in csv.DictReader(open('veracode_findings_api.csv',encoding='utf-8',newline=''))))" "Scan Type"
```

If a number differs:

| Cause | What to check |
|---|---|
| Data lag | Scans, fixes and mitigations from the last 4 hours are in the CSV but not yet in Analytics |
| IaC rows | The script ran without `--scan-type`, so `IAC` rows are in the CSV |
| Sandboxes | A tile lost its `Policy` filter, or the script ran with `--include-sandbox` |
| Team access | Analytics shows what your user can see; the script sees what its API account can see. Use accounts with the same team access |
| Only Dynamic differs | Veracode notes that Analytics holds only part of the DAST data |

To match single rows, use Application Name plus Flaw ID / Issue ID. Application ID is numeric in Analytics and a GUID in the CSV.

## Download data from the dashboard

1. Hover the Findings detail tile, select its three-dot menu > **Download data**.
2. Pick **CSV** and select **Download**.

A tile holds at most 5,000 rows. If All findings is above 5,000, filter by application or business unit and download in parts, or use the script.
