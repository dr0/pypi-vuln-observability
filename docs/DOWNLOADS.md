# Inputs and their download steps

The release does not republish any input. For each input this file gives its source, the download steps, the version, commit or snapshot date that the source names (an input with none is named as fetched after the 2026 cut-off), the query where one was run, the content hashes and how to compare an input that a later download does not match. A table's content hash is the checksum the code computes over its rows (`scripts/study_common.py`). For the raw files of an input, the input's file in `docs/input_hashes/` lists the SHA-256 of each file, sorted, one per line and with no file names, and its last line is the SHA-256 of the lines above it.

Inputs that a later download cannot repeat exactly: 16 of 20, each marked below.

## U01. GitHub Advisory Database (git repository github.com/github/advisory-database)

- Download steps: `scripts/01_clone_advisories.ps1`, `scripts/02_parse_advisory_history.py`, `scripts/03_build_advisories_latest.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\01_clone_advisories.ps1
.venv\Scripts\python scripts\02_parse_advisory_history.py
.venv\Scripts\python scripts\03_build_advisories_latest.py
```

- Rough size and time: its raw files on the authors' copy 1 file, 4,236.0 MB; its tables 2.3 MB; the time of its download not recorded
- Version: HEAD 3164a5cac5bfb6c213036b8a7652538472d13b7b
- How to compare: yes, from that commit's history
- A later download can repeat it exactly: yes
- Table advisory_revisions: content hash c75c3cdbba518d82
- Table advisories_latest: content hash dde03de21b0157e9

- On Linux or macOS, in place of `scripts/01_clone_advisories.ps1` (the steps that follow it run on Windows only, as README says): `git clone https://github.com/github/advisory-database data/raw/advisory-database && git -C data/raw/advisory-database -c advice.detachedHead=false checkout --detach 3164a5cac5bfb6c213036b8a7652538472d13b7b`. These lines do not write results/cutoff_dates.json, which `scripts/02_parse_advisory_history.py` uses; on Windows, `scripts/01_clone_advisories.ps1 --force` writes it from an existing clone without cloning again.

## U02. NVD CVE API 2.0 and change-history API, NVD yearly JSON feeds (nvd.nist.gov)

- Download steps: `scripts/05_nvd.py`, `scripts/05b_nvd_feeds.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\05b_nvd_feeds.py --years 2023-2026
.venv\Scripts\python scripts\05_nvd.py --years 2023-2026
.venv\Scripts\python scripts\05_nvd.py
```

- `scripts/05_nvd.py` takes the NVD API key from the file .env in this folder, as the line NVD_API_KEY=<key>, and stops without it; the key is not printed. The NVD gives keys at https://nvd.nist.gov/developers/request-an-api-key. The run with `--years 2023-2026` fetches the CVEs of those years first; the run without it fetches the rest and builds the full table.
- Rough size and time: its raw files on the authors' copy 12,480 files, 250.0 MB; its table 0.3 MB; the time of its download steps' fetch log, about 168 minutes
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Table nvd_cve: content hash 54cc4e516e489870
- Raw files saved under data/raw/nvd/
- SHA-256 of each raw file (12,458 files), sorted: `docs/input_hashes/U02.sha256`, whose last line, `1ebd48e9f76e6d33fa9b2fa265138f74ebdd159836761b0fcd7bee816d4e48ef`, is the SHA-256 of the lines above it
- The hash list leaves out 22 of the 12,480 files of the size line: the files of data/raw/nvd_feeds/ (20); data/raw/nvd/SHA256SUMS; data/raw/nvd/_fetch_log.jsonl.

## U03. CISA Known Exploited Vulnerabilities catalogue (cisa.gov)

- Download steps: `scripts/06_kev.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\06_kev.py
```

- Rough size and time: its table 0.0 MB; the time of its download not recorded
- Version: catalogue version 2026.11.10
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Table kev: content hash cb681bab36389a9a
- Raw file saved as data/raw/kev/known_exploited_vulnerabilities.json
- SHA-256 of each raw file (1 file), sorted: `docs/input_hashes/U03.sha256`, whose last line, `36ad9db5019429da81d481275d408d5712a0a8b6ae4c9da67d82dbda56861bcd`, is the SHA-256 of the lines above it

## U04. PyPI JSON API (pypi.org), one response per affected package name

- Download steps: `scripts/08_pypi_releases.py`, `scripts/08b_pypi_releases_add.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\08_pypi_releases.py
.venv\Scripts\python scripts\08b_pypi_releases_add.py
```

- `scripts/08b_pypi_releases_add.py` uses the table releases_bq, so it runs after U06's exports are loaded.
- Rough size and time: its tables 1.9 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: the releases with an upload time at or before 2026-10-31 and their version strings
- A later download can repeat it exactly: no
- Table releases_pypi_api: content hash c680f7bb9ce7ce4c
- Table registry_check: content hash 936a1b0592a39ffc

- Personal data: the raw files keep PyPI's whole JSON response, whose author and maintainer fields can hold names and e-mail addresses; no script uses these fields, and no shipped file holds them.
- The download steps call PyPI's documented JSON API (https://docs.pypi.org/api/json/) at most once a second, with a User-Agent that names this repository; pypi.org's robots.txt disallows these paths for crawlers.
- The yanked flag is the one on the PyPI responses, fetched after the 2026 cut-off; a release yanked after the fetch would change the release a later download chooses.

## U05. deps.dev on BigQuery (bigquery-public-data.deps_dev_v1)

- Download steps: `scripts/13_load_bigquery_exports.py`, `sql/00_snapshots.sql`, `sql/00_schema.sql`, `sql/01_dependents.sql`, `sql/01b_dependents_v2023.sql`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\13_load_bigquery_exports.py
```

- The queries run in the BigQuery console, as below; then this step loads their exports.
- Rough size and time: its table 1.7 MB; the time of its download not recorded
- Version: snapshots 2026-10-26 21:00:03.696994 UTC and 2023-12-25 21:01:28.602414 UTC
- How to compare: the rows, sorted by package
- A later download can repeat it exactly: yes
- Table dependents: content hash 7a51d42b6587f8f8

Query `sql/00_snapshots.sql`, in full:

```sql
-- Lists every snapshot time deps.dev keeps.
-- Tiny query. Tells whether a snapshot at or before V2023 (2023-12-31) exists.
SELECT Time
FROM `bigquery-public-data.deps_dev_v1.Snapshots`
ORDER BY Time;
```

Query `sql/00_schema.sql`, in full:

```sql
-- Column names and types of the five tables the study reads.
-- Tiny query. Save the result as CSV: data\raw\bigquery\schema.csv
SELECT table_name, column_name, data_type
FROM `bigquery-public-data.deps_dev_v1.INFORMATION_SCHEMA.COLUMNS`
WHERE table_name IN ('DependentsLatest', 'Dependents', 'Snapshots', 'PackageVersionsLatest')
UNION ALL
SELECT table_name, column_name, data_type
FROM `bigquery-public-data.pypi.INFORMATION_SCHEMA.COLUMNS`
WHERE table_name = 'distribution_metadata'
ORDER BY table_name, column_name;
```

Query `sql/01_dependents.sql`, in full:

```sql
-- Reach of every PyPI package at the V2026 snapshot (the
-- vintage rule: the last snapshot at or before 2026-10-31 is 2026-10-26 21:00:03.696994 UTC).
-- One row per package: distinct dependent packages whose highest release with a resolved graph
-- depends on it directly (MinimumDepth = 1) and at any depth. Every package, not only the affected
-- ones, because the study ranks all packages by reach.

SELECT
  Name AS package_raw,
  LOWER(REGEXP_REPLACE(Name, r'[-_.]+', '-')) AS package,
  COUNT(DISTINCT IF(MinimumDepth = 1, Dependent.Name, NULL)) AS n_dependents_direct,
  COUNT(DISTINCT Dependent.Name) AS n_dependents_transitive,
  TIMESTAMP('2026-10-26 21:00:03.696994 UTC') AS snapshot_at
FROM `bigquery-public-data.deps_dev_v1.Dependents`
WHERE SnapshotAt = TIMESTAMP('2026-10-26 21:00:03.696994 UTC')
  AND System = 'PYPI'
  AND Dependent.System = 'PYPI'
  AND DependentIsHighestReleaseWithResolution
GROUP BY Name;
```

Query `sql/01b_dependents_v2023.sql`, in full:

```sql
-- Same as 01 at the V2023 snapshot (the vintage rule: the last snapshot at or before
-- 2023-12-31 is 2023-12-25 21:01:28.602414 UTC).

SELECT
  Name AS package_raw,
  LOWER(REGEXP_REPLACE(Name, r'[-_.]+', '-')) AS package,
  COUNT(DISTINCT IF(MinimumDepth = 1, Dependent.Name, NULL)) AS n_dependents_direct,
  COUNT(DISTINCT Dependent.Name) AS n_dependents_transitive,
  TIMESTAMP('2023-12-25 21:01:28.602414 UTC') AS snapshot_at
FROM `bigquery-public-data.deps_dev_v1.Dependents`
WHERE SnapshotAt = TIMESTAMP('2023-12-25 21:01:28.602414 UTC')
  AND System = 'PYPI'
  AND Dependent.System = 'PYPI'
  AND DependentIsHighestReleaseWithResolution
GROUP BY Name;
```

- The queries run in the BigQuery console. `scripts/13_load_bigquery_exports.py` uses these exports, each saved as CSV under data/raw/bigquery/ with this name: `snapshots.csv` from `sql/00_snapshots.sql`; `schema.csv` from `sql/00_schema.sql`; `dependents_latest.csv` from `sql/01_dependents.sql`; `dependents_v2023.csv` from `sql/01b_dependents_v2023.sql`; `releases_bq.csv` from `sql/02_releases.sql`; `package_age.csv` from `sql/03_package_age.sql`. It needs every one of them but `dependents_v2023.csv` before it loads any table.

- The queries `sql/02_releases.sql` and `sql/version_reach_report.sql` use the table `study.affected_packages`: one column `package` (STRING), one name per line, the distinct names of `affected_packages` in the table advisories_latest, which the steps of U01 build in `data/parquet/`. Write that list as `results/affected_packages.csv`, the file `scripts/13_load_bigquery_exports.py` compares with the exports, with the command below, run from the top folder of this repository; then, in the BigQuery console, create a dataset named `study` and a table `affected_packages` in it from that file (source CSV, one column package of type STRING, the header line skipped).

```
python -c "import duckdb; duckdb.sql(\"copy (select distinct unnest(affected_packages) as package from read_parquet('data/parquet/advisories_latest.parquet') order by 1) to 'results/affected_packages.csv' (header)\")"
```

## U06. PyPI on BigQuery (bigquery-public-data.pypi.distribution_metadata)

- Download steps: `scripts/13_load_bigquery_exports.py`, `sql/02_releases.sql`, `sql/03_package_age.sql`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\13_load_bigquery_exports.py
```

- The queries run in the BigQuery console, as below; then this step loads their exports with U05's.
- Rough size and time: its tables 24.4 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: the releases with an upload time at or before 2026-10-31
- A later download can repeat it exactly: no
- Table releases_bq: content hash 8b7f0c5c01a7ff33
- Table package_age: content hash 6fbebd6f4e1e12d9

Query `sql/02_releases.sql`, in full:

```sql
-- Releases of the affected packages from the PyPI public dataset,
-- the second source for releases_pypi_api (two sources of one quantity).
-- Needs the table study.affected_packages (one column, package: the affected packages), uploaded before this query
-- runs.

-- upload_time is the earliest file of the release. Yanked status is not in this dataset;
-- releases_pypi_api carries it.
SELECT
  LOWER(REGEXP_REPLACE(d.name, r'[-_.]+', '-')) AS package,
  STRING_AGG(DISTINCT d.name, '|' ORDER BY d.name) AS package_raw,
  d.version,
  MIN(d.upload_time) AS upload_time,
  ANY_VALUE(d.requires_python) AS requires_python,
  COUNT(*) AS n_files
FROM `bigquery-public-data.pypi.distribution_metadata` AS d
JOIN `<your-project>.study.affected_packages` AS a
  ON LOWER(REGEXP_REPLACE(d.name, r'[-_.]+', '-')) = a.package
GROUP BY package, d.version;
```

Query `sql/03_package_age.sql`, in full:

```sql
-- First upload time of every PyPI package (age: never
-- examined requires at least five years since first release). Reads two columns of
-- distribution_metadata. Check the dry-run estimate first.
SELECT
  LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) AS package,
  MIN(upload_time) AS first_upload_time,
  MAX(upload_time) AS last_upload_time,
  COUNT(DISTINCT version) AS n_versions
FROM `bigquery-public-data.pypi.distribution_metadata`
GROUP BY package;
```

- `releases_bq.csv` and `package_age.csv` are loaded by `scripts/13_load_bigquery_exports.py` with the exports of U05, so the snapshot list of `sql/00_snapshots.sql` is needed here too. `sql/02_releases.sql` uses the table `study.affected_packages`, made as U05 says.

## U07. FIRST CVSS v4.0 calculator (github.com/FIRSTdotorg/cvss-v4-calculator, branch main)

- Download steps: `scripts/38_cvss4.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\38_cvss4.py
```

- Rough size and time: its raw files on the authors' copy 4 files, 0.0 MB; its table 0.0 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Table cvss4_tables: content hash ccb34e0299458392
- Raw file saved as data/raw/cvss4/cvss_lookup.js
- Raw file saved as data/raw/cvss4/cvss_score.js
- Raw file saved as data/raw/cvss4/max_composed.js
- Raw file saved as data/raw/cvss4/max_severity.js
- SHA-256 of each raw file (4 files), sorted: `docs/input_hashes/U07.sha256`, whose last line, `2f4c54f7826d86a3e51e49490f8d50eb61f76d5fe80ad55f8dfc5fbb0b33781c`, is the SHA-256 of the lines above it

## U08. PyPI JSON API and files (the sampled packages' source distributions)

- Download steps: `scripts/39_code_sample.py`, `scripts/40_code_sample_bandit.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\39_code_sample.py --extend 150
.venv\Scripts\python scripts\40_code_sample_bandit.py
```

- `--extend 150` draws 150 packages per group, the paper's sample; without it the step draws 40. A first run with `--extend` draws the same packages in the same order as a run of 40 extended to 150.
- Rough size and time: its raw files on the authors' copy 300 files, 39.1 MB; its tables 0.3 MB; the time of its download not recorded
- Version: the release current at the 2026 cut-off
- How to compare: the release chosen by the rule, then the sdist by its hash
- A later download can repeat it exactly: yes, unless a release is yanked or removed after the fetch
- Table code_sample_population: content hash 130a5d6d1a493833
- Table code_sample: content hash 7a8d1dcf7ab334e9
- Table code_sample_findings: content hash e5683264bf1bcec2

- The download step calls PyPI's documented JSON API (https://docs.pypi.org/api/json/), pausing after each request, with a User-Agent that names this repository; pypi.org's robots.txt disallows these paths for crawlers.
- The yanked flag is the one on the PyPI responses, fetched after the 2026 cut-off; a release yanked after the fetch would change the release a later download chooses.
- Personal data: the source distributions hold their packages' metadata, which can name the authors with their e-mail addresses; no script uses these fields, and no shipped file holds them.
- In the population step of `scripts/39_code_sample.py`, a package is recorded with no release and no repository when its first request, for the package, fails (a timeout, a connection error or a response that is not JSON) or is answered with a status other than 200, and when it has no release at the 2026 cut-off; when the second request, for that release, fails, the package keeps its release and is recorded with no repository. Part R3 gives the count of the packages with neither.

## U09. the sampled packages' public git repositories (git log)

- Download steps: `scripts/41_code_sample_commits.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\41_code_sample_commits.py
.venv\Scripts\python scripts\41_code_sample_commits.py --extend
```

- The second run goes through every repository again and adds the author fields that the authors' table holds.
- Rough size and time: its table 67.6 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: the commits by hash
- A later download can repeat it exactly: no
- Table code_sample_commits: content hash 576800847dc460ef

- Personal data: this step takes each commit's author name and e-mail address (the git log fields %an and %ae), so that commits by bots are left out in two variants of the inspection (variants (a) and (b) of `scripts/42_code_sample_tables.py`). These fields stay in the authors' copy of the table `code_sample_commits`. The commit messages, which that table also holds, and the bare clones under data/raw/code_sample/git/ can hold further names and e-mail addresses, which no script uses. No shipped file holds any of them.

## U10. PyPI JSON API (pypi.org), the names with a release gap

- Download steps: `scripts/99zja_pypi_gap_history.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\99zja_pypi_gap_history.py --fetch
```

- Rough size and time: its raw files on the authors' copy 1,108 files, 2.4 MB; its tables 0.3 MB; the time of its download steps' fetch log, about 18 minutes
- Version: fetched after the 2026 cut-off
- How to compare: Compare each file's or table's hash with the documented one; a later download differs where the source has changed since.
- A later download can repeat it exactly: no
- Table pypi_gap_history: content hash 470442ffbd8d4451
- Table pypi_gap_names: content hash 575434695ea64b3a

- The download steps call PyPI's documented JSON API (https://docs.pypi.org/api/json/) at most once a second, with a User-Agent that names this repository; pypi.org's robots.txt disallows these paths for crawlers.

## U11. PyPI on BigQuery (release gaps)

- Download steps: `sql/release_gaps_report.sql`
- The query runs in the BigQuery console; no script downloads this input.
- Rough size and time: its raw files on the authors' copy 1 file, 2.2 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw file saved as data/raw/release_gaps/release_gaps.csv
- SHA-256 of each raw file (1 file), sorted: `docs/input_hashes/U11.sha256`, whose last line, `d5c6569fc3cd2fa7b820215b2372bf7ad71d0b8af199d6f577955904de57a819`, is the SHA-256 of the lines above it

Query `sql/release_gaps_report.sql`, in full:

```sql
-- Package names with a gap of more than three years between releases.
-- Source: bigquery-public-data.pypi.distribution_metadata (keeps rows of deleted releases and projects).
-- Names normalised as in PEP 503 (lower case, runs of - _ . replaced by -).
WITH r AS (
  SELECT LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) AS pkg, version, MIN(upload_time) AS t
  FROM `bigquery-public-data.pypi.distribution_metadata`
  GROUP BY pkg, version
), g AS (
  SELECT pkg, t, TIMESTAMP_DIFF(t, LAG(t) OVER (PARTITION BY pkg ORDER BY t), DAY) AS gap_days
  FROM r
)
SELECT pkg,
       MIN(t) AS first_upload,
       MAX(gap_days) AS max_gap_days,
       MAX(IF(gap_days > 1095, t, NULL)) AS end_of_last_long_gap,
       COUNT(*) AS releases
FROM g
GROUP BY pkg
HAVING MAX(gap_days) > 1095
```

- The query keeps the gaps of more than 1,095 whole days (`gap_days > 1095`, the days counted by `TIMESTAMP_DIFF`); the calendar rule of `scripts/study_rules.py`, a gap of more than three calendar years, then applies to the exported names.
- `scripts/study_rules.py` opens `release_gaps.csv` by the SHA-256 recorded in `results/robustness/release_gaps_input.json` and stops when a new export differs. The query sets no order, so a new export can hold the same lines in another order and another SHA-256: compare the lines sorted. To compute with a different export, write its SHA-256 in place of the recorded one in that file; the values then change where the lines do.

## U12. deps.dev on BigQuery (dependents per version)

- Download steps: `sql/version_reach_report.sql`
- The query runs in the BigQuery console; no script downloads this input.
- Rough size and time: its raw files on the authors' copy 1 file, 0.8 MB; the time of its download not recorded
- Version: snapshot 2026-10-26 21:00:03.696994 UTC
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: yes
- Raw file saved as data/raw/bigquery/version_reach_2026.csv
- SHA-256 of each raw file (1 file), sorted: `docs/input_hashes/U12.sha256`, whose last line, `428a3419901b27f9f143c8c1e84dfe531bf2252f92cbbee137ec377b4813f19d`, is the SHA-256 of the lines above it

Query `sql/version_reach_report.sql`, in full:

```sql
-- Version-aware reach. For each affected PyPI package, the dependents at the V2026
-- snapshot counted per version of the package they resolve, so that reach can be counted over the versions an
-- advisory affects. Same snapshot and rules as sql/01_dependents.sql (highest release with a resolution).
-- Needs the table study.affected_packages. Check the dry-run estimate first.
-- Save as BigQuery table study.version_reach_2026, then CSV to <data>\raw\bigquery\version_reach_2026.csv.
SELECT
  LOWER(REGEXP_REPLACE(d.Name, r'[-_.]+', '-')) AS package,
  d.Version AS resolved_version,
  COUNT(DISTINCT IF(d.MinimumDepth = 1, d.Dependent.Name, NULL)) AS n_dependents_direct,
  COUNT(DISTINCT d.Dependent.Name) AS n_dependents_transitive,
  TIMESTAMP('2026-10-26 21:00:03.696994 UTC') AS snapshot_at
FROM `bigquery-public-data.deps_dev_v1.Dependents` AS d
JOIN `<your-project>.study.affected_packages` AS a
  ON LOWER(REGEXP_REPLACE(d.Name, r'[-_.]+', '-')) = a.package
WHERE d.SnapshotAt = TIMESTAMP('2026-10-26 21:00:03.696994 UTC')
  AND d.System = 'PYPI'
  AND d.Dependent.System = 'PYPI'
  AND d.DependentIsHighestReleaseWithResolution
GROUP BY package, resolved_version;
```

- `sql/version_reach_report.sql` uses the table `study.affected_packages`, made as U05 says, and the snapshot of `sql/00_snapshots.sql`'s list that `sql/01_dependents.sql` uses; save its result as CSV under the name data/raw/bigquery/version_reach_2026.csv.
- `scripts/99zr_version_reach.py` opens `version_reach_2026.csv` by the SHA-256 in its constant `EXPORT_SHA` and stops when a new export differs. The query sets no order, so a new export can hold the same lines in another order and another SHA-256: compare the lines sorted. To compute with a different export, write its SHA-256 in place of `EXPORT_SHA`; the values then change where the lines do.

## U13. ENISA European vulnerability database (public interface)

- Download steps: `scripts/99zc_euvd_fetch.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\99zc_euvd_fetch.py
```

- Rough size and time: its raw files on the authors' copy 340 files, 137.6 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw files saved under data/raw/euvd/
- SHA-256 of each raw file (339 files), sorted: `docs/input_hashes/U13.sha256`, whose last line, `dacd771809fb80553ffe2a08455f36f67ccd20dd13bc836ee309834df858ffe6`, is the SHA-256 of the lines above it
- The hash list leaves out 1 of the 340 files of the size line: data/raw/euvd/_windows.json.

## U14. OSV, PyPA Advisory Database, Safety DB free edition

- Download steps: `scripts/99_open_databases.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\99_open_databases.py
```

- Rough size and time: its raw files on the authors' copy 78 files, 109.8 MB; the time of its download steps' fetch log, about 7 minutes
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw files saved under data/raw/open_databases/
- SHA-256 of each raw file (11 files), sorted: `docs/input_hashes/U14.sha256`, whose last line, `7ea0401da013b2d5e9a9df472a1e1fbdea0e1146d7479ea5a661e52faa13334a`, is the SHA-256 of the lines above it
- The hash list leaves out 67 of the 78 files of the size line: the files of the bare git clone data/raw/open_databases/pypa/advisory-database.git/ (22); the files of the bare git clone data/raw/open_databases/safety/safety-db.git/ (43); data/raw/open_databases/SHA256SUMS; data/raw/open_databases/fetch_log.jsonl.

- The commits read at each cut-off, with their commit dates, as `scripts/99_open_databases.py` records them in data/raw/open_databases/records_meta.json: PyPA Advisory Database at the 2023 cut-off commit 46bc8dad4f88a118785f37497f5802db364974a5 of 2023-12-23T12:50:33Z, and at the 2026 cut-off commit 8084f1659014e2e234765c6fa8d0be4a2bfb46d4 of 2026-10-30T18:19:58Z; Safety DB's free edition at the 2023 cut-off commit 063909be5e31066f4745202b44e27b048a6e1229 of 2023-11-30T22:00:37-08:00, and at the 2026 cut-off commit ee17efc737381521a0d93d73505e4b257df7c4cd of 2026-09-30T23:01:10-07:00. GitLab's advisory database, open-source edition, was taken from its site by record date, with no commit.

## U15. GitLab advisory database pages

- Download steps: `scripts/99b_gitlab_site.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\99b_gitlab_site.py
```

- Rough size and time: its raw files on the authors' copy 159 files, 13.2 MB; the time of its download steps' fetch log, about 7 minutes
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw files saved under data/raw/gitlab_pages/
- SHA-256 of each raw file (157 files), sorted: `docs/input_hashes/U15.sha256`, whose last line, `b7c2ec0656e0fc4abf9c374a74bfcf94113334b2f259edb459c176b2449f6954`, is the SHA-256 of the lines above it
- The hash list leaves out 2 of the 159 files of the size line: data/raw/gitlab_pages/SHA256SUMS; data/raw/gitlab_pages/fetch_log.jsonl.

- `scripts/99b_gitlab_site.py` needs the earlier scope's package list, which the release does not hold, so this step does not run as shipped; the hashes of its files above stand.

## U16. OSV, PyPI, GitHub and project pages of the silent packages

- Download steps: `scripts/95_other_sources.py`, `scripts/98_coverage.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\95_other_sources.py
.venv\Scripts\python scripts\98_coverage.py
```

- Rough size and time: its raw files on the authors' copy 1,370 files, 206.1 MB; the time of its download steps' fetch logs, about 84 minutes
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw files saved under data/raw/other_sources/
- Raw files saved under data/raw/other_sources_screen/
- SHA-256 of each raw file (1,334 files), sorted: `docs/input_hashes/U16.sha256`, whose last line, `8e35dfac874d0959722eee7ff7b8d1f8fc1446b3d515a65615d2bff9d973d8d6`, is the SHA-256 of the lines above it
- The hash list leaves out 36 of the 1,370 files of the size line: the files fetched for the reading by a Claude language model working with an author (Table R6.1) under data/raw/other_sources/ (28); data/raw/other_sources/SHA256SUMS; data/raw/other_sources/fetch_log.jsonl; data/raw/other_sources/hits.jsonl; data/raw/other_sources/to_read.txt; data/raw/other_sources_screen/SHA256SUMS; data/raw/other_sources_screen/fetch_log.jsonl; data/raw/other_sources_screen/hits.jsonl; data/raw/other_sources_screen/to_read.txt.

- The step pypi_json of `scripts/98_coverage.py` writes the query `sql/other_sources_pypi_metadata.sql`, for the packages whose PyPI JSON pages pypi.org's robots.txt disallows; no step uses an export of it, since the release pages of the step pypi_versions were used in its place, so the query is not an input and is not in the release.
- `scripts/95_other_sources.py` and `scripts/98_coverage.py` apply the robots.txt of every host they fetch from and fetch only the paths it allows, so they do not fetch PyPI's JSON paths /pypi/<name>/json, which pypi.org's robots.txt disallows for crawlers; `scripts/08_pypi_releases.py`, `scripts/08b_pypi_releases_add.py`, `scripts/39_code_sample.py` and `scripts/99zja_pypi_gap_history.py` call the same paths as PyPI's documented JSON API (U04, U08 and U10).

## U17. NVD records of the second NVD sample

- Download steps: `scripts/99i_nvd_old.py`, `scripts/99j_nvd_full.py`, `sql/nvd_sample_2_repositories.sql`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\99i_nvd_old.py
.venv\Scripts\python scripts\99j_nvd_full.py --step index
.venv\Scripts\python scripts\99j_nvd_full.py --step repos
.venv\Scripts\python scripts\99j_nvd_full.py --step candidates
.venv\Scripts\python scripts\99j_nvd_full.py --step sample
```

- Rough size and time: its raw files on the authors' copy 8 files, 121.2 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw files saved under data/raw/nvd_sample_2/
- SHA-256 of each raw file (4 files), sorted: `docs/input_hashes/U17.sha256`, whose last line, `439bd74bf0c4c585251cff8f8080c052102ff56b4aa163999fb06c9f9d3530a1`, is the SHA-256 of the lines above it
- The hash list leaves out 4 of the 8 files of the size line: the files of data/raw/nvd_sample_1/ (3); data/raw/nvd_sample_2/SHA256SUMS.

Query `sql/nvd_sample_2_repositories.sql`, in full:

```sql
-- The candidate repositories for every silent material package: the home page and project URLs of each package's
-- latest file uploaded by 2026-10-31 23:59:59 UTC.
-- Input table <your-project>.study.nvd_sample_2_silent_packages: upload results/evidence/nvd_sample_2_silent_packages.csv
--   (every silent package, long or young, at or above the 90th percentile of reach at either cut-off date,
--   with the silent packages of an earlier scope and of Table 4; one PEP 503 name per line, from a step not in the release;
--   uploaded with its header line skipped, so BigQuery names its one column string_field_0, STRING).
-- Output: save as CSV to data\raw\bigquery\nvd_sample_2_repositories.csv (one line per package found; at most one per package uploaded).
-- <your-project> is the BigQuery project of whoever runs it. Run in the BigQuery console; never from a script.
WITH wanted AS (
  -- BigQuery names the uploaded list's one column string_field_0.
  SELECT DISTINCT LOWER(REGEXP_REPLACE(string_field_0, r'[-_.]+', '-')) AS package
  FROM `<your-project>.study.nvd_sample_2_silent_packages`
),
files AS (
  SELECT LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) AS package, version, upload_time, home_page, project_urls
  FROM `bigquery-public-data.pypi.distribution_metadata`
  WHERE upload_time <= TIMESTAMP '2026-10-31 23:59:59 UTC'
    AND LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) IN (SELECT package FROM wanted)
)
SELECT package, r.version, r.upload_time, r.home_page, r.project_urls
FROM (
  SELECT package,
         ARRAY_AGG(STRUCT(version, upload_time, home_page, ARRAY_TO_STRING(project_urls, ' | ') AS project_urls)
                   ORDER BY upload_time DESC, version DESC LIMIT 1)[OFFSET(0)] AS r
  FROM files
  GROUP BY package
)
ORDER BY package
```

- The candidate step of `scripts/99e_nvd_index.py`, which `scripts/99j_nvd_full.py` calls, needs the earlier scope's package list, which the release does not hold, so these steps do not run as shipped; the hashes of their files above stand.

## U18. CVE Program records (github.com/CVEProject/cvelistV5)

- Download steps: `scripts/55_cve_published_check.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\55_cve_published_check.py --flagged --force
```

- Rough size and time: its raw files on the authors' copy 1,623 files, 11.9 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw files saved under data/raw/cvelist/
- SHA-256 of each raw file (1,622 files), sorted: `docs/input_hashes/U18.sha256`, whose last line, `e1d728d4a69be0a3ed3c9e3929c9be9521d7e5e1cca9069796bc05b5700ce19a`, is the SHA-256 of the lines above it
- The hash list leaves out 1 of the 1,623 files of the size line: data/raw/cvelist/SHA256SUMS.

- With --flagged the step fetches the CVE Program's records of 17 June 2026 and of the days the daily publication check lists, and it removes no file: the records of days that earlier runs listed stay in data/raw/cvelist/, and `scripts/10_record_tables.py` counts every record there whose CVE is in `nvd_cve` (Part R7).
- A download with --flagged today covers only the days the check flags at the 2026 cut-off, so the counts of Part R7 that rest on every record on disk and this input's hash list come from the authors' files of the earlier runs and do not come out of a new download (Part R7).

## U19. NVD yearly JSON 2.0 feeds of CVE-ID years 2002 to 2016 (nvd.nist.gov)

- Download steps: `scripts/99i_nvd_old.py`
- Command lines (Windows, from this folder, with STUDY_DATA set as README says):

```
.venv\Scripts\python scripts\99i_nvd_old.py
```

- Rough size and time: its raw files on the authors' copy 32 files, 55.7 MB; the time of its download steps' fetch log, about 3 minutes
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw files saved under data/raw/nvd_sample_2_feeds/
- SHA-256 of each raw file (30 files), sorted: `docs/input_hashes/U19.sha256`, whose last line, `d181c0bdb49932f3f42b000f88c09828fdbc5fedc212eec8d81ee2ba651488ea`, is the SHA-256 of the lines above it
- The hash list leaves out 2 of the 32 files of the size line: data/raw/nvd_sample_2_feeds/SHA256SUMS; data/raw/nvd_sample_2_feeds/fetch_log.jsonl.

- These files were fetched by `scripts/99i_nvd_old.py`, whose fetch log gives each request's URL and the SHA-256 of its body but not the file each body was saved as, so the download was not rerun against a local copy of the source; the content hash of each file is in `docs/input_hashes/U19.sha256`.

## U20. PyPI on BigQuery (the repositories of the silent packages)

- Download steps: `sql/nvd_sample_2_repositories.sql`
- The query runs in the BigQuery console; no script downloads this input.
- Rough size and time: its raw files on the authors' copy 1 file, 1.6 MB; the time of its download not recorded
- Version: fetched after the 2026 cut-off
- How to compare: Compute the sha256 of each downloaded file and sort the list; equal lists mean equal content, and a value missing from the documented list marks a file that differs.
- A later download can repeat it exactly: no
- Raw file saved as data/raw/bigquery/nvd_sample_2_repositories.csv
- SHA-256 of each raw file (1 file), sorted: `docs/input_hashes/U20.sha256`, whose last line, `67c42165f42fedb96fe3bee8c21e7c72deb00958a281fb290a90a33666ccaeb3`, is the SHA-256 of the lines above it

Query `sql/nvd_sample_2_repositories.sql`, in full:

```sql
-- The candidate repositories for every silent material package: the home page and project URLs of each package's
-- latest file uploaded by 2026-10-31 23:59:59 UTC.
-- Input table <your-project>.study.nvd_sample_2_silent_packages: upload results/evidence/nvd_sample_2_silent_packages.csv
--   (every silent package, long or young, at or above the 90th percentile of reach at either cut-off date,
--   with the silent packages of an earlier scope and of Table 4; one PEP 503 name per line, from a step not in the release;
--   uploaded with its header line skipped, so BigQuery names its one column string_field_0, STRING).
-- Output: save as CSV to data\raw\bigquery\nvd_sample_2_repositories.csv (one line per package found; at most one per package uploaded).
-- <your-project> is the BigQuery project of whoever runs it. Run in the BigQuery console; never from a script.
WITH wanted AS (
  -- BigQuery names the uploaded list's one column string_field_0.
  SELECT DISTINCT LOWER(REGEXP_REPLACE(string_field_0, r'[-_.]+', '-')) AS package
  FROM `<your-project>.study.nvd_sample_2_silent_packages`
),
files AS (
  SELECT LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) AS package, version, upload_time, home_page, project_urls
  FROM `bigquery-public-data.pypi.distribution_metadata`
  WHERE upload_time <= TIMESTAMP '2026-10-31 23:59:59 UTC'
    AND LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) IN (SELECT package FROM wanted)
)
SELECT package, r.version, r.upload_time, r.home_page, r.project_urls
FROM (
  SELECT package,
         ARRAY_AGG(STRUCT(version, upload_time, home_page, ARRAY_TO_STRING(project_urls, ' | ') AS project_urls)
                   ORDER BY upload_time DESC, version DESC LIMIT 1)[OFFSET(0)] AS r
  FROM files
  GROUP BY package
)
ORDER BY package
```
