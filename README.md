# pypi-vuln-observability

The release at https://github.com/dr0/pypi-vuln-observability holds the processing code and the derived tables. It also holds the measured values the paper prints and the documentation that the text cites as Parts R1 to R9.

## Contents

| path | what it holds |
| --- | --- |
| `scripts/` | the processing code, one numbered script per step, and the modules the scripts share |
| `sql/` | the BigQuery queries that give the deps.dev and PyPI inputs |
| `data/parquet/` | the derived tables that the scripts use, as Parquet, and `build_log.parquet` with each table's rows and content checksum |
| `data/records/` | the names that one download step fetches |
| `results/` | three records that the scripts use, each reduced to the fields a script uses |
| `values/values.json` | every value that the paper and the documentation print, and the settings of the code: key, value, unit, display, route and script |
| `values/lists.json` | the three lists of values below, each value with its script and, where it has them, its input tables |
| `values/coverage.csv` | for each table and figure of the paper and each number of its text, the count of values on each list |
| `values/steps.json` | the steps of the runner, in their order |
| `RECORDED_VALUES.json` | the values taken from a record held by the authors: key, value, unit and display |
| `docs/RELEASE_DOCUMENTATION.md` | the documentation, Parts R1 to R9, that the paper cites |
| `docs/DATA_DICTIONARY.md` | for each table of `data/parquet/`, its rows and, per column, the type, the meaning, the unit and how a missing value is written |
| `docs/DOWNLOADS.md` | for each input, its source, the download steps, the query, the content hashes and how to compare a later download |
| `docs/input_hashes/` | for each input with raw files, the sorted SHA-256 of its files |
| `run_release.py`, `netguard/` | the runner and its network guard |
| `requirements-lock.txt` | the packages of the Python environment that ran the authors' chain, each with its version |
| `LICENSE`, `THIRD_PARTY_NOTICES.md`, `CITATION.cff`, `MANIFEST.sha256` | the licences and source credits, the notice that the CVE Program asks a copy to carry, the citation, and the SHA-256 of every file |
| `.gitignore` | the files git leaves out: .env, logs, Python's caches, the environment .venv, the folders data/raw/ and data/archive/ of the downloaded inputs and the folder data/exports/ of the full lists the scripts write |
| `.gitattributes` | turns off git's line-end conversion, so that a checkout keeps the bytes `MANIFEST.sha256` lists |

## Values and their lists

Each value that the paper or the documentation prints is on one of three lists, in `values/lists.json`:

- recomputed without the downloads: 25 values, settings of the code, which the runner recomputes from the scripts alone;
- needs the downloaded inputs: 1,309 values, each with its script and, where it has them, its input tables;
- taken from a record: 187 values, in `RECORDED_VALUES.json`. Each is taken from a record held by the authors, of one of three kinds that `values/lists.json` names: item-by-item readings or judgements (109), results of matching steps whose scripts are not in the release (16) and another record (62).

`values/coverage.csv` has one line for each of the 6 tables and 3 figures of the paper and for each number of its text, with the count of the values printed there on each list. Over those lines the paper prints 19 values that are recomputed without the downloads, 368 that need the downloaded inputs and 43 taken from a record; a value printed in more than one place counts once for each place.

## Run the comparison

The runner copies this repository into a run folder, starts the copy with only the values taken from a record, reruns the steps of `values/steps.json` there with the network blocked, and compares each value it writes with `values/values.json`. The data are in the folder `data/` of this repository; the runner gives the scripts its copy through the variable `STUDY_DATA`.

The run needs Python 3.13.9 and the packages below, at the versions the authors' run used; `requirements-lock.txt` lists the packages of the environment in which the authors' chain ran, each with its version, except two local packages of the authors that no script imports. The file is a record of the authors' environment; the packages to install are those of the commands below. The run folder must not exist, and it must be outside this folder. Create a folder named logs beside this folder first; the commands write the runner's output there, outside the repository. On the authors' computer the run took 2 seconds and its run folder held 7 MB.

On Windows, from this folder:

```
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install duckdb==1.5.2 matplotlib==3.10.6 numpy==2.3.5 packaging==25.0 pandas==2.3.3 pyarrow==21.0.0 requests==2.32.5 scipy==1.16.3
mkdir ..\logs
.venv\Scripts\python run_release.py ..\run-offline > ..\logs\run-offline.txt
```

On Linux or macOS, from this folder:

```
python3.13 -m venv .venv
.venv/bin/python -m pip install duckdb==1.5.2 matplotlib==3.10.6 numpy==2.3.5 packaging==25.0 pandas==2.3.3 pyarrow==21.0.0 requests==2.32.5 scipy==1.16.3
mkdir -p ../logs
.venv/bin/python run_release.py ../run-offline > ../logs/run-offline.txt
```

The runner prints one line per step and the counts of the comparison, and writes run_result.json and one log per step in the run folder. It exits with 0 when every value it compares is equal, every offline step ended without an error and no step tried to open a connection.

The comparison without the downloads runs on Windows, Linux or macOS. The run with the downloaded inputs below, its runner steps and the download steps call Windows functions (PowerShell, and ctypes.windll for the memory and process checks) and run on Windows only.

## Recompute with the downloaded inputs

The values of the list that needs the downloaded inputs are recomputed only after the inputs are downloaded. `docs/DOWNLOADS.md` gives, for each input, the download steps, the query where there is one and the content hashes. Besides the packages above, the download steps need git, for the clone of the GitHub Advisory Database and the commit history of the inspected repositories, and bandit==1.9.4, for the inspection's findings, installed into the same environment. The clone step, `scripts/01_clone_advisories.ps1`, needs 30 GB of free disk before it starts (as PowerShell counts a GB, 2^30 bytes); `docs/DOWNLOADS.md` gives the command lines of each input and a rough size, with the time where a fetch log records it. Run each download step from this folder with the variable `STUDY_DATA` set to the full path of the folder `data/`, so that the files arrive under data/raw/ and the tables under `data/parquet/`; first create, with the line below, the folders the scripts write into that this repository does not hold: data/logs, where the download steps write their logs, data/archive and the folders of results/. The step of `scripts/99_open_databases.py` uses the clone of the GitHub Advisory Database, which `scripts/01_clone_advisories.ps1` puts in data/raw/advisory-database, as the zip data/archive/advisory-database.zip: after that clone and before that step, make the zip with the line that follows the folder line. Then build the derived tables from the inputs, each by its script in the order of the numbers; each rebuilt table's content checksum can be compared with the one `data/parquet/build_log.parquet` holds for it. The shipped build log holds, for each table, only its name, its rows and its content checksum; the scripts that print a table's build time or script take them from the rows that the builders add when they rebuild the tables, so those scripts run after the rebuild. Then run the comparison with the inputs:

```
set STUDY_DATA=%CD%\data
mkdir data\logs data\archive results\cross_database results\evidence results\version_reach
.venv\Scripts\python -c "import shutil; shutil.make_archive('data/archive/advisory-database', 'zip', 'data/raw', 'advisory-database/.git')"
.venv\Scripts\python scripts\09_record_measures.py --force
.venv\Scripts\python scripts\15_measures_advisory.py --force
.venv\Scripts\python scripts\16_range_widened.py --force
.venv\Scripts\python scripts\17_never_examined.py --force
.venv\Scripts\python scripts\25_case_v2023.py --force
.venv\Scripts\python scripts\26_shocks_2024_2026.py --force
.venv\Scripts\python scripts\29_exposure_tails.py --force
.venv\Scripts\python scripts\33_events_prior_state.py --force
.venv\Scripts\python run_release.py ..\run-inputs --with-inputs > ..\logs\run-inputs.txt
```

`scripts/65_figures.py` draws the paper's figures and writes them, with their data, captions and provenance, to the folder paper/figures. It needs `results/registry.json`, which this repository does not hold and the runner writes in its run folder, so it runs in the run folder of the run with the inputs, after that run: from this folder, `set STUDY_DATA=%CD%\..\run-inputs\data` and then `.venv\Scripts\python ..\run-inputs\scripts\65_figures.py --force`, which writes the figures to ..\run-inputs\paper\figures.

Download steps that keep a response in text mode write line ends as the system does. The documented hashes of those files are of the Windows form (CRLF); on other systems the line ends and the hashes differ, and the values computed from the files do not.

On the authors' computer, with the inputs in place, this run took 501 seconds, and its run folder held 1.1 GB. Without the inputs, each step that needs them stops with one line that names the missing table or value, and the runner exits with 1.

The scripts use these environment variables:

- `STUDY_DATA`: the data folder; without it, the scripts use a folder named data beside the repository. The runner sets it to the folder `data/` of its run folder.
- `STUDY_USER_AGENT`: the User-Agent of the requests of the download steps of scripts 05, 05b, 06, 08, 08b, 38, 39, 40, 95, 98, 99, 99b, 99i and 99zc; without it, they send pypi-vuln-observability (research).
- `STUDY_KEV_FILE`: the name of the file of the KEV catalogue under data/raw/kev/ that `scripts/06_kev.py` writes and uses; without it, known_exploited_vulnerabilities.json.
- `STUDY_PYPI_ADD_FOLDER`: the folder under data/raw/ where `scripts/08b_pypi_releases_add.py` keeps its responses; without it, pypi_additions.
- `STUDY_GHAD_ZIP`: the name of the zip of the advisory database's clone under data/archive/ that `scripts/99_open_databases.py` uses; without it, advisory-database.zip.
- `STUDY_CHECKS`: the folder that holds table_out.py, which the option --table-out needs, or value_record.py, which the option --value-record of `scripts/65_figures.py` needs; the release holds neither file, so these options stop.
- `STUDY_RELEASE_RUN`: the name of a release run of the authors; `scripts/study_common.py` writes it into the registry's record of each script run, and every key that a script registers or confirms in that run gets a record that names it.
- `STUDY_NET_LOG` and `STUDY_OPEN_LOG`: set by `run_release.py` for its network guard in netguard/, the files where the guard records each attempted connection and each file opened.
- `STUDY_LIFT_STOP_RULES`: the switch of the function `lifted_stop` of `scripts/study_common.py`, which a script calls where a rule stops a run that would change a value already registered. Set to 1, such a stop is printed as lifted and the script goes on, writing new versions of the values; without it, the script stops. The authors set it only for a controlled rerun of their own. The runs this README documents do not set it, and `run_release.py` does not set it.

## Personal data

The screen of the shipped data files and documents found no author's name, no person's e-mail address and no field of person data; the only account handle is the repository owner's, dr0, in the licence and citation notices. The screen covers the CSV, Parquet, JSON, Markdown and text files outside `scripts/`, `sql/` and `netguard/`. It looks for e-mail addresses, account handles, the words of the authors' names, long free text and source lines, and it lists each field named for a person (author, committer, e-mail, user, login, maintainer or owner). It does not look for other people's names, IP addresses, access tokens or folder paths. The names it matched are the packages' own names, and the addresses it matched are the public addresses of the data sources and of this repository. For this version, the authors also ran a wider scan once over every file of the repository, with `scripts/`, `sql/`, `netguard/`, the text fields of the Parquet files and the git history. It looked for e-mail addresses, IP addresses, access tokens and key-like strings, user folder paths and the words of the authors' names. Of its 16,182 hits, 16,122 are hashes, git commit ids or a package's name, 34 are file paths, identifiers or a package's name, 16 are e-mail addresses and 10 are version numbers. The e-mail addresses are the NVD's public source address and the placeholder address of the repository's commit. No hit is personal data or a secret. One download step uses fields of personal data: the step of U09 in `docs/DOWNLOADS.md`, `scripts/41_code_sample_commits.py`, takes each commit's author name and e-mail address from the git history of the sampled repositories, so that commits by bots are left out in two variants of the inspection, (a) and (b) of `scripts/42_code_sample_tables.py`. These fields stay in the authors' copy of the table `code_sample_commits`, and a rerun of that step takes them again. Other raw downloads can hold names and e-mail addresses that no script uses, among them the PyPI JSON responses that the steps of U04 keep whole, with their author and maintainer fields; the source distributions of U08, whose metadata can name their authors; and the commit messages that U09 keeps, with the bare clones it makes. No shipped file holds any of these names or addresses.

## Use of language models

The paper declares the use of language models in its preparation, the code of this release included, as below.

During the preparation of this work, the authors used Claude Opus 5.5 (Anthropic) to write and run analysis code, check numbers and edit the text. They used Gemini 4 Neon (Google) for part of the analysis code. Drafts were reviewed with Claude Fable 5.2, ChatGPT 5.4, Gemini 4 Neon and Perplexity with GPT-6.2. Claude Opus 5.5 also made judgements item by item, applying written rules (Section 4.3). The authors reviewed and edited the content and take full responsibility for the content of the published article.

## Terms in the scripts

The comments, docstrings, help texts and strings of the scripts use the terms of the paper and of this release. These are the labels of the printed paper and of `docs/RELEASE_DOCUMENTATION.md`, the tables and sections of the files a script writes, and the labels a script's own docstring defines, such as the review orders R1 to R5 of `scripts/27_review_order_test.py`. Names keep their own form, among them file names that begin with the number of a work step, keys, columns, variables, options and data values. The authors scanned every shipped script for labels of tables, figures, appendices, parts, sections, rules, items and questions, for numbers of work steps, tasks, decisions and questions, for doubled words and for bare tokens of a letter and digits; every hit is a name or one of these terms.

## Seeds of the random draws

Every resampling and random draw of the scripts uses a seed that the code sets. Each script below is given with its seeds, the generator and the lines that set them; the draws of a few examples that a script prints for inspection are among them.

- `scripts/02_parse_advisory_history.py`: 42 (DuckDB's repeatable reservoir sample; line 543).
- `scripts/03_build_advisories_latest.py`: 42 (Python's random.Random; lines 315, 321, 341, 559, 570).
- `scripts/05_nvd.py`: 42 (DuckDB's repeatable reservoir sample; line 1118); 42 (Python's random.Random; lines 766, 789, 796, 799).
- `scripts/06_kev.py`: 42 (DuckDB's repeatable reservoir sample; line 231).
- `scripts/08_pypi_releases.py`: 42 (DuckDB's repeatable reservoir sample; line 284); 42 (Python's random.Random; line 274).
- `scripts/09_record_measures.py`: 42 (Python's random.Random; lines 314, 495).
- `scripts/10_record_tables.py`: 42 (Python's random.Random; lines 715, 750); an eight-digit value written in the script (numpy's default_rng; line 229).
- `scripts/13_load_bigquery_exports.py`: 42 (DuckDB's repeatable reservoir sample; line 390); 42 (Python's random.Random; lines 291, 334).
- `scripts/15_measures_advisory.py`: 42 (DuckDB's repeatable reservoir sample; line 210).
- `scripts/16_range_widened.py`: 42 (Python's random.Random; line 282).
- `scripts/18_measures_tables.py`: an eight-digit value written in the script (numpy's default_rng; line 293).
- `scripts/25_case_v2023.py`: 42 (DuckDB's repeatable reservoir sample; line 174).
- `scripts/26_shocks_2024_2026.py`: 42 (DuckDB's repeatable reservoir sample; line 155).
- `scripts/27_review_order_test.py`: 42 (numpy's default_rng; line 464); 43 (numpy's default_rng; line 492); 44 (numpy's default_rng; line 497); 45 (numpy's default_rng; line 501).
- `scripts/29_exposure_tails.py`: 42 (numpy's default_rng; line 244).
- `scripts/33_events_prior_state.py`: 42 (Python's random.Random; line 339).
- `scripts/34_events_prior_state_tables.py`: 42 (numpy's default_rng; lines 223, 301).
- `scripts/37_record_fragility_to_load.py`: 42 (numpy's default_rng; line 118).
- `scripts/38_cvss4.py`: 42 (Python's random.Random; line 399).
- `scripts/39_code_sample.py`: 42 (Python's random.Random; line 384).
- `scripts/42_code_sample_tables.py`: 7 (Python's random.Random; line 506); 42 (numpy's default_rng; lines 196, 223, 325, 409).
- `scripts/90_evidence_states.py`: 42 (numpy's default_rng; lines 265, 401, 425).
- `scripts/91_inspection.py`: 42 (numpy's default_rng; lines 224, 237, 255, 286, 287).
- `scripts/95_other_sources.py`: 42 (Python's random.Random; line 200); 74 (Python's random.Random; line 259).
- `scripts/98_coverage.py`: 75 (Python's random.Random; line 200).
- `scripts/99e_nvd_index.py`: 76 (Python's random.Random; line 483).
- `scripts/99j_nvd_full.py`: 77 (Python's random.Random; lines 250, 420).
- `scripts/99l_transitions.py`: 77 (numpy's default_rng; line 225).
- `scripts/99q_inspection_nb_and_d1.py`: 42 (numpy's default_rng; line 168).
- `scripts/99z_inspection.py`: 42 (numpy's default_rng; line 77).
- `scripts/99zja_pypi_gap_history.py`: 42 (DuckDB's repeatable reservoir sample; line 212).
- `scripts/99zq_cluster.py`: an eight-digit value written in the script (numpy's default_rng; lines 83, 104, 120).
- `scripts/99zr_version_reach.py`: 42 (Python's random.Random; line 217); an eight-digit value written in the script (numpy's default_rng; line 228).

## Responsible use

The lists of this release name public packages of PyPI and public records only. A package listed as long silent or as slow-linked is listed by a measure of its public record, and the listing makes no judgement of its code or of its maintainers. To report an error in a list, open an issue in the repository (https://github.com/dr0/pypi-vuln-observability/issues).

## Licences, credits and citation

The code is released under the PolyForm Noncommercial License 1.0.0, and the data and the documentation under CC BY 4.0. `LICENSE` says which files each licence covers and gives the required notice, Copyright 2026 dr0. Material taken from the sources below keeps its own licence or terms, and this release adds no terms to it. The file `THIRD_PARTY_NOTICES.md` holds the notice that one of them, the CVE Program, asks a copy to carry, a note on GitLab's licence and a note on the values computed in part from Safety DB. Those values are offered under CC BY-NC-SA 4.0 (https://creativecommons.org/licenses/by-nc-sa/4.0/) where that source's licence reaches them. The repository is https://github.com/dr0/pypi-vuln-observability. Cite the release as `CITATION.cff` gives it.

The derived tables hold values computed from these public sources, each under the licence or terms named:

- GitHub Advisory Database: CC BY 4.0 (https://github.com/github/advisory-database/blob/main/LICENSE.md).
- CVE Program records and identifiers: used under the CVE Terms of Use (https://www.cve.org/Legal/TermsOfUse); MITRE's copyright designation and the terms' "CVE Usage" licence are in `THIRD_PARTY_NOTICES.md`.
- The data that deps.dev (Open Source Insights) generates, on BigQuery: CC BY 4.0 (https://docs.deps.dev/bigquery/v1/).
- National Vulnerability Database (NVD), NIST: public domain, as NIST's page for developers, https://nvd.nist.gov/developers/start-here, states: "All NIST publications are available in the public domain according to Title 17 of the United States Code". This product uses the NVD API but is not endorsed or certified by the NVD (https://nvd.nist.gov/developers/terms-of-use).
- CISA Known Exploited Vulnerabilities catalogue: CC0 (https://github.com/cisagov/kev-data).
- PyPI's public BigQuery tables: CC BY 4.0, as PyPI's documentation links (https://docs.pypi.org/api/bigquery/). PyPI's JSON API: used under PyPI's terms of service (https://policies.python.org/pypi.org/Terms-of-Service/).
- FIRST's CVSS v4.0 calculator (https://github.com/FIRSTdotorg/cvss-v4-calculator): its copyright notice, conditions and disclaimer are copied in the header of `scripts/38_cvss4.py`.

The study also matched packages against these public sources:

- OSV: each record under the licence of its upstream source, as OSV's data sources page lists them (https://google.github.io/osv.dev/data/).
- PyPA Advisory Database: CC BY 4.0 (https://github.com/pypa/advisory-database).
- GitLab's advisory database, open-source edition, the advisories-community repository at https://gitlab.com/gitlab-org/advisories-community: the MIT License, as the repository's licence file states (https://gitlab.com/gitlab-org/advisories-community/-/blob/main/LICENSE); no GitLab record ships, only values computed in part from its records.
- Safety DB's free edition, from https://github.com/pyupio/safety-db: its LICENSE file at the commits read names CC BY-NC 4.0 (https://creativecommons.org/licenses/by-nc/4.0/); its README names CC BY-NC-SA 4.0 (https://creativecommons.org/licenses/by-nc-sa/4.0/); only values computed in part from it ship, as `THIRD_PARTY_NOTICES.md` says.
- The European vulnerability database (EUVD) of the European Union Agency for Cybersecurity, ENISA, at https://euvd.enisa.europa.eu/; its records were taken from its public interface, https://euvdservices.enisa.europa.eu/api/search, and no record ships, only counts and values computed from them.

The inspected packages' source distributions and the commit history of their public repositories were read under each package's own licence.

The study also looked up samples of packages on the package pages of Snyk's commercial vulnerability database (https://security.snyk.io/), in a web browser; only counts from these lookups ship.

## Files and their hashes

`MANIFEST.sha256` holds the SHA-256 of every file of the repository except itself and this README. Its own SHA-256 is `e3c85276051b013319b83f685d4adbc063470fb33e13db6c1968aa4fdcfc3aa1`. To check the files, run sha256sum -c MANIFEST.sha256 from this folder (Git Bash, Linux or macOS). In PowerShell, from this folder, the line below prints the name of each file whose hash differs, and nothing when every file holds. `.gitattributes` turns off git's line-end conversion, so that a checkout keeps the bytes the manifest lists.

```
Get-Content MANIFEST.sha256 | ForEach-Object { $h, $f = $_ -split '  ', 2; if ((Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash -ne $h) { $f } }
```
