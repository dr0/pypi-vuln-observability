# Data dictionary

One section per table of `data/parquet/`: what one record is, the number of records and, for each field, its name, its type as Parquet stores it, its meaning and unit, the script and line that set or define it, and how a missing value is written. A missing value is a Parquet null; the count of records with a null is given, or "no null", or "none in this table" where the meaning names a null case that the table does not hold. A coded field's values are listed after its table, each with the term the paper uses and the count of records. A value such as `none` in a coded field is a code; a missing value is a null. Times are UTC; a year is 365.25 days.

## build_log

One record per table of `data/parquet/` other than this one. Records: 7. Written by `scripts/study_common.py`.

| column | type | meaning | unit | set in | missing |
| --- | --- | --- | --- | --- | --- |
| `table` | VARCHAR | the name of a table of `data/parquet/` |  | `scripts/study_common.py`, line 310 | no null |
| `rows` | BIGINT | the table's number of records | count | `scripts/study_common.py`, line 310 | no null |
| `checksum_content` | VARCHAR | the table's content checksum over every field but the build time, which a rebuild with the same content gives again |  | `scripts/study_common.py`, line 362 | no null |

## case_v2023

One record per package of the deps.dev snapshot of the 2023 cut-off and unit set. Records: 55,039. Written by `scripts/25_case_v2023.py`.

| column | type | meaning | unit | set in | missing |
| --- | --- | --- | --- | --- | --- |
| `package` | VARCHAR | the package's name, normalised as PyPI does |  | `scripts/25_case_v2023.py`, line 60 | no null |
| `unit_set` | VARCHAR | the unit set the record belongs to; the packages of a set are a subset of `all` |  | `scripts/25_case_v2023.py`, line 85 | no null |
| `reach` | BIGINT | the number of packages that depend on the package, directly or not, at the 2023 snapshot | dependent packages | `scripts/25_case_v2023.py`, line 65 | no null |
| `reach_percentile` | DOUBLE | the share of packages with at least one dependent whose reach is at or below this package's (cumulative distribution) | share from 0 to 1 | `scripts/25_case_v2023.py`, line 65 | no null |
| `material_exposure` | BOOLEAN | reach at or above the 90th percentile of the packages with at least one dependent (material exposure) | true or false | `scripts/25_case_v2023.py`, line 65 | no null |
| `n_advisories` | BIGINT | the advisories naming the package at the 2023 cut-off that the slow-link clause counts; 0 when none, also for a package examined only through an earlier revision of an advisory; the slow-link and unscored clauses are then not tested (4 packages in unit set `all`, all 4 in the strong class) | count | `scripts/25_case_v2023.py`, line 66 | no null |
| `median_review_lag_days` | DOUBLE | the median link lag of those advisories, from publication to the link or the end of the cut-off day; null when the package has no advisory or none has a lag (published before 15 February 2022) | days | `scripts/study_rules.py`, line 252 | null (54,549 records) |
| `n_widened_ranges` | BIGINT | the advisory and package pairs of measures_advisory whose range was widened by the 2023 cut-off | count | `scripts/25_case_v2023.py`, line 67 | no null |
| `n_unscored_30d_any` | BIGINT | the advisories of the unscored clause: reviewed and not withdrawn, with 30 days after publication before the cut-off, and no score from any source within 30 days | count | `scripts/study_rules.py`, line 270 | no null |
| `age_years` | DOUBLE | the time from the package's first upload to the 2023 cut-off | years of 365.25 days | `scripts/25_case_v2023.py`, line 68 | no null |
| `never_examined` | BOOLEAN | the long-silent clause: no reviewed, non-withdrawn advisory names the package at any revision by the cut-off, and its first upload is five years or more before it | true or false | `scripts/study_rules.py`, line 302 | no null |
| `young_silent` | BOOLEAN | silent at the cut-off, with a first upload less than five years before it (young silent) | true or false | `scripts/study_rules.py`, line 304 | no null |
| `slow_link_not_assessed` | BOOLEAN | the package has advisories but none with a link lag (they were published before 15 February 2022), so the slow-link clause is not tested; the class follows the other clauses and is strong when none holds (224 packages in unit set `all`, 191 of them strong) | true or false | `scripts/25_case_v2023.py`, line 72 | no null |
| `no_first_upload` | BOOLEAN | silent at the cut-off, with no first upload time in the PyPI release data | true or false | `scripts/study_rules.py`, line 306 | no null |
| `knowledge_class` | VARCHAR | the knowledge class |  | `scripts/study_rules.py`, line 310 | no null |
| `case` | VARCHAR | the case, from material exposure and the knowledge class |  | `scripts/study_rules.py`, line 316 | no null |
| `clause` | VARCHAR | the clauses that hold, joined by a semicolon |  | `scripts/25_case_v2023.py`, line 80 | no null |
| `first_upload_time` | TIMESTAMP WITH TIME ZONE | the time of the package's first upload to PyPI | UTC timestamp | `scripts/25_case_v2023.py`, line 68 | no null |
| `latest_record_date` | TIMESTAMP WITH TIME ZONE | the date of the latest record any clause used; null when no clause used a record | UTC timestamp | `scripts/25_case_v2023.py`, line 74 | null (54,108 records) |

Values of the coded fields of case_v2023:

- `unit_set`: `all` every package of the 2023 snapshot (48,637); `p90` reach at or above the 90th percentile (4,915); `top1000` the 1,000 packages of largest reach, ties at the 1,000th included (1,000); `p99` reach at or above the 99th percentile (487).
- `knowledge_class`: `not assessed` not assessed (young silent, or silent with no first upload) (31,354); `weak` weak class (22,963); `strong` strong class (722).
- `case`: `not assessed` not assessed (31,354); `learn` learn (15,293); `caution` caution (7,670); `manage` manage (568); `monitor` monitor (154).
- `clause`: `none` no clause (32,076); `never examined` the long-silent clause (22,744); `an advisory unscored at 30 days` the unscored clause (167); `median review lag above 14 days` the slow-link clause (41); `a widened range` the widened-range clause (7); `a widened range; an advisory unscored at 30 days` the widened-range clause and the unscored clause (2); `median review lag above 14 days; an advisory unscored at 30 days` the slow-link clause and the unscored clause (2).

## events_prior_state

One record per event and package named by the event's advisories. Records: 89. Written by `scripts/33_events_prior_state.py`.

| column | type | meaning | unit | set in | missing |
| --- | --- | --- | --- | --- | --- |
| `event_class` | VARCHAR | the event's group |  | `scripts/33_events_prior_state.py`, line 8 | no null |
| `cve_id` | VARCHAR | the event's CVE |  | `scripts/33_events_prior_state.py`, line 8 | no null |
| `event_day` | DATE | the KEV listing's date added, or the day of the link for a critical late link | date | `scripts/33_events_prior_state.py`, line 11 | no null |
| `package` | VARCHAR | the package's name, normalised as PyPI does |  | `scripts/33_events_prior_state.py`, line 10 | no null |
| `mapped_before` | VARCHAR | whether a revision carrying the CVE named the package before the event day |  | `scripts/33_events_prior_state.py`, line 194 | no null |
| `held_before` | BOOLEAN | the record held the CVE before the event day: a revision carried it, or the NVD had published it | true or false | `scripts/33_events_prior_state.py`, line 204 | no null |
| `scored_before` | VARCHAR | the sources that had scored the CVE before the event day: NIST and CNA from the NVD's change history, github_advisory from a GitHub-reviewed revision with a CVSS vector |  | `scripts/33_events_prior_state.py`, line 52 | no null |
| `score_category_before` | VARCHAR | the CVSS rating of the latest score held before the event day |  | `scripts/33_events_prior_state.py`, line 232 | no null |
| `score_category_source` | VARCHAR | the source of that score; null when no score was held |  | `scripts/33_events_prior_state.py`, line 232 | null (1 record) |
| `scored_nist_before` | BOOLEAN | NIST had scored the CVE in the NVD's change history before the event day | true or false | `scripts/33_events_prior_state.py`, line 219 | no null |
| `scored_cna_before` | BOOLEAN | any source of the NVD's change history other than NIST had scored the CVE before the event day; the name CNA stands for every such source | true or false | `scripts/33_events_prior_state.py`, line 220 | no null |
| `scored_github_before` | BOOLEAN | a GitHub-reviewed revision with a CVSS vector existed before the event day | true or false | `scripts/33_events_prior_state.py`, line 257 | no null |
| `first_score_source` | VARCHAR | for a critical late link, the source of the CVE's first score; null for a KEV listing |  | `scripts/33_events_prior_state.py`, line 122 | null (23 records) |
| `nvd_layer` | VARCHAR | where the NVD record of the CVE was taken from |  | `scripts/33_events_prior_state.py`, line 198 | no null |
| `prior_vintage` | VARCHAR | `V2023` when the event day is after the 2023 cut-off, so the package has a case at the 2023 snapshot; else `none` |  | `scripts/33_events_prior_state.py`, line 242 | no null |
| `never_examined_v2023` | BOOLEAN | the package's long-silent clause at the 2023 cut-off (case_v2023, unit set all); null when prior_vintage is none | true or false | `scripts/33_events_prior_state.py`, line 259 | null (9 records) |
| `material_exposure_v2023` | BOOLEAN | the package's material exposure at the 2023 snapshot; null when prior_vintage is none or the package is absent from that snapshot | true or false | `scripts/33_events_prior_state.py`, line 260 | null (48 records) |
| `knowledge_class_v2023` | VARCHAR | the package's knowledge class at the 2023 snapshot; null when prior_vintage is none or the package is absent from that snapshot |  | `scripts/33_events_prior_state.py`, line 260 | null (48 records) |
| `case_v2023` | VARCHAR | the package's case at the 2023 snapshot; null when prior_vintage is none |  | `scripts/33_events_prior_state.py`, line 261 | null (9 records) |
| `other_advisory_before` | BOOLEAN | an advisory not carrying this CVE named the package before the earlier of this CVE's first revision naming it and the event day | true or false | `scripts/33_events_prior_state.py`, line 238 | no null |
| `first_advisory_for_package` | BOOLEAN | no such other advisory: the event's advisory was the package's first | true or false | `scripts/33_events_prior_state.py`, line 262 | no null |
| `kind` | VARCHAR | the event's kind, from mapped_before, scored_before and score_category_before as the table holds them (before the rule of 15 February 2022, see the note below) |  | `scripts/33_events_prior_state.py`, line 245 | no null |
| `first_revision_time` | TIMESTAMP WITH TIME ZONE | the commit time of the first revision carrying the CVE | UTC timestamp | `scripts/33_events_prior_state.py`, line 241 | no null |
| `days_held_before_event` | DOUBLE | the time from first_revision_time to 00:00 UTC of the event day; negative when the first revision came after | days | `scripts/33_events_prior_state.py`, line 264 | no null |
| `latest_prior_record_time` | TIMESTAMP WITH TIME ZONE | the latest record time the prior state used (revisions and scores dated before the event day) | UTC timestamp | `scripts/33_events_prior_state.py`, line 265 | no null |

The table holds the events as built from the advisory database's version history. For an event dated on or before 15 February 2022, the day that history starts, the values the paper prints apply the rule of `scripts/99zi_prehistory.py`: the record of the day before is taken from the advisory's own fields. The package is named when an advisory carrying the CVE, published before the event day and not withdrawn by then, names it at its latest revision; the CVE is scored when the NVD's first score from any source came before the event day; the kind follows from these as above, and the days held run from the earliest publication of an advisory carrying the CVE. The table is not changed by the rule. Its 23 KEV listings hold the kinds known 15, unknown known 7 and known, scored below the threshold 1, with a median of 14.09 days held; under the rule they are known 17, unknown known 5 and known, scored below the threshold 1, with a median of 27.35 days held, the values printed (`values/values.json`: events.prehistory.kev.kind.known.rule, events.prehistory.kev.kind.unknown_known.rule, events.prehistory.kev.kind.judged_negligible.rule, events.prehistory.kev.held.median.rule).

Values of the coded fields of events_prior_state:

- `event_class`: `severe_late` a critical late link: a first score of 9.0 or more from any source, the package linked more than 30 days after publication (66); `kev` a KEV listing (23).
- `mapped_before`: `no` not named (73); `yes` named: a reviewed revision named the package (16).
- `scored_before`: `CNA` a source of the NVD's change history other than NIST (38); `NIST` NIST (20); `CNA and github_advisory` a source of the NVD's change history other than NIST, GitHub's reviewed advisory (10); `NIST and CNA` NIST, a source of the NVD's change history other than NIST (7); `NIST, CNA and github_advisory` NIST, a source of the NVD's change history other than NIST, GitHub's reviewed advisory (7); `NIST and github_advisory` NIST, GitHub's reviewed advisory (4); `github_advisory` GitHub's reviewed advisory (2); `neither` no source (1).
- `score_category_before`: `critical` critical (9.0 to 10.0) (61); `high` high (7.0 to 8.9) (25); `medium` medium (4.0 to 6.9) (2); `no score` no source had scored (1).
- `score_category_source`: `CNA` a source of the NVD's change history other than NIST (43); `NIST` NIST (25); `github_advisory` GitHub's reviewed advisory (20).
- `first_score_source`: `NVD CNA` another source of the NVD's change history (47); `advisory` the first advisory revision carrying a CVSS vector of any version (13); `NVD NIST` NIST, in the NVD's change history (6).
- `nvd_layer`: `raw` the NVD's record and change history as fetched (89).
- `prior_vintage`: `V2023` after the 2023 cut-off (80); `none` on or before the 2023 cut-off: no case (9).
- `knowledge_class_v2023`: `weak` weak class (21); `strong` strong class (12); `not assessed` not assessed (young silent, or silent with no first upload) (8).
- `case_v2023`: `absent from the V2023 snapshot` the package is absent from the 2023 snapshot (39); `learn` learn (13); `caution` caution (8); `manage` manage (8); `not assessed` not assessed (8); `monitor` monitor (4).
- `kind`: `unknown known` unknown known: held, and not named or named and unscored (73); `known` known: named, and scored high or critical (15); `judged negligible` known, scored below the threshold: named, and scored low or medium (1).

## exposure_shape

One record per advisory and package of measures_advisory with reach above zero and a link measure. Records: 3,709. Written by `scripts/29_exposure_tails.py`.

| column | type | meaning | unit | set in | missing |
| --- | --- | --- | --- | --- | --- |
| `ghsa_id` | VARCHAR | the advisory's GitHub identifier |  | `scripts/29_exposure_tails.py`, line 131 | no null |
| `package` | VARCHAR | the package's name, normalised as PyPI does |  | `scripts/29_exposure_tails.py`, line 131 | no null |
| `pub_year` | INTEGER | the year of the advisory's own publication date |  | `scripts/29_exposure_tails.py`, line 131 | no null |
| `d` | BIGINT | the pair's reach at the snapshot used (measures_advisory.d_transitive) | dependent packages | `scripts/29_exposure_tails.py`, line 131 | no null |
| `e_map` | DOUBLE | dependent-days before the link (measures_advisory.e1) | dependent-days | `scripts/29_exposure_tails.py`, line 131 | no null |
| `e_score_any` | DOUBLE | dependent-days before a score from any source (measures_advisory.e2_any); null unless cve_class is nvd_record | dependent-days | `scripts/29_exposure_tails.py`, line 131 | null (290 records) |
| `e_score_nist` | DOUBLE | dependent-days before NIST's score (measures_advisory.e2_nist); null unless cve_class is nvd_record | dependent-days | `scripts/29_exposure_tails.py`, line 131 | null (290 records) |
| `w_map_eff` | DOUBLE | the days before the link, at most the horizon | days | `scripts/29_exposure_tails.py`, line 132 | no null |
| `w_unscored_any` | DOUBLE | the days before a score from any source, at most the horizon (measures_advisory.w_unscored_any_days) | days | `scripts/29_exposure_tails.py`, line 132 | null (290 records) |
| `w_unscored_nist` | DOUBLE | the days before NIST's score, at most the horizon (measures_advisory.w_unscored_nist_days) | days | `scripts/29_exposure_tails.py`, line 133 | null (290 records) |
| `d_pkg` | BIGINT | the package's reach at the 2026 snapshot | dependent packages | `scripts/29_exposure_tails.py`, line 128 | no null |
| `e_pkg` | DOUBLE | the sum of e_map over the package's records | dependent-days | `scripts/29_exposure_tails.py`, line 128 | no null |
| `age_years` | DOUBLE | the time from the package's first upload to the pair's publication time | years of 365.25 days | `scripts/29_exposure_tails.py`, line 134 | no null |
| `n_advisories_pkg` | BIGINT | the package's records in this table | count | `scripts/29_exposure_tails.py`, line 128 | no null |
| `releases_2023_2026` | BIGINT | the package's releases uploaded from 1 January 2023 to the 2026 cut-off | count | `scripts/29_exposure_tails.py`, line 135 | no null |
| `cvss_version` | VARCHAR | the CVSS vectors on the advisory's last revision at or before the 2026 cut-off |  | `scripts/29_exposure_tails.py`, line 115 | no null |
| `severity_category` | VARCHAR | the CVSS rating of the advisory's score: the v3 vector by the CVSS 3.1 formula, else the v4 vector by FIRST's rule |  | `scripts/29_exposure_tails.py`, line 118 | no null |
| `severity_source` | VARCHAR | the vector the rating came from |  | `scripts/29_exposure_tails.py`, line 118 | no null |

Values of the coded fields of exposure_shape:

- `cvss_version`: `v3` a CVSS v3 vector only (2,326); `v3+v4` both (683); `v4` a CVSS v4 vector only (626); `none` no CVSS v3 or v4 vector (74).
- `severity_category`: `high` high (7.0 to 8.9) (1,508); `medium` medium (4.0 to 6.9) (1,471); `critical` critical (9.0 to 10.0) (409); `low` low (0.1 to 3.9) (240); `unclassified` no readable score (74); `none` none (0.0) (7).
- `severity_source`: `v3` the v3 vector (3,009); `v4` the v4 vector (no v3 vector) (626); `none` no vector (74).

## measures_advisory

One record per advisory and package, for advisories published from 2023 to the 2026 cut-off by their own publication date and not withdrawn. Records: 4,517. Written by `scripts/15_measures_advisory.py` and `scripts/16_range_widened.py`.

| column | type | meaning | unit | set in | missing |
| --- | --- | --- | --- | --- | --- |
| `ghsa_id` | VARCHAR | the advisory's GitHub identifier |  | `scripts/15_measures_advisory.py`, line 63 | no null |
| `package` | VARCHAR | a package the advisory names at its latest revision, normalised as PyPI does |  | `scripts/15_measures_advisory.py`, line 63 | no null |
| `t_pub` | TIMESTAMP WITH TIME ZONE | the pair's publication time: the earliest of GitHub's published time, its NVD publication field and the NVD's publication date | UTC timestamp | `scripts/03_build_advisories_latest.py`, line 15 | no null |
| `t_map` | TIMESTAMP WITH TIME ZONE | the time of the advisory's first reviewed revision naming a package | UTC timestamp | `scripts/03_build_advisories_latest.py`, line 20 | no null |
| `t_map_eff` | TIMESTAMP WITH TIME ZONE | the package's link time: the earliest reviewed revision naming the package across the advisories carrying its CVE, withdrawn twins included; null when not linked by the 2026 cut-off | UTC timestamp | `scripts/03_build_advisories_latest.py`, line 37 | none in this table |
| `pub_year` | INTEGER | the year of the advisory's own publication date (GitHub's earliest published time at or before the 2026 cut-off) |  | `scripts/study_rules.py`, line 129 | no null |
| `pub_half_2026` | VARCHAR | for an advisory of 2026, the half of the year by its own publication date; null for the other years |  | `scripts/study_rules.py`, line 129 | null (1,975 records) |
| `horizon_days` | DOUBLE | the horizon H: 365 days, or the time from t_pub to 00:00 UTC of the day after the 2026 cut-off when shorter | days | `scripts/09_record_measures.py`, line 180 | no null |
| `snapshot_role_used` | VARCHAR | the deps.dev snapshot whose reach the record uses: the 2023 snapshot for advisories of 2023, the 2026 snapshot otherwise |  | `scripts/15_measures_advisory.py`, line 72 | no null |
| `d_transitive_v2023` | BIGINT | the package's reach at the 2023 snapshot; 0 when absent from it | dependent packages | `scripts/15_measures_advisory.py`, line 73 | no null |
| `d_transitive_v2026` | BIGINT | the package's reach at the 2026 snapshot; 0 when absent from it | dependent packages | `scripts/15_measures_advisory.py`, line 73 | no null |
| `d_transitive` | BIGINT | the package's reach D at the snapshot used; 0 when absent from it | dependent packages | `scripts/15_measures_advisory.py`, line 86 | no null |
| `d_direct` | BIGINT | the package's direct dependents at the snapshot used; 0 when absent from it | dependent packages | `scripts/15_measures_advisory.py`, line 87 | no null |
| `reach_missing` | BOOLEAN | the package is absent from the snapshot used | true or false | `scripts/15_measures_advisory.py`, line 87 | no null |
| `reach_p90` | BOOLEAN | D at or above the 90th percentile of the snapshot used | true or false | `scripts/15_measures_advisory.py`, line 88 | no null |
| `w_map_eff_days` | DOUBLE | the time from t_pub to t_map_eff, 0 when the link came first, H when not linked by the cut-off; no cap; null when t_pub is before 15 February 2022 07:07:48 UTC | days | `scripts/15_measures_advisory.py`, line 76 | null (5 records) |
| `e1` | DOUBLE | dependent-days before the link: D times the smaller of w_map_eff_days and H | dependent-days | `scripts/15_measures_advisory.py`, line 90 | null (5 records) |
| `e1_direct` | DOUBLE | the same with direct dependents | dependent-days | `scripts/15_measures_advisory.py`, line 91 | null (5 records) |
| `denom` | DOUBLE | D times H, the dependent-days of the horizon | dependent-days | `scripts/15_measures_advisory.py`, line 92 | no null |
| `denom_direct` | DOUBLE | the same with direct dependents | dependent-days | `scripts/15_measures_advisory.py`, line 92 | no null |
| `cve_class` | VARCHAR | the CVE's NVD record class (measures_record.cve_class) |  | `scripts/09_record_measures.py`, line 35 | no null |
| `w_unscored_any_days` | DOUBLE | the time from t_pub to the first score from any source, at most H; H when none by the cut-off; null unless cve_class is nvd_record | days | `scripts/09_record_measures.py`, line 37 | null (362 records) |
| `w_unscored_nist_days` | DOUBLE | the same for NIST's first score | days | `scripts/09_record_measures.py`, line 45 | null (362 records) |
| `e2_any` | DOUBLE | dependent-days before a score from any source: D times w_unscored_any_days | dependent-days | `scripts/15_measures_advisory.py`, line 94 | null (362 records) |
| `e2_nist` | DOUBLE | dependent-days before NIST's score: D times w_unscored_nist_days | dependent-days | `scripts/15_measures_advisory.py`, line 94 | null (362 records) |
| `censored_30d` | BOOLEAN | the advisory lacks 30 days after publication before the cut-off: true unless both its own publication date and t_pub are 30 days or more before the 2026 cut-off | true or false | `scripts/study_rules.py`, line 71 | no null |
| `unscored_30d_any` | BOOLEAN | no score from any source within 30 days of t_pub; null unless cve_class is nvd_record and censored_30d is false | true or false | `scripts/15_measures_advisory.py`, line 96 | null (699 records) |
| `unscored_30d_nist` | BOOLEAN | the same for NIST's score | true or false | `scripts/15_measures_advisory.py`, line 97 | null (699 records) |
| `range_widened` | BOOLEAN | a revision from the t_map revision to the 2026 cut-off holds a release of the package outside the releases of every earlier revision from t_map on (the widened-range rule) | true or false | `scripts/16_range_widened.py`, line 13 | no null |
| `first_range_change` | TIMESTAMP WITH TIME ZONE | the commit time of the first widening revision; null when the range was not widened | UTC timestamp | `scripts/16_range_widened.py`, line 19 | null (4,376 records) |
| `versions_entered` | BIGINT | the releases the first widening revision added; 0 when the range was not widened | count | `scripts/16_range_widened.py`, line 20 | no null |
| `e3_upper` | DOUBLE | D times the days from t_map to first_range_change, capped at the end of the horizon; 0 when the range was not widened | dependent-days | `scripts/16_range_widened.py`, line 20 | no null |

Values of the coded fields of measures_advisory:

- `pub_half_2026`: `from_2026-04-15` 2026 from 15 April (1,937); `before_2026-04-15` 2026 before 15 April (605).
- `snapshot_role_used`: `V2026` the 2026 snapshot (3,963); `V2023` the 2023 snapshot (554).
- `cve_class`: `nvd_record` a CVE with an NVD record (4,155); `no_cve` no CVE (350); `no_nvd_record` a CVE without an NVD record (12).

## measures_record

One record per advisory with a PyPI package at its latest revision, withdrawn advisories included. Records: 6,808. Written by `scripts/09_record_measures.py`.

| column | type | meaning | unit | set in | missing |
| --- | --- | --- | --- | --- | --- |
| `ghsa_id` | VARCHAR | the advisory's GitHub identifier |  | `scripts/09_record_measures.py`, line 7 | no null |
| `package` | VARCHAR | the first package of the advisory's sorted package list at its latest revision |  | `scripts/09_record_measures.py`, line 11 | no null |
| `n_packages` | INTEGER | the number of packages the advisory names at its latest revision | count | `scripts/09_record_measures.py`, line 11 | no null |
| `t_pub` | TIMESTAMP WITH TIME ZONE | the publication time: the earliest of GitHub's published time, its NVD publication field and the NVD's publication date | UTC timestamp | `scripts/03_build_advisories_latest.py`, line 15 | no null |
| `t_map` | TIMESTAMP WITH TIME ZONE | the time of the advisory's first reviewed revision naming a package; null when none | UTC timestamp | `scripts/03_build_advisories_latest.py`, line 20 | none in this table |
| `t_map_cve` | TIMESTAMP WITH TIME ZONE | the earliest t_map over the advisories carrying the same CVE, kept for the earlier definition; null when the CVE is not shared or no other advisory has a t_map | UTC timestamp | `scripts/03_build_advisories_latest.py`, line 32 | null (6,436 records) |
| `cve_shared` | BOOLEAN | the CVE is carried by more than one advisory | true or false | `scripts/03_build_advisories_latest.py`, line 31 | no null |
| `t_map_eff` | TIMESTAMP WITH TIME ZONE | the advisory's link time: the earliest link of its packages; null when not linked by the 2026 cut-off | UTC timestamp | `scripts/09_record_measures.py`, line 12 | none in this table |
| `horizon_days` | DOUBLE | the horizon H: 365 days, or the time from t_pub to 00:00 UTC of the day after the 2026 cut-off when shorter | days | `scripts/09_record_measures.py`, line 14 | no null |
| `w_map_days` | DOUBLE | the time from t_pub to t_map_eff, 0 when the link came first, H when not linked; no cap; null when t_pub is before 15 February 2022 07:07:48 UTC | days | `scripts/09_record_measures.py`, line 16 | null (1,801 records) |
| `w_map_days_own` | DOUBLE | the same from the advisory's own t_map | days | `scripts/09_record_measures.py`, line 19 | null (1,801 records) |
| `unmapped_at_vintage` | BOOLEAN | the advisory is not linked by the 2026 cut-off (t_map_eff is null) | true or false | `scripts/09_record_measures.py`, line 276 | no null |
| `t_first_fix` | TIMESTAMP WITH TIME ZONE | the earliest upload of a release that is not yanked, uploaded by the 2026 cut-off, whose version equals as a PEP 440 version a fixed version the advisory's ranges name; null when none | UTC timestamp | `scripts/09_record_measures.py`, line 20 | null (1,328 records) |
| `fix_lead_days` | DOUBLE | the time from t_pub to t_first_fix | days | `scripts/09_record_measures.py`, line 28 | null (1,328 records) |
| `fix_named` | BOOLEAN | the advisory's ranges name at least one fixed version | true or false | `scripts/09_record_measures.py`, line 29 | no null |
| `fix_version_not_found` | BOOLEAN | fixed versions are named and none matches a release with an upload time | true or false | `scripts/09_record_measures.py`, line 30 | no null |
| `fix_partly_found` | BOOLEAN | some named fixed versions match a release and others do not | true or false | `scripts/09_record_measures.py`, line 31 | no null |
| `fix_yanked_skipped` | BOOLEAN | a yanked matching release uploaded by the cut-off, and before t_first_fix or with t_first_fix null, was passed over | true or false | `scripts/09_record_measures.py`, line 32 | no null |
| `fix_after_vintage` | BOOLEAN | matching releases that are not yanked exist, and all were uploaded after the 2026 cut-off | true or false | `scripts/09_record_measures.py`, line 34 | no null |
| `cve_class` | VARCHAR | the CVE's NVD record class |  | `scripts/09_record_measures.py`, line 35 | no null |
| `first_cvss_source_kind` | VARCHAR | how the NVD's first score time was found; null unless cve_class is nvd_record |  | `scripts/05_nvd.py`, line 49 | null (425 records) |
| `t_score_github` | TIMESTAMP WITH TIME ZONE | the time of the first reviewed revision carrying GitHub's score; null when no reviewed revision carries one by the cut-off | UTC timestamp | `scripts/09_record_measures.py`, line 42 | null (301 records) |
| `first_score_any_source` | VARCHAR | the source of the first score from any source; null when cve_class is not nvd_record or no source scored by the cut-off |  | `scripts/09_record_measures.py`, line 262 | null (425 records) |
| `w_unscored_any_days` | DOUBLE | the time from t_pub to the first score from any source (the NVD's or GitHub's), at most H; H when none by the cut-off; null unless cve_class is nvd_record | days | `scripts/09_record_measures.py`, line 37 | null (425 records) |
| `w_unscored_nist_days` | DOUBLE | the same for NIST's first score | days | `scripts/09_record_measures.py`, line 45 | null (425 records) |
| `unscored_any_at_vintage` | BOOLEAN | no source had scored the CVE by the 2026 cut-off; null unless cve_class is nvd_record | true or false | `scripts/09_record_measures.py`, line 267 | null (425 records) |
| `unscored_nist_at_vintage` | BOOLEAN | NIST had not scored the CVE by the 2026 cut-off; null unless cve_class is nvd_record | true or false | `scripts/09_record_measures.py`, line 267 | null (425 records) |
| `censored_30d` | BOOLEAN | the advisory lacks 30 days after publication before the cut-off: true unless both its own publication date and t_pub are 30 days or more before the 2026 cut-off | true or false | `scripts/study_rules.py`, line 71 | no null |
| `vuln_status_v2026` | VARCHAR | the NVD status of the CVE at the 2026 cut-off: the last status set by a dated status change at or before it, else the status of the record as fetched after the cut-off; of the 6,216 records of the table `nvd_cve`, which the download steps build and the release does not hold, 0 take it from a dated status change and 6,216 from the record as fetched; null unless cve_class is nvd_record |  | `scripts/05_nvd.py`, line 41 | null (425 records) |
| `n_range_revisions` | BIGINT | the revisions after t_map whose affected ranges differ from the revision before | count | `scripts/03_build_advisories_latest.py`, line 24 | no null |
| `cve_alias_dropped` | BOOLEAN | the latest revision carries no CVE alias although an earlier one did | true or false | `scripts/03_build_advisories_latest.py`, line 13 | no null |
| `withdrawn` | BOOLEAN | the advisory is withdrawn at its latest revision | true or false | `scripts/03_build_advisories_latest.py`, line 28 | no null |
| `pub_year` | INTEGER | the year of the advisory's own publication date (GitHub's earliest published time at or before the 2026 cut-off) |  | `scripts/study_rules.py`, line 129 | no null |
| `pub_half_2026` | VARCHAR | for an advisory of 2026, the half of the year by its own publication date; null for the other years |  | `scripts/study_rules.py`, line 129 | null (4,204 records) |

Values of the coded fields of measures_record:

- `cve_class`: `nvd_record` a CVE with an NVD record (6,383); `no_cve` no CVE (412); `no_nvd_record` a CVE without an NVD record (13).
- `first_cvss_source_kind`: `history` a change-history event that adds a CVSS score (5,997); `record_fallback` no such event; the record carries a score and was published before 2015: its publication date (370); `none` no score (16).
- `first_score_any_source`: `cna` the reporting organisation's or another NVD source's score came first (2,386); `nist` NIST's score came first (2,269); `github` GitHub's score on its reviewed advisory came first (1,728).
- `vuln_status_v2026`: `Modified` the NVD's status "Modified" (3,164); `Analyzed` the NVD's status "Analyzed" (1,883); `Deferred` the NVD's status "Deferred" (1,043); `Awaiting Analysis` the NVD's status "Awaiting Analysis" (219); `Rejected` the NVD's status "Rejected" (43); `Undergoing Analysis` the NVD's status "Undergoing Analysis" (31).
- `pub_half_2026`: `from_2026-04-15` 2026 from 15 April (1,992); `before_2026-04-15` 2026 before 15 April (612).

## never_examined

One record per long-silent package at or above a reach threshold, cut-off and threshold kind. Records: 11,879. Written by `scripts/17_never_examined.py`.

| column | type | meaning | unit | set in | missing |
| --- | --- | --- | --- | --- | --- |
| `package` | VARCHAR | the package's name, normalised as PyPI does |  | `scripts/17_never_examined.py`, line 8 | no null |
| `vintage` | VARCHAR | the cut-off |  | `scripts/17_never_examined.py`, line 8 | no null |
| `threshold_kind` | VARCHAR | the reach threshold |  | `scripts/17_never_examined.py`, line 16 | no null |
| `threshold` | DOUBLE | the threshold's value of reach at that snapshot | dependent packages | `scripts/17_never_examined.py`, line 97 | no null |
| `n_dependents_transitive` | BIGINT | the package's reach at the snapshot of the cut-off | dependent packages | `scripts/17_never_examined.py`, line 98 | no null |
| `n_dependents_direct` | BIGINT | the package's direct dependents at that snapshot | dependent packages | `scripts/17_never_examined.py`, line 98 | no null |
| `first_upload_time` | TIMESTAMP WITH TIME ZONE | the time of the package's first upload to PyPI, five years or more before the cut-off | UTC timestamp | `scripts/17_never_examined.py`, line 13 | no null |
| `age_years` | DOUBLE | the time from the first upload to the cut-off | years of 365.25 days | `scripts/17_never_examined.py`, line 99 | no null |

Values of the coded fields of never_examined:

- `vintage`: `V2026` the 2026 cut-off (7,634); `V2023` the 2023 cut-off (4,245).
- `threshold_kind`: `p90` the 90th percentile of reach (9,626); `top1000` the reach of the 1,000th package, ties included (1,321); `p99` the 99th percentile of reach (932).

## shocks

One record per package of case_v2023 (unit set all) and shock: a CVE whose first advisory naming the package was published from 1 January 2024 to the 2026 cut-off, or such an advisory without a CVE. Records: 2,285. Written by `scripts/26_shocks_2024_2026.py`.

| column | type | meaning | unit | set in | missing |
| --- | --- | --- | --- | --- | --- |
| `package` | VARCHAR | the package's name, normalised as PyPI does |  | `scripts/26_shocks_2024_2026.py`, line 7 | no null |
| `shock_id` | VARCHAR | the CVE, or the advisory's GitHub identifier when it carries no CVE |  | `scripts/26_shocks_2024_2026.py`, line 53 | no null |
| `no_cve` | BOOLEAN | the shock is an advisory without a CVE | true or false | `scripts/26_shocks_2024_2026.py`, line 53 | no null |
| `ghsa_id` | VARCHAR | the first advisory naming the package for this shock (ties by identifier) |  | `scripts/26_shocks_2024_2026.py`, line 54 | no null |
| `t_pub` | TIMESTAMP WITH TIME ZONE | that advisory's publication time | UTC timestamp | `scripts/26_shocks_2024_2026.py`, line 54 | no null |
| `t_map_eff` | TIMESTAMP WITH TIME ZONE | the package's link time from measures_advisory; null when not linked by the cut-off | UTC timestamp | `scripts/26_shocks_2024_2026.py`, line 61 | none in this table |
| `first_cvss_time_any` | TIMESTAMP WITH TIME ZONE | the NVD's first score time from any source; null when none or the NVD record is not readable | UTC timestamp | `scripts/05_nvd.py`, line 44 | null (191 records) |
| `first_cvss_time_nist` | TIMESTAMP WITH TIME ZONE | the NVD's first score time from NIST; null when none or the NVD record is not readable | UTC timestamp | `scripts/05_nvd.py`, line 50 | null (1,453 records) |
| `kev` | BOOLEAN | the CVE or the advisory is in CISA's KEV catalogue | true or false | `scripts/26_shocks_2024_2026.py`, line 64 | no null |
| `d_v2023` | BIGINT | the package's reach at the 2023 snapshot | dependent packages | `scripts/26_shocks_2024_2026.py`, line 60 | no null |
| `w_map_eff_days` | DOUBLE | the days before the link (measures_advisory.w_map_eff_days) | days | `scripts/26_shocks_2024_2026.py`, line 64 | no null |
| `w_unscored_any_days` | DOUBLE | the days before a score from any source (measures_advisory) | days | `scripts/26_shocks_2024_2026.py`, line 64 | null (179 records) |
| `w_unscored_nist_days` | DOUBLE | the days before NIST's score (measures_advisory) | days | `scripts/26_shocks_2024_2026.py`, line 64 | null (179 records) |
| `horizon_days` | DOUBLE | the horizon H (measures_advisory) | days | `scripts/26_shocks_2024_2026.py`, line 65 | no null |
| `cve_class` | VARCHAR | the CVE's NVD record class (measures_advisory) |  | `scripts/26_shocks_2024_2026.py`, line 65 | no null |
| `e_map` | DOUBLE | dependent-days before the link at the 2023 reach: d_v2023 times the smaller of w_map_eff_days and H | dependent-days | `scripts/26_shocks_2024_2026.py`, line 66 | no null |
| `e_score_any` | DOUBLE | dependent-days before a score from any source: d_v2023 times w_unscored_any_days | dependent-days | `scripts/26_shocks_2024_2026.py`, line 67 | null (179 records) |
| `e_score_nist` | DOUBLE | dependent-days before NIST's score: d_v2023 times w_unscored_nist_days | dependent-days | `scripts/26_shocks_2024_2026.py`, line 67 | null (179 records) |

Values of the coded fields of shocks:

- `cve_class`: `nvd_record` a CVE with an NVD record (2,106); `no_cve` no CVE (169); `no_nvd_record` a CVE without an NVD record (10).
