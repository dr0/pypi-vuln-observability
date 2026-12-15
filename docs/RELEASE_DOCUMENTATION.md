# Release documentation: thresholds, coverage, inspection, events, further measures, judgements, data rules and inputs, rules that change data, and changes

These parts hold the detail that the paper cites as Part R1 to Part R9: thresholds (Part R1), record coverage (Part R2), the inspection sample (Part R3), events (Part R4), further measures (Part R5), judgements made item by item (Part R6), the checks of the processed data and the study inputs (Part R7), the rules that change data (Part R8) and the changes (Part R9). Each number in them is the value that the release's values file holds under the same name.

## Part R1. Thresholds

**Table R1.1.** Thresholds of the study, the unit each refers to and the section that uses it

| Threshold | Value | Unit it refers to | Used in |
| --- | --- | --- | --- |
| Cut-off dates | 31 December 2023; 31 October 2026 | the record and the dependency snapshot, as they stood at that instant | Sections 4.1, 4.3, 4.4 |
| Dependency snapshots | 25 December 2023; 26 October 2026 | the deps.dev graph nearest before each cut-off date | Section 4.1 |
| Population window | 1 January 2023 to 31 October 2026 | advisory publication dates | Section 4.1 |
| Scoring change of the National Institute of Standards and Technology (NIST) | 15 April 2026 | the advisory's own publication date (Section 4.2), before and from | Sections 4.2, 5.1 |
| Horizon | 365 days after publication, and at most to the cut-off date | the dependent-days counted for one advisory–package pair | Section 4.2 |
| Common horizon | 90 days for every pair; only the pairs published at least 90 days before the 2026 cut-off date count | the dependent-days counted for one advisory–package pair | Sections 4.2, 5.1 |
| Material exposure | reach at or above the 90th percentile; the 99th percentile and the 1,000 largest as variants | a package's reach among all packages with at least one dependent at the snapshot | Sections 3.3, 4.3 |
| Long silent | no reviewed, non-withdrawn advisory at any revision, and first upload five years or more before the cut-off date; three and seven years as alternatives | a package, at any reach | Sections 3.2, 4.3 |
| Long release gap | more than three calendar years between consecutive releases of a package; taken as reuse of the name in the alternatives with release gaps | the releases of a package up to the cut-off date | Sections 4.3, 5.2 |
| Unscored clause | no severity score from any source 30 days after publication; 14 and 60 days as alternatives | an advisory of the component | Sections 3.2, 4.5 |
| Slow-link clause | median link lag above 14 days; 7 and 30 days as alternatives | the advisories of the component | Sections 3.2, 4.5 |
| Widened-range clause | affected range extended after the advisory's first reviewed revision naming a package; the clause left out as an alternative | an advisory of the component | Sections 3.2, 4.5 |
| Slow-link clause window | from 15 February 2022 | the day advisories entered the advisory database's version history | Appendix C, Clause windows |
| Widened-range clause window | from 1 January 2023 | advisory publication | Appendix C, Clause windows |
| Late link | more than 30 days from publication to the link | an advisory, in the monthly shares (Table R2.2, Figure 2) | Section 5.1 |
| Critical late-linked CVE (a record of the Common Vulnerabilities and Exposures programme) | first severity score of 9.0 or more from any source, and a link more than 30 days after publication | a CVE and its package | Section 4.4 |
| Inspection sample | 150 silent and 150 examined packages, drawn at random within each group from the 1,000 largest by reach at the 2026 cut-off | packages | Section 4.3 |
| Commit window | 1 January 2023 to the 2026 cut-off | commit messages matched against the word list | Section 4.3 |
| Intervals | 1,000 resamples, 95% percentile interval, fixed seeds released with the code | pairs (Table 2) or advisories within the year or part of 2026; packages within each inspection group; packages of material exposure; packages with all their pairs or events, for the package-level intervals | Section 4.5 |

### Definitions used in sentences

The paper's sentences use these definitions; each is stated here so that it can be checked against the code.

- A cut-off date as an instant is the end of that day, so records of 31 October 2026 are in.
- The publication time keeps the time of day of the advisory and National Vulnerability Database (NVD) timestamps.
- Five years are 5 × 365.25 days, and three and seven years are counted the same way: the first upload is at least that long before the cut-off date; a young-silent component is not assessed. A long release gap is counted in calendar years.
- An advisory without a CVE, or whose CVE has no NVD record, is unscored when no source has scored it, so the unscored clause applies to it.
- The median of an even number of lags is the mean of the two middle lags.
- A range is wider when the new range takes in at least one version that the old range did not.
- A pair published in 2023 is one whose advisory was published in 2023, by the advisory's own date; the pair's publication time serves for lags only.
- An advisory not linked by the cut-off date counts at the horizon, so it is a late link when the horizon exceeds 30 days.
- The 1,000 largest take every package whose reach equals that of the 1,000th, so ties can give more than 1,000.
- The percentile is interpolated linearly at rank 1 + (n − 1) × 0.9.
- The long-silent share is taken over all packages at or above the threshold, the young silent ones included in the base, as in Table 3 of the paper.
- The snapshot of a cut-off date is the last one at or before it.
- The earliest CVE of an advisory is the first one carried by the earliest revision that carries any.
- An event's kind is known when the record that day named the package and the latest score held then rated it high or critical.
- The leave-out takes out the package of largest exposure, named in Table R2.6 by its package and not by its rank.
- A package whose advisories were published before 15 February 2022, when the advisory database's version history starts, has no link lag, so its slow-link clause is not tested; it takes the strong class when no other clause holds. Among the packages of the 2023 snapshot, 224 had no slow-link test at the 2023 cut-off date, 191 of them in the strong class. At or above the 90th percentile of reach, the threshold of the paper's panel, 131 packages had no slow-link test, and 112 of the 209 packages in the strong class there are among them.
- A package examined only through an earlier revision of an advisory, whose last revision at the cut-off date no longer names it, has no advisory at that date, so its slow-link and unscored clauses are not tested. No clause held for the 4 such packages of the 2023 snapshot at the 2023 cut-off date, all 4 in the strong class. The counts of these two items recompute from the shipped table `case_v2023`.

## Part R2. Record coverage by year and month

Table R2.1 to Table R2.9 give the record measures behind Section 5.1 in full: the link lag by year (Table R2.1) and by month (Table R2.2), severity scoring by source and year (Table R2.3), the exposure of Table 2 restricted to the packages of material exposure (Table R2.4), the measures at the pseudo cut-off dates of 2024 and 2025 (Table R2.5), the shares of Table 2 with the largest packages left out (Table R2.6), the link lag by decile of reach (Table R2.7), the link and scoring shares of Table 2 with reach and with version-aware reach as the weight (Table R2.8), and the link figures of each period with the period taken by the advisory's own date and by the pair's publication time (Table R2.9).

**Table R2.1.** Link lag by year of publication: advisories with a PyPI package, withdrawn excluded; the lag runs from publication to the advisory's link time, the earliest link time of the PyPI packages its latest revision names, taken over the advisories that share a CVE; the advisories not yet linked are counted at the horizon. The share above 30 days counts the advisories published at least 30 days before the 2026 cut-off, as Tables R2.2 and R2.3 do. The 2026 values are lower bounds, since advisories still in review at the 2026 cut-off are outside the population (the cut-off check of this part). An advisory falls in a period by its own publication date; Table R2.9 gives the link figures by the pair's publication time. In brackets, the 95% percentile interval of the median and of the 90th percentile from 1,000 resamples of the advisories within each period (a year, or 2026 before or from 15 April) (fixed seeds released with the code). Of the advisories of 2023 to 2026 with an NVD publication date and a measured link lag, 607 (15.2%) had a CVE that the NVD published more than a day before GitHub published the advisory; their median link lag was 5.89 days.

| year of publication | advisories (count) | median (days) | 90th percentile (days) | above 30 days (share) | above 365 days (count) |
| --- | --- | --- | --- | --- | --- |
| 2023 | 502 | 0.34 [0.29 to 0.56] | 7.93 [4.78 to 11.16] | 5.0% | 9 |
| 2024 | 670 | 0.23 [0.20 to 0.33] | 6.93 [3.73 to 9.16] | 6.7% | 9 |
| 2025 | 703 | 0.25 [0.17 to 0.34] | 2.48 [1.95 to 4.78] | 4.4% | 7 |
| 2026 before 15 April | 598 | 0.00 [0.00 to 0.02] | 2.05 [1.87 to 2.63] | 3.0% | 0 |
| 2026 from 15 April | 1,869 | 0.07 [0.02 to 0.33] | 40.14 [37.43 to 46.17] | 15.1% | 18 |
| 2026, whole year | 2,467 | 0.03 [0.01 to 0.07] | 36.62 [31.04 to 38.48] | 11.7% | 18 |

**Table R2.2.** Link lag and NIST scoring lag by month of publication, 2025 and 2026: advisories with a PyPI package, withdrawn excluded; months up to the 2026 cut-off. A month counts the advisories published at least 30 days before the 2026 cut-off, so October 2026 holds only the 13 advisories published on the first day of the month. The 2026 link values are lower bounds, since advisories still in review at the 2026 cut-off are outside the population (the cut-off check of this part). A median that prints as zero lies above zero but below a hundredth of a day. A NIST median or 90th percentile marked ≥ rests on an advisory that NIST had not scored by the 2026 cut-off, whose lag is counted to that date and capped at the horizon, so the value is a lower bound. Figure 2 also draws the months from January 2023 from the same rule; with them the table would run past one page.

| month of publication | advisories, link lag (count) | link lag, median (days) | link lag, 90th percentile (days) | link lag above 30 days (share) | advisories, NIST scoring lag (count) | NIST scoring lag, median (days) | NIST scoring lag, 90th percentile (days) | NIST scoring lag above 30 days (share) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| January 2025 | 24 | 0.02 | 0.36 | 4.2% | 22 | ≥ 365.00 | ≥ 365.00 | 100.0% |
| February 2025 | 23 | 0.02 | 0.45 | 0.0% | 22 | ≥ 365.00 | ≥ 365.00 | 100.0% |
| March 2025 | 160 | 1.26 | 5.50 | 7.5% | 157 | ≥ 365.00 | ≥ 365.00 | 80.3% |
| April 2025 | 34 | 0.00 | 1.49 | 0.0% | 30 | 130.80 | ≥ 365.00 | 66.7% |
| May 2025 | 45 | 0.40 | 5.44 | 4.4% | 43 | ≥ 365.00 | ≥ 365.00 | 76.7% |
| June 2025 | 51 | 0.61 | 79.47 | 11.8% | 50 | ≥ 365.00 | ≥ 365.00 | 88.0% |
| July 2025 | 57 | 0.00 | 1.27 | 1.8% | 53 | ≥ 365.00 | ≥ 365.00 | 77.4% |
| August 2025 | 64 | 0.00 | 2.03 | 0.0% | 42 | ≥ 365.00 | ≥ 365.00 | 76.2% |
| September 2025 | 54 | 0.24 | 1.41 | 3.7% | 52 | ≥ 365.00 | ≥ 365.00 | 61.5% |
| October 2025 | 65 | 0.13 | 1.88 | 3.1% | 58 | ≥ 365.00 | ≥ 365.00 | 75.9% |
| November 2025 | 48 | 0.14 | 4.10 | 6.2% | 47 | ≥ 341.05 | ≥ 360.36 | 80.9% |
| December 2025 | 78 | 0.00 | 1.66 | 2.6% | 70 | ≥ 305.76 | ≥ 331.73 | 70.0% |
| January 2026 | 101 | 0.00 | 1.95 | 2.0% | 99 | 52.73 | ≥ 295.31 | 54.5% |
| February 2026 | 121 | 0.17 | 2.44 | 3.3% | 114 | ≥ 248.78 | ≥ 271.03 | 58.8% |
| March 2026 | 195 | 0.00 | 1.97 | 3.1% | 175 | 29.10 | ≥ 240.15 | 48.6% |
| April 2026 | 289 | 0.17 | 9.77 | 3.1% | 269 | ≥ 194.11 | ≥ 210.87 | 62.8% |
| May 2026 | 377 | 0.00 | 17.44 | 8.5% | 346 | ≥ 170.15 | ≥ 179.07 | 82.9% |
| June 2026 | 358 | 0.00 | 66.20 | 27.4% | 320 | ≥ 135.42 | ≥ 152.40 | 78.4% |
| July 2026 | 256 | 6.27 | 147.06 | 25.0% | 229 | ≥ 106.22 | ≥ 118.01 | 76.0% |
| August 2026 | 192 | 0.00 | 49.85 | 15.1% | 167 | ≥ 74.16 | ≥ 89.12 | 96.4% |
| September 2026 | 211 | 0.71 | 14.71 | 1.4% | 196 | ≥ 45.12 | ≥ 70.36 | 88.3% |
| October 2026 | 13 | 0.79 | 1.82 | 0.0% | 13 | 4.75 | ≥ 32.18 | 38.5% |

September and October 2026 lack the advisories still in review at the 2026 cut-off, which will be linked latest. At the pseudo cut-off of 31 October 2025, the share of September 2025's advisories linked more than 30 days after publication was 1.89% as the record stood then and 3.70% as known at the 2026 cut-off.

**Table R2.3.** Severity scoring by year of publication: advisories with a PyPI package and a CVE with an NVD record, withdrawn excluded; the unit is the advisory, so advisories that share a CVE count once each. The scoring lag and the shares without a score are taken from the NVD change history up to the 2026 cut-off, the shares at 30 days leaving out the advisories published less than 30 days before the cut-off, so that those of 2026 from NIST's notice are computed from 1,378 advisories and those of the whole of 2026 from 1,928. The NVD status at the 2026 cut-off is the last status set by a dated status change at or before it, else the status of the record as fetched after the cut-off; of the 6,216 records of the table `nvd_cve`, which the download steps build and the release does not hold, 0 take it from a dated status change and 6,216 from the record as fetched (a status with no advisory in a year is shown as none). The year 2026 is split at NIST's notice of 15 April 2026, from which NIST prioritised for its analysis CVEs in the Known Exploited Vulnerabilities catalogue of the Cybersecurity and Infrastructure Security Agency (CISA), CVEs for software used within the federal government and CVEs for critical software, and said it would no longer routinely provide a separate severity score for the CVEs that the reporting organisation had scored.

| year of publication | advisories (count) | scoring lag from any source, median (days) | unscored by any source at 30 days (share) | unscored by NIST at 30 days (share) | unscored by any source at the 2026 cut-off (share) | unscored by NIST at the 2026 cut-off (share) | NVD status Analyzed (count) | NVD status Awaiting Analysis (count) | NVD status Deferred (count) | NVD status Modified (count) | NVD status Rejected (count) | NVD status Undergoing Analysis (count) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2023 | 475 | 2.98 | 0.8% | 1.5% | 0.0% | 0.4% | 5 | none | none | 469 | 1 | none |
| 2024 | 632 | 0.00 | 6.6% | 67.9% | 0.0% | 38.0% | 284 | none | 130 | 215 | 3 | none |
| 2025 | 646 | 0.00 | 1.5% | 77.9% | 0.0% | 60.1% | 355 | none | 204 | 70 | 16 | 1 |
| 2026 before NIST's notice of 15 April | 550 | 0.00 | 0.2% | 53.1% | 0.0% | 48.7% | 405 | 7 | 53 | 84 | none | 1 |
| 2026 from NIST's notice of 15 April | 1,690 | 0.00 | 0.1% | 82.3% | 0.0% | 80.5% | 726 | 204 | 596 | 134 | 1 | 29 |
| 2026, whole year | 2,240 | 0.00 | 0.1% | 74.0% | 0.0% | 72.7% | 1,131 | 211 | 649 | 218 | 1 | 30 |

**Table R2.4.** Table 2 restricted to the packages at or above the 90th percentile of reach at the dependency snapshot of each cut-off date: reach-weighted exposure by year of publication, each share the dependent-days behind the advisories counted by that measure divided by all dependent-days in the horizon (at most 365 days after publication, and at most to the 2026 cut-off): behind advisories not yet linked to the package, without a severity score from any source, without a NIST-authored score, and behind affected ranges widened after the advisory's first reviewed revision naming a package (an upper bound). Advisories with a PyPI package naming a package at or above the threshold; withdrawn advisories excluded; the year 2026 is split at the 15 April 2026 notice. The two scoring measures are over the pairs whose CVE has an NVD record; the advisory count is the link measure's. Its population is the advisory–package pairs of these packages, against Table 2, which covers the pairs of all packages.

| year of publication | not yet linked (share of dependent-days) | unscored by any source (share of dependent-days) | unscored by NIST (share of dependent-days) | widened ranges, upper bound (share of dependent-days) | advisories (count) |
| --- | --- | --- | --- | --- | --- |
| 2023 | 1.62% | 1.08% | 2.25% | 5.64% | 252 |
| 2024 | 1.05% | 0.93% | 63.80% | 0.22% | 372 |
| 2025 | 6.29% | 0.03% | 51.40% | 0.34% | 370 |
| 2026 before 15 April | 0.73% | 0.02% | 34.18% | 0.14% | 311 |
| 2026 from 15 April | 6.98% | 0.08% | 57.69% | 0.03% | 1,032 |

**Cut-off check.** An advisory still in review at the cut-off date is outside the population, so the measures were recomputed at pseudo cut-off dates of 31 October 2025 and 31 October 2024, once with the record as it stood then and once for the same window as known at the 2026 cut-off, which also holds the advisories then still in review (Table R2.5). At the 2025 pseudo cut-off the late-link share of the advisories published from 15 April 2025 was 2.08% then and 3.66% as known now, their link lag's 90th percentile 2.07 and 2.47 days, and September 2025 alone 1.89% and 3.70%. For the window from 15 April 2025 to the pseudo cut-off of 31 October 2025, the share of dependent-days before the NIST score was 77.05% at the pseudo cut-off and 56.82% as known now, and the share of advisories without a NIST-authored score at 30 days 74.90% and 75.48%.

**Single packages.** Table R2.6 gives the shares of Table 2 with the package of largest exposure, and with the five largest, left out in each year and measure, with the five packages named; torch held 95.69% of 2025's dependent-days before the link. Table R2.7 gives the link lag's median and 90th percentile by decile of reach.

**Table R2.5.** Cut-off check of the link measures at two pseudo cut-off dates, 31 October 2025 and 31 October 2024. At each, the window holds the advisories with a PyPI package published from 15 April 2025 to the pseudo cut-off of 31 October 2025, or from 15 April 2024 to that of 31 October 2024; an advisory withdrawn at the date of the view is left out. As then: the advisories and their link lags as the advisory database's version history stood at the pseudo cut-off date; as known now: the same rule applied at the 2026 cut-off; the date of each view is the pseudo cut-off date or the 2026 cut-off. The link lag runs from publication to the link; an advisory not yet linked at the date of the view counts with its days to that date, at most 365. The median and the 90th percentile are taken over every advisory of the window; the late-link share is the share linked more than 30 days after publication, over the advisories published at least 30 days before the date of the view. Below, the advisories present in one view only, and the late-link share by month of publication (undefined where no advisory of the month was published 30 days before the date of the view).

The whole window at each pseudo cut-off date.

| measure | 31 October 2025, as then | 31 October 2025, as known now | 31 October 2024, as then | 31 October 2024, as known now |
| --- | --- | --- | --- | --- |
| advisories in the window (count) | 347 | 355 | 379 | 387 |
| advisories published at least 30 days before the date of the view (count) | 289 | 355 | 336 | 387 |
| link lag, median (days) | 0.13 | 0.14 | 0.18 | 0.21 |
| link lag, 90th percentile (days) | 2.07 | 2.47 | 5.88 | 7.61 |
| late-link share (share of the advisories published at least 30 days before the date of the view) | 2.08% | 3.66% | 5.65% | 8.01% |

Advisories present in one view only.

| pseudo cut-off date | present as known now and absent as then (count) | their link lag as known now, median (days) | their link lag as known now, 90th percentile (days) | of them linked more than 30 days after publication (count) | present as then and absent as known now (count) |
| --- | --- | --- | --- | --- | --- |
| 31 October 2025 | 9 | 127.47 | 381.53 | 7 | 1 |
| 31 October 2024 | 11 | 188.38 | 764.16 | 9 | 3 |

Late-link share by month of publication.

| month of publication | as then (share) | as then, advisories published at least 30 days before the date of the view (count) | as known now (share) | as known now, advisories published at least 30 days before the date of the view (count) | present as known now and absent as then (count) |
| --- | --- | --- | --- | --- | --- |
| May 2024 | 8.77% | 57 | 14.75% | 61 | 4 |
| June 2024 | 6.82% | 88 | 6.82% | 88 | none |
| July 2024 | 3.70% | 54 | 8.93% | 56 | 3 |
| August 2024 | 4.76% | 42 | 4.76% | 42 | none |
| September 2024 | 0.00% | 54 | 1.82% | 55 | 1 |
| October 2024 | undefined | 0 | 9.09% | 44 | 3 |
| May 2025 | 4.44% | 45 | 4.44% | 45 | none |
| June 2025 | 4.26% | 47 | 11.76% | 51 | 4 |
| July 2025 | 1.75% | 57 | 1.75% | 57 | none |
| August 2025 | 0.00% | 64 | 0.00% | 64 | none |
| September 2025 | 1.89% | 53 | 3.70% | 54 | 1 |
| October 2025 | 0.00% | 4 | 3.08% | 65 | 4 |

**Table R2.6.** The shares of Table 2 with the packages of largest exposure left out. In each period (a year, or 2026 before or from 15 April) and measure, the packages are ranked by the dependent-days the measure counts (behind advisories not yet linked, unscored by any source or unscored by NIST), largest first, ties by name; the largest one and the largest five are taken out of both the dependent-days counted and all dependent-days in the horizon, and the share is computed again as in Table 2 (advisories with a PyPI package, withdrawn advisories excluded; the two scoring measures over the pairs whose CVE has an NVD record). The packages counted are those with an advisory of that period in the measure's base. Below, the five packages left out, largest first, each with its share of the dependent-days the measure counts in that period.

The shares with the packages of largest exposure left out.

| year of publication | measure | share (Table 2) | the largest package left out (share) | the five largest left out (share) | packages counted (count) |
| --- | --- | --- | --- | --- | --- |
| 2023 | not yet linked | 1.62% | 0.59% | 0.21% | 228 |
| 2023 | unscored by any source | 1.08% | 0.95% | 0.88% | 214 |
| 2023 | unscored by NIST | 2.25% | 2.42% | 2.28% | 214 |
| 2024 | not yet linked | 1.05% | 0.64% | 0.23% | 318 |
| 2024 | unscored by any source | 0.94% | 0.55% | 0.18% | 290 |
| 2024 | unscored by NIST | 63.80% | 63.17% | 55.56% | 290 |
| 2025 | not yet linked | 6.29% | 0.30% | 0.10% | 279 |
| 2025 | unscored by any source | 0.03% | 0.00% | 0.00% | 267 |
| 2025 | unscored by NIST | 51.40% | 47.78% | 51.42% | 267 |
| 2026 before 15 April | not yet linked | 0.73% | 0.42% | 0.08% | 257 |
| 2026 before 15 April | unscored by any source | 0.02% | 0.01% | 0.00% | 245 |
| 2026 before 15 April | unscored by NIST | 34.18% | 38.55% | 22.41% | 245 |
| 2026 from 15 April | not yet linked | 6.98% | 7.05% | 4.22% | 514 |
| 2026 from 15 April | unscored by any source | 0.08% | 0.06% | 0.01% | 461 |
| 2026 from 15 April | unscored by NIST | 57.70% | 59.73% | 53.06% | 461 |

The packages left out, largest first, with their share of the dependent-days the measure counts.

| year of publication | measure | packages left out (share of the dependent-days counted) |
| --- | --- | --- |
| 2023 | not yet linked | grpcio (65.02%), pillow (12.90%), numexpr (8.38%), pyspark (2.65%), urllib3 (2.45%) |
| 2023 | unscored by any source | certifi (20.34%), cryptography (12.44%), django (9.06%), urllib3 (8.22%), starlette (7.25%) |
| 2023 | unscored by NIST | urllib3 (20.14%), requests (10.80%), certifi (9.79%), cryptography (7.29%), django (6.45%) |
| 2024 | not yet linked | torch (40.15%), transformers (21.09%), cryptography (13.78%), keras (3.27%), gradio (3.06%) |
| 2024 | unscored by any source | torch (41.74%), django (15.74%), langchain-core (11.74%), apache-airflow (7.14%), langchain (6.26%) |
| 2024 | unscored by NIST | jinja2 (11.42%), aiohttp (10.43%), urllib3 (9.45%), requests (8.83%), certifi (6.93%) |
| 2025 | not yet linked | torch (95.69%), duckdb (0.88%), llama-index-core (0.81%), cbor2 (0.79%), pyspark (0.35%) |
| 2025 | unscored by any source | cryptography (92.92%), picklescan (3.19%), django (2.08%), apache-airflow (0.29%), ansible (0.24%) |
| 2025 | unscored by NIST | requests (13.49%), urllib3 (11.42%), torch (10.84%), h11 (9.25%), starlette (8.17%) |
| 2026 before 15 April | not yet linked | pyarrow (42.44%), pytest (24.59%), nltk (12.90%), pygments (6.31%), filelock (3.36%) |
| 2026 before 15 April | unscored by any source | django (25.78%), pillow (23.88%), fastmcp (18.04%), joserfc (10.06%), pypdf (5.02%) |
| 2026 before 15 April | unscored by NIST | aiohttp (21.79%), django (19.68%), pygments (11.70%), filelock (6.06%), pyjwt (4.77%) |
| 2026 from 15 April | not yet linked | pillow (25.28%), tornado (12.56%), django (11.01%), pyjwt (7.80%), nltk (6.62%) |
| 2026 from 15 April | unscored by any source | pillow (44.19%), gitpython (23.95%), litellm (12.29%), authlib (3.77%), transformers (3.35%) |
| 2026 from 15 April | unscored by NIST | pillow (24.64%), pyjwt (9.27%), python-multipart (6.34%), starlette (4.53%), cryptography (4.19%) |

**Table R2.7.** Link lag by decile of reach and year of publication: the median and the 90th percentile of the link lag in days, given as median; 90th percentile. Advisory–package pairs with a PyPI package, withdrawn advisories excluded, with reach above zero; within each period (a year, or 2026 before or from 15 April) the pairs are put in ten groups of equal size by reach, the first decile holding the smallest reach and the tenth the largest. The link lag is not capped, and a pair not yet linked at the 2026 cut-off counts with its days to the cut-off. Pairs with zero reach add no dependent-days and are left out; they are counted in the second line. The 2026 link values are lower bounds, since advisories still in review at the 2026 cut-off are outside the population (the cut-off check of this part).

| decile of reach | 2023 | 2024 | 2025 | 2026 before 15 April | 2026 from 15 April |
| --- | --- | --- | --- | --- | --- |
| pairs with reach above zero (count) | 402 | 565 | 603 | 496 | 1,646 |
| pairs with zero reach, left out (count) | 152 | 140 | 113 | 109 | 291 |
| first (smallest reach) | 0.88; 21.77 | 0.08; 41.90 | 0.39; 1.97 | 0.00; 0.88 | 0.00; 73.11 |
| second | 0.24; 6.90 | 0.27; 1.68 | 0.00; 1.36 | 0.00; 0.94 | 0.00; 14.99 |
| third | 0.23; 6.80 | 0.16; 5.21 | 0.00; 1.50 | 0.01; 2.05 | 0.00; 34.94 |
| fourth | 0.00; 1.09 | 0.15; 3.97 | 0.42; 4.99 | 0.00; 1.84 | 0.00; 41.20 |
| fifth | 0.00; 11.18 | 0.53; 2.40 | 0.44; 1.60 | 0.00; 8.08 | 1.40; 278.59 |
| sixth | 0.60; 5.80 | 0.34; 1.19 | 0.29; 2.31 | 0.00; 1.59 | 1.07; 51.29 |
| seventh | 0.58; 7.05 | 0.36; 1.82 | 0.00; 1.28 | 1.21; 4.30 | 0.77; 38.49 |
| eighth | 0.31; 3.28 | 0.16; 2.64 | 0.28; 4.74 | 0.00; 2.26 | 1.72; 34.68 |
| ninth | 0.00; 1.19 | 0.21; 29.44 | 0.53; 1.70 | 0.00; 1.09 | 2.05; 40.13 |
| tenth (largest reach) | 0.44; 4.75 | 0.17; 3.03 | 0.19; 58.13 | 0.01; 1.21 | 1.01; 8.25 |

**Table R2.8.** The link and scoring shares of Table 2 for 2024 to 2026, with reach and with version-aware reach as the weight (Section 6.3), as shares of the dependent-days in the horizon. With reach, the first interval resamples the pairs within the period, as in Table 2, and the second is the package-level interval, which resamples the packages with all their pairs. With version-aware reach, the interval resamples the pairs within the period with the same draws as Table 2. The scoring shares are over the pairs whose CVE has an NVD record.

| year of publication | weight | not yet linked (share of dependent-days) | unscored by any source (share of dependent-days) | unscored by NIST (share of dependent-days) |
| --- | --- | --- | --- | --- |
| 2024 | reach | 1.05% [0.39% to 1.98%; package-level 0.29% to 2.47%] | 0.94% [0.34% to 1.78%; package-level 0.23% to 2.23%] | 63.80% [50.40% to 76.25%; package-level 51.90% to 76.18%] |
| 2024 | version-aware reach | 2.43% [1.01% to 4.33%] | 1.70% [0.61% to 3.16%] | 61.30% [48.55% to 72.59%] |
| 2025 | reach | 6.29% [2.28% to 12.12%; package-level 0.15% to 19.74%] | 0.03% [0.00% to 0.10%; package-level 0.00% to 0.12%] | 51.40% [38.36% to 67.34%; package-level 36.66% to 72.11%] |
| 2025 | version-aware reach | 14.74% [5.35% to 26.83%] | 0.01% [0.00% to 0.03%] | 52.58% [40.23% to 68.23%] |
| 2026, whole year | reach | 4.40% [3.53% to 5.53%; package-level 2.40% to 6.95%] | 0.05% [0.03% to 0.08%; package-level 0.02% to 0.09%] | 47.79% [40.63% to 56.22%; package-level 36.44% to 64.36%] |
| 2026, whole year | version-aware reach | 7.59% [6.28% to 9.25%] | 0.06% [0.03% to 0.09%] | 49.12% [42.20% to 56.95%] |
| 2026 before 15 April | reach | 0.73% [0.16% to 1.62%; package-level 0.14% to 2.01%] | 0.02% [0.01% to 0.03%; package-level 0.01% to 0.04%] | 34.18% [23.35% to 47.21%; package-level 21.87% to 55.78%] |
| 2026 before 15 April | version-aware reach | 1.63% [0.26% to 3.82%] | 0.02% [0.01% to 0.04%] | 31.66% [21.54% to 43.70%] |
| 2026 from 15 April | reach | 6.98% [5.57% to 8.83%; package-level 4.44% to 10.59%] | 0.08% [0.04% to 0.12%; package-level 0.02% to 0.13%] | 57.70% [48.11% to 67.72%; package-level 45.92% to 75.61%] |
| 2026 from 15 April | version-aware reach | 11.40% [9.49% to 13.76%] | 0.09% [0.05% to 0.13%] | 60.75% [52.63% to 68.78%] |

**Table R2.9.** Link figures of each period with the period taken by the advisory's own publication date, as in Table R2.1 and Table 2, and by the pair's publication time, the earliest of GitHub's published time and the NVD's publication fields. An advisory's own date can come after the pair's publication time, so by the pair's time some advisories move to an earlier period and 1 leaves the five periods. Each 90th percentile and share is computed as in Table R2.1 (the share above 30 days counts the advisories published at least 30 days before the 2026 cut-off) and Table 2 (the dependent-days before the link over those of the horizon). The authors computed the figures by the pair's time from the shipped tables `measures_record` and `measures_advisory`; the values printed elsewhere take the advisory's own date.

| period | period by | advisories (count) | 90th percentile of the link lag (days) | above 30 days (share) | dependent-days before the link (share) |
| --- | --- | --- | --- | --- | --- |
| 2023 | own date | 502 | 7.93 | 5.0% | 1.62% |
| 2023 | pair's time | 519 | 11.25 | 7.9% | 1.72% |
| 2024 | own date | 670 | 6.93 | 6.7% | 1.05% |
| 2024 | pair's time | 671 | 6.96 | 7.0% | 1.10% |
| 2025 | own date | 703 | 2.48 | 4.4% | 6.29% |
| 2025 | pair's time | 718 | 4.23 | 6.4% | 7.03% |
| 2026 before 15 April | own date | 598 | 2.05 | 3.0% | 0.73% |
| 2026 before 15 April | pair's time | 611 | 2.53 | 4.6% | 0.76% |
| 2026 from 15 April | own date | 1,869 | 40.14 | 15.1% | 6.98% |
| 2026 from 15 April | pair's time | 1,822 | 36.96 | 12.6% | 6.13% |

## Part R3. Inspection sample

Table R3.1 gives the inspection of Section 4.3 by group: the silent group, drawn from the packages that no advisory of any kind names (a package named only by a withdrawn or unreviewed advisory is in neither group), and the examined group, drawn from the packages that the latest revision of a reviewed, non-withdrawn advisory names, 150 packages each, drawn at random within each group from the 1,000 packages of largest reach at the 2026 cut-off, with the static-analysis and commit measures per package. Within these packages the groups differ in reach: the median reach was 1,917.5 in the silent group and 3,482 in the examined group. The silent group carries no age condition, so it holds 29 packages under five years old beside the long-silent ones; restricted to its long-silent packages, the ratios of Table R3.1 were 0.607 (0.101 to 2.870) for findings of high severity and high confidence, 0.947 (0.476 to 1.812) for findings of medium or higher severity and confidence and 0.387 (0.258 to 0.577) for the commit share. The group mean of the commit share is over the 142 silent packages with commits in 2023 to 2026. Table R3.2 gives the adjusted comparison of Section 5.2: the examined group reweighted to the silent group's joint distribution of reach (quintiles) and size (terciles of lines), with the cut points from the silent group and from both groups pooled, and a Poisson regression of the finding count with the logarithm of lines as offset and group, log reach and log lines as terms, whose group coefficient is the ratio per line of code; the unadjusted regression is the ratio of the pooled rates, which weights packages by their lines, whereas Table R3.1's ratio weights them equally, which is why the two forms differ. Table R3.2 also gives negative binomial regressions with the same offset, with the same terms and with the group term alone, and the Pearson dispersion statistic of each Poisson model. Intervals are the 2.5th and 97.5th percentiles of 1,000 resamples of packages within each group.

**Table R3.1.** Inspection by group, both groups drawn from the 1,000 packages of largest reach at the 2026 cut-off: the silent group S (no advisory of any kind at the 2026 cut-off) and the examined group E, 150 and 150 packages, with the static-analysis findings and the commit keyword measures per package. A high-high finding has high severity and high confidence in Bandit's ratings; a medium-or-above finding has medium or high severity and medium or high confidence. The ratio is S over E of the group means, computed from the unrounded means, with its 95% bootstrap interval over packages within the group. The advisory-date measures exist for E only (S has no advisory dates).

| measure | silent group (S) | examined group (E) | ratio S over E (95% interval) |
| --- | --- | --- | --- |
| packages (count) | 150 | 150 |  |
| lines of code (sum) | 1,389,756 | 5,883,633 |  |
| lines of code, median | 1,583.5 | 11,141 |  |
| commits (sum) | 106,743 | 381,705 |  |
| packages with at least one high-high finding (share) | 10.67% | 37.33% |  |
| packages with at least one medium-or-above finding (count of the group; share) | 55 of 150 (36.67%) | 98 of 150 (65.33%) |  |
| high-high findings per 1,000 lines, median | 0.000 | 0.000 |  |
| high-high findings per 1,000 lines, mean | 0.086 | 0.167 | 0.519 (0.098 to 2.418) |
| medium-or-above findings per 1,000 lines, median | 0.000 | 0.124 |  |
| medium-or-above findings per 1,000 lines, mean | 0.405 | 0.424 | 0.955 (0.509 to 1.800) |
| share of commits matching a keyword, median | 0.22% | 1.20% |  |
| share of commits matching a keyword, mean | 0.98% | 2.58% | 0.382 (0.252 to 0.557) |
| packages with commits for the share (count) | 142 | 150 |  |
| at least one matching commit, mean over packages | 50.67% | 94.00% | 0.539 (0.455 to 0.632) |
| matching commits (sum) | 1,565 | 12,008 |  |
| matching commits more than 30 days from every advisory date (sum) | not defined | 7,712 |  |

**Table R3.2.** Inspection adjusted for reach and size: the ratio of the silent group S to the examined group E of Table R3.1 for the two finding rates per thousand lines of code, by reweighting, Poisson regression and negative binomial regression, each in two forms, and the Pearson dispersion of each Poisson model. Reweighted: the examined group weighted to the silent group's joint distribution of reach (quintiles) and lines of code (terciles), with the cut points from the silent group, or from both groups pooled; strata with silent packages and no examined package are left out of both means, and the share of silent packages they hold is given. Regression: a Poisson model of the finding count with the logarithm of lines of code as offset and group, log reach and log lines as terms, whose group coefficient gives the ratio per line of code; unadjusted, the same model with the group term alone, the ratio of the pooled rates, which weights packages by their lines, whereas Table R3.1's ratio weights them equally. Negative binomial regression: the same two forms with a variance that grows with the square of the mean (NB2), the dispersion parameter estimated together with the coefficients. Pearson dispersion: the Pearson statistic of each Poisson model divided by its residual degrees of freedom; the Poisson model assumes a value of 1. In brackets, the 2.5th and 97.5th percentiles of 1,000 resamples of packages within each group, the whole procedure repeated in each resample (fixed seeds released with the code); resamples in which the examined value is zero or the model does not converge are left out and counted. The effective number of examined packages is the size of an unweighted group with the same precision as the weighted one.

| findings per thousand lines | method | ratio S over E (95% interval) | resamples left out (count) | silent packages in strata with no examined package (share) | effective number of examined packages | Pearson dispersion of the Poisson model |
| --- | --- | --- | --- | --- | --- | --- |
| high-high | reweighted, cut points of the silent group | 0.515 (0.093 to 2.732) | 0 | 12.00% | 56.742 | not applicable |
| high-high | reweighted, cut points of both groups | 1.153 (0.121 to 4.534) | 0 | 0.00% | 26.746 | not applicable |
| high-high | regression, adjusted for reach and lines | 0.119 (0.035 to 0.631) | 0 | not applicable | not applicable | 159.299 |
| high-high | regression, group term alone | 0.166 (0.046 to 1.193) | 0 | not applicable | not applicable | 199.442 |
| high-high | negative binomial regression, adjusted for reach and lines | 0.379 (0.142 to 1.050) | 0 | not applicable | not applicable | not applicable |
| high-high | negative binomial regression, group term alone | 0.299 (0.084 to 1.255) | 0 | not applicable | not applicable | not applicable |
| medium or above | reweighted, cut points of the silent group | 1.115 (0.449 to 2.572) | 0 | 12.00% | 56.742 | not applicable |
| medium or above | reweighted, cut points of both groups | 1.622 (0.614 to 3.016) | 0 | 0.00% | 26.746 | not applicable |
| medium or above | regression, adjusted for reach and lines | 0.373 (0.166 to 0.902) | 0 | not applicable | not applicable | 98.559 |
| medium or above | regression, group term alone | 0.543 (0.219 to 1.692) | 0 | not applicable | not applicable | 124.074 |
| medium or above | negative binomial regression, adjusted for reach and lines | 0.712 (0.424 to 1.194) | 0 | not applicable | not applicable | not applicable |
| medium or above | negative binomial regression, group term alone | 0.793 (0.443 to 1.459) | 0 | not applicable | not applicable | not applicable |

Candidates without obtainable source, Python files or repository, or with an archived repository or an oversized archive, were replaced by the next draw: 16.67% of the silent and 10.71% of the examined candidates (Fisher's exact test, p = 0.1211). Table R3.3 gives the packages with a finding of medium or higher severity and confidence by third of lines of code, with cut points over the packages of both groups pooled (1,924.3 and 11,102.3 lines): 20 of 83 silent and 3 of 17 examined packages in the smallest third, 18 of 43 and 29 of 57 in the middle and 17 of 24 and 66 of 76 in the largest. Commits within 30 or 90 days of the publication of an advisory naming the package were left out of the commit measures, which removes commits from the examined group only; within 90 days the ratio of the commit shares was 0.529 (0.361 to 0.805). The Poisson counts were overdispersed (Pearson dispersion 98.559 to 199.442); the negative binomial ratios adjusted for reach and size were 0.379 (0.142 to 1.050) and 0.712 (0.424 to 1.194).

**Table R3.3.** The inspection of Table R3.1 by size and with the commits near an advisory left out. The groups are those of Table R3.1: the silent and the examined group, 150 packages each, drawn from the 1,000 packages of largest reach at the 2026 cut-off. By size: the packages with a static-analysis finding of medium or higher severity and medium or higher confidence, in three groups by lines of code with cut points over the packages of both groups pooled (1,924.3 and 11,102.3 lines); each share is over the group's packages in that third. Below, the commits dated within 30 or 90 days of the publication of an advisory naming the package, before or after it, counted over all the packages of each group, and the commit measures of Table R3.1 without them, as group means with the ratio of the silent to the examined group and its 95% bootstrap interval from the draws of Table R3.1: the share of a package's commits whose message matches a security keyword, over the packages with at least one commit left, and the share of packages with at least one matching commit, over all the packages of each group, a package with no commit left counting as one without.

Packages with a finding, by lines of code.

| lines of code | silent group, packages (count) | silent group, with a finding (count) | silent group, with a finding (share) | examined group, packages (count) | examined group, with a finding (count) | examined group, with a finding (share) |
| --- | --- | --- | --- | --- | --- | --- |
| smallest third | 83 | 20 | 24.10% | 17 | 3 | 17.65% |
| middle third | 43 | 18 | 41.86% | 57 | 29 | 50.88% |
| largest third | 24 | 17 | 70.83% | 76 | 66 | 86.84% |

Commits within the window of an advisory's publication date, left out.

| window (days before or after) | group | commits left out (count) | matching commits left out (count) | packages with a commit left out (count) |
| --- | --- | --- | --- | --- |
| 30 | silent | 0 | 0 | 0 |
| 30 | examined | 90,939 | 4,296 | 122 |
| 90 | silent | 0 | 0 | 0 |
| 90 | examined | 144,519 | 6,837 | 125 |

The commit measures without those commits.

| window (days before or after) | measure | silent group, mean | examined group, mean | ratio of the silent to the examined group (95% interval) | silent packages in the mean (count) | examined packages in the mean (count) |
| --- | --- | --- | --- | --- | --- | --- |
| 30 | share of commits matching a keyword | 0.98% | 2.09% | 0.471 (0.323 to 0.688) | 142 | 150 |
| 30 | at least one matching commit | 50.67% | 90.00% | 0.563 (0.474 to 0.662) | 150 | 150 |
| 90 | share of commits matching a keyword | 0.98% | 1.86% | 0.529 (0.361 to 0.805) | 142 | 149 |
| 90 | at least one matching commit | 50.67% | 82.67% | 0.613 (0.511 to 0.732) | 150 | 150 |

Packages counted as examined by an advisory whose earlier version named them, while no advisory names them at the cut-off date, number 12 at the 2023 cut-off date and 23 at the 2026 cut-off date. Of them, 4 were in the dependency snapshot of 2023, the packages of Part R1, and 8 in that of 2026. With the slow-link clause limited to the advisories reviewed and not withdrawn at the cut-off date, as the unscored clause is, the clauses, the count of advisories and the assessment of the slow-link clause change for 0 of the 694 packages that an advisory names at the 2023 cut-off date and for 0 of the 1,541 at the 2026 cut-off date.

**Dependency snapshots.** Reach is taken from the deps.dev graph nearest before each cut-off date (Table R1.1): 48,637 packages in the 2023 snapshot and 96,769 in the 2026 snapshot. The release holds no snapshot between the two, and the study did not measure how much of the rise comes from new packages and dependents and how much from a change in what deps.dev resolves; the values that compare the two cut-off dates rest on both snapshots as they stand.

Of the 663 packages whose release and repository the population step of the inspection, in `scripts/39_code_sample.py`, looks up on PyPI, 5 have neither a release nor a repository in the table `code_sample_population`. A first request that fails, or that is answered with a status other than 200, is stored in the same way as a package with no release at the 2026 cut-off, so the table does not separate these cases; when the second request, for that release, fails, the package keeps its release and has no repository.

## Part R4. Events

Table R4.1 lists every event of Section 4.4 with what the record held the day before and the case or state of its package at the 2023 cut-off. The table `events_prior_state.parquet` holds the events as built from the advisory database's version history. For the first score of a critical late-linked CVE, each Common Vulnerability Scoring System (CVSS) change of the NVD history is scored from its own vector, and each GitHub revision from its vectors of any CVSS version. Of the 66 critical late-linked CVEs, 19 had a latest score of high the day before the link; 12 of them are CVEs of one package, openbabel, whose first score came from an advisory revision. Of the 385 late-linked CVEs whose first score was computed, 0 had a first CVSS change in the NVD history without a readable score and a later change with one, and 0 had a first change made after the 2026 cut-off date. For the events dated on or before 15 February 2022, when that history starts, the values printed apply the rule of `scripts/99zi_prehistory.py`, which takes the record of the day before from the advisory's own fields: the listings of the Known Exploited Vulnerabilities catalogue are 17 known, 5 unknown known and 1 known, scored below the threshold, with a median of 27.35 days held, where the table holds 15, 7, 1 and 14.09 days.

**Table R4.1.** Every event: the CVE, the package, the group of the event, its date, what the record held the day before (the CVE record, an advisory linking the package, the sources that had scored it), the event's kind and the case or state of the package at the 2023 cut-off (Section 3.3), in order of event date, CVE and package: manage, caution, learn or monitor, or not assessed for a young-silent package (no advisory and a first upload less than five years before the cut-off). Packages absent from the 2023 snapshot are outside the base of Table 4's shares; their state is not used there, since those shares are over the snapshot's packages. An event dated before the 2023 cut-off has no prior case. The date of a listing in the Known Exploited Vulnerabilities (KEV) catalogue of the Cybersecurity and Infrastructure Security Agency (CISA) of the United States is the day it was added to the catalogue; the CVE Numbering Authority (CNA) in the scores stands for any source in the NVD history other than NIST, the reporting organisation or another publisher, as scored_cna_before counts them. A CVE and package pair can give a KEV listing and a critical late link, so the 89 events come from 87 CVE–package combinations.

| CVE | package | group of event | event date | held the day before | kind | case or state of the package at the 2023 cut-off (Section 3.3) |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2020-11651 | salt | KEV listing | 2021-11-03 | CVE record yes; advisory: none; scored by NIST | unknown known | no prior case (event before the 2023 cut-off) |
| CVE-2020-11652 | salt | KEV listing | 2021-11-03 | CVE record yes; advisory: none; scored by NIST | unknown known | no prior case (event before the 2023 cut-off) |
| CVE-2020-16846 | salt | KEV listing | 2021-11-03 | CVE record yes; advisory: none; scored by NIST | unknown known | no prior case (event before the 2023 cut-off) |
| CVE-2020-11978 | apache-airflow | KEV listing | 2022-01-18 | CVE record yes; advisory linking the package yes; scored by NIST | known | no prior case (event before the 2023 cut-off) |
| CVE-2020-13927 | apache-airflow | KEV listing | 2022-01-18 | CVE record yes; advisory linking the package yes; scored by NIST | known | no prior case (event before the 2023 cut-off) |
| CVE-2022-33891 | pyspark | KEV listing | 2023-03-07 | CVE record yes; advisory linking the package yes; scored by NIST, GitHub | known | no prior case (event before the 2023 cut-off) |
| CVE-2022-37454 | pysha3 | critical CVE linked more than 30 days after publication | 2023-04-26 | CVE record yes; advisory: none; scored by NIST | unknown known | no prior case (event before the 2023 cut-off) |
| CVE-2023-4863 | pillow | KEV listing | 2023-09-13 | CVE record yes; advisory: yes, not naming the package; scored by none | unknown known | no prior case (event before the 2023 cut-off) |
| CVE-2023-45853 | pyminizip | critical CVE linked more than 30 days after publication | 2023-12-18 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | no prior case (event before the 2023 cut-off) |
| CVE-2023-27524 | apache-superset | KEV listing | 2024-01-08 | CVE record yes; advisory linking the package yes; scored by NIST, GitHub | known | absent from the 2023 snapshot |
| CVE-2023-6572 | gradio | critical CVE linked more than 30 days after publication | 2024-02-28 | CVE record yes; advisory: yes, not naming the package; scored by NIST, CNA | unknown known | manage |
| CVE-2024-22203 | whoogle-search | critical CVE linked more than 30 days after publication | 2024-03-14 | CVE record yes; advisory: none; scored by NIST, CNA | unknown known | absent from the 2023 snapshot |
| CVE-2024-22205 | whoogle-search | critical CVE linked more than 30 days after publication | 2024-03-14 | CVE record yes; advisory: none; scored by NIST, CNA | unknown known | absent from the 2023 snapshot |
| CVE-2024-3955 | cbpi4 | critical CVE linked more than 30 days after publication | 2024-07-05 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2024-35056 | ait-core | critical CVE linked more than 30 days after publication | 2024-08-02 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | learn |
| CVE-2024-3660 | keras | critical CVE linked more than 30 days after publication | 2024-08-02 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | caution |
| CVE-2016-20021 | portage | critical CVE linked more than 30 days after publication | 2024-08-30 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | not assessed |
| CVE-2023-24831 | apache-iotdb | critical CVE linked more than 30 days after publication | 2024-09-12 | CVE record yes; advisory: yes, not naming the package; scored by NIST, GitHub | unknown known | monitor |
| CVE-2024-3429 | lollms | critical CVE linked more than 30 days after publication | 2024-09-13 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2024-4078 | lollms | critical CVE linked more than 30 days after publication | 2024-09-13 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2024-36265 | apache-submarine | critical CVE linked more than 30 days after publication | 2024-09-26 | CVE record yes; advisory: yes, not naming the package; scored by GitHub | unknown known | absent from the 2023 snapshot |
| CVE-2023-39631 | numexpr | critical CVE linked more than 30 days after publication | 2024-09-30 | CVE record yes; advisory: yes, not naming the package; scored by NIST, GitHub | unknown known | caution |
| CVE-2024-32651 | changedetection-io | critical CVE linked more than 30 days after publication | 2024-10-15 | CVE record yes; advisory: none; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2025-3248 | langflow | KEV listing | 2025-05-05 | CVE record yes; advisory linking the package yes; scored by CNA, GitHub | known | absent from the 2023 snapshot |
| CVE-2025-3248 | langflow-base | KEV listing | 2025-05-05 | CVE record yes; advisory: yes, not naming the package; scored by CNA, GitHub | unknown known | absent from the 2023 snapshot |
| CVE-2024-11958 | llama-index-retrievers-duckdb-retriever | critical CVE linked more than 30 days after publication | 2025-05-28 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2025-3248 | langflow-base | critical CVE linked more than 30 days after publication | 2025-06-30 | CVE record yes; advisory: yes, not naming the package; scored by NIST, CNA, GitHub | unknown known | absent from the 2023 snapshot |
| CVE-2024-24780 | apache-iotdb | critical CVE linked more than 30 days after publication | 2025-07-02 | CVE record yes; advisory: yes, not naming the package; scored by CNA, GitHub | unknown known | monitor |
| CVE-2024-10835 | dbgpt | critical CVE linked more than 30 days after publication | 2025-07-17 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2024-45758 | h2o | critical CVE linked more than 30 days after publication | 2025-09-23 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | monitor |
| CVE-2023-48022 | ray | critical CVE linked more than 30 days after publication | 2025-09-30 | CVE record yes; advisory: yes, not naming the package; scored by NIST, CNA | unknown known | manage |
| CVE-2025-34291 | langflow | critical CVE linked more than 30 days after publication | 2026-01-21 | CVE record yes; advisory: yes, not naming the package; scored by NIST, CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-33017 | langflow | KEV listing | 2026-03-25 | CVE record yes; advisory linking the package yes; scored by NIST, CNA, GitHub | known | absent from the 2023 snapshot |
| CVE-2026-27197 | sentry | critical CVE linked more than 30 days after publication | 2026-04-17 | CVE record yes; advisory: none; scored by CNA | unknown known | manage |
| CVE-2026-39987 | marimo | KEV listing | 2026-04-23 | CVE record yes; advisory linking the package yes; scored by CNA, GitHub | known | absent from the 2023 snapshot |
| CVE-2025-14931 | smolagents | critical CVE linked more than 30 days after publication | 2026-05-07 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-42208 | litellm | KEV listing | 2026-05-08 | CVE record yes; advisory linking the package yes; scored by GitHub | known | not assessed |
| CVE-2026-0596 | mlflow | critical CVE linked more than 30 days after publication | 2026-05-20 | CVE record yes; advisory: yes, not naming the package; scored by NIST, CNA, GitHub | unknown known | caution |
| CVE-2025-34291 | langflow | KEV listing | 2026-05-21 | CVE record yes; advisory linking the package yes; scored by NIST, CNA, GitHub | known | absent from the 2023 snapshot |
| CVE-2026-38360 | dash-uploader | critical CVE linked more than 30 days after publication | 2026-06-08 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | not assessed |
| CVE-2026-42271 | litellm | KEV listing | 2026-06-08 | CVE record yes; advisory linking the package yes; scored by NIST, CNA, GitHub | known | not assessed |
| CVE-2020-36962 | tendenci | critical CVE linked more than 30 days after publication | 2026-06-09 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2024-34249 | pywasm3 | critical CVE linked more than 30 days after publication | 2026-06-09 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2024-34252 | pywasm3 | critical CVE linked more than 30 days after publication | 2026-06-09 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-24178 | nvflare | critical CVE linked more than 30 days after publication | 2026-06-09 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | monitor |
| CVE-2025-65719 | kubectl-mcp-server | critical CVE linked more than 30 days after publication | 2026-06-18 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-2651 | mlflow | critical CVE linked more than 30 days after publication | 2026-06-30 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | caution |
| CVE-2026-48207 | pyfory | critical CVE linked more than 30 days after publication | 2026-06-30 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2022-41793 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-42885 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-43467 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-44451 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-46280 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-46289 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-46290 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-46291 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-46293 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-46294 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-46295 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-01 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2022-46292 | openbabel | critical CVE linked more than 30 days after publication | 2026-07-06 | CVE record yes; advisory: yes, not naming the package; scored by NIST | unknown known | learn |
| CVE-2026-1114 | lollms | critical CVE linked more than 30 days after publication | 2026-07-07 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-55255 | langflow | KEV listing | 2026-07-07 | CVE record yes; advisory linking the package yes; scored by CNA, GitHub | known | absent from the 2023 snapshot |
| CVE-2026-42252 | apache-airflow | critical CVE linked more than 30 days after publication | 2026-07-09 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | manage |
| CVE-2026-4035 | mlflow | critical CVE linked more than 30 days after publication | 2026-07-10 | CVE record yes; advisory: yes, not naming the package; scored by NIST, CNA | unknown known | caution |
| CVE-2026-41283 | mistral | critical CVE linked more than 30 days after publication | 2026-07-14 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-0770 | langflow | KEV listing | 2026-07-21 | CVE record yes; advisory linking the package yes; scored by CNA, GitHub | known | absent from the 2023 snapshot |
| CVE-2025-62593 | ray | KEV listing | 2026-08-17 | CVE record yes; advisory linking the package yes; scored by CNA, GitHub | known | manage |
| CVE-2026-64849 | mlflow | KEV listing | 2026-08-19 | CVE record yes; advisory linking the package yes; scored by CNA, GitHub | known | caution |
| CVE-2026-45833 | chromadb | critical CVE linked more than 30 days after publication | 2026-08-24 | CVE record yes; advisory: yes, not naming the package; scored by NIST, CNA | unknown known | not assessed |
| CVE-2026-15925 | snowflake-connector-python | critical CVE linked more than 30 days after publication | 2026-08-31 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | manage |
| CVE-2026-48710 | starlette | KEV listing | 2026-09-02 | CVE record yes; advisory linking the package yes; scored by NIST, CNA, GitHub | known, scored below the threshold | caution |
| CVE-2026-59822 | litellm | KEV listing | 2026-09-02 | CVE record yes; advisory linking the package yes; scored by NIST, CNA, GitHub | known | not assessed |
| CVE-2026-58473 | cognee | critical CVE linked more than 30 days after publication | 2026-09-03 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-33264 | apache-airflow | critical CVE linked more than 30 days after publication | 2026-09-04 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | manage |
| CVE-2026-59151 | prowler-cloud | critical CVE linked more than 30 days after publication | 2026-09-11 | CVE record yes; advisory: none; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-56265 | crawl4ai | critical CVE linked more than 30 days after publication | 2026-09-14 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-56104 | chainlit | critical CVE linked more than 30 days after publication | 2026-09-21 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-68770 | sentence-transformers | critical CVE linked more than 30 days after publication | 2026-09-30 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | not assessed |
| CVE-2025-1750 | llama-index-vector-stores-duckdb | critical CVE linked more than 30 days after publication | 2026-10-02 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2025-65720 | gpt-researcher | critical CVE linked more than 30 days after publication | 2026-10-02 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-8505 | langflow | critical CVE linked more than 30 days after publication | 2026-10-05 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-85394 | python-jose | critical CVE linked more than 30 days after publication | 2026-10-05 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | manage |
| CVE-2026-10561 | langflow | critical CVE linked more than 30 days after publication | 2026-10-06 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-60090 | praisonai | critical CVE linked more than 30 days after publication | 2026-10-08 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-61445 | praisonai | critical CVE linked more than 30 days after publication | 2026-10-08 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-61447 | praisonaiagents | critical CVE linked more than 30 days after publication | 2026-10-08 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-7873 | langflow | critical CVE linked more than 30 days after publication | 2026-10-23 | CVE record yes; advisory: yes, not naming the package; scored by CNA | unknown known | absent from the 2023 snapshot |
| CVE-2026-111497 | brotli | KEV listing | 2026-10-27 | CVE record yes; advisory linking the package yes; scored by CNA, GitHub | known | caution |
| CVE-2026-111497 | brotlicffi | KEV listing | 2026-10-27 | CVE record yes; advisory linking the package yes; scored by CNA, GitHub | known | not assessed |

For the 5 KEV listings dated on or before 15 February 2022, the day advisories entered the database's version history, whether an advisory named the package the day before, and so the event's kind, is taken from the advisory's own publication date and the packages it names, as in Section 4.4; for the other events it is taken from the version history.

**Table R4.2.** Events present in the 2023 snapshot, by group (KEV listings and critical late links) and by the record state of their package at the 2023 cut-off, with the event-level and the package-level interval of Table 4.

| group | record state at the 2023 cut-off | events (count) | share of the group's events | event-level interval | package-level interval |
| --- | --- | --- | --- | --- | --- |
| KEV listings | examined, no clause holding (strong record) | 1 | 12.50% | 0.00% to 40.00% | 0.00% to 42.86% |
| KEV listings | examined with a gap (weak record) | 2 | 25.00% | 0.00% to 60.00% | 0.00% to 71.43% |
| KEV listings | long silent (weak record) | 1 | 12.50% | 0.00% to 40.00% | 0.00% to 50.00% |
| KEV listings | young silent (not assessed) | 4 | 50.00% | 14.29% to 85.71% | 0.00% to 84.64% |
| critical late links | examined, no clause holding (strong record) | 11 | 33.33% | 17.39% to 50.00% | 12.00% to 72.75% |
| critical late links | examined with a gap (weak record) | 3 | 9.09% | 0.00% to 19.35% | 0.00% to 31.06% |
| critical late links | long silent (weak record) | 15 | 45.45% | 28.57% to 62.97% | 4.55% to 75.93% |
| critical late links | young silent (not assessed) | 4 | 12.12% | 2.63% to 24.24% | 2.78% to 34.79% |

## Part R5. Further measures

Further measures use the data of Section 4 and are reported here, with the number of packages in each case and the matching against other sources.

**Cases.** By case and the not-assessed state, the 48,637 packages of the 2023 snapshot were 209 in manage, 3,304 in caution, 15,293 in learn, 154 in monitor and 29,677 not assessed. In the same order, the 96,769 of the 2026 snapshot were 476, 6,539, 35,219, 331 and 54,204.

**Other sources.** Each silent package at or above the 90th percentile at either cut-off date (9,492 packages), with the packages of the events of Table 4, was matched against the Open Source Vulnerabilities database (OSV), the Python Packaging Authority (PyPA) Advisory Database, GitLab's open advisory database and Safety DB's free edition, and against the NVD, by three routes: a reference to the package's repository or PyPI page, a product identifier naming the package, and the package name in the description, with names that are another product or an ordinary word excluded by rule. OSV, GitLab's database and the NVD were taken by record date, the others at their last commit by the cut-off date. A record counts when it is classed as naming the package as affected by a vulnerability in its own code or in code its distribution ships, by the written rule for the open databases and by judgement for the NVD; a dependency update, hardening with no vulnerability stated or another product of the same name does not count. The strict count of Section 5.2 restricts the wider count to the records of OSV, the PyPA Advisory Database and GitLab's database; records of Safety DB, the NVD and the European vulnerability database enter the wider count alone. A record of these three databases counts in the strict count when a structured package field names the package in the PyPI ecosystem; at the 2026 cut-off, each of the 31 packages that OSV, the PyPA Advisory Database or GitLab name had such a record, so the strict count equals the count of the other open databases with Safety DB left out. In the wider count, the long-silent share at the 90th percentile at the 2026 cut-off is 62.27%, and 62.36% with the 9 packages left out that the full-text check of Part R6 confirmed by no record. Part R6 gives the judged sample. Records of the open databases were classified by a written rule checked against the item-by-item judgements of Table R6.1 for a sample. Every NVD candidate found through a reference was judged; for the others, all candidates of a stratified sample of 250 packages were judged and the share named was projected with Wilson intervals, which reflect the sampling and not the judgements. Long-silent samples of 60 packages among the 1,000 of largest reach and 30 among the rest were searched for release notes, repository advisories and project pages, which carried security information by the cut-off date for 9 and 1 of them, and samples of 30 long-silent packages among the 1,000 of largest reach and 20 among the rest were checked against Snyk's database, of which 2 of the 50 were listed there with a vulnerability and had no open record. At the 2026 cut-off, adding the NVD lowered the long-silent share at the 90th percentile in the wider count to 61.61% on the NVD estimate (61.48% to 61.68%), and to 59.77% if every unread candidate named its package. At the 2023 cut-off the long-silent share at the 90th percentile was 62.08% with the other open databases, 61.77% on the estimate with the NVD and 60.24% if every unread NVD candidate named its package; it was 65.41% in the strict count, and weighted by the judged sample 62.48%, 62.30% and 61.38%. At the 2026 cut-off, weighted by the judged sample, the long-silent share at the 90th percentile was 62.55% with the other open databases, 62.16% with the NVD estimate added, and 60.85% with the release gaps judged as under Reused names below and every unread NVD candidate counted. At the 2026 cut-off, weighted by the judged sample, the shares with the NVD were 62.08% and 62.20% at the ends of the NVD sample's interval and 61.05% with every unread candidate counted.

**Reused names.** A gap of more than three years between consecutive releases, taken from the public release table of PyPI on BigQuery, can mean that a new project took over the name. Every silent package at or above the 90th percentile of reach was checked: 1,336 of 9,184 at the 2026 cut-off and 508 of 4,644 at the 2023 cut-off carry the sign. Dated from the end of the last such gap, 888 long-silent packages become young silent at the 2026 cut-off and 356 at the 2023 cut-off, and the long-silent share at the 90th percentile becomes 56.00% and 58.72%, against 65.04% and 65.96%. An author compared the releases before and after the gap for a random sample of 50 of the 888 packages re-dated at the 2026 cut-off, from each version's PyPI record and the release dates, without the re-dating rule's result: 43 continued the same project, 1 was a new project and 6 could not be decided. A second author judged 10 of them, with the same answer for 10. With the sample's share of new projects, 2.27% (a Wilson interval of 0.40% to 11.81%, over the packages judged the same or a new project), the long-silent share at the 90th percentile is 64.84% at the 2026 cut-off, with a percentile interval of 64.40% to 65.04% from 1,000 resamples of the judged packages, and 65.80% at the 2023 cut-off. Neither interval takes the undecided packages as new; with every undecided package taken as new, the sample's share of new projects is 14.00%, and the long-silent share at the 90th percentile at the 2026 cut-off is 63.78%. The release extract holds the last long gap of each package; for the 366 packages whose last long gap ends after the 2023 cut-off, an earlier gap is not in it, so the 2023 value under this treatment is an upper bound.

**European vulnerability database.** The European Union Agency for Cybersecurity (ENISA) develops and maintains the database under Article 12(2) of Directive (EU) 2022/2555. Under that article the database is to include a description of each vulnerability, the affected information and communication technology (ICT) products or services with the severity, and the availability of patches or, where no patch is available, guidance on how the risks can be mitigated, and all stakeholders are to be given access to its information on vulnerabilities. Its records published up to the 2026 cut-off (413,466) were fetched from its public interface after the 2026 cut-off and matched to the silent packages by the product and vendor names, by references to the package's repository or PyPI page, and by the identifiers of the other sources. It matched records to 390 long-silent packages at the 90th percentile at the 2026 cut-off, 286 of them named by no other source. Of a sample of 50 matches, frozen before judging, 24 named the package as affected, 24 did not (most another component of a shared repository or a name collision) and 2 were undecided (Part R6). With every new match counted, each package counted once, the long-silent share on the NVD estimate was 58.75%. With the 286 new matches counted at the rate of that sample, it was 60.21%; this value keeps the earlier count, which subtracted a package moved by more than one source once for each source and gave 58.70% with every new match counted (Part R9). Weighted by the judged sample of Section 5.2, it was 60.88% (60.05% to 61.84%). At the 2023 cut-off it matched 92 long-silent packages, 57 of them new; the 2023 shares were not computed.

**Panel.** Table R5.2 gives the record state of the panel packages at both cut-off dates. Packages silent at any age were 4,510 of the 4,781 at the 2023 cut-off and 4,337 at the 2026 cut-off; the examined panel packages rose from 209 with a strong and 62 with a weak record to 321 and 123; 1 package, dask, went from examined to silent when its advisories were withdrawn. Of the 4,510 panel packages silent at the 2023 cut-off, 4,336 were silent at the 2026 cut-off. With every long release gap taken as reuse, the panel's long-silent share was at most 59.40% at the 2023 cut-off and 73.58% at the 2026 cut-off; with the release gaps judged as in Section 5.2, it was at most 66.58% and 84.25%. The combined values of Section 5.2 count once a package that more than one source moves. With the release gaps judged and every matched record counted, they are 61.41% on the NVD estimate and 59.57% at the upper bound; in the strict count both are 64.52%.

**Table R5.2.** The panel: the 4,781 packages at or above the 90th percentile of reach at both cut-off dates, by record state at the 2023 cut-off (lines) and at the 2026 cut-off (headings). The record states are those of Section 3.2: long silent (no reviewed, non-withdrawn advisory and a first upload five years or more before the cut-off date), young silent (no reviewed, non-withdrawn advisory and a first upload less than five years before it), examined with no clause holding (a strong record) and examined with a gap (a clause of Table 1 holding; a weak record). Every panel package is in one of the four states at each cut-off date. A young-silent package that no reviewed advisory names by the 2026 cut-off becomes long silent once five years have passed since its first upload.

| state at the 2023 cut-off | long silent at the 2026 cut-off (count) | young silent at the 2026 cut-off (count) | examined, no clause holding at the 2026 cut-off (count) | examined with a gap at the 2026 cut-off (count) | all states at the 2026 cut-off (count) |
| --- | --- | --- | --- | --- | --- |
| long silent | 3,063 | 0 | 104 | 24 | 3,191 |
| young silent | 976 | 297 | 31 | 15 | 1,319 |
| examined, no clause holding | 1 | 0 | 184 | 24 | 209 |
| examined with a gap | 0 | 0 | 2 | 60 | 62 |
| all states at the 2023 cut-off | 4,040 | 297 | 321 | 123 | 4,781 |

Examined at the 2023 cut-off and silent at the 2026 cut-off: 1 package, dask, whose advisories were withdrawn between the cut-off dates.

**Thresholds.** Table R5.10 repeats the paper's Table B1: the long-silent share at the 2026 cut-off under the main thresholds and under each alternative.

**Table R5.10.** Long-silent share at the 2026 cut-off under the main thresholds and under each alternative, as in the paper's Table B1.

| Variant | Packages counted | Long-silent share |
| --- | --- | --- |
| Main: 90th percentile of reach, five years, no release gap as reuse, the record alone | 9,815 | 65.04% |
| 99th percentile of reach | 969 | 63.36% |
| 1,000 packages of largest reach | 1,000 | 63.60% |
| Age threshold of three years | 9,815 | 75.67% |
| Age threshold of seven years | 9,815 | 50.32% |
| Release gaps with the judged share of new projects | as main | 64.84% |
| Every release gap of more than three years as reuse | as main | 56.00% |
| Packages other open databases name counted as examined, strict count | as main | 64.73% |
| The same, wider count | as main | 62.27% |
| Other open databases, the NVD estimate and every new match of the European vulnerability database, wider count, each package counted once | as main | 58.75% |

## Part R6. Judgements made item by item

Table R6.1 lists every judgement made item by item: what was judged, how many items, who judged, the number of judges per item, the second judgement and its agreement, and whether the processed value was visible to the judge. The judges were an author, a Claude language model applying the written rule, and a Claude language model working with an author; most items had one judge, and a second judgement of a sample is reported where one was made. A second use of the same model that checked the first is named as such. The tool named in Table R6.1 gives the model of each use of a language model, Claude Opus 5.5 in every use: from the reports and logs of the work where they record it, and otherwise from the authors' statement.

**Table R6.1.** Every judgement made item by item in the study: what was judged, the items, who judged, the judges per item, the second judgement and its agreement, the tool, and whether the value the pipeline produced was visible to the judge. The facts are taken from the record of the judgements, and the model from the reports and logs of the work or, where they do not record it, from the authors' statement; a fact the record does not hold is given as not recorded.

| what was judged | items | who judged | judges per item | second judgement and agreement | tool | value produced by the pipeline visible to the judge |
| --- | --- | --- | --- | --- | --- | --- |
| records drawn at random from the built tables, their key fields compared with the source's own public page and with the table | 50 records in 5 checks, and 10 advisories of a further check | a Claude language model working with an author | one | no second judgement; 50 of the recorded records agree with the table; the result per record of the further check is not recorded | a web browser; the model Claude Opus 5.5 (the authors' statement) | yes: each recorded line sets the table's value beside the page's; whether the table was seen before the page was opened is not recorded |
| NVD records of silent packages, first round: whether the record names the package as affected | 400 pairs drawn at random, 462 pairs judged in all | a Claude language model applying the written rule | one | a second use of the same model, working with an author, checked 40 judgements, of which 38 agree; the authors' decisions changed 13 of the 462 judgements | no network access; the model Claude Opus 5.5 (the authors' statement) | the item judged was the candidate pair the matching produced; the check saw the model's judgement |
| NVD records of silent packages, second round: every pair found through a reference to the package's repository, and every candidate of a stratified sample of packages | 6,504 pairs judged, 293 counted; a sample of 250 packages | a Claude language model applying the written rule, run one at a time, each run given the rule word for word | one | a second use of the same model, working with an author, checked 40 judgements, of which 39 agree | agents without network access; the model Claude Opus 5.5 (the authors' statement) | the item judged was the candidate pair the matching produced; the check saw the model's judgement |
| release notes, repository advisories and project pages of long-silent packages, searched for a vulnerability | 90 long-silent packages in two strata | a Claude language model applying the written rule, on the pages it fetched; a second use of the same model, working with an author, judged the 96 pages the first use could not open | one | the second use checked 10 of the first use's judgements of new findings, of which 10 agree | a web browser for the second use's pages; the model Claude Opus 5.5 (the authors' statement) | not recorded |
| records of the other open vulnerability databases: the exclusions of the written rule and the newly counted packages | 100 exclusions in two samples; 80 newly counted packages | a Claude language model working with an author | one | no second judgement; 51 of the 80 newly counted matches judged right; the written rule agrees with that judgement on 71 of 84 items | the model Claude Opus 5.5 (the authors' statement) | the record sets the rule's class beside the judgement; whether the judge saw the class before judging is not recorded |
| package pages of one commercial vulnerability database | 50 package pages drawn at random in two groups | a Claude language model working with an author | one | no second judgement | a web browser; the model Claude Opus 5.5 (the authors' statement) | not recorded |
| matches of the European vulnerability database to silent packages: whether the record names the package as affected | 50 matches drawn at random, frozen before judging | a Claude language model applying the written rule; the clause of the rule applied is recorded for each item | one | no second judgement; 24 judged to count | no network access for the judging; the model Claude Opus 5.5 | yes: each item showed the package matched, the record matched and the route that matched them; the judge also wrote the matching |
| the matched packages of Section 5.2 | 32 packages | an author | 1 | no second judgement | a judging sheet showing the records, the package's PyPI summary and its repository | no |
| the release gaps | 50 re-dated packages | an author | 1 | a second author on 10, the same answer for 10 | a judging sheet showing each version's PyPI record and the release dates | no |

The counted records of the open databases for the long-silent packages among the 1,000 largest, 110 records of 50 packages, were judged by Claude Opus 5.5 (the authors' statement), a Claude language model, applying the written rule (tool Claude Code), one judge per record, with no second judgement: 88 records named the package as affected in its own or bundled code, and for 9 packages no counted record did. Each judgement rests on the record's full text, with its class under the written rule visible to the judge; some also rest on what the package ships, known from outside the record's text.

**Judged samples of Section 5.2.** The 606 packages moved at the 2026 cut-off by a record of the other open databases (272), by an NVD record judged as naming the package (48) or by the European vulnerability database alone (286) were sorted into six kinds by the fields of their counted records: a structured PyPI package field naming the package; a Safety DB record on a dependency or on shipped code; another Safety DB record; an NVD or European record on another ecosystem or a product outside Python; one naming a related or parent package; and another NVD or European record. An author judged up to six packages of each kind, 32 in all, drawn from a random sample of 148 of these packages stratified by source, from a screen with the records, the package's PyPI summary and its repository, without the kind of match or any earlier judgement. A package passed when at least one record named it, was about the same software and stated a vulnerability in its own code or in code it ships; 18 passed, and each other answer gave the first test that failed: another package named (7), other software of the same or a similar name (4), or no vulnerability stated in the package (3). The shares that passed were 75.00%, 50.00%, 100.00%, 33.33%, 16.67% and 66.67% in the order of the kinds above; each weights the packages of its kind in the estimates, with 95% intervals from 1,000 resamples. A first sheet asked whether the records named the package; that question does not test the rule of Section 4.3, so its answers on these items were not used, and the items were judged again with the three tests above. For the release gaps, the same author judged a random sample of 50 re-dated packages, from each version's PyPI record and the release dates, without the re-dating rule's result; a second author judged 10 of the sample, with the same answer for 10. The sample was drawn from the frame of re-dated packages as that frame stood at the draw. The frame was rebuilt later from the release history on disk; every package of the sample as drawn is in the rebuilt frame, but a new draw from the rebuilt frame gives other packages.

## Part R7. Checks of processed data and study inputs

- **Checks.** 50 records in 5 checks, and 10 advisories, drawn by identifier, were checked against the public pages of GitHub and the NVD by Claude Opus 5.5 (the authors' statement) working with an author, with the processed value beside each page's; the 50 recorded records agreed, and the result for each of the 10 advisories is not recorded (Part R6). Severity scores computed from Common Vulnerability Scoring System (CVSS) version 4.0 vectors agreed with all 1,075 such scores in the NVD records.
- The NVD publication date was compared with the CVE Program's record (the field `cveMetadata.datePublished` of the cvelistV5 repository; `scripts/55_cve_published_check.py --flagged`) for the 1,621 CVEs of `nvd_cve` whose NVD publication date falls on the 105 days for which the check's runs hold files: 17 June 2026, the day of NIST's refresh, and the days the daily publication check flagged when it ran. For 17 of them the NVD date was more than one day later than the CVE Program's. At the 2026 cut-off the daily publication check flags 19 days, which hold 751 of these CVEs. The two differ because the check's first run also flagged days before 1 January 2023 and days that the floor added later leaves out, and the step removes no file: the records of earlier runs stay on disk, and `scripts/10_record_tables.py` counts every record whose CVE is in `nvd_cve`. A download with `--flagged` today fetches the records of the 19 days the check flags at the 2026 cut-off, which hold 751 of these CVEs, so the values 1,621 and 17 and the hash list of U18 in `docs/DOWNLOADS.md` come from the authors' files of the earlier runs and do not come out of a new download.
- At a common 90-day horizon, over advisories published at least 90 days before the cut-off date, the share of dependent-days before the link was 3.55%, 3.96%, 6.64%, 1.85% and 8.64% for the five periods of Table 2, and the share before the NIST score 9.06%, 77.28%, 72.57%, 40.47% and 55.28%; the last period then ends on 2 August 2026.
- The per-advisory alternative, which dates each advisory from its own first reviewed revision, a revision that can precede the naming of the package, gives a share of dependent-days behind advisories not yet linked of 1.48% against 1.62% for 2023 and 6.24% against 6.29% for 2025; leaving the withdrawn twins out gives 1.62% for 2023.
- 16.67% of the silent and 10.71% of the examined candidates were skipped (Part R3)

The input data (the GitHub Advisory Database and its history, the NVD records, the CVE Program's records, the KEV catalogue, the open advisory databases matched against the silent packages (OSV, the PyPA Advisory Database, GitLab's open advisory database, Safety DB's free edition and the European vulnerability database), the deps.dev dependency snapshots, the PyPI metadata, and the source code and commit history of the inspected packages) are public and are not republished.

Download steps that keep a response in text mode write line ends as the system does. The documented hashes of those files are of the Windows form (CRLF); on other systems the line ends and the hashes differ, and the values computed from the files do not.

## Part R8. Rules that change data

**Table R8.1.** Each rule of the paper that changes data: where the paper states it, its count of records as a key where one is registered ("no key" where none is), and the scripts with a line of code that applies it.

| rule | stated in the paper | records (count) | scripts that apply the rule |
| --- | --- | --- | --- |
| Names normalised as PyPI does before any match | Appendix C, Names | no key | study_common |
| Advisories whose first revision is after the 2026 cut-off date left out | Section 4.1 | 27 | 99v_data_checks, study_rules, 99zj_edge_audit, 18_measures_tables, 10_record_tables, 29_exposure_tails, 38_cvss4, 99zr_version_reach, 16_range_widened, 27_review_order_test, 42_code_sample_tables, 99zi_prehistory, study_common, 03_build_advisories_latest, 09_record_measures, 17_never_examined |
| Advisories whose latest revision names no PyPI package left out | Section 4.1 | 25 | 99zj_edge_audit, 42_code_sample_tables, 99z_inspection, 09_record_measures, 03_build_advisories_latest |
| The population window and withdrawn advisories | Section 4.1; Appendix C, Advisories | 2,461; 2,243; 218 | 10_record_tables, 18_measures_tables, 27_review_order_test, 99zj_edge_audit, 99zq_cluster, 34_events_prior_state_tables, 37_record_fragility_to_load, 99v_data_checks, study_rules, 15_measures_advisory, 03_build_advisories_latest, 26_shocks_2024_2026, study_common |
| Advisories with no measured link lag left out of the link measure | Section 4.2 | 5 | 18_measures_tables, 10_record_tables, 09_record_measures, 15_measures_advisory, 99zq_cluster |
| Link time: the first reviewed revision naming the package, withdrawn twins included; a link absent at the cut-off counts at the horizon | Section 4.2; Appendix C, Link time | no key | 18_measures_tables, 03_build_advisories_latest, 09_record_measures, 15_measures_advisory, study_rules |
| The horizon and the common 90-day horizon | Section 4.2 | no key | study_rules, study_common, 09_record_measures, 18_measures_tables |
| Long release gaps and re-dating | Section 4.3 | 1,225; 17,819 | study_rules, 99zk_reused_names, 99zj_edge_audit, 99zja_pypi_gap_history, study_common |
| Advisories published less than 30 days before the cut-off left out of the 30-day shares | Appendix C, Scores | no key | 10_record_tables, 05_nvd, 18_measures_tables, study_rules, 09_record_measures |
| Scores: the first from any source; NIST's own events; CVEs without an NVD record | Section 4.2; Appendix C, Scores | no key | 18_measures_tables, 10_record_tables, 99zq_cluster, 99x_concentration, 99zi_prehistory, 99zj_edge_audit, 05_nvd, 09_record_measures, study_common, study_rules, 15_measures_advisory |
| Reach: the snapshot of the cut-off date; a package absent from it has zero reach | Section 4.2; Appendix C, Reach | no key | 18_measures_tables, 34_events_prior_state_tables, 90_evidence_states, 99y_deployed, 99zj_edge_audit, study_rules, 15_measures_advisory, 13_load_bigquery_exports, sql/01_dependents.sql, sql/01b_dependents_v2023.sql, 17_never_examined, 25_case_v2023 |
| Thresholds of reach: the 90th and 99th percentiles and the 1,000 largest | Section 4.3 | no key | 90_evidence_states, 99zj_edge_audit, 99v_data_checks, study_rules, 15_measures_advisory, 17_never_examined, 25_case_v2023 |
| Examined: a reviewed, non-withdrawn advisory names the package at any revision | Sections 3.2 and 4.3 | no key | 18_measures_tables, 42_code_sample_tables, 90_evidence_states, 99zj_edge_audit, study_rules, 17_never_examined |
| The knowledge class and the case | Sections 3.2 and 3.3 | no key | 90_evidence_states, study_rules, 25_case_v2023, 93_thresholds |
| Matches of the other sources and their judged samples | Sections 4.3 and 5.2 | no key | 95_other_sources, 98_coverage, 99_open_databases, 99b_gitlab_site, 99e_nvd_index, 99i_nvd_old, 99j_nvd_full (they fetch and match; the steps that count are not in the release) |
| Events: KEV listings and critical late-linked CVEs | Section 4.4 | 1,766; 23 | 33_events_prior_state, study_common |
| The inspection: candidates, skips and the commit window | Section 4.3; Appendix C, Inspection | no key | 42_code_sample_tables, 91_inspection, 99n_replacements, 99q_inspection_nb_and_d1, 99zp_inspect, 39_code_sample, 40_code_sample_bandit, 41_code_sample_commits |
| Widened ranges | Section 4.2; Appendix C, Widened ranges | no key | 16_range_widened, study_rules |
| Other selections inside one analysis (named by its script) | Section 4 and Parts R2 to R5 | no key | 99v_data_checks, 10_record_tables, 99zj_edge_audit, study_common, 29_exposure_tails, 05_nvd, 38_cvss4, 99x_concentration, 18_measures_tables, 99s_figure_facts, 99w_censoring, study_rules, 16_range_widened, 27_review_order_test, 34_events_prior_state_tables, 99l_transitions, 99m_reach_rank, 99zr_version_reach, study_render, 03_build_advisories_latest, 06_kev, 09_record_measures, 15_measures_advisory, 17_never_examined, 25_case_v2023, 26_shocks_2024_2026, 33_events_prior_state, 41_code_sample_commits, 42_code_sample_tables, 65_figures, 95_other_sources, 99zja_pypi_gap_history |

At the 2023 cut-off date, the widened-range clause takes the widened ranges from `measures_advisory`, which is built at the 2026 state and holds no advisory withdrawn by the 2026 cut-off date, so an advisory withdrawn between the two cut-off dates does not count in that clause at the 2023 cut-off date.

An advisory keeps the earliest CVE carried by its revisions (Part R1), so 5 advisories of the population, 5 of them published in 2025, are scored through a CVE that their latest revision no longer carries.

## Part R9. Change log

Where two changes differ, the later one holds.

**Table R9.1.** Changes to the specification after it was fixed in writing, before any figure was computed, and the corrections of the code that moved a printed figure, in the order made, with the reason and the effect on the figures.

| Change | Reason | Effect on the figures |
| --- | --- | --- |
| Denominator of the exposure shares set to the observable year after publication (365 days, cut at the cut-off date) in place of the time to the fix | Most fixes preceded publication, so the earlier denominator was negative for most advisories | The exposure shares recomputed; no earlier figure published |
| Link time taken across the advisories that share a CVE, withdrawn twins included | A withdrawn twin's link is the record's link of the same vulnerability | Link lags fall for advisories whose twin was linked first |
| The widened-range clause applied to the advisories published from 1 January 2023 | The same start as the population window | None; the first figures of widened ranges were computed with it |
| Link lag not capped; lags above 365 days listed and counted at the horizon in the exposure shares | The specification set no cap | None on the shares |
| Long silent matched against every revision of every advisory, and reported at the 99th percentile and the top 1,000 beside the 90th | A package named and later dropped by an advisory was examined; the 90th percentile is 23 dependents at the 2023 cut-off and 21 at the 2026 cut-off | Additions only; the 90th-percentile figures unchanged |
| A critical late-linked CVE defined by a first severity score of 9.0 or more from any source | CVSS versions 3 and 4 rate scores of 9.0 to 10.0 as critical | New figures only |
| The cost of NIST's scoring change (no longer in the release) taken at a common 90-day horizon | The first definition of the cost capped lags at each CVE's own observable year, which shortened the later lags by construction | Earlier figures of that cost withdrawn |
| Inspection of silent and examined packages added (static-analysis findings and security-related commit messages), first with 40 packages per group, then enlarged to the size of Section 4.3 | To measure the silent packages from outside the record; at the first size the intervals of the ratios were too wide to compare the groups | New figures only; the figures at the first size were replaced |
| Examined requires a reviewed, non-withdrawn advisory; a package whose only advisories were withdrawn is not examined | A withdrawn advisory has been retracted by the database, so it does not show that the package was examined | 4 packages join the long-silent list |
| Every resampling, random draw and selection takes its records in a written order (time, then identifiers) | Interval estimates had rested on the database engine's order of tied records | Interval bounds change in the third decimal; no point value changes |
| Link time per package: the earliest reviewed revision naming the package across the advisories carrying its CVE | The per-advisory and per-package definitions had been mixed | 22 pairs move later; the 2023 share of dependent-days behind advisories not yet linked rises from the per-advisory definition, 1.48%, to 1.62% |
| Silent and long silent defined separately: silent of any age, long silent five years old or more | One word had two meanings | Component counts split into long silent and young silent; no figure changes |
| The shares of dependent-days before the link and before the NIST score (Section 5.1) also given at the common 90-day horizon | Every pair then has the same horizon; only the pairs published at least 90 days before the 2026 cut-off date count (Section 4.2) | New figures beside the 365-day shares |
| Long-silent clause applied at any reach; the reach condition kept only in the case; young-silent components (no reviewed advisory, first upload less than five years before the cut-off date) flagged wherever the class is reported; Table 4 by event group with package-level intervals; R3.2 of the release's documentation added | The strength of knowledge is assessed apart from the consequence dimension; the inspection groups differ in size; a few packages dominate the outcomes; events cluster in packages | Population measures unchanged; before the next change, which placed young-silent components outside both classes, 23 of 41 events in packages with a strong record |
| Young-silent components form a third state, outside both classes; the strong class requires a reviewed advisory | The strong class held components with no advisory | Young-silent components reported outside both classes |
| The ratio of group means of per-package rates, the measure of the inspection's first run, stated as its primary measure; negative binomial and Poisson regressions added as sensitivity analyses | The Poisson counts are overdispersed | The statement of a lower adjusted rate per line withdrawn |
| Silent packages matched against the other open vulnerability databases and the NVD; release notes and repository advisories searched in samples; a commercial database checked in a sample | Silence in one record is not shown to be missing coverage | A range for the long-silent share beside the printed figures; no printed figure changes |
| Panel of the packages at or above the 90th percentile at both cut-off dates | The two cut-off populations differ | New figures only |
| The inspection's skip rule names every recorded reason, with the replacement shares | Two recorded reasons were unnamed in the text | Text only |
| Research questions replace the hypothesis; the study described as exploratory | The thresholds of the hypothesis's test were not fixed before the test's first figures | Text only |
| Events before 15 February 2022 dated from the advisory's own publication date | KEV listings were dated before the version history although their advisories were published earlier | KEV listings 17 known, 5 unknown known and 1 known, scored below the threshold, from 15, 7 and 1; listings with no advisory the day before 3, from 5; median held days 27.35, from 14.09 |
| Release gaps of more than three years taken as a possible reused name; the long-silent share given under both treatments | A reused name dates a new project by the old one's first upload | A second value beside each long-silent share; no printed figure changes |
| The European vulnerability database matched, as fetched | The Cyber Resilience Act's recital 34 names it | New figures only |
| Checks at pseudo cut-off dates; leave-out tables; lags by reach decile; inspection by size and away from advisory dates; events in packages absent from the snapshot | Censoring at the cut-off, concentration in few packages, and the meaning of the cases | New figures |
| The analysis of the record's load left Part R5 | Its ratio is ill-conditioned when the second difference is near zero | Its rows are not in the release |
| Package-level intervals for Table 2's link and scoring shares and the link lag's 90th percentile; advisories without an NVD record in the unscored clause; full-text judging of the other open databases' records for the long-silent packages among the 1,000 largest; the panel's transitions; the inspected packages' record state and age; version-aware reach weighting the shares of 2024 to 2026 | Advisories cluster in packages, the base of the unscored clause, the precision of the matches, the cause of the panel's rise, the inspection population and the versions dependents use | New figures only; no printed figure changes |
| A strict count of the other sources added: the wider count restricted to the records of OSV, the PyPA Advisory Database and GitLab's database, a record of these three databases counting when a structured package field names the package in the PyPI ecosystem | A match by name can be another product of the same name or a related package | A third value beside each long-silent share with other sources; it equals the share with Safety DB left out |
| A stratified sample of 32 matched packages judged by an author against three tests, and the long-silent shares estimated from it | The precision of the matches was measured for part of the sources only | Estimated values beside the shares with other sources (Section 5.2) |
| A random sample of 50 re-dated packages judged by an author, and the release gaps applied at the sample's share of new projects | A release gap does not show that the name was reused | The 2026 share with release gaps becomes 64.84%, from 56.00% |
| A package moved by more than one source counted once in the combined values | The combined values had subtracted such packages twice | The share with every new match of the European vulnerability database becomes 58.75%, from 58.70% |
| The rule of Table 4 applied to the NVD matches at the 2023 cut-off wherever they are used | One package's own event of Table 4 counted as an NVD match in one count | The new matches of the European vulnerability database at the 2023 cut-off become 57, from 56 |
| Long silent written as a first upload five years or more before the cut-off date, in place of above five years | The written specification then stated the rule the code applied | Text only; no figure changes |
| GitHub's score on its reviewed advisory counted as a score from any source | GitHub's score on a reviewed advisory is a score from a source | The 2024 share before a score from any source becomes 0.94%, from a higher value |
| The slow-link clause on the link of the unit's own package in each pair; young-silent components not assessed | The pair's own link is the link the clause describes | Classes and the figures built on them recomputed |
| Every grouping by period takes the advisory's own publication date; the publication time of the advisory and package pair serves for lags only | To use one date for every period | 6 advisories enter the window, and the shares of the periods change |
| One copy of the clause rule in the code | A second copy of the rule, older than the first, was still in use | The share of the events in packages examined with a gap becomes 12.20%, from 4.88% |
| A release gap that the export dates only to the day is settled from the upload times the study holds, and kept long where it holds none | To apply the calendar rule exactly where the data allow | 1,225 names settled, all long; no printed value changed |
| The newest version of each value rendered everywhere | One printed value was not the newest value | One interval end becomes 66.50% |
| The count of the written rule for the other open databases fixed | Two steps had written the count; one writer is kept | The count becomes 84 |
| Long release gaps settled from either source of upload times, up to the cut-off date | The release table keeps releases deleted later, and the history on disk holds the rest | 1,336 packages with a long gap at the 2026 cut-off |
| The 30-day rule applied by both dates to every measure that needs 30 days after publication | Advisories of the last 30 days lack the days the measure needs | October 2026's share of late links becomes 0.0% |
| The widened-range clause written as comparing each later revision with the advisory's first reviewed revision that names a package | The written specification then stated the rule the code applied | Text only; no figure changes |
| The scoring rule written with the exception for the events of Section 4.4, where a score on any revision counts | The written specification then stated the rule the code applied | Text only; no figure changes |
| A revision with an invalid version bound written as skipped, in place of the bound | The written specification then stated the rule the code applied | Text only; no figure changes |
| The test of review orders dropped | A test of the knowledge classes against the record's own later content would agree with the record by its construction, since packages that stay silent lack that content | At 100 packages of the 2023 snapshot at or above the 90th percentile of reach, the order by reach held 81.39% of the dependent-days before the link and the order with the weak class first 42.32%; these two figures recompute from the shipped tables `case_v2023` and `shocks`, while `scripts/27_review_order_test.py` itself needs the downloaded inputs |
| Each CVSS v4 change of the NVD history scored from its own vector, and each GitHub revision from its vectors of any CVSS version | The record's later score of the same source had replaced the first score, and the GitHub revisions had been scored from their CVSS v3 vectors only | The critical late-linked CVEs become 66, from 65; the events 89, from 88; the events after the 2023 cut-off 80, from 79; those absent from the 2023 snapshot 39, from 38; the CVE and package combinations 87, from 86; interval ends of Table 4 and of Table R4.2 moved |
