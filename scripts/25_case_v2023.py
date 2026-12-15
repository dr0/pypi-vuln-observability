"""Case_v2023, the units of the decision test with their case at V2023.

Run:   python -B scripts\\25_case_v2023.py
Check: ... --check   (checks on the existing table)
Force: ... --force   (rebuild case_v2023.parquet)

Definitions of case_v2023. The slow-link clause on the link of the unit's own package in each pair;
a score from any source counts GitHub's score on its reviewed advisory (study_common.github_score_sql);
a young-silent unit's class and case are 'not assessed'. The readings in the
code: a lag counted to 00:00 UTC of the day after the cut-off date; an advisory with no score from any source unscored with
or without a CVE; only reviewed, non-withdrawn advisories in the unscored clause; the percentiles over the packages with at
least one dependent. A unit with advisories but no lag has its slow-link clause 'not assessed'
(slow_link_not_assessed; class from the other clauses), and a unit with no examining advisory and no first upload is 'not
assessed' (no_first_upload). One DuckDB query over all packages present at the snapshot (the
unit set "all"); the sets p90, p99 and top1000 are filters on it.

Checks that must be 0: units whose latest_record_date is after 2023-12-31; case counts that do not sum to the unit count,
per unit set; unit counts that differ from the packages of dependents at or above the same threshold; p90 units whose
never_examined differs from the table never_examined at p90; units young silent and never examined at once; units not
assessed other than the young-silent and no-first-upload ones; slow link not assessed with a lag, no advisory or the clause.
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import missing_input, require_inputs  # noqa: E402  (one line for a missing input)
from study_common import (  # noqa: E402
    PARQUET, UTC, V2023, append_build_log, p90_base_sql, assert_unchanged, current_build_log, disk_report, duck,
    other_tables_snapshot, register_view, stop, table_fingerprint,
)
import study_rules as Ru  # noqa: E402  (one copy of each rule)

TABLE = "case_v2023"
OUT = PARQUET / f"{TABLE}.parquet"
SCRIPT = "scripts/25_case_v2023.py"
INPUTS = ["dependents", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve", "package_age"]
# never_examined is read only by one check (run_checks); the clause is computed here at every reach


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def thresholds(con) -> dict:
    # the percentiles over the packages with at least one dependent on that day
    # from the one copy of the rules (study_rules.reach_thresholds)
    return Ru.reach_thresholds(con, P('dependents'), 'V2023')


def build_sql(built_at, thr) -> str:
    # the clauses, the states and the thresholds from the one copy of the rules
    # (scripts/study_rules.py): clause_ctes (pk, adv, lag, sco, scr, sagg, sst, wid, agg) and state_ctes (ex, ne, ys, nfu)
    V = Ru.ts(V2023)
    AL, AR, MA, NV, PA = P('advisories_latest'), P('advisory_revisions'), P('measures_advisory'), P('nvd_cve'), P('package_age')
    return f"""
with dep as (select package, n_dependents_transitive n from {P('dependents')} where snapshot_role = 'V2023'),
pct as (select package, cume_dist() over (order by n) as pct from {p90_base_sql('dep')}),
{Ru.clause_ctes('V2023', "select package from dep", AL, AR, MA, NV)},
{Ru.state_ctes(V, 'dep', PA, AR)},
u as (
  select d.package, d.n as reach, p.pct as reach_percentile, d.n >= {thr['p90']} as material_exposure,
         coalesce(g.n_adv, 0)::bigint as n_advisories, g.med_lag as median_review_lag_days,
         coalesce(w.n_w, 0)::bigint as n_widened_ranges, coalesce(s.n_ua, 0)::bigint as n_unscored_30d_any,
         epoch({V} - pa.first_upload_time) / 86400.0 / 365.25 as age_years, pa.first_upload_time,
         ne.package is not null as never_examined,
         {Ru.slow_link_sql('g.med_lag')} as c_lag, coalesce(w.n_w, 0) > 0 as c_wid, coalesce(s.n_ua, 0) > 0 as c_uns,
         ne.package is not null as c_ne, ys.package is not null as young_silent,
         coalesce(g.n_adv, 0) > 0 and g.med_lag is null as slow_link_not_assessed,
         nfu.package is not null as no_first_upload,
         greatest(g.used_date, s.used_date, w.used_date) as latest_record_date
  from dep d join pct p using (package) left join agg g using (package) left join sagg s using (package)
  left join wid w using (package) left join ne using (package) left join ys using (package) left join nfu using (package)
  left join {P('package_age')} pa using (package)),
k as (
  select *, {Ru.class_sql('c_lag', 'c_wid', 'c_uns', 'c_ne', 'young_silent', 'no_first_upload')} as knowledge_class, 
         concat_ws('; ', case when c_lag then 'median review lag above 14 days' end,
                   case when c_wid then 'a widened range' end,
                   case when c_uns then 'an advisory unscored at 30 days' end,
                   case when c_ne then 'never examined' end) as clause_0
  from u),
sets as (
  select 'all' as unit_set, * from k
  union all select 'p90', * from k where reach >= {thr['p90']}
  union all select 'p99', * from k where reach >= {thr['p99']}
  union all select 'top1000', * from k where reach >= {thr['top1000']})
select package, unit_set, reach, reach_percentile, material_exposure, n_advisories, median_review_lag_days,
       n_widened_ranges, n_unscored_30d_any, age_years, never_examined, young_silent, slow_link_not_assessed, no_first_upload,
       knowledge_class,
       {Ru.case_sql('material_exposure', 'c_lag', 'c_wid', 'c_uns', 'c_ne', 'young_silent', 'no_first_upload')} as "case",
       case when clause_0 = '' then 'none' else clause_0 end as clause,
       first_upload_time, latest_record_date, timestamptz '{built_at.isoformat()}' as built_at
from sets order by unit_set, reach desc, package
"""


def run_checks(con, thr) -> int:
    t = P(TABLE)
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    q = lambda s: con.execute(s).fetchone()[0]  # noqa: E731
    check("units whose latest_record_date is after 2023-12-31",
          q(f"select count(*) from {t} where latest_record_date > timestamptz '{V2023.isoformat()}'"))
    for us in ("all", "p90", "p99", "top1000"):
        n = q(f"select count(*) from {t} where unit_set = '{us}'")
        cases = dict(con.execute(f"select \"case\", count(*) from {t} where unit_set = '{us}' group by 1").fetchall())
        check(f"{us}: case counts minus unit count ({n:,} units; {cases})", sum(cases.values()) - n)
        if us != "all":
            ne_n = q(f"select count(*) from {P('dependents')} where snapshot_role = 'V2023' and n_dependents_transitive >= {thr[us]}")
            check(f"{us}: units minus packages at or above the threshold ({thr[us]:g})", n - ne_n)
    # at or above the threshold the clause at every reach equals never_examined at p90 (the unit sets of
    # the decision test unchanged); no unit is young silent and never examined at once
    NE = f"(select package from {P('never_examined')} where vintage = 'V2023' and threshold_kind = 'p90')"
    check("p90 units whose never_examined differs from never_examined at p90",
          q(f"select count(*) from {t} where unit_set = 'p90' and never_examined <> (package in {NE})"))
    check("units young silent and never examined at once",
          q(f"select count(*) from {t} where young_silent and never_examined"))
    na = "(young_silent or no_first_upload)"   # silent with no first upload is not assessed too
    check("units not assessed other than exactly the young-silent ones and the silent ones with no first upload, class and case",
          q(f"select count(*) from {t} where (knowledge_class = 'not assessed') <> {na} or (\"case\" = 'not assessed') <> {na}"))
    check("units with the slow link not assessed but a lag, no advisory, or the clause",
          q(f"select count(*) from {t} where slow_link_not_assessed and (median_review_lag_days is not null or n_advisories = 0 "
            f"or clause like '%median review lag%')"))
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    log = current_build_log()
    miss = [t for t in INPUTS if t not in log]
    if miss:
        missing_input(miss[0])
    con = duck()
    thr = thresholds(con)
    print(f"thresholds at V2023 (dependents): {thr}")
    if a.check:
        fails = run_checks(con, thr)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    before = other_tables_snapshot({TABLE})
    built_at = dt.datetime.now(UTC)
    tmp = OUT.with_suffix(".tmp")
    con.execute(f"copy ({build_sql(built_at, thr)}) to '{tmp.as_posix()}' (format parquet, compression zstd)")
    tmp.replace(OUT)
    t = P(TABLE)
    fails = run_checks(con, thr)
    print("raw distributions per unit set (reach, advisories, median lag):")
    for r in con.execute(f"select unit_set, count(*), min(reach), median(reach), max(reach), sum(n_advisories), "
                         f"count(*) filter (where n_advisories = 0), median(median_review_lag_days), "
                         f"count(*) filter (where never_examined), count(*) filter (where knowledge_class = 'weak') "
                         f"from {t} group by 1 order by 1").fetchall():
        print(f"    {r[0]}: units {r[1]:,}; reach min {r[2]}, median {r[3]}, max {r[4]:,}; advisories {r[5]:,}; units "
              f"without one {r[6]:,}; median lag {r[7]}; never examined {r[8]:,}; weak {r[9]:,}")
    print("clauses true, p90: " + str(con.execute(
        f"select count(*) filter (where {Ru.slow_link_sql('median_review_lag_days')}), count(*) filter (where n_widened_ranges > 0), "
        f"count(*) filter (where n_unscored_30d_any > 0), count(*) filter (where never_examined) from {t} "
        f"where unit_set = 'p90'").fetchone()) + " (lag, widened, unscored, never examined)")
    print("ten random p90 units (seed 42) with the components of the knowledge class and the case:")
    for r in con.execute(f"select package, reach, n_advisories, round(median_review_lag_days, 2), n_widened_ranges, "
                         f"n_unscored_30d_any, round(age_years, 1), never_examined, knowledge_class, \"case\", clause "
                         f"from (select * from {t} where unit_set = 'p90') using sample reservoir(10 rows) repeatable (42) "
                         f"order by 1").fetchall():
        print(f"    {r}")
    con.close()
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    nbytes = OUT.stat().st_size
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, content checksum {cs}")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    inputs = {"checksum_kind_of_inputs": "content (built_at excluded)", "thresholds_v2023": thr}
    for t_ in INPUTS:
        tn, tcs = table_fingerprint(PARQUET / f"{t_}.parquet")
        inputs[f"{t_}_rows"], inputs[f"{t_}_checksum"] = tn, tcs
    append_build_log(TABLE, SCRIPT, n, nbytes, built_at, inputs)
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(nbytes)


if __name__ == "__main__":
    main()
