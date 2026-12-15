"""Measures_advisory, one row per (advisory, package), reach-weighted measures 1 and 2.

Run:   python -B scripts\\15_measures_advisory.py
Check: ... --check   (checks on the existing table)
Force: ... --force   (rebuild measures_advisory.parquet only)

Definitions: measures_advisory (the measures with the horizon H). Built in one DuckDB query (vectorised; no Python loop over rows).
range_widened, first_range_change, versions_entered and e3_upper are written as
false, null, 0 and 0 here and filled by scripts/16_range_widened.py.

Population: advisories in advisories_latest with a PyPI package at the latest revision,
published 2023 to V2026 by its own date (measures_record.pub_year), not withdrawn by V2026; one row per (ghsa_id, package)
over the distinct entries of affected_packages. Withdrawn advisories are counted.

Checks that must be 0:
  - duplicate (ghsa_id, package)
  - rows whose advisory is not in advisories_latest; rows without a package_links entry for their package
  - rows with t_map_eff more than one day before t_pub
  - rows with a negative e1, e2_any, e2_nist, e3_upper or denom
  - rows with e1, e2_any, e2_nist or e3_upper above denom (D x H)
  - rows whose package is in dependents at its snapshot and still flagged reach_missing,
    or absent and not flagged
  - advisories of the population (measures_record) minus the advisories of the table
Printed before any cap: D, E1 and E2 distributions.
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import missing_input, require_inputs  # noqa: E402  (one line for a missing input)
from study_common import (  # noqa: E402
    PARQUET, UTC, append_build_log, p90_base_sql, assert_unchanged, current_build_log, disk_report, duck,
    other_tables_snapshot, register_view, stop, table_fingerprint,
)

TABLE = "measures_advisory"
OUT = PARQUET / f"{TABLE}.parquet"
SCRIPT = "scripts/15_measures_advisory.py"
INPUTS = ["advisories_latest", "measures_record", "dependents"]
# population window 2023 to 2026 by the advisory's own publication date (measures_record.pub_year)
POP_WHERE = f"len(a.affected_packages) > 0 and {Ru.in_study_years_sql('m.pub_year')}"


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def p90(con) -> dict:
    """90th percentile (linear interpolation) of n_dependents_transitive among packages present, per snapshot."""
    # over the packages with at least one dependent on that day
    # study_rules.p90_by_snapshot_sql
    return dict(con.execute(Ru.p90_by_snapshot_sql(P('dependents'))).fetchall())


def build_sql(built_at, thr: dict) -> str:
    return f"""
with pop as (
  select distinct a.ghsa_id, unnest(a.affected_packages) as package
  from {P('advisories_latest')} a join {P('measures_record')} m using (ghsa_id)
  where {POP_WHERE} and not a.withdrawn
), d_23 as (select package, n_dependents_transitive dt, n_dependents_direct dd from {P('dependents')} where snapshot_role = 'V2023'
), d_26 as (select package, n_dependents_transitive dt, n_dependents_direct dd from {P('dependents')} where snapshot_role = 'V2026'
), pl as (
  select ghsa_id, x.package, x.t_link from (select ghsa_id, unnest(package_links) as x from {P('advisories_latest')})
), j as (
  select p.ghsa_id, p.package, m.t_pub, m.t_map, pl.t_link as t_map_eff, m.pub_year, m.pub_half_2026, m.horizon_days,
         case when m.pub_year = 2023 then 'V2023' else 'V2026' end as snapshot_role_used,
         coalesce(d_23.dt, 0)::bigint as d_transitive_v2023, coalesce(d_26.dt, 0)::bigint as d_transitive_v2026,
         d_23.dt as dt_23, d_26.dt as dt_26, d_23.dd as dd_23, d_26.dd as dd_26,
         case when m.w_map_days is null then null when pl.t_link is null then m.horizon_days
              else greatest(0, epoch(pl.t_link - m.t_pub) / 86400.0) end as w_map_eff_days,
         m.cve_class, m.w_unscored_any_days, m.w_unscored_nist_days, m.censored_30d
  from pop p join {P('measures_record')} m using (ghsa_id)
  left join pl on pl.ghsa_id = p.ghsa_id and pl.package = p.package   -- the link per package
  left join d_23 on d_23.package = p.package left join d_26 on d_26.package = p.package
), k as (
  select *, case when snapshot_role_used = 'V2023' then dt_23 else dt_26 end as d_raw,
         case when snapshot_role_used = 'V2023' then dd_23 else dd_26 end as dd_raw from j
)
select ghsa_id, package, t_pub, t_map, t_map_eff, pub_year, pub_half_2026, horizon_days, snapshot_role_used,
       d_transitive_v2023, d_transitive_v2026, coalesce(d_raw, 0)::bigint as d_transitive,
       coalesce(dd_raw, 0)::bigint as d_direct, d_raw is null as reach_missing,
       coalesce(d_raw, 0) >= case when snapshot_role_used = 'V2023' then {thr['V2023']} else {thr['V2026']} end as reach_p90,
       w_map_eff_days,
       case when w_map_eff_days is null then null else coalesce(d_raw, 0) * least(w_map_eff_days, horizon_days) end as e1,
       case when w_map_eff_days is null then null else coalesce(dd_raw, 0) * least(w_map_eff_days, horizon_days) end as e1_direct,
       coalesce(d_raw, 0) * horizon_days as denom, coalesce(dd_raw, 0) * horizon_days as denom_direct,
       cve_class, w_unscored_any_days, w_unscored_nist_days,
       coalesce(d_raw, 0) * w_unscored_any_days as e2_any, coalesce(d_raw, 0) * w_unscored_nist_days as e2_nist,
       censored_30d,
       case when cve_class = 'nvd_record' and not censored_30d then w_unscored_any_days > 30 end as unscored_30d_any,
       case when cve_class = 'nvd_record' and not censored_30d then w_unscored_nist_days > 30 end as unscored_30d_nist,
       false as range_widened, null::timestamptz as first_range_change, 0::bigint as versions_entered,
       0.0::double as e3_upper, timestamptz '{built_at.isoformat()}' as built_at
from k order by ghsa_id, package
"""


def dist(con, expr, where="true") -> str:
    r = con.execute(f"select count({expr}), min({expr}), quantile_cont({expr}, 0.5), quantile_cont({expr}, 0.9), "
                    f"quantile_cont({expr}, 0.99), max({expr}), avg(({expr} = 0)::int) from {P(TABLE)} where {where}").fetchone()
    if not r[0]:
        return "n 0, undefined"
    return (f"n {r[0]:,}, min {r[1]:,.2f}, p50 {r[2]:,.2f}, p90 {r[3]:,.2f}, p99 {r[4]:,.2f}, max {r[5]:,.2f}, "
            f"share zero {r[6]:.4f}")


def run_checks(con) -> int:
    t = P(TABLE)
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    q = lambda s: con.execute(s).fetchone()[0]  # noqa: E731
    n = q(f"select count(*) from {t}")
    print(f"table {OUT}: {n:,} rows; advisories {q(f'select count(distinct ghsa_id) from {t}'):,}; "
          f"packages {q(f'select count(distinct package) from {t}'):,}")
    check("duplicate (ghsa_id, package)", q(f"select count(*) - count(distinct (ghsa_id, package)) from {t}"))
    check("rows whose advisory is not in advisories_latest",
          q(f"select count(*) from {t} where ghsa_id not in (select ghsa_id from {P('advisories_latest')})"))
    # every row finds its package in package_links (names normalised before the join)
    check("rows without a package_links entry for their package", q(
        f"select count(*) from {t} m where not exists (select 1 from (select ghsa_id, unnest(package_links) as x from "
        f"{P('advisories_latest')}) l where l.ghsa_id = m.ghsa_id and l.x.package = m.package)"))
    check("rows with t_map_eff more than one day before t_pub",
          q(f"select count(*) from {t} where t_map_eff < t_pub - interval 1 day"))
    check("rows with a negative e1, e2_any, e2_nist or denom",
          q(f"select count(*) from {t} where e1 < 0 or e2_any < 0 or e2_nist < 0 or denom < 0 or e3_upper < 0"))
    check("rows with e1, e2_any, e2_nist or e3_upper above denom (D x H)",
          q(f"select count(*) from {t} where e1 > denom + 1e-6 or e2_any > denom + 1e-6 or e2_nist > denom + 1e-6 "
            f"or e3_upper > denom + 1e-6"))
    check("rows whose reach_missing disagrees with dependents at the snapshot used", q(
        f"select count(*) from {t} m left join {P('dependents')} d on d.package = m.package "
        f"and d.snapshot_role = m.snapshot_role_used where (d.package is null) <> m.reach_missing"))
    exp = q(f"select count(*) from {P('advisories_latest')} a join {P('measures_record')} m using (ghsa_id) "
            f"where {POP_WHERE} and not a.withdrawn")
    check("population advisories minus advisories in the table",
          exp - q(f"select count(distinct ghsa_id) from {t}"))
    n_wd = q(f"select count(*) from {P('advisories_latest')} a join {P('measures_record')} m using (ghsa_id) "
             f"where {POP_WHERE} and a.withdrawn")
    n_added = q(f"select count(distinct ghsa_id) from {t} where t_pub < {Ru.STUDY_START_SQL}")
    n_nolag = q(f"select count(distinct ghsa_id) from {t} where w_map_eff_days is null")
    print(f"withdrawn advisories in the period, excluded and counted: {n_wd:,}")
    print(f"advisories brought into 2023-2026 by own_published (t_pub < 2023): {n_added:,} "
          f"(of which w_map_eff_days null, t_pub < REPO_START: {n_nolag:,})")
    print("rows by pub_year: reach_missing, reach_p90, cve_class:")
    for r in con.execute(f"select pub_year, count(*), count(*) filter (where reach_missing), "
                         f"round(avg(reach_missing::int), 4), count(*) filter (where reach_p90), "
                         f"count(*) filter (where cve_class = 'nvd_record'), count(*) filter (where cve_class = 'no_cve'), "
                         f"count(*) filter (where cve_class = 'no_nvd_record') from {t} group by 1 order by 1").fetchall():
        print(f"    {r[0]}: rows {r[1]:,}; reach_missing {r[2]:,} (share {r[3]}); reach_p90 {r[4]:,}; "
              f"nvd_record {r[5]:,}, no_cve {r[6]:,}, no_nvd_record {r[7]:,}")
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--count-keys", action="store_true", help="register the population step counts this script owns (study_common.STEP_COUNT_SQL) from the current tables, and nothing else")
    a = ap.parse_args()
    __import__("study_common").require_inputs(*INPUTS)
    if a.count_keys:
        import study_common as _pc
        _pc.register_step_counts(SCRIPT)
        _pc.disk_report(0)
        return
    log = current_build_log()
    miss = [t for t in INPUTS if t not in log]
    if miss:
        missing_input(miss[0])
    con = duck()
    if a.check:
        if not OUT.exists():
            stop(f"{OUT} missing")
        fails = run_checks(con)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    before = other_tables_snapshot({TABLE})
    built_at = dt.datetime.now(UTC)
    thr = p90(con)
    print(f"90th percentile of n_dependents_transitive among packages present (linear interpolation): {thr}")
    tmp = OUT.with_suffix(".tmp")
    con.execute(f"copy ({build_sql(built_at, thr)}) to '{tmp.as_posix()}' (format parquet, compression zstd)")
    tmp.replace(OUT)
    print("RAW DISTRIBUTIONS, before any cap, population rows:")
    print(f"  D(p) at the snapshot used: {dist(con, 'd_transitive')}")
    for role in ("V2023", "V2026"):
        print(f"    rows using {role}: {dist(con, 'd_transitive', f'snapshot_role_used = {chr(39)}{role}{chr(39)}')}")
    print(f"  d_direct: {dist(con, 'd_direct')}")
    print(f"  E1 = D x min(w_map_eff, H), dependent-days: {dist(con, 'e1')}")
    print(f"  D x w_map_eff before the cap at H, dependent-days: {dist(con, 'd_transitive * w_map_eff_days')}")
    print(f"  E2 any source, dependent-days: {dist(con, 'e2_any')}")
    print(f"  E2 NIST only, dependent-days: {dist(con, 'e2_nist')}")
    print(f"  denominator D x H, dependent-days: {dist(con, 'denom')}")
    fails = run_checks(con)
    print("ten random rows (seed 42, UTC):")
    for r in con.execute(f"select ghsa_id, package, pub_year, snapshot_role_used, d_transitive, d_direct, reach_missing, "
                         f"round(w_map_eff_days, 2), round(horizon_days, 2), round(e1, 1), round(denom, 1), cve_class, "
                         f"round(e2_any, 1), round(e2_nist, 1) from {P(TABLE)} using sample reservoir(10 rows) repeatable (42) "
                         f"order by 1, 2").fetchall():
        print(f"    {r}")
    con.close()
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    nbytes = OUT.stat().st_size
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, content checksum {cs}")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    inputs = {"checksum_kind_of_inputs": "content (built_at excluded)", "reach_p90_threshold": thr,
              "range_widened": "false until scripts/16_range_widened.py"}
    for t in INPUTS:
        tn, tcs = table_fingerprint(PARQUET / f"{t}.parquet")
        inputs[f"{t}_rows"], inputs[f"{t}_checksum"] = tn, tcs
    append_build_log(TABLE, SCRIPT, n, nbytes, built_at, inputs)
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(nbytes)


if __name__ == "__main__":
    main()
