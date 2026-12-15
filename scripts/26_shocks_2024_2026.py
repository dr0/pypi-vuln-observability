"""Shocks of the test period 2024-01-01 to 2026-10-31 for the units of V2023.

Run:   python -B scripts\\26_shocks_2024_2026.py
Check: ... --check   (checks on the existing table)
Force: ... --force   (rebuild shocks.parquet)

Definitions of shocks. Units: every package of case_v2023 (unit set "all",
so that every unit set is a filter). A shock is a distinct CVE whose first advisory naming the
package (advisories_latest, all years, withdrawn excluded; ties by ghsa_id) has t_pub in the
period; an advisory without a CVE is one shock (no_cve). The times come from that advisory's
row of measures_advisory; the unresolved exposure uses reach at V2023. One DuckDB query.

Checks that must be 0:
  - shocks with t_pub outside the period; shocks whose first advisory is withdrawn
  - (package, shock_id) counted twice; (package, CVE) counted twice, or (CVE, package) rows of measures_advisory
    held twice, through the two advisories of a shared CVE; KEV flags differing from study_common.kev_match_ctes
  - shocks whose package is not a unit; shocks without a measures_advisory row for their (advisory, package)
Reported: shocks without a CVE (listed in the log), shocks of packages that were not present at
the V2023 snapshot (not units, left out), shocks per year.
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
    PARQUET, UTC, append_build_log, assert_unchanged, current_build_log, disk_report, duck, kev_match_ctes,
    other_tables_snapshot, register_view, stop, table_fingerprint,
)

TABLE = "shocks"
OUT = PARQUET / f"{TABLE}.parquet"
SCRIPT = "scripts/26_shocks_2024_2026.py"
INPUTS = ["case_v2023", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve", "kev"]
START, END = "2024-01-01 00:00:00+00", f"{Ru.V2026_TXT}"


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


FIRST = f"""
with {kev_match_ctes(P)},
named as (
  select l.ghsa_id, unnest(l.affected_packages) as package, l.cve_id, l.t_pub
  from {P('advisories_latest')} l where not l.withdrawn and len(l.affected_packages) > 0),
first as (
  select package, coalesce(cve_id, ghsa_id) as shock_id, cve_id is null as no_cve, ghsa_id, t_pub
  from named qualify row_number() over (partition by package, coalesce(cve_id, ghsa_id) order by t_pub, ghsa_id) = 1)
"""


def build_sql(built_at) -> str:
    return FIRST + f""",
units as (select package, reach as d_v2023 from {P('case_v2023')} where unit_set = 'all')
select f.package, f.shock_id, f.no_cve, f.ghsa_id, f.t_pub, m.t_map_eff,
       case when n.nvd_build in {Ru.NVD_BUILDS_SQL} then n.first_cvss_time_any end as first_cvss_time_any,
       case when n.nvd_build in {Ru.NVD_BUILDS_SQL} then n.first_cvss_time_nist end as first_cvss_time_nist,
       bool_or(k.kcve is not null) over (partition by f.package, f.shock_id) as kev, u.d_v2023, m.w_map_eff_days, m.w_unscored_any_days, m.w_unscored_nist_days,
       m.horizon_days, m.cve_class,
       u.d_v2023 * least(m.w_map_eff_days, m.horizon_days) as e_map,
       u.d_v2023 * m.w_unscored_any_days as e_score_any, u.d_v2023 * m.w_unscored_nist_days as e_score_nist,
       timestamptz '{built_at.isoformat()}' as built_at
from first f join units u using (package)
left join {P('measures_advisory')} m on m.ghsa_id = f.ghsa_id and m.package = f.package
left join {P('nvd_cve')} n on n.cve_id = case when f.no_cve then null else f.shock_id end
left join (select distinct cve_id as kcve, ghsa_id as kghsa from kev_adv) k
       on k.kghsa = f.ghsa_id or k.kcve = case when f.no_cve then null else f.shock_id end
where f.t_pub >= timestamptz '{START}' and f.t_pub <= timestamptz '{END}'
qualify row_number() over (partition by f.package, f.shock_id order by k.kcve nulls last) = 1
order by f.package, f.t_pub, f.shock_id
"""


def run_checks(con) -> int:
    t = P(TABLE)
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    q = lambda s: con.execute(s).fetchone()[0]  # noqa: E731
    check("shocks with t_pub outside the period",
          q(f"select count(*) from {t} where t_pub < timestamptz '{START}' or t_pub > timestamptz '{END}'"))
    check("(package, shock_id) counted twice", q(f"select count(*) - count(distinct (package, shock_id)) from {t}"))
    check("shocks whose package is not a unit", q(
        f"select count(*) from {t} where package not in (select package from {P('case_v2023')} where unit_set = 'all')"))
    check("shocks without a measures_advisory row", q(f"select count(*) from {t} where w_map_eff_days is null"))
    # the two advisories of a shared CVE are one shock, never two
    check("(package, CVE) counted as two shocks through the two advisories of a shared CVE", q(
        f"select count(*) from (select s.package, l.cve_id from {t} s join {P('advisories_latest')} l using (ghsa_id) "
        f"where l.cve_id is not null group by 1, 2 having count(*) > 1)"))
    check("shocks whose first advisory is withdrawn", q(
        f"select count(*) from {t} s join {P('advisories_latest')} l using (ghsa_id) where l.withdrawn"))
    check("(CVE, package) rows of measures_advisory held by both advisories of a shared CVE", q(
        f"select count(*) from (select l.cve_id, m.package from {P('measures_advisory')} m join {P('advisories_latest')} l "
        f"using (ghsa_id) where l.cve_id is not null group by 1, 2 having count(*) > 1)"))
    check("KEV flags differing from the KEV join of study_common.kev_match_ctes (every alias, withdrawn copies)", q(
        f"with {kev_match_ctes(P)} select count(*) from {t} s where s.kev <> (s.ghsa_id in (select ghsa_id from kev_adv) "
        f"or s.shock_id in (select cve_id from kev_adv))"))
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
    if a.check:
        fails = run_checks(con)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    before = other_tables_snapshot({TABLE})
    built_at = dt.datetime.now(UTC)
    tmp = OUT.with_suffix(".tmp")
    con.execute(f"copy ({build_sql(built_at)}) to '{tmp.as_posix()}' (format parquet, compression zstd)")
    tmp.replace(OUT)
    t = P(TABLE)
    fails = run_checks(con)
    out_units = con.execute(FIRST + f"""select count(*), count(distinct package) from first f
        where f.t_pub >= timestamptz '{START}' and f.t_pub <= timestamptz '{END}'
        and f.package not in (select package from {P('case_v2023')} where unit_set = 'all')""").fetchone()
    print(f"REPORTED shocks of packages not present at the V2023 snapshot (not units, left out): {out_units[0]:,} "
          f"in {out_units[1]:,} packages")
    print("shocks by unit set: " + str(con.execute(
        f"select c.unit_set, count(*), count(distinct s.package), count(*) filter (where s.no_cve), "
        f"count(*) filter (where s.kev) from {t} s join {P('case_v2023')} c using (package) group by 1 order by 1").fetchall())
          + " (unit set, shocks, packages with a shock, without a CVE, KEV)")
    print("shocks per year (all units): " + str(con.execute(
        f"select year(t_pub), count(*) from {t} group by 1 order by 1").fetchall()))
    print("raw e_map per shock (all units): " + str(con.execute(
        f"select min(e_map), quantile_cont(e_map, 0.5), quantile_cont(e_map, 0.9), quantile_cont(e_map, 0.99), max(e_map), "
        f"avg((e_map = 0)::int) from {t}").fetchone()) + " (min, p50, p90, p99, max, share zero)")
    nc = con.execute(f"select package, shock_id, t_pub::date from {t} where no_cve order by 1, 3").fetchall()
    print(f"shocks without a CVE: {len(nc)}")
    for r in nc:
        print(f"    {r}")
    print("ten random shocks (seed 42): " )
    for r in con.execute(f"select package, shock_id, t_pub::date, t_map_eff::date, d_v2023, round(w_map_eff_days, 2), "
                         f"round(e_map, 1), round(e_score_any, 1), kev from {t} using sample reservoir(10 rows) "
                         f"repeatable (42) order by 1").fetchall():
        print(f"    {r}")
    con.close()
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    nbytes = OUT.stat().st_size
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, content checksum {cs}")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    inputs = {"checksum_kind_of_inputs": "content (built_at excluded)", "period": [START, END]}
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
