"""Exposure_shape, and the tails of exposure across packages and rows.

Run:   python -B scripts\\29_exposure_tails.py
Check: ... --check   (checks on the existing table)
Force: ... --force   (rebuild exposure_shape.parquet, results/EXPOSURE_TAILS.md and its sidecar)

Population: rows of measures_advisory (2023 to 2026, withdrawn excluded) with reach greater than
zero and a measured link lag (e1 not null); rows with zero reach are counted and set aside. Per package:
E_pkg = the sum of e_map over its rows; its reach at V2026 (d_pkg).
Statistics, for E_pkg across packages, e_map across rows and, for comparison, reach across packages:
quantiles (p50, p90, p99, max); the share of the total held by the top 1%, 5%, 10%; the Gini
coefficient; the maximum-to-sum ratio; the Hill estimate of the tail exponent at k = 20, 50, 100,
200 upper order statistics with bootstrap intervals (1,000 resamples, seed 42); Taleb's kappa
(n0 = 1, n = 30) by subsampling (20,000 subsamples per size, seed 42). The raw sorted top 50 of
E_pkg is printed before any estimate. All resampling is vectorised.

Severity: the advisory's CVSS v3 vector at its last revision at or before V2026, scored by the
CVSS 3.1 base formula, qualitative rating as in the specification; no v3 vector: the v4 vector by scripts/38_cvss4.py; neither: unclassified.

Checks that must be 0:
  - rows with zero reach inside any estimate
  - tail estimates without an interval
  - display strings that differ from their values
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import missing_input, require_inputs  # noqa: E402  (one line for a missing input)
from study_common import (  # noqa: E402
    PARQUET, RESULTS, UTC, V2026, KeyDoc, append_build_log, current_build_log, disk_report, duck,
    register_view, stop, table_fingerprint,
)

SCRIPT = "scripts/29_exposure_tails.py"
TABLE = "exposure_shape"
OUT = PARQUET / f"{TABLE}.parquet"
MD = RESULTS / "EXPOSURE_TAILS.md"
CSV = RESULTS / "exposure_tails.csv"
SEED, B = 42, 1000
KS = [20, 50, 100, 200]
KAPPA_SUBS = 20000

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str):
    """CVSS 3.x base score (3.1 specification formula); None when the vector cannot be read."""
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        s_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if s_changed else 0.62, "H": 0.5 if s_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if s_changed else 6.42 * iss
        expl = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
        if impact <= 0:
            return 0.0
        return roundup(min(1.08 * (impact + expl), 10)) if s_changed else roundup(min(impact + expl, 10))
    except (KeyError, ValueError, IndexError):
        return None


from study_stats import cvss_category as category, hill  # noqa: E402  (one copy of each helper)


from study_common import KEY_DESCRIPTIONS, read_table  # noqa: E402  (KEY_DESCRIPTIONS)


def P(t: str) -> str:
    """The table's read_parquet expression after its content checksum is compared with build_log."""
    return read_table(t)


_C4 = None


def cvss4():
    """cvss4_score of scripts/38_cvss4.py, loaded once."""
    global _C4
    if _C4 is None:
        import importlib.util as _iu
        sp = _iu.spec_from_file_location("cvss4_module", Path(__file__).resolve().parent / "38_cvss4.py")
        mod = _iu.module_from_spec(sp)
        sp.loader.exec_module(mod)
        _C4 = mod.cvss4_score
    return _C4


def build(con, built_at):
    sev = {}
    for gid, sj in con.execute(
            f"select ghsa_id, severity_json from {P('advisory_revisions')} where commit_time <= timestamptz '{V2026.isoformat()}' "
            f"qualify row_number() over (partition by ghsa_id order by commit_time desc, commit_sha desc) = 1").fetchall():
        items = json.loads(sj or "[]")
        types = {x.get("type") for x in items}
        v3 = next((x.get("score") for x in items if x.get("type") == "CVSS_V3"), None)
        v4 = next((x.get("score") for x in items if x.get("type") == "CVSS_V4"), None)
        ver = "v3+v4" if {"CVSS_V3", "CVSS_V4"} <= types else "v3" if "CVSS_V3" in types else "v4" if "CVSS_V4" in types else "none"
        # v3 first (CVSS 3.1 formula); v4 (scripts/38_cvss4.py) where there is no v3 vector
        if v3:
            sev[gid] = (ver, category(cvss3_score(v3)), "v3")
        elif v4:
            sev[gid] = (ver, category(cvss4()(v4)), "v4")
        else:
            sev[gid] = (ver, "unclassified", "none")
    con.execute("create or replace temp table sev (ghsa_id varchar, cvss_version varchar, severity_category varchar, "
                "severity_source varchar)")
    con.executemany("insert into sev values (?, ?, ?, ?)", [(k, v[0], v[1], v[2]) for k, v in sev.items()])
    sql = f"""
with m as (select * from {P('measures_advisory')} where d_transitive > 0 and e1 is not null),
pk as (select package, sum(e1) e_pkg, count(*) n_adv, any_value(d_transitive_v2026) d_pkg from m group by 1),
rel as (select package, count(*) n_rel from {P('releases_pypi_api')}
        where upload_time >= {Ru.STUDY_START_SQL} and upload_time <= timestamptz '{V2026.isoformat()}' group by 1)
select m.ghsa_id, m.package, m.pub_year, m.d_transitive as d, m.e1 as e_map, m.e2_any as e_score_any, m.e2_nist as e_score_nist,
       least(m.w_map_eff_days, m.horizon_days) as w_map_eff, m.w_unscored_any_days as w_unscored_any,
       m.w_unscored_nist_days as w_unscored_nist, pk.d_pkg, pk.e_pkg,
       epoch(m.t_pub - pa.first_upload_time) / 86400.0 / 365.25 as age_years, pk.n_adv as n_advisories_pkg,
       coalesce(rel.n_rel, 0)::bigint as releases_2023_2026, coalesce(sev.cvss_version, 'none') as cvss_version,
       coalesce(sev.severity_category, 'unclassified') as severity_category,
       coalesce(sev.severity_source, 'none') as severity_source, timestamptz '{built_at.isoformat()}' as built_at
from m join pk using (package) left join rel using (package) left join {P('package_age')} pa using (package)
left join sev using (ghsa_id) order by m.package, m.ghsa_id
"""
    tmp = OUT.with_suffix(".tmp")
    con.execute(f"copy ({sql}) to '{tmp.as_posix()}' (format parquet, compression zstd)")
    tmp.replace(OUT)


def gini(x):
    x = np.sort(x)
    n = len(x)
    return (2 * np.arange(1, n + 1) - n - 1).dot(x) / (n * x.sum()) if x.sum() else None


def hill_boot(x, k, rng):
    n = len(x)
    S = -np.sort(-x[rng.integers(0, n, size=(B, n))], axis=1)       # B x n, descending
    h = np.log(S[:, :k]).mean(axis=1) - np.log(S[:, k])
    a = np.where(h > 0, 1.0 / np.where(h > 0, h, 1), np.nan)
    return np.nanpercentile(a, 2.5), np.nanpercentile(a, 97.5)


def kappa(x, rng, n=30, n0=1):
    """Taleb's kappa(n0, n) = 2 - (log n - log n0) / log(M(n) / M(n0)), M(k) = E|S_k - E S_k|, by subsampling."""
    mu = x.mean()

    def M(k):
        S = x[rng.integers(0, len(x), size=(KAPPA_SUBS, k))].sum(axis=1)
        return np.abs(S - k * mu).mean()
    m1, mn = M(n0), M(n)
    return 2 - (math.log(n) - math.log(n0)) / math.log(mn / m1) if mn > 0 and m1 > 0 and mn != m1 else None


def describe(D, label, tag, x, rng, unit):
    x = np.asarray(x, dtype=float)
    xs = -np.sort(-x)
    tot = x.sum()
    n = len(x)
    rows = [[label, D.c(f"shape.tails.{tag}.n", n, "count"), D.c(f"shape.tails.{tag}.p50", np.percentile(x, 50), unit),
             D.c(f"shape.tails.{tag}.p90", np.percentile(x, 90), unit), D.c(f"shape.tails.{tag}.p99", np.percentile(x, 99), unit),
             D.c(f"shape.tails.{tag}.max", xs[0], unit),
             D.c(f"shape.tails.{tag}.top1", xs[:max(1, round(0.01 * n))].sum() / tot if tot else None, "share"),
             D.c(f"shape.tails.{tag}.top5", xs[:max(1, round(0.05 * n))].sum() / tot if tot else None, "share"),
             D.c(f"shape.tails.{tag}.top10", xs[:max(1, round(0.10 * n))].sum() / tot if tot else None, "share"),
             D.c(f"shape.tails.{tag}.gini", gini(x), "stat"), D.c(f"shape.tails.{tag}.max_to_sum", xs[0] / tot if tot else None, "stat")]]
    # the largest single share as a percentage, for Part R5
    KEY_DESCRIPTIONS[f"shape.tails.{tag}.max_to_sum.share"] = (
        f"The largest single package's share of the total ({label}), as a percentage; the value of "
        f"shape.tails.{tag}.max_to_sum")
    D.md += ["", f"Largest single share, {label}, as a percentage: "
             + D.c(f"shape.tails.{tag}.max_to_sum.share", xs[0] / tot if tot else None, "share") + "."]
    pos = xs[xs > 0]
    hrows, missing_interval = [], 0
    for k in KS:
        if len(pos) > k + 1:
            a = hill(pos, k)
            lo, hi = hill_boot(pos, k, rng)
            missing_interval += int(a is not None and (np.isnan(lo) or np.isnan(hi)))
            hrows.append([label, D.c(f"shape.tails.{tag}.hill.k{k}.k", k, "count"), D.c(f"shape.tails.{tag}.hill.k{k}.alpha", a, "stat"),
                          D.c(f"shape.tails.{tag}.hill.k{k}.low", lo, "stat") + " to " + D.c(f"shape.tails.{tag}.hill.k{k}.high", hi, "stat")])
    kap = kappa(x, rng)
    return rows, hrows, [[label, D.c(f"shape.tails.{tag}.kappa_30", kap, "stat"),
                          D.c(f"shape.tails.{tag}.positive", len(pos), "count")]], missing_interval


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.table_out:
        a.force = True
        globals()['OUT'] = Path(a.table_out) / '_work' / f'{TABLE}.parquet'
        OUT.parent.mkdir(parents=True, exist_ok=True)
    if "measures_advisory" not in current_build_log():
        missing_input("measures_advisory")
    con = duck()
    if a.check:
        n0 = con.execute(f"select count(*) from {P(TABLE)} where d <= 0").fetchone()[0]
        print(f"CHECK rows with zero reach in exposure_shape: {n0} [{'ok' if n0 == 0 else 'FAIL'}]")
        disk_report(0)
        sys.exit(2 if n0 else 0)
    if MD.exists() and not a.force:
        stop("output exists; use --check, or --force")
    built_at = dt.datetime.now(UTC)
    t0 = dt.datetime.now()
    build(con, built_at)
    # the table this run just wrote, read before its build_log row exists: its own output, not an input (
    # read_table holds inputs to build_log; the row for this build is appended below)
    t = f"read_parquet('{OUT.as_posix()}')"
    n_all = con.execute(f"select count(*) from {P('measures_advisory')}").fetchone()[0]
    n_zero = con.execute(f"select count(*) from {P('measures_advisory')} where d_transitive = 0").fetchone()[0]
    rows = con.execute(f"select e_map from {t} order by package, ghsa_id").fetchnumpy()["e_map"]
    pk = con.execute(f"select package, any_value(e_pkg), any_value(d_pkg), count(*) from {t} group by 1 order by 2 desc, 1").fetchall()
    E = np.array([r[1] for r in pk], dtype=float)
    Dp = np.array([r[2] for r in pk], dtype=float)
    n0_inside = int((con.execute(f"select count(*) from {t} where d <= 0").fetchone()[0]))
    print(f"population: measures_advisory rows {n_all:,}; reach zero, set aside {n_zero:,}; in exposure_shape {len(rows):,}; packages {len(pk):,}")
    print("raw sorted top 50 of E_pkg (package, E_pkg dependent-days, reach V2026, rows):")
    for i, r in enumerate(pk[:50], 1):
        print(f"    {i:>2} {r[0]} {r[1]:,.1f} {r[2]:,} {r[3]}")
    print("severity categories (rows): " + str(con.execute(f"select severity_category, count(*) from {t} group by 1 order by 2 desc").fetchall()))
    print("severity source (rows; v3 first, v4 where no v3): " + str(con.execute(f"select severity_source, "
          f"count(*) from {t} group by 1 order by 2 desc").fetchall()))
    print("CVSS versions (rows): " + str(con.execute(f"select cvss_version, count(*) from {t} group by 1 order by 2 desc").fetchall()))
    rng = np.random.default_rng(SEED)
    D = KeyDoc()
    D.md += ["# Exposure tails", "", f"Written by {SCRIPT}. Population: (advisory, package) rows of `2023` to `2026`, withdrawn "
             "excluded, reach greater than zero, a measured link lag; per package, `E_pkg` is the sum of `e_map` (dependent-days) over its rows and "
             "reach is taken at the V2026 snapshot. The Hill estimate uses the largest values; its interval is the `2.5` to `97.5` "
             "percent range of `1,000` bootstrap resamples (seed `42`). Kappa is Taleb's kappa between sums of one and of `30` "
             "draws, estimated from `20,000` subsamples per size. Every number is a key `shape.tails.*` in "
             "`results/registry.json`; the keys are in `results/exposure_tails.csv`."]
    D.table("Population", ["population", "rows (advisory, package) in measures_advisory", "rows with zero reach, set aside",
                           "rows in the estimates", "packages"],
            [["2023 to 2026", D.c("shape.tails.pop.rows_all", n_all, "count"), D.c("shape.tails.pop.rows_zero_reach", n_zero, "count"),
              D.c("shape.tails.pop.rows", len(rows), "count"), D.c("shape.tails.pop.packages", len(pk), "count")]])
    q_rows, h_rows, k_rows, miss = [], [], [], 0
    for lab, tag, x, unit in (("E_pkg across packages", "e_pkg", E, "dependent-days"),
                              ("e_map across rows", "e_map", rows, "dependent-days"),
                              ("reach across packages (V2026)", "reach", Dp, "dependents")):
        r1, r2, r3, m = describe(D, lab, tag, x, rng, unit)
        q_rows += r1
        h_rows += r2
        k_rows += r3
        miss += m
    D.table("Quantiles and concentration", ["quantity", "n", "p50", "p90", "p99", "max", "share of the top 1%", "top 5%",
                                            "top 10%", "Gini", "maximum to sum"], q_rows)
    D.table("Hill estimates of the tail exponent", ["quantity", "k (upper order statistics)", "alpha", "bootstrap interval"], h_rows)
    D.table("Taleb's kappa", ["quantity", "kappa (n0 = 1, n = 30)", "positive values"], k_rows)
    D.table("Top ten packages by E_pkg", ["package", "E_pkg (dependent-days)", "reach V2026", "rows"],
            [[r[0], D.c(f"shape.tails.top.{r[0]}.e_pkg", r[1], "dependent-days"), D.c(f"shape.tails.top.{r[0]}.reach", r[2], "dependents"),
              D.c(f"shape.tails.top.{r[0]}.rows", r[3], "count")] for r in pk[:10]])
    D.md += ["", "### Sources", "", "Generated from build_log: measures_advisory content checksum "
             f"{current_build_log()['measures_advisory']['checksum_content']}."]
    print(f"computed in {(dt.datetime.now() - t0).total_seconds():.1f} s")
    fails = 0
    for name, n in (("rows with zero reach inside any estimate", n0_inside), ("tail estimates without an interval", miss),
                    ("display strings differing from their values", D.bad_displays())):
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    for line in D.md:
        if line.startswith("| E_pkg") or line.startswith("| e_map") or line.startswith("| reach"):
            print("   " + line)
    if fails:
        stop(f"{fails} check(s) failed; nothing registered")
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells(D.cells, SCRIPT, a.table_out))
    n, cs = table_fingerprint(OUT)
    append_build_log(TABLE, SCRIPT, n, OUT.stat().st_size, built_at,
                     {"measures_advisory_checksum": current_build_log()["measures_advisory"]["checksum_content"],
                      "rows_zero_reach_set_aside": n_zero, "seed": SEED, "bootstrap": B, "kappa_subsamples": KAPPA_SUBS})
    new, ver = D.write(MD, CSV, TABLE, SCRIPT, built_at.isoformat())
    register_view(TABLE)
    register_view("build_log")
    print(f"registry: {new} keys appended, {ver} versioned; written {MD.name} ({MD.stat().st_size:,} B), {OUT.name} ({n:,} rows)")
    disk_report(MD.stat().st_size + CSV.stat().st_size + OUT.stat().st_size)


if __name__ == "__main__":
    main()
