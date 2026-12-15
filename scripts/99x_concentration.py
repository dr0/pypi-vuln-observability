r"""Concentration of the exposure shares. Keys under t3lo.*, t3top.*,
lagdec.* and hill.* only; no existing key, table or figure changes.

Run:   python -B scripts\99x_concentration.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results files; write nothing)
Force: ... --force

3.1 Leave-out versions of Table 2. Cells: the periods 2023, 2024, 2025, 2026 before and from 15 April 2026 (pub_year,
    pub_half_2026) and the outcomes link (e1 over every row of measures_advisory), any-source scoring (e2_any) and NIST
    scoring (e2_nist), both over the rows with cve_class nvd_record (the rule of scripts/18's Table 1: a share is the sum of the
    outcome over the sum of denom, D x H, of the rows counted). A package's exposure in a cell is the sum of the outcome over
    its rows there; packages ranked by it, largest first, ties by name. lo1 and lo5: the share with the rows of the largest
    package, and of the five largest, removed from numerator and base alike. Each left-out package with its share of the
    cell's numerator. Control: the full share of every cell against measures.T1.<M>.<period>.share.
3.4 The five packages of largest link exposure in 2024 and 2025, and the five of 2024's any-source scoring cell, with
    their share of the cell's numerator and their points of the cell's share
    (exposure over the cell's base).
3.2 Lag by reach decile. Per period, the advisory and package pairs of measures_advisory with reach above zero (d_transitive;
    pairs with zero reach add no dependent-days and are counted apart), in deciles of reach by rank (ntile(10) in the order
    reach, ghsa_id, package; a total order). Per decile: the median and the 90th percentile (quantile_cont) of
    the link lag w_map_eff_days (no cap, as Table A) over every pair, and of the scoring lags w_unscored_any_days and
    w_unscored_nist_days over the pairs with cve_class nvd_record (capped at the horizon H; a pair unscored at the 2026
    cut-off carries its days to the cut-off, a lower bound).
3.3 Hill estimate across tail sizes. Values: E_pkg (exposure per package, link outcome, 2023 to 2026, exposure_shape, as
    scripts/29) and reach per package (d_pkg); positive values only. scripts/29's estimator: alpha = 1 / (mean of the logs
    of the k largest values - the log of the (k+1)-th). Tail sizes k = 10, 20, 50, 100, 200 and 1%, 2%, 5% and 10% of the
    positive values, rounded half up. Standard error: the asymptotic alpha / sqrt(k). Control: k = 50 against
    shape.tails.<tag>.hill.k50.alpha (newest version), and the k of 20, 100 and 200 too.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_stats import hill  # noqa: E402  (one copy of each helper)
from study_common import (  # noqa: E402
    RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, missing_input, other_study_processes, read_table, same_value,
    stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99x_concentration.py"
OUT = RESULTS / "robustness"
INPUTS = ["measures_advisory", "exposure_shape"]
PERIODS = [("2023", "pub_year = 2023"), ("2024", "pub_year = 2024"), ("2025", "pub_year = 2025"),
           ("2026_before_15_Apr", "pub_half_2026 = 'before_2026-04-15'"),
           ("2026_from_15_Apr", "pub_half_2026 = 'from_2026-04-15'")]
PLAB = {"2023": "2023", "2024": "2024", "2025": "2025", "2026_before_15_Apr": "2026 to 15 April",
        "2026_from_15_Apr": "2026 from 15 April"}
OUTCOMES = [("link", "e1", "e1 is not null", "M1"), ("any", "e2_any", "cve_class = 'nvd_record'", "M2_any"),
            ("nist", "e2_nist", "cve_class = 'nvd_record'", "M2_nist")]
OLAB = {"link": "link", "any": "score from any source", "nist": "NIST-authored score"}
KS_FIXED = [10, 20, 50, 100, 200]
KS_PCT = [0.01, 0.02, 0.05, 0.10]
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def newest(k):
    return newest_key(REG, k)


def reg_value(k):
    nk = newest(k)
    return REG[nk]["value"] if nk in REG else None


def control(label, key, value):
    if newest(key) not in REG:
        print(f"registry key {key} absent: download the inputs first (the README gives the steps)", file=sys.stderr)
        sys.exit(2)
    rv = reg_value(key)
    ok = rv is not None and value is not None and same_value(rv, value)
    print(f"CONTROL {label}: computed {value!r}, against {key} {rv!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(f"{label}: {value!r} against {rv!r}")


def leave_out(con, D: KeyDoc):
    M = read_table("measures_advisory")
    D.md += ["# Table 2 with the packages of largest exposure left out", "",
             f"Written by `{SCRIPT}`. Rules and controls are in the script's docstring. Each share is Table 2's "
             "(outcome dependent-days over the dependent-days in the horizon of the pairs counted); lo1 and lo5 take the "
             "package of largest exposure in the cell, and the five largest, out of numerator and base alike."]
    rows, names = [], []
    top = {}
    for p, w in PERIODS:
        for o, col, cond, mk in OUTCOMES:
            pk = con.execute(f"select package, sum({col}), sum(denom) from {M} where {w} and {cond} group by 1 "
                             f"order by 2 desc, 1").fetchall()
            num = sum(r[1] or 0 for r in pk)
            den = sum(r[2] or 0 for r in pk)
            control(f"3.1 {p} {o} full share", f"measures.T1.{mk}.{p}.share", num / den if den else None)
            k = f"t3lo.{p}.{o}"
            r1 = pk[:1]
            r5 = pk[:5]
            lo1 = (num - sum(r[1] for r in r1)) / (den - sum(r[2] for r in r1))
            lo5 = (num - sum(r[1] for r in r5)) / (den - sum(r[2] for r in r5))
            rows.append([PLAB[p], OLAB[o], D.c(f"{k}.full", num / den, "share"), D.c(f"{k}.lo1", lo1, "share"),
                         D.c(f"{k}.lo5", lo5, "share"), D.c(f"{k}.packages", len(pk), "count")])
            top[(p, o)] = (pk[:5], num, den)
            for i, r in enumerate(r5, 1):
                names.append([PLAB[p], OLAB[o], str(i), f"`{r[0]}`", D.c(f"{k}.top{i}.share_of_numerator", r[1] / num if num else None, "share")])
    D.table("Table 2's shares, in full and with the largest packages left out", ["period", "outcome", "share (Table 2)",
            "largest package left out (lo1)", "five largest left out (lo5)", "packages in the cell"], rows)
    D.table("The packages left out, in order, with their share of the cell's numerator (dependent-days before the link or the score)",
            ["period", "outcome", "rank", "package", "share of the cell's numerator"], names)
    # 3.4
    D.md += ["", "## Packages behind the link shares of 2024 and 2025", "",
             "2024's link share is the full share of the first row below; 2024's any-source scoring cell is given too, "
             "after the two link cells. Points: the package's "
             "dependent-days over the cell's base, so that the points of all packages add to the cell's share."]
    rows = []
    for p, o in (("2024", "link"), ("2025", "link"), ("2024", "any")):
        pk, num, den = top[(p, o)]
        for i, r in enumerate(pk, 1):
            rows.append([PLAB[p], OLAB[o], str(i), f"`{r[0]}`", D.c(f"t3top.{p}.{o}.top{i}.share_of_numerator", r[1] / num, "share"),
                         D.c(f"t3top.{p}.{o}.top{i}.points", r[1] / den, "share"),
                         D.c(f"t3top.{p}.{o}.top{i}.dependent_days", r[1], "dependent-days")])
    D.table("The five packages of largest exposure in three cells", ["period", "outcome", "rank", "package",
            "share of the cell's numerator", "points of the cell's share", "dependent-days"], rows)


def lag_deciles(con, D: KeyDoc):
    M = read_table("measures_advisory")
    D.md += ["# Lags by decile of reach", "",
             f"Written by `{SCRIPT}`. Pairs with reach above zero, in deciles of reach by rank within the "
             "period (decile 1 the smallest reach); link lag over every pair, scoring lags over the pairs with an NVD record "
             "(capped at the horizon; unscored at the 2026 cut-off counts its days to the cut-off, a lower bound). Days."]
    hdr = ["period", "decile", "link lag, median", "link lag, 90th percentile", "any-source scoring lag, median",
           "any-source scoring lag, 90th percentile", "NIST scoring lag, median", "NIST scoring lag, 90th percentile"]
    rows, prow = [], []
    for p, w in PERIODS:
        n_pos, n_zero, n_nvd = con.execute(f"select count(*) filter (where d_transitive > 0), count(*) filter (where "
                                           f"d_transitive = 0 or d_transitive is null), count(*) filter (where d_transitive > 0 "
                                           f"and cve_class = 'nvd_record') from {M} where {w}").fetchone()
        prow.append([PLAB[p], D.c(f"lagdec.{p}.pairs", n_pos, "count"), D.c(f"lagdec.{p}.pairs_nvd", n_nvd, "count"),
                     D.c(f"lagdec.{p}.zero_reach", n_zero, "count")])
        res = con.execute(
            f"with r as (select *, ntile(10) over (order by d_transitive, ghsa_id, package) as rdec from {M} where {w} and d_transitive > 0) "
            f"select rdec, median(w_map_eff_days), quantile_cont(w_map_eff_days, 0.9), "
            f"median(w_unscored_any_days) filter (where cve_class = 'nvd_record'), "
            f"quantile_cont(w_unscored_any_days, 0.9) filter (where cve_class = 'nvd_record'), "
            f"median(w_unscored_nist_days) filter (where cve_class = 'nvd_record'), "
            f"quantile_cont(w_unscored_nist_days, 0.9) filter (where cve_class = 'nvd_record') from r group by 1 order by 1").fetchall()
        for r in res:
            k = f"lagdec.{p}.d{r[0]}"
            rows.append([PLAB[p], str(r[0])] + [D.c(f"{k}.{lag}.{st}", v, "days") for (lag, st), v in
                                                zip([(x, y) for x in ("link", "any", "nist") for y in ("p50", "p90")], r[1:])])
    D.table("Pairs per period", ["period", "pairs with reach above zero", "of which with an NVD record", "pairs with zero reach (left out)"], prow)
    D.table("Median and 90th percentile of the lags by decile of reach (days)", hdr, rows)


def hill_k(con, D: KeyDoc):
    X = read_table("exposure_shape")
    pk = con.execute(f"select package, any_value(e_pkg), any_value(d_pkg) from {X} group by 1 order by 2 desc, 1").fetchall()
    D.md += ["# Hill estimates across tail sizes", "",
             f"Written by `{SCRIPT}`. Values per package of `exposure_shape` (advisory and package pairs of "
             "2023 to 2026 with reach above zero): exposure before the link (E_pkg, dependent-days) and reach (dependents at the "
             "2026 snapshot); positive values only. Estimator of scripts/29; standard error alpha / sqrt(k) (asymptotic). Tail "
             "sizes given as a share of packages are rounded half up."]
    rows = []
    for tag, idx, lab in (("e_pkg", 1, "exposure per package (link outcome)"), ("reach", 2, "reach per package")):
        x = np.array([r[idx] for r in pk], dtype=float)
        pos = -np.sort(-x[x > 0])
        n = len(pos)
        ks = [(f"k{k}", k) for k in KS_FIXED] + [(f"pct{int(round(100 * q))}", int(math.floor(q * n + 0.5))) for q in KS_PCT]
        for name, k in ks:
            if n <= k + 1:
                rows.append([lab, name, str(k), "undefined", "undefined"])
                continue
            a = hill(pos, k)
            se = a / math.sqrt(k) if a else None
            kk = f"hill.{tag}.{name}"
            size = f"{name[3:]}% of packages" if name.startswith("pct") else f"{name[1:]} packages"
            rows.append([lab, size, D.c(f"{kk}.k", k, "count"), D.c(f"{kk}.alpha", a, "stat"), D.c(f"{kk}.se", se, "stat")])
            if name in ("k20", "k50", "k100", "k200"):
                control(f"3.3 {tag} {name}", f"shape.tails.{tag}.hill.{name}.alpha", a)
        D.md += ["", f"{lab}: " + D.c(f"hill.{tag}.n_positive", n, "count") + " packages with a positive value."]
    D.table("Hill tail exponent by tail size", ["values", "tail size (packages, or share of packages)", "k", "alpha", "standard error"], rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    t0 = time.time()
    if other_study_processes():
        stop("another study script is running; not started (one job at a time)")
    outs = {"table3_leave_out": leave_out, "lag_by_reach_decile": lag_deciles, "hill_by_k": hill_k}
    paths = {s: (OUT / f"{s}.md", OUT / f"{s}.csv") for s in outs}
    if not a.check and not a.force and any(p[0].exists() for p in paths.values()):
        stop("output exists; use --check or --force")
    con = duck()
    docs = {}
    for s, f in outs.items():
        D = KeyDoc()
        f(con, D)
        docs[s] = D
    bad = 0
    for s, D in docs.items():
        keys_ = [c[0] for c in D.cells]
        bad += D.bad_displays() + len(keys_) - len(set(keys_)) + sum("@" in x for x in keys_)
        print(f"\n{s}: keys {len(keys_)}")
        for k, v, u, d in D.cells:
            print(f"    {k} = {d}")
    print(f"display or key failures {bad}; control failures {len(FAILS)} {FAILS[:8]}; computed in {time.time() - t0:.0f} s")
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in list(docs.values()) for c in _d.cells], SCRIPT, a.table_out))
    if a.check:
        rc = check_keydocs(list(docs.values()), SCRIPT)
        same = all(paths[s][0].exists() and paths[s][0].read_text(encoding="utf-8") == "\n".join(D.md) + "\n" for s, D in docs.items())
        print(f"CHECK results files equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or FAILS else 0)
    if bad or FAILS:
        stop("checks failed; nothing written")
    OUT.mkdir(parents=True, exist_ok=True)
    built = dt.datetime.now(UTC).isoformat()
    nb = 0
    for s, D in docs.items():
        md, csvp = paths[s]
        new, ver = D.write(md, csvp, f"concentration_view_{s}", SCRIPT, built, inputs=INPUTS)
        nb += md.stat().st_size + csvp.stat().st_size
        print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
        if ver:
            lifted_stop("a key was versioned (new keys only)", "new keys only")
    disk_report(nb)


if __name__ == "__main__":
    main()
