r"""Package-level resampling for the shares of Table 2 and for the link lag's 90th
percentile before and from 15 April 2026. Keys under cluster.* only.

Run:   python -B scripts\99zq_cluster.py
Check: ... --check

Measures and the intervals of record:
  measures.T1.<M>.<period>.share, M in M1, M2_any, M2_nist, periods 2023 to 2026 and the 2026 halves (scripts/18's
    intervals: 1,000 resamples of the pairs within the period, seed 20261114, pairs in the order ghsa_id, package;
    measure 2 over the nvd_record pairs of the resample).
  record.A.2026_before_15_Apr.p90_w_map_days and record.A.2026_from_15_Apr.p90_w_map_days (scripts/10's Table A
    intervals: 1,000 resamples of the advisories within the period, seed 20261114, advisories in ghsa_id order).
Controls: both procedures of record are run again here, with their own seed, order and drawing sequence (18:
  for each period M1, M2_any, M2_nist and M3 from one draw; 10: for each period of its GROUPS, median and 90th percentile
  from one draw), and must reproduce the newest version of every .low and .high key of record they cover.
Package-level intervals (this run): within each period, the packages of the period's units are resampled with
  replacement, each drawn package bringing all its units of the period: for Table 2 the pairs (advisory, package) of
  measures_advisory, clustered by the pair's package; for the link lag the advisories of measures_record (not withdrawn,
  w_map_days known), clustered by the record's package (its first affected package; an advisory naming several packages
  belongs to that one: counted). Order (time, then identifiers): the units by t_pub, then ghsa_id, then
  package; the packages in the order of their first unit. Percentiles 2.5 and 97.5 (numpy, linear).
Comparisons of periods (printed with both forms of interval): for each measure, 2023 against 2024, 2024 against 2025, 2025
  against 2026, 2025 against 2026 from 15 April, and 2026 before against from 15 April; for the link lag, the two halves.
  Two intervals overlap when the higher low is at or below the lower high. Keys cluster.overlap.* (1 overlap, 0 not).
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, read_table, same_value, stop  # noqa: E402
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99zq_cluster.py"
OUT = RESULTS / "cross_database"
STEM = "cluster"
K = "cluster"
INPUTS = ["measures_advisory", "measures_record"]
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
SEED, N = 20261114, 1000
GROUPS = [("2023", "pub_year = 2023"), ("2024", "pub_year = 2024"), ("2025", "pub_year = 2025"),
          ("2026", "pub_year = 2026"), ("2026 before 15 Apr", "pub_half_2026 = 'before_2026-04-15'"),
          ("2026 from 15 Apr", "pub_half_2026 = 'from_2026-04-15'")]
MEAS = ["M1", "M2_any", "M2_nist"]
COMP = [("2023", "2024"), ("2024", "2025"), ("2025", "2026"), ("2025", "2026_from_15_Apr"), ("2026_before_15_Apr", "2026_from_15_Apr")]
HALVES = ["2026_before_15_Apr", "2026_from_15_Apr"]


def newest(key):
    return newest_key(REG, key)


def rv(key):
    return REG[newest(key)]["value"]


def pct(a, q):
    return float(np.percentile(a, q))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    __import__("study_common").require_inputs(*INPUTS, "dependents", "advisories_latest")
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    con = duck()
    MA, MR = read_table("measures_advisory"), read_table("measures_record")
    fails = []
    # ---------------------------------------------------------------- controls: the procedures of record
    rng = np.random.default_rng(SEED)
    ctl = 0
    for g, w in GROUPS:
        arr = con.execute(f"select e1, e2_any, e2_nist, e3_upper, denom, cve_class = 'nvd_record' from {MA} where {w} "
                          f"order by ghsa_id, package").fetchnumpy()
        # NULL as NaN (fetchnumpy gives a masked 0.0, which np.asarray keeps as 0.0)
        e1, e2a, e2n, e3, den = (np.ma.filled(np.ma.asarray(arr[c], dtype=float), np.nan)
                                 for c in ("e1", "e2_any", "e2_nist", "e3_upper", "denom"))
        nvd = np.asarray(arr[list(arr.keys())[5]], dtype=bool)
        m1 = ~np.isnan(e1)
        idx = rng.integers(0, len(den), size=(N, len(den)))
        for m, num, d in (("M1", np.where(m1, np.nan_to_num(e1), 0.0), np.where(m1, den, 0.0)),
                          ("M2_any", np.where(nvd, np.nan_to_num(e2a), 0.0), np.where(nvd, den, 0.0)),
                          ("M2_nist", np.where(nvd, np.nan_to_num(e2n), 0.0), np.where(nvd, den, 0.0)), ("M3", np.nan_to_num(e3), den)):
            sh = num[idx].sum(axis=1) / d[idx].sum(axis=1)
            stat = "share_upper" if m == "M3" else "share"
            for end, q in (("low", 2.5), ("high", 97.5)):
                k = f"measures.T1.{m}.{g.replace(' ', '_')}.{stat}.{end}"
                ctl += 1
                if not same_value(rv(k), pct(sh, q)):
                    fails.append(f"control {newest(k)}: {pct(sh, q)} against {rv(k)}")
    rng = np.random.default_rng(SEED)
    for g, w in GROUPS:
        x = np.array([r[0] for r in con.execute(f"select w_map_days from {MR} where {w} and not withdrawn and w_map_days is not null "
                                                 f"order by ghsa_id").fetchall()], dtype=float)
        idx = rng.integers(0, len(x), size=(N, len(x)))
        med, p90 = np.median(x[idx], axis=1), np.percentile(x[idx], 90, axis=1)
        for st, b in (("median_w_map_days", med), ("p90_w_map_days", p90)):
            for end, q in (("low", 2.5), ("high", 97.5)):
                k = f"record.A.{g.replace(' ', '_')}.{st}.{end}"
                ctl += 1
                if not same_value(rv(k), pct(b, q)):
                    fails.append(f"control {newest(k)}: {pct(b, q)} against {rv(k)}")
    print(f"CONTROL procedures of record reproduced: {ctl} interval ends; differing {len(fails)} [{'ok' if not fails else 'FAIL'}]")
    for f in fails[:10]:
        print("   ", f)
    # ---------------------------------------------------------------- package-level intervals
    rng = np.random.default_rng(SEED)
    print(f"package-level resampling: seed {SEED}, {N} resamples, one generator; order t_pub, ghsa_id, package")
    D = KeyDoc()
    rows, iv, info = [], {}, []
    for g, w in GROUPS:
        p = g.replace(" ", "_")
        r = con.execute(f"select package, e1, e2_any, e2_nist, denom, cve_class = 'nvd_record' from {MA} where {w} "
                        f"order by t_pub, ghsa_id, package").fetchall()
        pk = list(dict.fromkeys(x[0] for x in r))
        pi = {q: i for i, q in enumerate(pk)}
        sums = {m: (np.zeros(len(pk)), np.zeros(len(pk))) for m in MEAS}
        for q, e1, e2a, e2n, den, nvd in r:
            i = pi[q]
            if e1 is not None:
                sums["M1"][0][i] += e1
                sums["M1"][1][i] += den
            if nvd:
                sums["M2_any"][0][i] += e2a or 0.0
                sums["M2_any"][1][i] += den
                sums["M2_nist"][0][i] += e2n or 0.0
                sums["M2_nist"][1][i] += den
        idx = rng.integers(0, len(pk), size=(N, len(pk)))
        info.append((g, len(r), len(pk)))
        for m in MEAS:
            nu, de = sums[m]
            sh = nu[idx].sum(axis=1) / de[idx].sum(axis=1)
            rk = f"measures.T1.{m}.{p}.share"
            lo, hi = pct(sh, 2.5), pct(sh, 97.5)
            point = nu.sum() / de.sum()
            if not same_value(point, rv(rk)):
                fails.append(f"{rk}: point {point} against {rv(rk)}")
            iv[(m, p)] = (lo, hi, rv(rk + ".low"), rv(rk + ".high"))
            rows.append([m, g, f"{REG[newest(rk)]['display']}", f"{REG[newest(rk + '.low')]['display']} to {REG[newest(rk + '.high')]['display']}",
                         D.c(f"{K}.{rk}.low", lo, "share") + " to " + D.c(f"{K}.{rk}.high", hi, "share"),
                         D.c(f"{K}.{rk}.packages", len(pk), "count")])
    lrows = []
    multi = {}
    for g in ("2026 before 15 Apr", "2026 from 15 Apr"):
        w = dict(GROUPS)[g]
        p = g.replace(" ", "_")
        r = con.execute(f"select package, w_map_days, n_packages from {MR} where {w} and not withdrawn and w_map_days is not null "
                        f"order by t_pub, ghsa_id, package").fetchall()
        pk = list(dict.fromkeys(x[0] for x in r))
        pi = {q: i for i, q in enumerate(pk)}
        x = np.array([v for _, v, _ in r], dtype=float)
        own = np.array([pi[q] for q, _, _ in r])
        multi[p] = sum(1 for *_, n in r if n and n > 1)
        idx = rng.integers(0, len(pk), size=(N, len(pk)))
        b = np.empty(N)
        for j in range(N):
            cnt = np.bincount(idx[j], minlength=len(pk))
            b[j] = np.percentile(np.repeat(x, cnt[own]), 90)
        rk = f"record.A.{p}.p90_w_map_days"
        lo, hi = pct(b, 2.5), pct(b, 97.5)
        if not same_value(float(np.percentile(x, 90)), rv(rk)):
            fails.append(f"{rk}: point {np.percentile(x, 90)} against {rv(rk)}")
        iv[("A_p90", p)] = (lo, hi, rv(rk + ".low"), rv(rk + ".high"))
        lrows.append([g, REG[newest(rk)]["display"], f"{REG[newest(rk + '.low')]['display']} to {REG[newest(rk + '.high')]['display']}",
                      D.c(f"{K}.{rk}.low", lo, "days") + " to " + D.c(f"{K}.{rk}.high", hi, "days"),
                      D.c(f"{K}.{rk}.advisories", len(x), "count"), D.c(f"{K}.{rk}.packages", len(pk), "count"),
                      D.c(f"{K}.{rk}.advisories_several_packages", multi[p], "count")])
    ov = lambda A, B: max(A[0], B[0]) <= min(A[1], B[1])   # noqa: E731
    crow = []
    for m in MEAS:
        for x_, y_ in COMP:
            A, B = iv[(m, x_)], iv[(m, y_)]
            o_pk, o_rec = ov(A[:2], B[:2]), ov(A[2:], B[2:])
            crow.append([m, f"{x_} against {y_}", D.c(f"{K}.overlap.{m}.{x_}.{y_}", int(o_pk), "count"),
                         "yes" if o_pk else "no", "yes" if o_rec else "no"])
    A, B = iv[("A_p90", HALVES[0])], iv[("A_p90", HALVES[1])]
    crow.append(["link lag, 90th percentile", f"{HALVES[0]} against {HALVES[1]}",
                 D.c(f"{K}.overlap.A_p90.{HALVES[0]}.{HALVES[1]}", int(ov(A[:2], B[:2])), "count"),
                 "yes" if ov(A[:2], B[:2]) else "no", "yes" if ov(A[2:], B[2:]) else "no"])
    D.md += ["# Package-level resampling", "",
             f"Written by `{SCRIPT}`. Intervals: 95% percentile intervals from {N:,} resamples of the packages within the "
             f"period, each drawn package bringing all its pairs (Table 2) or advisories (link lag); seed {SEED}; units in the "
             "order of publication time, then identifiers. Beside each, the interval of record (resamples of "
             "the pairs or advisories)."]
    D.table("Table 2 shares", ["measure", "period", "share of record", "interval of record", "package-level interval",
                               "packages"], rows)
    D.table("Link lag, 90th percentile (days)", ["period", "of record", "interval of record", "package-level interval",
                                                 "advisories", "packages", "advisories naming several packages (clustered by "
                                                 "their first)"], lrows)
    D.table("Comparisons of periods: do the two intervals overlap?", ["measure", "comparison", "package-level (key, 1 = yes)",
                                                                      "package-level", "of record"], crow)
    for g, n, k in info:
        print(f"   {g}: pairs {n}, packages {k}")
    for r in rows + lrows + crow:
        print("   " + " | ".join(str(x) for x in r))
    keys_ = [x[0] for x in D.cells]
    bad = D.bad_displays() + len(keys_) - len(set(keys_))
    print(f"keys {len(keys_)}; display failures {D.bad_displays()}; control failures {len(fails)}")
    for f in fails:
        print("   FAIL", f)
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [D] for c in _d.cells], SCRIPT, a.table_out))
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or fails else 0)
    if bad or fails:
        stop("checks failed; nothing written")
    if md.exists() and not a.force:
        stop(f"{md.name} exists; rerun with --force")
    new, ver = D.write(md, csvp, "cluster", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name}; keys appended {new}, versioned {ver}")
    disk_report(md.stat().st_size + csvp.stat().st_size)
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")


if __name__ == "__main__":
    main()
