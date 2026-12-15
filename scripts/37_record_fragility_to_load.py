"""The record's response to load, Taleb's second-order heuristic applied to the record.

Run:   python -B scripts\\37_record_fragility_to_load.py
Check: ... --check   (no check; exits 0)
Force: ... --force   (overwrite results/RECORD_LOAD.md and results/record_load.csv)

Lags capped at the observable year H as in the lag tables of `scripts/10_record_tables.py`. The share above 30 days
leaves out rows whose own publication date (t_pub when it has none) or t_pub lies less than 30 days before V2026 (censored_30d, study_rules.has_30_days; the rule of those tables) and counts them.
  (a) the response at the months whose inflow lies in the lowest quartile (inflow at or below the 25th
      percentile of the 46 monthly inflows), the middle half (strictly between) and the highest quartile (at
      or above the 75th percentile); advisories of the group's months pooled; intervals from resampling
      advisories with replacement within each month (1,000 draws, seed 42), 2.5 and 97.5 percentiles
  (b) the heuristic: (response at the top quartile - at the middle half) / (at the middle half - at the
      lowest quartile), per response; above 1 the response accelerates with load, about 1 proportional, below
      1 it dampens; undefined when the denominator is 0; interval from the same draws (draws with a zero
      denominator left out, counted)
  (c) the same responses with the months split at the two regime markers (before 15 April 2026, 15 April to
      31 May 2026, after), April 2026 split at the 15th; inflow per 30 days per period beside them, and the
      months of each load group per period, so that load and regime are shown side by side. No claim is made
      about which of the two moved the lag.
Words: stress, inflow, response, lag. Keys shape.load.*. The raw month table comes first.

"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import json
import re
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import PARQUET, REPO, RESULTS, UTC, V2026, KeyDoc, current_build_log, disk_report, duck, stop  # noqa: E402

_s27 = importlib.util.spec_from_file_location("t27", Path(__file__).resolve().parent / "27_review_order_test.py")
t27 = importlib.util.module_from_spec(_s27)
_s27.loader.exec_module(t27)

SCRIPT = "scripts/37_record_fragility_to_load.py"
MD, CSV = RESULTS / "RECORD_LOAD.md", RESULTS / "record_load.csv"
SEED, DRAWS = 42, 1000
M1, M2 = Ru.HALF_2026, dt.datetime(2026, 6, 1, tzinfo=UTC)
LAGS = [("review", "w_map_days", "review lag"), ("any", "w_unscored_any_days", "scoring lag, any source"),
        ("nist", "w_unscored_nist_days", "scoring lag, NIST only")]
STATS = [("median", "median (days)", "days"), ("p90", "90th percentile (days)", "days"), ("above30", "share above 30 days", "share")]
GROUPS = [("low", "lowest quartile of inflow"), ("mid", "middle half"), ("top", "highest quartile")]
REGIMES = [("before", "before 15 Apr 2026"), ("between", "15 Apr to 31 May 2026"), ("after", "from 1 Jun 2026")]


from study_common import read_table  # noqa: E402


def P(t: str) -> str:
    """The table's read_parquet expression after its content checksum is compared with build_log."""
    return read_table(t)


def stat(v, c, s):
    """Statistic s of lag values v (np array) with censored_30d flags c; None when empty."""
    if s == "above30":
        k = v[~c]
        return float((k > 30).mean()) if len(k) else None
    if not len(v):
        return None
    return float(np.percentile(v, 50 if s == "median" else 90))


def regime(t):
    return "before" if t < M1 else "between" if t < M2 else "after"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.check:
        sys.exit(0)
    if "measures_record" not in current_build_log():
        stop("measures_record has no build_log row")
    if MD.exists() and not a.force:
        stop("output exists; use --check or --force")
    con = duck()
    # study window, monthly inflow and regime periods by own_published via study_rules
    OP = Ru.own_pub_sql(P("advisory_revisions"))
    R = con.execute(f"select m.ghsa_id, coalesce(op.own_published, m.t_pub) as pub_dt, m.withdrawn, m.w_map_days, m.cve_class, "
                    f"m.w_unscored_any_days, m.w_unscored_nist_days, m.censored_30d "
                    f"from {P('measures_record')} m left join {OP} op using (ghsa_id) "
                    f"where coalesce(op.own_published, m.t_pub) >= {Ru.STUDY_START_SQL} "
                    f"and coalesce(op.own_published, m.t_pub) <= {Ru.V2026_SQL} "
                    f"order by pub_dt, m.ghsa_id").fetchall()   # ties by ghsa_id
    con.close()
    months = [f"{y}-{m:02d}" for y in range(2023, 2027) for m in range(1, 13) if not (y == 2026 and m > 10)]
    inflow = collections.Counter(r[1].strftime("%Y-%m") for r in R)
    # per month and lag: arrays of (value, censored) over rows not withdrawn
    data = {}
    for m in months:
        rr = [r for r in R if r[1].strftime("%Y-%m") == m and not r[2]]
        for key, col, _ in LAGS:
            idx = {"review": 3, "any": 5, "nist": 6}[key]
            sel = [r for r in rr if r[idx] is not None and (key == "review" or r[4] == "nvd_record")]
            data[(m, key)] = (np.array([r[idx] for r in sel], dtype=float), np.array([bool(r[7]) for r in sel], dtype=bool),
                              [r[1] for r in sel])
    print("raw month table: month, inflow, then per lag n and median, p90, share above 30 days")
    for m in months:
        parts = [f"{key} n={len(data[(m, key)][0])} " + "/".join(
            "-" if (x := stat(data[(m, key)][0], data[(m, key)][1], s)) is None else f"{x:.3g}" for s, _, _ in STATS) for key, _, _ in LAGS]
        print(f"    {m}: inflow {inflow.get(m, 0)}; " + "; ".join(parts))
    inf = np.array([inflow.get(m, 0) for m in months], dtype=float)
    q25, q75 = float(np.percentile(inf, 25)), float(np.percentile(inf, 75))
    grp = {m: ("low" if inflow.get(m, 0) <= q25 else "top" if inflow.get(m, 0) >= q75 else "mid") for m in months}
    rng = np.random.default_rng(SEED)
    # bootstrap index draws per month and lag (one draw matrix per (month, lag); the same draws for (a), (b))
    boot = {}
    for (m, key), (v, c, ts) in data.items():
        boot[(m, key)] = rng.integers(0, len(v), size=(DRAWS, len(v))) if len(v) else None

    def pooled(sel_months, key, s, draw=None, pieces=None):
        vs, cs = [], []
        for m in sel_months:
            v, c, ts = data[(m, key)]
            if pieces is not None:
                keep = np.array([pieces(t) for t in ts], dtype=bool) if len(ts) else np.zeros(0, dtype=bool)
            else:
                keep = np.ones(len(v), dtype=bool)
            if draw is None:
                vs.append(v[keep])
                cs.append(c[keep])
            elif boot[(m, key)] is not None:
                ii = boot[(m, key)][draw]
                ii = ii[keep[ii]]
                vs.append(v[ii])
                cs.append(c[ii])
        v = np.concatenate(vs) if vs else np.zeros(0)
        c = np.concatenate(cs) if cs else np.zeros(0, dtype=bool)
        return stat(v, c, s)

    D = KeyDoc()
    D.md += ["# Response of the record to load", "",
             f"Written by {SCRIPT}. Taleb's second-order heuristic applied to the record "
             "itself, fixed before any figure. Stress: the monthly inflow of advisories naming a PyPI package (rows of "
             "`measures_record` by month of the own publication date (`t_pub` when it has none), `2023-01` to `2026-10`, withdrawn included; the series of Table E). Response: "
             "per month, over the advisories not withdrawn, the review lag and the scoring lag (any source; NIST only; CVEs "
             "with an NVD record), each as median, 90th percentile and share above `30` days, capped at the observable year "
             "as in Tables A and B; the share above `30` days leaves out advisories published within `30` days of V2026 "
             "(the rule of Table B). Every number is a key `shape.load.*` in `results/registry.json`.", ""]
    # raw month table
    rows = []
    for m in months:
        v, c, _ = data[(m, "review")]
        rows.append([f"`{m}`", D.c(f"shape.load.month.{m}.inflow", inflow.get(m, 0), "count"),
                     D.c(f"shape.load.month.{m}.review_median", stat(v, c, "median"), "days"),
                     D.c(f"shape.load.month.{m}.review_p90", stat(v, c, "p90"), "days"),
                     D.c(f"shape.load.month.{m}.review_above30", stat(v, c, "above30"), "share"),
                     D.c(f"shape.load.month.{m}.any_above30", stat(*data[(m, "any")][:2], "above30"), "share"),
                     D.c(f"shape.load.month.{m}.nist_above30", stat(*data[(m, "nist")][:2], "above30"), "share"),
                     grp[m]])
    D.table("Months: inflow and response (raw values, before any grouping)",
            ["t_pub month", "inflow (advisories)", "review lag median (days)", "review lag p90 (days)",
             "review lag share above 30 days", "scoring lag any source, share above 30 days",
             "scoring lag NIST only, share above 30 days", "load group"], rows)
    D.md += ["", "The medians and 90th percentiles of the two scoring lags per month are printed in the run's "
             "log; the grouped values below use all three statistics for all three lags."]
    # (a) groups
    rows = [["inflow quartile thresholds", D.c("shape.load.q25", q25, "stat") + " and " + D.c("shape.load.q75", q75, "stat"),
             "", "", ""]]
    for g, glab in GROUPS:
        gm = [m for m in months if grp[m] == g]
        rows.append([f"months in the {glab}", D.c(f"shape.load.group.{g}.months", len(gm), "count"),
                     "inflow, mean " + D.c(f"shape.load.group.{g}.inflow_mean", float(np.mean([inflow.get(m, 0) for m in gm])), "stat"),
                     "", ""])
    D.table("Load groups (months by inflow)", ["field", "value", "", "", ""], rows)
    vals, draws_v = {}, {}
    for key, _, lab in LAGS:
        for s, slab, unit in STATS:
            for g, _ in GROUPS:
                gm = [m for m in months if grp[m] == g]
                vals[(key, s, g)] = pooled(gm, key, s)
                draws_v[(key, s, g)] = np.array([np.nan if (x := pooled(gm, key, s, d)) is None else x for d in range(DRAWS)])
    rows, n_no_iv = [], 0
    for key, _, lab in LAGS:
        for s, slab, unit in STATS:
            row = [lab, slab]
            for g, _ in GROUPS:
                b = draws_v[(key, s, g)]
                b = b[~np.isnan(b)]
                lo, hi = (float(np.percentile(b, 2.5)), float(np.percentile(b, 97.5))) if len(b) else (None, None)
                k = f"shape.load.a.{key}.{s}.{g}"
                row.append(D.c(k, vals[(key, s, g)], unit) + " (" + D.c(k + ".low", lo, unit) + " to " + D.c(k + ".high", hi, unit) + ")")
                n_no_iv += int(vals[(key, s, g)] is not None and lo is None)
            rows.append(row)
    D.table("(a) Response at the months of each load group (pooled advisories; 2.5 to 97.5 percentiles of 1,000 resamples "
            "within month)", ["lag", "statistic", "lowest quartile", "middle half", "highest quartile"], rows)
    # (b) ratio
    rows, n_undef, n_zero_draws = [], 0, 0
    for key, _, lab in LAGS:
        for s, slab, unit in STATS:
            lo_, mi, tp = vals[(key, s, "low")], vals[(key, s, "mid")], vals[(key, s, "top")]
            ratio = None if None in (lo_, mi, tp) or mi - lo_ == 0 else (tp - mi) / (mi - lo_)
            den = draws_v[(key, s, "mid")] - draws_v[(key, s, "low")]
            num = draws_v[(key, s, "top")] - draws_v[(key, s, "mid")]
            ok = (den != 0) & ~np.isnan(den) & ~np.isnan(num)
            n_zero = int((~ok).sum())
            n_zero_draws += n_zero
            rb = num[ok] / den[ok]
            lo, hi = (float(np.percentile(rb, 2.5)), float(np.percentile(rb, 97.5))) if len(rb) and ratio is not None else (None, None)
            n_undef += int(ratio is None)
            k = f"shape.load.b.{key}.{s}"
            rows.append([lab, slab, D.c(k + ".ratio", ratio, "stat"),
                         D.c(k + ".ratio_low", lo, "stat") + " to " + D.c(k + ".ratio_high", hi, "stat"),
                         D.c(k + ".draws_zero_denominator", n_zero, "count")])
            n_no_iv += int(ratio is not None and lo is None)
    D.table("(b) The heuristic: (top - middle) / (middle - lowest), per response",
            ["lag", "statistic", "ratio", "2.5 to 97.5 percentiles of the draws", "draws left out (zero denominator)"], rows)
    D.md += ["", "Above 1 the response accelerates with load; about 1 it is proportional; below 1 it dampens. Undefined where "
             "the middle and the lowest quartile give the same value. A ratio of differences of percentiles is unstable when "
             "the denominator is small; the interval shows how far."]
    # (c) regimes
    rows = []
    for rg, rlab in REGIMES:
        sel = lambda t, rg=rg: regime(t) == rg  # noqa: E731
        ms = [m for m in months if any(sel(t) for t in data[(m, "review")][2])] or []
        n_inf = sum(1 for r in R if sel(r[1]))
        start = Ru.STUDY_START if rg == "before" else M1 if rg == "between" else M2
        end = M1 if rg == "before" else M2 if rg == "between" else V2026
        per30 = n_inf / ((end - start).total_seconds() / 86400) * 30
        lg = collections.Counter(grp[m] for m in ms)
        row = [rlab, D.c(f"shape.load.c.{rg}.inflow_per_30_days", per30, "stat"),
               ", ".join(f"{g} " + D.c(f"shape.load.c.{rg}.months_{g}", lg.get(g, 0), "count") for g, _ in GROUPS)]
        for key, _, lab in LAGS:
            for s, slab, unit in STATS:
                v = pooled(ms, key, s, pieces=sel)
                b = np.array([np.nan if (x := pooled(ms, key, s, d, pieces=sel)) is None else x for d in range(DRAWS)])
                b = b[~np.isnan(b)]
                lo, hi = (float(np.percentile(b, 2.5)), float(np.percentile(b, 97.5))) if len(b) else (None, None)
                k = f"shape.load.c.{rg}.{key}.{s}"
                row.append(D.c(k, v, unit) + " (" + D.c(k + ".low", lo, unit) + " to " + D.c(k + ".high", hi, unit) + ")")
                n_no_iv += int(v is not None and lo is None)
        rows.append(row)
    head = ["period", "inflow per 30 days", "months by load group"] + [f"{lab}, {slab}" for key, _, lab in LAGS for s, slab, _ in STATS]
    D.table("(c) Load and regime side by side (April 2026 split at the 15th; intervals as in (a))", head, rows)
    D.md += ["", "The two regime markers are those of Table E (NVD enrichment policy `2026-04-15`; GitHub review volume "
             "record, `2026-05`). The table shows load and regime beside each other; it makes no claim about which of the two "
             "moved the lag."]
    n_in = len(R)
    n_wd = sum(1 for r in R if r[2])
    D.md += ["", "## Population", "",
             "Inflow: rows of `measures_record` with an own publication date from `2023-01-01` to V2026, withdrawn included: "
             + D.c("shape.load.pop.inflow_rows", n_in, "count") + ". Response: the same rows not withdrawn: "
             + D.c("shape.load.pop.response_rows", n_in - n_wd, "count") + " (withdrawn left out: "
             + D.c("shape.load.pop.withdrawn", n_wd, "count") + "); scoring lags over the rows with an NVD record: "
             + D.c("shape.load.pop.nvd_record_rows", sum(1 for r in R if not r[2] and r[4] == "nvd_record"), "count")
             + "; left out of the shares above `30` days as published within `30` days of V2026: "
             + D.c("shape.load.pop.censored_30d", sum(1 for r in R if not r[2] and r[7]), "count") + ". Not measured: the lag "
             "beyond the observable year; for advisories published in the last year before V2026 the cap is the time left to "
             "V2026, so the lags of the late months, and their high percentiles most, are bounded lower than those of earlier "
             "months. Undefined ratios: "
             + D.c("shape.load.pop.ratios_undefined", n_undef, "count") + ".", "",
             "Generated from build_log: " + t27.coverage(["measures_record"])]
    bad = D.bad_displays()
    print("\n".join(D.md))
    print(f"CHECK display strings differing from their values: {bad} [{'ok' if not bad else 'FAIL'}]")
    print(f"CHECK responses and ratios printed without an interval: {n_no_iv} [{'ok' if not n_no_iv else 'FAIL'}]")
    print(f"REPORTED undefined ratios {n_undef}; draws left out for a zero denominator {n_zero_draws}")
    if bad or n_no_iv:
        stop("check failed; nothing written")
    new, ver = D.write(MD, CSV, "measures_record", SCRIPT, dt.datetime.now(UTC).isoformat())
    print(f"registry: {new} keys appended, {ver} versioned; written {MD.name} ({MD.stat().st_size:,} B)")
    fails = 0
    disk_report(MD.stat().st_size + CSV.stat().st_size)
    sys.exit(2 if fails else 0)


if __name__ == "__main__":
    main()
