r"""The ranking of the advisories of 2024 to 2026 under the two reach
snapshots, and version-aware reach. Keys under reach_rank.* only; no existing key changes.

Run:   python -B scripts\99m_reach_rank.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results file; write nothing)
Force: ... --force

Population: the rows of shocks (scripts/26; one row per unit package and shock, first advisory naming the package
published 2024-01-01 to 2026-10-31; unit packages are those of the 2023 snapshot, so an advisory whose packages are all
absent from it is not in the population). A unit of the rank is a shock_id (a CVE, or one advisory without a CVE); its dependent-days are summed
over its packages. Three outcomes, as in the decision test (27): e_map = reach x min(w_map_eff_days, horizon_days);
e_score_any = reach x w_unscored_any_days; e_score_nist = reach x w_unscored_nist_days (the scoring outcomes over rows with
a value, that is cve_class nvd_record). Reach under 2023: d_v2023 as stored (the shocks' own exposure columns, checked);
reach under 2026: n_dependents_transitive at snapshot_role V2026 (0 for a package absent from that snapshot).
Measures per outcome: Spearman's rho and Kendall's tau-b of the two dependent-day vectors (scipy; ties averaged); the
overlap of the first 20, 50 and 100 (ranks by dependent-days, largest first, ties by shock_id); the five advisories whose
rank moves most, among all and among the union of the first 100 under either reach.
Version-aware reach (E.2): the dependents table holds per package and snapshot only the counts of direct and transitive
dependents (columns printed); no dependent and no requirement is held, so the share of dependents whose requirement
admits an affected version cannot be computed from the held data. Not computed; no network.
"""
from __future__ import annotations

import re
import argparse
import collections
import datetime as dt
import importlib.util
import sys
import time
from pathlib import Path

import numpy as np
from scipy.stats import kendalltau, spearmanr

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m90 = _load("m90", "90_evidence_states.py")
SCRIPT = "scripts/99m_reach_rank.py"
OUT = RESULTS / "evidence"
STEM = "rank_bands_reach_rank"
K = "reach_rank"
OUTC = [("e_map", "link", "least(s.w_map_eff_days, s.horizon_days)"), ("e_score_any", "scoring, any source", "s.w_unscored_any_days"),
        ("e_score_nist", "scoring, NIST", "s.w_unscored_nist_days")]
TOPS = [20, 50, 100]
FAILS: list = []


def ranks(ids, v):
    """Ordinal rank 1..n: largest first, ties by shock_id."""
    o = sorted(range(len(ids)), key=lambda i: (-v[i], ids[i]))
    r = np.empty(len(ids), dtype=int)
    for k, i in enumerate(o):
        r[i] = k + 1
    return r


def compute(con, D: KeyDoc):
    S, DEP = read_table("shocks"), read_table("dependents")
    cols = con.execute(f"select column_name from (describe select * from {DEP})").fetchall()
    D.md += ["# Reach under the two snapshots", "",
             f"Written by `{SCRIPT}`. Definitions are in the script's docstring. Every new number is a key under "
             "`reach_rank.*`.", "", "## E.1 Ranking of the advisories of 2024 to 2026 by dependent-days", "",
             "Base: the shocks of the decision test (one row per package and shock, 2024 to 2026, over the packages of the "
             "2023 snapshot, the table `shocks`; advisories whose packages are all absent from the 2023 snapshot are not "
             "in it); an advisory is a shock "
             "(a CVE, or one advisory without one), its dependent-days summed over its packages. Under 2023: reach from the "
             "2023 snapshot, as printed. Under 2026: reach from the 2026 snapshot, `0` for a package absent from it. Ranks: "
             "largest first, ties by identifier."]
    rows, mrows = [], []
    for e, lab, w in OUTC:
        q = (f"select s.shock_id, s.package, s.d_v2023, coalesce(d.n_dependents_transitive, 0), {w}, s.{e} from {S} s "
             f"left join (select package, n_dependents_transitive from {DEP} where snapshot_role = 'V2026') d using (package) "
             f"where {w} is not null")
        rs = con.execute(q).fetchall()
        bad = sum(1 for r in rs if not same_value(float(r[2]) * float(r[4]), float(r[5])))
        print(f"CONTROL {e}: stored exposure equals d_v2023 x the window on every row: differing {bad} of {len(rs)} "
              f"[{'ok' if not bad else 'FAIL'}]")
        if bad:
            FAILS.append(f"{e} stored exposure")
        a23, a26, pk = collections.defaultdict(float), collections.defaultdict(float), collections.defaultdict(set)
        for sid, p, d_23, d_26, ww, _ in rs:
            a23[sid] += float(d_23) * float(ww)
            a26[sid] += float(d_26) * float(ww)
            pk[sid].add(p)
        ids = sorted(a23)
        v23 = np.array([a23[i] for i in ids])
        v26 = np.array([a26[i] for i in ids])
        rho = spearmanr(v23, v26).statistic
        tau = kendalltau(v23, v26).statistic
        r23, r26 = ranks(ids, v23), ranks(ids, v26)
        k0 = f"{K}.{e}"
        z23 = int((v23 == 0).sum())
        z26 = int((v26 == 0).sum())
        row = [lab, D.c(f"{k0}.advisories", len(ids), "count"), D.c(f"{k0}.zero_2023", z23, "count"),
               D.c(f"{k0}.zero_2026", z26, "count"), D.c(f"{k0}.spearman", rho, "stat"), D.c(f"{k0}.kendall", tau, "stat")]
        for t in TOPS:
            s23 = {ids[i] for i in range(len(ids)) if r23[i] <= t}
            s26 = {ids[i] for i in range(len(ids)) if r26[i] <= t}
            row.append(D.c(f"{k0}.top{t}.kept", len(s23 & s26), "count") + " (" + D.c(f"{k0}.top{t}.kept.share", len(s23 & s26) / t, "share") + ")")
        rows.append(row)
        mv = sorted(range(len(ids)), key=lambda i: (-abs(int(r23[i]) - int(r26[i])), ids[i]))
        top = [i for i in mv if r23[i] <= 100 or r26[i] <= 100]
        for scope, lst in (("all", mv[:5]), ("top100", top[:5])):
            for j, i in enumerate(lst, 1):
                kk = f"{k0}.moves.{scope}.{j}"
                mrows.append([lab, "all advisories" if scope == "all" else "first 100 under either", f"`{j}`", ids[i],
                              ", ".join(sorted(pk[ids[i]])), D.c(f"{kk}.rank_2023", int(r23[i]), "count"),
                              D.c(f"{kk}.rank_2026", int(r26[i]), "count"), D.c(f"{kk}.dd_2023", v23[i], "dependent-days"),
                              D.c(f"{kk}.dd_2026", v26[i], "dependent-days")])
        print(f"{e}: advisories {len(ids)}; rho {rho:.4f}; tau {tau:.4f}; zero under 2023 {z23}, under 2026 {z26}")
    D.table("Rank correlation and overlap of the first N (advisories)",
            ["outcome", "advisories", "zero dependent-days under 2023 reach", "zero under 2026 reach", "Spearman's rho",
             "Kendall's tau-b"] + [f"first {t} kept" for t in TOPS], rows)
    D.table("The five advisories whose rank moves most", ["outcome", "among", "place", "advisory", "packages", "rank under 2023 reach",
                                                          "rank under 2026 reach", "dependent-days, 2023 reach",
                                                          "dependent-days, 2026 reach"], mrows)
    D.md += ["", "## E.2 Version-aware reach", "",
             "Not computed. The held dependents data carry, per package and snapshot, only the counts of direct and transitive "
             "dependents (columns: " + ", ".join(f"`{c[0]}`" for c in cols) + "). No dependent is named and no requirement on "
             "the affected package is held, so the share of dependents whose requirement admits an affected version cannot be "
             "computed without new data; this run has no network for it.", "",
             "## Sources", "", "Generated from build_log: " + m90.coverage(["shocks", "dependents"]) + "."]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    t0 = time.time()
    if other_study_processes():
        stop("another study script is running; not started (one job at a time)")
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if not a.check and not a.force and md.exists():
        stop("output exists; use --check or --force")
    con = duck()
    D = KeyDoc()
    compute(con, D)
    keys = [c[0] for c in D.cells]
    bad = D.bad_displays() + sum(1 for k in keys if not k.startswith(K + ".")) + len(keys) - len(set(keys)) + len(FAILS)
    print(f"keys {len(keys)}; check failures {bad} {FAILS}; computed in {time.time() - t0:.0f} s")
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same else 0)
    if bad:
        stop("checks failed; nothing written")
    moved = [k for k, v, u, d in D.cells if k in m90.REG and not same_value(m90.REG[m90.newest(k)]["value"], v)]
    if moved:
        lifted_stop(f"{len(moved)} key(s) would change (stop rule): {moved[:5]}", "(no existing key may change)")
    new, ver = D.write(md, csvp, "rank_bands", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=["shocks", "dependents"])
    print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (stop rule)", "(no existing key may change)")
    print(f"runtime {time.time() - t0:.0f} s")
    disk_report(md.stat().st_size + csvp.stat().st_size)


if __name__ == "__main__":
    main()
