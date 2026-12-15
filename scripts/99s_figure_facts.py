r"""The counts, packages and dates the captions of Figures 2 and 3 and of the figure of the test of review orders give for
the features of the figures. Each feature is stated from the data: what it consists of, never a cause. Package names are
part of the key names (the registry holds numbers); the captions' generator (scripts/65) reads the names from the data
and checks them against these keys.

Run:   python -B scripts\99s_figure_facts.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results file; write nothing)
Force: ... --force

Rules (fixed before any count was read; each selection is made by the data, never by a name):
Figure 2 (b), the peaks of the 90th percentile of the link lag: the two months of 2023 to October 2026 with the largest
  90th percentile (record.lag.month.<m>.review_p90); for each, the advisories linked more than 30 days after publication
  (10's population: measures_record, not withdrawn, not censored at 30 days, published in the month), the package with the
  most of them, its count, and the count linked more than 365 days after publication.
  Keys: figures.f2.peak.<m>.late, .late.<package>, .late.over_365, .p90_rank (1 or 2).
Figure 2 (c), the falls of the NIST-authored share: every run of consecutive months in 2024 and 2025 in which NIST scored
  none of the month's CVEs within 30 days (65's population: measures_advisory rows with an NVD record, each CVE once, not
  censored; the figure's own data, 65's scoring_by_month); per run, the CVEs, the CVEs scored by NIST within 30 days (0 by the rule), and those scored by any source
  within 30 days; and the month before the run with its CVEs and NIST-scored CVEs.
  Keys: figures.f2.nist_zero.<first>_<last>.{months, cves, scored_nist, scored_any},
  figures.f2.nist_zero.<first>_<last>.before.<m>.{cves, scored_nist}.
Figure 3 (a), the point at reach rank 1: the package of rank 1 at the 2026 cut-off among the packages with an advisory
  drawn in (a) (65's fig3_data); its reach, its dependent-days before the link (e_pkg), its advisories and the longest
  link lag among them in seconds (w_map_eff, rounded up to a whole second).
  Keys: figures.f3.rank1.<package>.{rank, reach, dependent_days, advisories, max_link_lag_seconds}.
The figure of the test of review orders, the steps: for each outcome drawn (link, e_map; scoring from any source, e_score_any), the unit of the 90th
  percentile unit set with the largest share of that outcome's exposure (27's units and aggregates);
  its share, its shocks, and its position under each rule (27's orderings; R4 has no single order).
  Keys: figures.f5.<outcome>.top.<package>.{share, shocks, position.R1, position.R2, position.R3, position.R5}.

Controls: Figure 2 (b) late counts against record.lag.month.<m>.review_share_above_30d times .review_n; the
two months' 90th percentiles recomputed by SQL against the keys. Figure 2 (c): 65's monthly counts against the same table read
by its waiting times instead of its flags. Figure 3 against fig3_data's row. The figure of the test of review orders: the jump of each rule's cumulative share at the package's
position equals its share (27's orderings).
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import json
import math
import re
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import (  # noqa: E402
    RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_common import data_value_names, mark_superseded  # noqa: E402  (superseded keys)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99s_figure_facts.py"
OUT = RESULTS / "evidence"
STEM = "third_state_figure_facts"
K = "figures"
INPUTS = ["measures_record", "exposure_shape", "dependents", "shocks", "case_v2023"]
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def newest(k):
    return newest_key(REG, k)


def reg_value(k):
    nk = newest(k)
    return REG[nk]["value"] if nk in REG else None


def control(label, key_or_value, value):
    rv = reg_value(key_or_value) if isinstance(key_or_value, str) else key_or_value
    ok = rv is not None and same_value(rv, value)
    print(f"CONTROL {label}: computed {value!r}, against {key_or_value if isinstance(key_or_value, str) else 'path 2'} "
          f"{rv!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(f"{label}: {value!r} against {rv!r}")


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


f65 = _load("f65", "65_figures.py")
POP = (f"not withdrawn and not censored_30d and pub_dt >= {Ru.STUDY_START_SQL} "
       f"and pub_dt < {Ru.V2026_END_SQL}")


def peak_tie_break(old: str, new: list, reg: dict):
    """Figure 2's peaks are named by their rank (p90_rank). A key of an old peak month gives way
    to the key of the same name under the new peak month of the same rank, if this run writes one; else to none. Returns
    (True, key or None) for a peak key, (False, None) for any other key (the general rule of mark_superseded applies)."""
    rx = re.compile(re.escape(f"{K}.f2.peak.") + r"(\d{4}-\d{2})\.(.+)")
    m = rx.fullmatch(old)
    if not m:
        return False, None

    def rank(month):
        k = f"{K}.f2.peak.{month}.p90_rank"
        return (reg.get(newest_key(reg, k)) or {}).get("value")   # the one rule
    want = rank(m.group(1))
    same = [x for x in new for mm in [rx.fullmatch(x)] if mm and mm.group(2) == m.group(2) and rank(mm.group(1)) == want]
    return True, (same[0] if len(same) == 1 else None)


def part_f2(con, D):
    M = read_table("measures_record")
    OP = Ru.own_pub_sql(read_table("advisory_revisions"))
    M_OP = f"(select m.*, coalesce(op.own_published, m.t_pub) as pub_dt from {M} m left join {OP} op using (ghsa_id))"
    p90 = {}
    for k in REG:
        m = re.fullmatch(r"record\.lag\.month\.(\d{4}-\d{2})\.review_p90", k)
        if m and "2023-01" <= m.group(1) <= "2026-10":
            p90[m.group(1)] = reg_value(k)
    top2 = sorted(p90, key=lambda m: -p90[m])[:2]
    rows = []
    for rank, m in enumerate(top2, 1):
        q = con.execute(f"select quantile_cont(w_map_days, 0.9) from {M_OP} where {POP} and strftime(pub_dt, '%Y-%m') = ?",
                        [m]).fetchone()[0]
        control(f"f2 {m} 90th percentile by SQL", f"record.lag.month.{m}.review_p90", q)
        late = con.execute(f"select package, w_map_days from {M_OP} where {POP} and strftime(pub_dt, '%Y-%m') = ? and "
                           f"w_map_days > 30", [m]).fetchall()
        n_m = reg_value(f"record.lag.month.{m}.review_n")
        control(f"f2 {m} late advisories", reg_value(f"record.lag.month.{m}.review_share_above_30d") * n_m, len(late))
        c = collections.Counter(p for p, _ in late)
        pk, npk = sorted(c.items(), key=lambda x: (-x[1], x[0]))[0]
        k = f"{K}.f2.peak.{m}"
        rows.append([m, D.c(f"{k}.p90_rank", rank, "count"), D.c(f"{k}.late", len(late), "count"),
                     f"`{pk}` " + D.c(f"{k}.late.{pk}", npk, "count"),
                     D.c(f"{k}.late.over_365", sum(1 for _, w in late if w > 365), "count")])
    D.table("Figure 2 (b): the two months of largest 90th percentile of the link lag",
            ["month", "rank", "advisories linked after 30 days", "package with the most of them", "of them after 365 days"], rows)
    # (c): runs of months with no CVE scored by NIST within 30 days, 2024 and 2025
    # the figure's own data: 65's scoring_by_month (measures_advisory, unscored_30d flags); control: the same table read
    # by its waiting times (w_unscored_*_days above 30, or no score, read as unscored within 30 days)
    sc = f65.scoring_by_month(con)
    sm = {m: (v[3], v[3] - v[4], v[3] - v[5]) for m, v in sc.items()}
    MA = read_table("measures_advisory")
    q = con.execute(
        f"with r as (select m.*, l.cve_id, coalesce(op.own_published, m.t_pub) as pub_dt from {MA} m join {read_table('advisories_latest')} l using (ghsa_id) "
        f"left join {OP} op using (ghsa_id) where m.cve_class = 'nvd_record'), c as (select cve_id, min(strftime(pub_dt, '%Y-%m')) m, bool_or(censored_30d) cens, "
        f"bool_or(coalesce(w_unscored_any_days > 30, true)) ua, bool_or(coalesce(w_unscored_nist_days > 30, true)) un "
        f"from r group by 1) select m, count(*) filter (where not cens), count(*) filter (where not cens and not ua), "
        f"count(*) filter (where not cens and not un) from c group by 1 order by 1").fetchall()
    sm2 = {m: (n, a, s) for m, n, a, s in q}
    bad_m = [m for m in sm if "2024-01" <= m <= "2025-12" and sm[m] != sm2.get(m)]
    print(f"CONTROL f2c months of 2024 and 2025 where the flags and the waiting times differ: {len(bad_m)} {bad_m[:6]} "
          f"[{'ok' if not bad_m else 'FAIL'}]")
    if bad_m:
        FAILS.append(f"f2c: {len(bad_m)} months differ: " + "; ".join(f"{m} {sm[m]} against {sm2.get(m)}" for m in bad_m[:4]))
    months = [m for m in sorted(sm) if "2024-01" <= m <= "2025-12"]
    runs, cur = [], []
    for m in months:
        if sm[m][0] > 0 and sm[m][2] == 0:
            cur.append(m)
        else:
            if cur:
                runs.append(cur)
            cur = []
    if cur:
        runs.append(cur)
    rows = []
    for run in runs:
        k = f"{K}.f2.nist_zero.{run[0]}_{run[-1]}"
        prev = months[months.index(run[0]) - 1]
        rows.append([f"{run[0]} to {run[-1]}", D.c(f"{k}.months", len(run), "count"),
                     D.c(f"{k}.cves", sum(sm[m][0] for m in run), "count"),
                     D.c(f"{k}.scored_nist", sum(sm[m][2] for m in run), "count"),
                     D.c(f"{k}.scored_any", sum(sm[m][1] for m in run), "count"),
                     f"{prev}: " + D.c(f"{k}.before.{prev}.scored_nist", sm[prev][2], "count") + " of "
                     + D.c(f"{k}.before.{prev}.cves", sm[prev][0], "count")])
    D.table("Figure 2 (c): runs of months of 2024 and 2025 with no CVE scored by NIST within 30 days",
            ["months", "months (count)", "CVEs", "scored by NIST within 30 days", "scored by any source within 30 days",
             "month before: scored by NIST of its CVEs"], rows)
    return top2, runs


def part_f3(con, D):
    nw = f65.newest_values()
    _, rows, _ = f65.fig3_data(con, nw)
    ex = sorted([r for r in rows if r[0] == "exposure" and r[2]], key=lambda r: r[2])
    pk, rank, reach, e = ex[0][1], ex[0][2], ex[0][3], ex[0][4]
    E = read_table("exposure_shape")
    n_adv, e_pkg, wmax = con.execute(f"select count(*), any_value(e_pkg), max(w_map_eff) from {E} where package = ?", [pk]).fetchone()
    control("f3 rank-1 dependent-days, exposure_shape against fig3_data", e, e_pkg)
    k = f"{K}.f3.rank1.{pk}"
    D.md += ["", "### Figure 3 (a): the point at reach rank 1", "",
             f"`{pk}`: rank " + D.c(f"{k}.rank", rank, "count") + ", reach " + D.c(f"{k}.reach", reach, "count")
             + " dependents, " + D.c(f"{k}.dependent_days", e_pkg, "dependent-days") + " dependent-days before the link, from "
             + D.c(f"{k}.advisories", n_adv, "count") + " advisories, the longest link lag "
             + D.c(f"{k}.max_link_lag_seconds", math.ceil(wmax * 86400), "count") + " seconds."]
    return pk


def part_f5(con, D):
    m27 = _load("dt27s", "27_review_order_test.py")
    U = m27.units(con, "p90")
    pkgs = list(U["package"])
    A, _ = m27.aggregates(con, "p90", pkgs)
    ords = m27.orderings(U)
    out = {}
    rows = []
    for j, e in ((2, "e_map"), (3, "e_score_any")):
        tot = A[:, j].sum()
        i = int(np.argmax(A[:, j]))
        pk = pkgs[i]
        share = A[i, j] / tot
        k = f"{K}.f5.{e}.top.{pk}"
        pos = {}
        for r, o in ords.items():
            p_ = int(np.where(np.asarray(o) == i)[0][0]) + 1
            pos[r] = p_
            cum = np.cumsum(A[o, j]) / tot
            jump = cum[p_ - 1] - (cum[p_ - 2] if p_ > 1 else 0.0)
            if not math.isclose(jump, share, rel_tol=1e-12):
                FAILS.append(f"f5 {e} {pk} {r}: jump {jump} against share {share}")
        print(f"CONTROL f5 {e} {pk}: the jump of every rule's cumulative share at its position equals its share "
              f"[{'ok' if not any(x.startswith(f'f5 {e}') for x in FAILS) else 'FAIL'}]")
        rows.append([e, f"`{pk}`", D.c(f"{k}.share", share, "share"), D.c(f"{k}.shocks", int(A[i, 0]), "count")]
                    + [D.c(f"{k}.position.{r.split()[0]}", pos[r], "count") for r in ("R1 reach", "R2 age", "R3 advisory count",
                                                                                     "R5 cautionary")])
        out[e] = pk
    D.table("The figure of the test of review orders: the unit with the largest share of each outcome's exposure, 90th-percentile unit set",
            ["outcome", "package", "share of the exposure", "shocks", "position under R1", "R2", "R3", "R5"], rows)
    return out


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
    D.md += ["# Facts behind the features of Figures 2 and 3 and of the figure of the test of review orders", "",
             f"Written by `{SCRIPT}`. Rules and controls are in the script's docstring; each feature is "
             "stated as what it consists of, never as a cause."]
    part_f2(con, D)
    part_f3(con, D)
    part_f5(con, D)
    keys = [c[0] for c in D.cells]
    bad = D.bad_displays() + sum(1 for k in keys if not k.startswith(K + ".")) + len(keys) - len(set(keys)) + len(FAILS)
    print(f"\nkeys {len(keys)}; check failures {bad}; control failures {len(FAILS)} {FAILS[:5]}; computed in {time.time() - t0:.0f} s")
    for k, v, u, d in D.cells:
        print(f"    {k} = {d}")
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same else 0)
    if bad:
        stop("checks failed; nothing written")
    built = dt.datetime.now(UTC).isoformat()
    new, ver = D.write(md, csvp, "third_state", SCRIPT, built, inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")
    # the keys of an earlier run that this run no longer writes, whose name holds a value from
    # the data (a peak month, a run of months, a package), are marked superseded, naming this run and the key in their place
    mark_superseded(SCRIPT, [c[0] for c in D.cells], built, data_value_names(con), tie_break=peak_tie_break)
    disk_report(md.stat().st_size + csvp.stat().st_size)


if __name__ == "__main__":
    main()
