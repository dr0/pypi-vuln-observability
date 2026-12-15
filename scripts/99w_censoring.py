r"""Censoring check of the 2026 link lags at two earlier pseudo cut-offs. Keys under
censor.* only; no existing key, table or figure changes.

Run:   python -B scripts\99w_censoring.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results files; write nothing)
Force: ... --force

Pseudo cut-offs P: 31 October 2025 23:59:59 UTC (window: advisories whose own publication date (t_pub when it has none) lies from 15 April 2025
00:00 UTC to P; months
May to October 2025) and 31 October 2024 23:59:59 UTC (15 April 2024 to P; May to October 2024).

Population at a cut date C (one function, read at C = P "as then" and at C = V2026 "as now"), from advisory_revisions:
an advisory whose own publication date (t_pub when it has none; study_rules.in_period_window) lies in the window enters
when, at C, its latest revision at or before C names a PyPI package and is not withdrawn at C, or it is not withdrawn at
C and shares a CVE (advisories_latest.cve_id) with an advisory that does (an advisory withdrawn at C is outside the
population, as the paper's Appendix C
and Tables R2.1 and R2.2 leave withdrawn advisories out). Link time at C: the commit time of the earliest reviewed revision at or before C that names a package,
over the advisory and every advisory with the same CVE (withdrawn twins included; the advisory's own revisions only when it
has no CVE), the reading of advisories_latest.t_link with V2026 replaced by C. Link lag (days): max(0, link - t_pub); when
not linked by C, H = min(365, C - t_pub) (measures_record's rule). Observable: the own publication date and t_pub both
30 days or more before C (study_rules.has_30_days). Measures (the
rules of Tables R2.1 and R2.2): the late-link share (lag above 30 days) among the observable advisories, per month of the own publication date and
for the whole window; the median and the 90th percentile of the lag over every advisory of the population.
Controls: at C = V2026, the population, the link times and the lags against measures_record and advisories_latest.t_link
for the window (equal, or every difference listed); the monthly late shares against Table R2.2's keys
(record.lag.month.<YYYY-MM>.*), with measures_record's population as printed. Difference: the advisories of the window
present at V2026 and absent at P (with their link lags, listed in full), and those present at P and absent at V2026.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import study_rules as Ru  # noqa: E402  (one date for every period)
from study_common import (  # noqa: E402
    RESULTS, UTC, V2026, KeyDoc, check_keydocs, disk_report, duck, other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_common import data_value_names, mark_superseded  # noqa: E402  (superseded keys)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99w_censoring.py"
OUT = RESULTS / "robustness"
K = "censor"
INPUTS = ["advisories_latest", "advisory_revisions", "measures_record"]
PSEUDO = {"pseudo2025": (dt.datetime(2025, 10, 31, 23, 59, 59, tzinfo=UTC), dt.datetime(2025, 4, 15, tzinfo=UTC), 2025),
          "pseudo2024": (dt.datetime(2024, 10, 31, 23, 59, 59, tzinfo=UTC), dt.datetime(2024, 4, 15, tzinfo=UTC), 2024)}
DAY = 86400.0
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def newest(k):
    return newest_key(REG, k)


def reg_value(k):
    nk = newest(k)
    return REG[nk]["value"] if nk in REG else None


def control(label, key, value):
    rv = reg_value(key)
    ok = rv is not None and value is not None and same_value(rv, value)
    print(f"CONTROL {label}: computed {value!r}, against {key} {rv!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(f"{label}: {value!r} against {rv!r}")


def load(con):
    AL, AR = read_table("advisories_latest"), read_table("advisory_revisions")
    own = dict(con.execute(f"select ghsa_id, own_published from {Ru.own_pub_sql(AR)}").fetchall())
    adv = {g: (tp, c, own.get(g)) for g, tp, c in con.execute(f"select ghsa_id, t_pub, cve_id from {AL}").fetchall()}
    rev = collections.defaultdict(list)
    for g, ct, sha, rv, w, ap in con.execute(
            f"select ghsa_id, commit_time, commit_sha, reviewed, withdrawn, affected_packages from {AR} "
            f"order by ghsa_id, commit_time, commit_sha").fetchall():
        rev[g].append((ct, sha, bool(rv), w, frozenset(ap or [])))
    twins = collections.defaultdict(set)
    for g, (_, c, _) in adv.items():
        if c:
            twins[c].add(g)
    return adv, rev, twins


def state_at(adv, rev, twins, C, lo, hi):
    """ghsa -> (t_pub, link or None, pub_dt) for the advisories whose own publication date lies in [lo, hi] that enter at C
    (window by own_published via study_rules.in_period_window; t_pub kept for lags). The link is
    advisories_latest.t_link's rule read at C: per package named at the advisory's latest revision at or before C, the
    earliest reviewed revision at or before C that names that package, over the advisory and its CVE twins (withdrawn
    twins included; its own revisions only when it has no CVE); the advisory's link is the earliest over its packages."""
    names, live, pk_last = {}, {}, {}
    for g, rr in rev.items():
        r = [x for x in rr if x[0] <= C]
        if r:
            last = r[-1]
            live[g] = last[3] is None or last[3] > C
            names[g] = bool(last[4]) and live[g]
            pk_last[g] = last[4]
    out = {}
    for g, (tp, c, op) in adv.items():
        if tp is None or not Ru.in_period_window(op, tp, lo, hi):
            continue
        grp = twins[c] if c else {g}
        # withdrawn at C: outside the population (the paper's Appendix C; Tables R2.1 and R2.2), also when a CVE twin names a package
        if not live.get(g) or not (names.get(g) or any(names.get(x) for x in grp)):
            continue
        pks = pk_last.get(g) or frozenset().union(*(pk_last.get(x, frozenset()) for x in grp if names.get(x)))
        ls = [x[0] for h in grp for x in rev.get(h, []) if x[0] <= C and x[2] and (x[4] & pks)]
        out[g] = (tp, min(ls) if ls else None, Ru.pub_date(op, tp))
    return out


def lag_days(tp, link, C):
    if tp < Ru.REPO_START_DT:
        return None
    if link is None:
        return min(365.0, (C - tp).total_seconds() / DAY)
    return max(0.0, (link - tp).total_seconds() / DAY)


def measures(pop, C, year):
    rows = {}
    for g, v in pop.items():
        tp, lk = v[0], v[1]
        pd = v[2] if len(v) > 2 else tp
        lg = lag_days(tp, lk, C)
        if lg is None:
            continue
        rows[g] = (tp, lk, lg, Ru.has_30_days(pd if len(v) > 2 else None, tp, C), pd)
    lags = np.array([r[2] for r in rows.values()], dtype=float)
    out = {"n": len(rows), "median": float(np.median(lags)) if len(lags) else None,
           "p90": float(np.quantile(lags, 0.9)) if len(lags) else None}
    obs = [r for r in rows.values() if r[3]]
    out["n_obs"] = len(obs)
    out["late"] = sum(1 for r in obs if r[2] > 30) / len(obs) if obs else None
    out["late_n"] = sum(1 for r in obs if r[2] > 30)
    for m in range(5, 11):
        mo = [r for r in rows.values() if r[4].year == year and r[4].month == m]
        mob = [r for r in mo if r[3]]
        out[f"{year}-{m:02d}"] = (len(mo), len(mob), sum(1 for r in mob if r[2] > 30),
                                  sum(1 for r in mob if r[2] > 30) / len(mob) if mob else None)
    return out, rows


def part(con, D: KeyDoc, tag, data, mr_rows):
    P, lo, year = PSEUDO[tag]
    adv, rev, twins = data
    k = f"{K}.{tag}"
    now = state_at(adv, rev, twins, V2026, lo, P)
    then = state_at(adv, rev, twins, P, lo, P)
    mr = {g: (tp, lk, w, wd, Ru.pub_date(adv.get(g, (tp, None, None))[2], tp))
          for g, tp, lk, w, wd in mr_rows if Ru.in_period_window(adv.get(g, (tp, None, None))[2], tp, lo, P)}
    mr_live = {g for g, v in mr.items() if not v[3]}
    only_rule = sorted(set(now) - set(mr))
    only_mr = sorted(set(mr) - set(now))
    link_diff = sorted(g for g in set(now) & set(mr) if now[g][1] != mr[g][1])
    lag_diff = sorted(g for g in set(now) & set(mr) if mr[g][2] is not None
                      and lag_days(now[g][0], now[g][1], V2026) is not None
                      and abs(lag_days(now[g][0], now[g][1], V2026) - mr[g][2]) > 1e-6)
    print(f"CONTROL {tag} population at V2026 by the rule against measures_record (window): rule {len(now)}, "
          f"measures_record {len(mr)} (not withdrawn {len(mr_live)}); only by the rule {len(only_rule)} {only_rule[:10]}; "
          f"only in measures_record {len(only_mr)} {only_mr[:10]}; link time differs {len(link_diff)} {link_diff[:10]}; "
          f"lag differs {len(lag_diff)} {lag_diff[:10]}")
    # the as-now measures of the printed tables: measures_record, not withdrawn
    mr_now = {g: (mr[g][0], mr[g][1], mr[g][4]) for g in mr_live}
    m_rule_now, rows_now = measures(now, V2026, year)
    m_mr_now, _ = measures(mr_now, V2026, year)
    m_then, rows_then = measures(then, P, year)
    for m in range(5, 11):
        mo = f"{year}-{m:02d}"
        n, nobs, late, sh = m_mr_now[mo]
        control(f"{tag} {mo} late share, measures_record as Table R2.2", f"record.lag.month.{mo}.review_share_above_30d", sh)
        control(f"{tag} {mo} observable advisories, measures_record as Table R2.2", f"record.lag.month.{mo}.review_n", nobs)
    lab = {"pseudo2025": "31 October 2025", "pseudo2024": "31 October 2024"}[tag]
    D.md += [f"# Censoring check of the link lags at the pseudo cut-off of {lab}", "",
             f"Written by `{SCRIPT}`. Rules and controls are in the script's docstring. The window is the "
             f"advisories whose own publication date (`t_pub` when it has none) lies from 15 April {year} to the pseudo cut-off ({lab}, 23:59:59 UTC). As then: the population "
             "and link lags as the version history stood at the pseudo cut-off; as now: the same rule read at the 2026 cut-off, "
             "which gives the population, link times and every measure of `measures_record` (Table A of the record tables and Table R2.2; checked "
             "measure by measure, the run stops on a difference). A month's "
             "late-link share counts the advisories with 30 days observable to the cut-off date read."]
    # as now (the rule at V2026) against as printed (measures_record): every measure equal, else the run stops
    for key_ in [f"{year}-{m:02d}" for m in range(5, 11)] + ["n", "median", "p90", "n_obs", "late"]:
        a_, b_ = m_rule_now[key_], m_mr_now[key_]
        ok = a_ == b_ or (isinstance(a_, float) and b_ is not None and same_value(a_, b_))
        print(f"CONTROL {tag} as now against as printed, {key_}: {a_!r} against {b_!r} [{'ok' if ok else 'FAIL'}]")
        if not ok:
            FAILS.append(f"{tag} as now against as printed, {key_}")
    rows = []
    for m in range(5, 11):
        mo = f"{year}-{m:02d}"
        cells = [mo]
        for col, mm in (("as_then", m_then), ("as_now", m_rule_now)):
            n, nobs, late, sh = mm[mo]
            cells += [D.c(f"{k}.late.{mo}.{col}", sh, "share"), D.c(f"{k}.n_obs.{mo}.{col}", nobs, "count")]
        rows.append(cells)
    D.table("Late-link share by month of publication (link more than 30 days after publication)",
            ["month", "as then (share)", "as then (observable advisories)", "as now (share)", "as now (observable advisories)"], rows)
    rows = []
    for meas, lab_, unit in (("n", "advisories in the population", "count"), ("lag_median", "link lag, median (days)", "days"),
                             ("lag_p90", "link lag, 90th percentile (days)", "days"),
                             ("n_obs", "advisories with 30 days observable", "count"),
                             ("late_window", "late-link share, whole window", "share")):
        src = {"n": "n", "lag_median": "median", "lag_p90": "p90", "n_obs": "n_obs", "late_window": "late"}[meas]
        rows.append([lab_] + [D.c(f"{k}.{meas}.{col}", mm[src], unit)
                              for col, mm in (("as_then", m_then), ("as_now", m_rule_now))])
    D.table("The whole window", ["measure", "as then", "as now"], rows)
    # difference (over advisories with a measured lag)
    absent_then = sorted(g for g in rows_now if g not in rows_then)
    absent_now = sorted(g for g in rows_then if g not in rows_now)
    linked_later = sorted(g for g in set(rows_now) & set(rows_then) if then[g][1] is None and now[g][1] is not None)
    lags_abs = np.array([rows_now[g][2] for g in absent_then], dtype=float)
    D.md += ["", "### Advisories absent at the pseudo cut-off and present by the 2026 cut-off", "",
             "Present at the 2026 cut-off by the rule and absent at the pseudo cut-off: "
             + D.c(f"{k}.diff.absent_then_present_now", len(absent_then), "count") + "; their link lag as now, median "
             + D.c(f"{k}.diff.absent_then.lag_median", float(np.median(lags_abs)) if len(lags_abs) else None, "days")
             + " days, 90th percentile " + D.c(f"{k}.diff.absent_then.lag_p90", float(np.quantile(lags_abs, 0.9)) if len(lags_abs) else None, "days")
             + " days, above 30 days " + D.c(f"{k}.diff.absent_then.late", int((lags_abs > 30).sum()), "count") + ". Present at the "
             "pseudo cut-off and absent at the 2026 cut-off (withdrawn, or no longer naming a package): "
             + D.c(f"{k}.diff.present_then_absent_now", len(absent_now), "count") + ". Present at both and linked only after the "
             "pseudo cut-off (in the population then through a package named at an unreviewed revision): "
             + D.c(f"{k}.diff.linked_after_pseudo", len(linked_later), "count") + ". At the 2026 cut-off the rule's population "
             "against `measures_record`: " + D.c(f"{k}.control.only_rule", len(only_rule), "count") + " only by the rule, "
             + D.c(f"{k}.control.only_measures_record", len(only_mr), "count") + " only in `measures_record` (withdrawn by the "
             "2026 cut-off: " + D.c(f"{k}.control.only_measures_record.withdrawn", sum(1 for g in only_mr if mr[g][3]), "count")
             + "), link time different in " + D.c(f"{k}.control.link_differs", len(link_diff), "count") + "."]
    by_month = collections.Counter(rows_now[g][4].strftime("%Y-%m") for g in absent_then)
    D.table("Absent then, present now, by month of publication", ["month", "advisories"],
            [[mo, D.c(f"{k}.diff.absent_then.{mo}", by_month[mo], "count")] for mo in sorted(by_month)])
    lst = []
    for g in absent_then:
        tp, lk, lg, ob, _pd = rows_now[g]
        lst.append([g, tp.strftime("%Y-%m-%d %H:%M"), lk.strftime("%Y-%m-%d %H:%M") if lk else "not linked"])
    if len(lst) <= 400:
        D.table("Every such advisory: publication and link as now, UTC (the lag is the difference; its distribution "
                "is keyed above)", ["advisory", "t_pub", "link"], lst)
    else:
        D.md += ["", f"The list is longer than 400 rows and is not printed (applies to populations under a few hundred)."]
    for lab2, lst2 in (("only by the rule at the 2026 cut-off", only_rule), ("only in measures_record", only_mr),
                       ("link time different at the 2026 cut-off", link_diff), ("present then, absent now", absent_now)):
        if lst2:
            D.md += ["", f"Advisories {lab2}: " + ", ".join(lst2[:60]) + (" and more" if len(lst2) > 60 else "") + "."]
    return dict(only_rule=only_rule, only_mr=only_mr, link_diff=link_diff, lag_diff=lag_diff)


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
    paths = {t: (OUT / f"censor_{t[-4:]}.md", OUT / f"censor_{t[-4:]}.csv") for t in PSEUDO}
    if not a.check and not a.force and any(p[0].exists() for p in paths.values()):
        stop("output exists; use --check or --force")
    con = duck()
    con.execute("set timezone = 'UTC'")
    data = load(con)
    MR = read_table("measures_record")
    mr_rows = con.execute(f"select ghsa_id, t_pub, t_map_eff, w_map_days, withdrawn from {MR}").fetchall()
    docs, res = {}, {}
    for t in PSEUDO:
        D = KeyDoc()
        res[t] = part(con, D, t, data, mr_rows)
        docs[t] = D
    bad = 0
    for t, D in docs.items():
        keys_ = [c[0] for c in D.cells]
        bad += D.bad_displays() + len(keys_) - len(set(keys_)) + sum("@" in x for x in keys_) + sum(not x.startswith(K) for x in keys_)
        print(f"\n{t}: keys {len(keys_)}")
        for k, v, u, d in D.cells:
            if ".diff.lag." not in k:
                print(f"    {k} = {d}")
    print(f"display or key failures {bad}; control failures {len(FAILS)} {FAILS[:8]}; computed in {time.time() - t0:.0f} s")
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in list(docs.values()) for c in _d.cells], SCRIPT, a.table_out))
    if a.check:
        rc = check_keydocs(list(docs.values()), SCRIPT)
        same = all(paths[t][0].exists() and paths[t][0].read_text(encoding="utf-8") == "\n".join(D.md) + "\n" for t, D in docs.items())
        print(f"CHECK results files equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or FAILS else 0)
    if bad or FAILS:
        stop("checks failed; nothing written")
    OUT.mkdir(parents=True, exist_ok=True)
    built = dt.datetime.now(UTC).isoformat()
    nb = 0
    for t, D in docs.items():
        md, csvp = paths[t]
        new, ver = D.write(md, csvp, f"censoring_view_{t}", SCRIPT, built, inputs=INPUTS)
        nb += md.stat().st_size + csvp.stat().st_size
        print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
        if ver:
            lifted_stop("a key was versioned (new keys only)", "new keys only")
    # the keys of an earlier run that this run no longer writes, whose name holds a value from
    # the data (a month of the window), are marked superseded in their provenance, naming this run
    mark_superseded(SCRIPT, [c[0] for D in docs.values() for c in D.cells], built, data_value_names(con))
    disk_report(nb)


if __name__ == "__main__":
    main()
