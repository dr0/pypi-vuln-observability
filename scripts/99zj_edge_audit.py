r"""Edge audit of the headline numbers of the paper (Results 5.1, Discussion 6.1 and 6.3, Conclusions).
Keys under edge.* only. One row per key of the rule, newest version; four checks per key.

Run:   python -B scripts\99zj_edge_audit.py
Check: ... --check

1 History start (the advisory database's version history begins 2022-02-15). Applies where the value reads a time before
  it: the KEV held days (the rule of scripts/99zi_prehistory.py: events.prehistory.*) and the slow-link clause of the knowledge class (advisories
  published before 2022-02-15 enter without a lag); for the latter the lag of such an advisory is dated from its own
  github_reviewed_at (first stated value) less t_pub, the clause and R5's order are rebuilt, and R5's share at 100 is given.
2 Cut-off end (inputs within 90 days before a cut-off date). Record and exposure measures: the same measure on the window one
  year earlier, read at the 2025 pseudo cut-off (31 Oct 2025) as then (the measure's own population and link rule, scores known by
  then, horizon to the pseudo cut-off) and as known now; reach as built (no snapshot at the pseudo cut-off). Decision test:
  the shocks with t_pub to the pseudo cut-off, as then (a shock present when its link is by then; exposure to then) and as
  now. Events: dated by the event; the events of the last 90 days
  are counted.
3 Single unit: the largest change when any one package is left out (from numerator and base), with the package; for counts
  of states, the value with the reused names of scripts/99zk_reused_names.py under the alternative age when its results exist.
4 Identity: units touched by a withdrawal (silent at the date through an advisory withdrawn by then), a rename (examined
  only through a revision that is not the advisory's latest at the date; for advisories, two different non-empty package
  lists across revisions) or name normalisation (the raw name in the snapshot, or in an advisory, lower-cased, differs from
  its PEP 503 name: a separator, not case alone, since PyPI names ignore case); their count and the value without them.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import json
import re
import statistics
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import RESULTS, UTC, V2023, V2026, KeyDoc, check_keydocs, duck, normalise_pypi, read_table, same_value, stop  # noqa: E402
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99zj_edge_audit.py"
OUT = RESULTS / "robustness"
STEM = "edge_audit"
K = "edge"
INPUTS = ["dependents", "advisories_latest", "advisory_revisions", "measures_advisory", "measures_record", "nvd_cve",
          "package_age", "case_v2023", "shocks", "events_prior_state", "exposure_shape"]
P25 = dt.datetime(2025, 10, 31, 23, 59, 59, tzinfo=UTC)
START = Ru.REPO_START_DT
DAY = 86400.0
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def newest(k):
    return newest_key(REG, k)


def reg(k):
    return REG[newest(k)]["value"]


def control(label, a, b):
    ok = same_value(a, b)
    print(f"CONTROL {label}: {a!r} against {b!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(label)


class Ctx:
    pass


def identity_sets(con, v, V):
    """Packages touched at date V: silent through withdrawal, examined only through a renamed revision, normalised name."""
    AR, DEP = read_table("advisory_revisions"), read_table("dependents")
    rv = collections.defaultdict(list)
    for g, ct, r, w, ap in con.execute(f"select ghsa_id, commit_time, reviewed, withdrawn, affected_packages from {AR} "
                                       f"where commit_time <= ? order by ghsa_id, commit_time, commit_sha", [V]).fetchall():
        rv[g].append((ct, bool(r), w, set(ap or [])))
    live_named, latest_named, wd_named = collections.defaultdict(set), collections.defaultdict(set), collections.defaultdict(set)
    for g, rr in rv.items():
        reviewed = any(x[1] for x in rr)
        w = rr[-1][2]
        allp = set().union(*(x[3] for x in rr))
        if not reviewed:
            continue
        if w is None or w > V:
            for p in allp:
                live_named[p].add(g)
            for p in rr[-1][3]:
                latest_named[p].add(g)
        else:
            for p in allp:
                wd_named[p].add(g)
    withdrawn = {p for p in wd_named if p not in live_named}
    renamed = {p for p in live_named if not latest_named.get(p)}
    norm = {p for p, raw in con.execute(f"select package, package_raw from {DEP} where snapshot_role = ?", [v]).fetchall()
            if raw is not None and raw.lower() != p}
    return withdrawn, renamed, norm


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    con = duck()
    con.execute("set timezone = 'UTC'")
    m90 = _load("m90", "90_evidence_states.py")
    t27 = _load("t27", "27_review_order_test.py")
    w99 = _load("w99", "99w_censoring.py")
    D = KeyDoc()
    rows = []
    c = lambda k, v, u="count": D.c(f"{K}.{k}", v, u)  # noqa: E731
    pops = {v: m90.population(con, v) for v in ("V2023", "V2026")}
    ids = {v: identity_sets(con, v, V) for v, V in (("V2023", V2023), ("V2026", V2026))}
    # the export through the one reader 99zk reads it by (study_rules.read_release_gaps:
    # its SHA-256, the calendar rule, the release history on disk with the PyPI history; an open name keeps the 1,095-day
    # state)
    gaps = {p: (g[0], g[1]) for p, g in Ru.read_release_gaps(con)["long"].items()}

    def alt_state(p, st, cut):
        g = gaps.get(p)
        if st not in ("long_silent", "young_silent") or g is None or not (g[0] < g[1] <= cut):
            return st
        return "young_silent" if (cut - g[1]).total_seconds() < Ru.age_seconds() else "long_silent"

    # ---------------------------------------------------------------- state family
    def late_named(V):
        AR, AL = read_table("advisory_revisions"), read_table("advisories_latest")
        q = (f"select distinct x.package from (select ghsa_id, unnest(affected_packages) package, commit_time from {AR} where reviewed) x "
             f"join {AL} l using (ghsa_id) where l.t_pub <= ? and not l.withdrawn group by 1 having min(x.commit_time) > ?")
        return {p for (p,) in con.execute(q, [V, V]).fetchall()}

    def state_rows(key, v, sel, label, base_count=None):
        P, thr = pops[v]
        V = V2023 if v == "V2023" else V2026
        pk = [str(p) for p in sel(P, thr)]
        st = {str(p): str(s) for p, s in zip(P["package"], P["state"])}
        n = len(pk)
        ls = [p for p in pk if st[p] == "long_silent"]
        share = len(ls) / n
        # the key's own value; for the sensitivity forms the deltas measured on scripts/90's states are applied to it
        val = base_count if base_count is not None else reg(key)
        is_share = base_count is None and "share" in key
        cnt_ls = (val * n) if is_share else len(ls)
        late = late_named(V)
        lt = [p for p in ls if p in late]
        tag = re.sub(r"[^a-z0-9]+", "_", key.lower())
        ce = (f"applies; not computable at the 2025 pseudo cut-off (no dependency snapshot there). Long silent at the cut-off "
              f"and named only later by an advisory published by it: {c(tag + '.end.late_named', len(lt))}; value without the delay "
              + (c(tag + '.end.value', (cnt_ls - len(lt)) / n, 'share') if is_share else c(tag + '.end.value', round(cnt_ls) - len(lt))))
        if is_share:
            mx = max(abs((cnt_ls - 1) / (n - 1) - val), abs(cnt_ls / (n - 1) - val))
            su = "applies; any one package changes the share by at most " + c(tag + ".unit.max_change", mx, "share") + " (one in " + c(tag + ".unit.n", n) + ")"
        else:
            su = "applies; one package changes the count by at most one"
        moved = sum(1 for p in ls if alt_state(p, "long_silent", V) != "long_silent")
        su += ("; with the reused names of scripts/99zk under the alternative age (long silent less " + c(tag + ".unit.reused_moved", moved) + "): "
               + (c(tag + ".unit.reused_alt", (cnt_ls - moved) / n, "share") if is_share else c(tag + ".unit.reused_alt", round(cnt_ls) - moved)))
        wd, rn, nm = ids[v]
        aff = set(pk) & (wd | rn | nm)
        keep = [p for p in pk if p not in aff]
        lsk = sum(st[p] == "long_silent" for p in keep)
        delta_ls = len(ls) - lsk
        idv = ((cnt_ls - delta_ls) / len(keep)) if is_share else (round(cnt_ls) - delta_ls)
        it = (f"applies; units touched: withdrawal {c(tag + '.id.withdrawn', len(set(pk) & wd))}, rename {c(tag + '.id.renamed', len(set(pk) & rn))}, "
              f"normalised name {c(tag + '.id.normalised', len(set(pk) & nm))}; value without them "
              + (c(tag + '.id.value', idv, 'share') if is_share else c(tag + '.id.value', idv)))
        hs = ("does not apply: the state reads whether an advisory named the package at a revision at or before the cut-off "
              "date, not when it was published; every advisory published before 15 February 2022 is in the first revision")
        rows.append([f"`{key}`", label, hs, ce, su, it])
        return val

    def p90(P, thr):
        return [p for p, r, pr in zip(P["package"], P["reach"], P["present"]) if pr and r >= thr["p90"]]

    for k in ("measures.T4.V2026.share_of_above_p90", "osv_full.e.form_i.states.p90.V2026.long_silent.share",
              "nvd_full.sens.est.states.p90.V2026.long_silent.share", "nvd_full.sens.upper.states.p90.V2026.long_silent.share"):
        state_rows(k, "V2026", p90, REG[newest(k)]["display"])
    control("state family: T4 share recomputed", len([1 for p, s, r, pr in zip(pops["V2026"][0]["package"], pops["V2026"][0]["state"], pops["V2026"][0]["reach"], pops["V2026"][0]["present"]) if pr and r >= pops["V2026"][1]["p90"] and s == "long_silent"]) / len(p90(*pops["V2026"])), reg("measures.T4.V2026.share_of_above_p90"))
    state_rows("measures.T4.V2026.never_examined", "V2026", p90, REG[newest("measures.T4.V2026.never_examined")]["display"], reg("measures.T4.V2026.never_examined"))
    panel = set(map(str, p90(*pops["V2023"]))) & set(map(str, p90(*pops["V2026"])))
    for v in ("V2023", "V2026"):
        state_rows(f"transitions.panel.long_silent.{v}.share", v, lambda P, thr: [p for p in p90(P, thr) if str(p) in panel],
                   REG[newest(f"transitions.panel.long_silent.{v}.share")]["display"])
    # ---------------------------------------------------------------- decision family
    U = t27.units(con, "p90")
    pk = [str(p) for p in U["package"]]
    A, _ = t27.aggregates(con, "p90", pk)
    e = A[:, 2]
    T = e.sum()
    ords = t27.orderings(U)
    weak = np.asarray(U["weak"]).astype(bool)
    C2 = read_table("case_v2023")
    ne = {p: bool(x) for p, x in con.execute(f"select package, never_examined from {C2} where unit_set = 'p90'").fetchall()}
    is_ne = np.array([ne[p] for p in pk])
    control("R1 N100 recomputed", e[ords["R1 reach"][:100]].sum() / T, reg("review_order_test.p90.e_map.R1.N100.share"))
    control("R5 N100 recomputed", e[ords["R5 cautionary"][:100]].sum() / T, reg("review_order_test.p90.e_map.R5.N100.share"))
    control("long-silent share recomputed", e[is_ne].sum() / T, reg("review_order_test.p90.shocks_on_never_examined_v2023.share_e_map"))

    def loo_top(order, N=100):
        o = list(order)
        top = e[o[:N]].sum()
        nxt = e[o[N]]
        best = (0.0, None)
        for i in range(len(pk)):
            num = top - e[i] + nxt if i in set(o[:N]) else top
            ch = abs(num / (T - e[i]) - top / T)
            if ch > best[0]:
                best = (ch, pk[i])
        return best
    S = read_table("shocks")
    sh = con.execute(f"select s.package, s.t_pub, s.t_map_eff, s.d_v2023, s.w_map_eff_days, s.horizon_days, s.e_map from {S} s "
                     f"join {C2} c on c.package = s.package and c.unit_set = 'p90'").fetchall()
    idx = {p: i for i, p in enumerate(pk)}

    def pseudo(order_name):
        then, now = np.zeros(len(pk)), np.zeros(len(pk))
        for p, tp, lk, d, w, h, em in sh:
            if tp > P25:
                continue
            now[idx[p]] += em
            if lk is not None and lk <= P25:
                hth = min(365.0, (P25 - tp).total_seconds() / DAY)
                then[idx[p]] += d * min(max(0.0, (lk - tp).total_seconds() / DAY), hth)
        if order_name == "ls":
            return then[is_ne].sum() / then.sum(), now[is_ne].sum() / now.sum()
        o = ords[order_name][:100]
        return then[o].sum() / then.sum(), now[o].sum() / now.sum()
    wd, rn, nm = ids["V2023"]
    keep = np.array([p not in (wd | rn | nm) for p in pk])
    ntouch = int((~keep).sum())

    def id_share(order_name):
        e2 = np.where(keep, e, 0.0)
        if order_name == "ls":
            return e2[is_ne].sum() / e2.sum()
        o = [i for i in ords[order_name] if keep[i]][:100]
        return e2[o].sum() / e2.sum()
    # history start for R5: pre-history lags dated from github_reviewed_at
    AR, AL = read_table("advisory_revisions"), read_table("advisories_latest")
    lag_rule = collections.defaultdict(list)
    lag_built = collections.defaultdict(list)
    q = (f"with last as (select ghsa_id, affected_packages, withdrawn from {AR} where commit_time <= ? "
         f"qualify row_number() over (partition by ghsa_id order by commit_time desc, commit_sha desc) = 1), "
         f"grv as (select ghsa_id, arg_min(github_reviewed_at, commit_time) filter (where github_reviewed_at is not null) gr from {AR} group by 1) "
         f"select x.package, l.t_pub, l.t_link, g.gr from (select ghsa_id, unnest(affected_packages) package from last where withdrawn is null) x "
         f"join {AL} l using (ghsa_id) left join grv g using (ghsa_id) where l.t_pub <= ?")
    for p, tp, tl, gr in con.execute(q, [V2023, V2023]).fetchall():
        if p not in idx:
            continue
        if tp < START:
            if gr is not None:
                lag_rule[p].append(max(0.0, (gr - tp).total_seconds() / DAY))
            continue
        lv = max(0.0, (min(tl or V2023, V2023) - tp).total_seconds() / DAY)
        lag_rule[p].append(lv)
        lag_built[p].append(lv)
    med = {p: x for p, x in con.execute(f"select package, median_review_lag_days from {C2} where unit_set = 'p90'").fetchall()}
    other = {p: bool(a_ or b_) for p, a_, b_ in con.execute(f"select package, n_widened_ranges > 0, n_unscored_30d_any > 0 from {C2} where unit_set = 'p90'").fetchall()}
    rebuilt = np.array([ne[p] or other[p] or (bool(lag_built[p]) and statistics.median(lag_built[p]) > 14) for p in pk])
    control("knowledge class rebuilt from the lag rule as built", int((rebuilt != weak).sum()), 0)
    weak_rule = np.array([ne[p] or other[p] or (bool(lag_rule[p]) and statistics.median(lag_rule[p]) > 14) for p in pk])
    name_rank = np.argsort(np.argsort(np.array(pk)))
    o5r = np.lexsort((name_rank, -U["reach"], -weak_rule.astype(int)))
    for key, oname in (("review_order_test.p90.e_map.R5.N100.share", "R5 cautionary"), ("review_order_test.p90.e_map.R1.N100.share", "R1 reach"),
                       ("review_order_test.p90.shocks_on_never_examined_v2023.share_e_map", "ls")):
        tag = re.sub(r"[^a-z0-9]+", "_", key.lower())
        if oname == "R5 cautionary":
            hs = ("applies; advisories published before 15 February 2022 enter the slow-link clause without a lag; with their lag dated "
                  "from their own reviewed field, units whose class changes: " + c(tag + ".hist.class_changes", int((weak_rule != weak).sum()))
                  + ", share at 100: " + c(tag + ".hist.value", e[o5r[:100]].sum() / T, "share"))
        else:
            hs = "does not apply: " + ("the order is by reach alone" if oname == "R1 reach" else "the long-silent clause reads no date") + "; the shocks are of 2024 to 2026"
        th, nw = pseudo(oname)
        ce = ("applies; shocks to the 2025 pseudo cut-off, as then " + c(tag + ".end.then", th, "share") + ", as now " + c(tag + ".end.now", nw, "share"))
        if oname == "ls":
            best = max(((abs(((e[is_ne].sum() - (e[i] if is_ne[i] else 0)) / (T - e[i])) - e[is_ne].sum() / T), pk[i]) for i in range(len(pk))))
        else:
            best = loo_top(ords[oname])
        su = "applies; largest change " + c(tag + ".unit.max_change", best[0], "share") + f" (`{best[1]}`)"
        it = (f"applies; units touched at the 2023 cut-off: {c(tag + '.id.touched', ntouch)}; value without them " + c(tag + ".id.value", id_share(oname), "share"))
        rows.append([f"`{key}`", REG[newest(key)]["display"], hs, ce, su, it])

    # ---------------------------------------------------------------- events
    SU = read_table("events_prior_state")
    ev = con.execute(f"select event_class, cve_id, package, event_day, kind, days_held_before_event, case_v2023, prior_vintage "
                     f"from {SU}").fetchall()
    last90 = V2026.date() - dt.timedelta(days=90)
    wd23 = ids["V2023"][0] | ids["V2023"][1] | ids["V2023"][2]
    kev = [x for x in ev if x[0] == "kev"]
    control("KEV not positive", sum(x[5] <= 0 for x in kev), reg("events_prior.held.kev.not_positive"))
    by = collections.Counter(x[2] for x in kev if x[5] <= 0)
    rows.append(["`events_prior.held.kev.not_positive`", str(reg("events_prior.held.kev.not_positive")),
                 "applies; under the rule of scripts/99zi_prehistory.py " + c("kev_not_positive.hist.value", reg("events.prehistory.kev.not_positive.rule")),
                 "applies; listings in the last 90 days " + c("kev_not_positive.end.last90", sum(x[3] > last90 for x in kev))
                 + "; a listing reads the record of the day before it, which no later revision changes",
                 "applies; leaving out `" + by.most_common(1)[0][0] + "` gives " + c("kev_not_positive.unit.value", sum(by.values()) - by.most_common(1)[0][1]),
                 "applies; listings in packages touched at the 2023 cut-off " + c("kev_not_positive.id.touched", sum(1 for x in kev if x[5] <= 0 and x[2] in wd23))])
    sev = [x for x in ev if x[0] == "severe_late" and x[7] == "V2023"]
    bys = collections.Counter(x[2] for x in sev if x[6] != "absent from the V2023 snapshot")
    top, topn = bys.most_common(1)[0]
    control("severe largest package present", topn, reg("events_prior.case.group.severe.largest_package.events_present"))
    rows.append(["`events_prior.case.group.severe.largest_package.events_present`", str(topn),
                 "does not apply: the events are dated by their links, all from 2022-02-15",
                 "applies; events of the package in the last 90 days " + c("severe_largest.end.last90", sum(1 for x in sev if x[2] == top and x[3] > last90))
                 + "; the 2025 pseudo comparison is not computed: an event's severity rests on the first score, whose time the events table does not hold",
                 f"applies; the value is one package (`{top}`); without it the largest is " + c("severe_largest.unit.value", bys.most_common(2)[1][1]),
                 "applies; the package touched at the 2023 cut-off: " + ("yes" if top in wd23 else "no")])
    exs = [x for x in ev if x[7] == "V2023" and x[6] in ("manage", "monitor")]
    stv = reg("events.state.examined_strong.rows")
    bye = collections.Counter(x[2] for x in exs)
    rows.append(["`events.state.examined_strong.rows`", str(stv),
                 "does not apply: events after the 2023 cut-off",
                 "applies; such events in the last 90 days " + c("events_strong.end.last90", sum(1 for x in exs if x[3] > last90))
                 + "; dated by the event, which no later revision changes",
                 "applies; leaving out the package with most such events (`" + (bye.most_common(1)[0][0] if bye else "none") + "`) removes "
                 + c("events_strong.unit.removed", bye.most_common(1)[0][1] if bye else 0),
                 "applies; such events in packages touched at the 2023 cut-off " + c("events_strong.id.touched", sum(1 for x in exs if x[2] in wd23))])

    # ---------------------------------------------------------------- record and exposure measures
    MA, MR, NV = read_table("measures_advisory"), read_table("measures_record"), read_table("nvd_cve")
    ma = con.execute(f"select m.ghsa_id, m.package, m.t_pub, m.t_map_eff, m.d_transitive, m.w_map_eff_days, m.horizon_days, m.e1, m.denom, "
                     f"m.e2_nist, m.cve_class, n.first_cvss_time_nist, m.w_unscored_nist_days from {MA} m left join {AL} l using (ghsa_id) "
                     f"left join {NV} n on n.cve_id = l.cve_id").fetchall()
    mr = con.execute(f"select r.ghsa_id, r.package, r.t_pub, r.cve_class, r.withdrawn, r.w_map_days, n.first_cvss_time_nist from {MR} r "
                     f"left join {AL} l using (ghsa_id) left join {NV} n on n.cve_id = l.cve_id").fetchall()
    # a period's pairs by study_rules.in_period_window (the year by the
    # advisory's own publication date, the 15 April bound by the pair's publication time), as 09's pub_period
    own = dict(con.execute(f"select ghsa_id, min(published) from {AR} where commit_time <= {Ru.V2026_SQL} group by 1").fetchall())
    inw = lambda g, tp, lo, hi: Ru.in_period_window(own.get(g), tp, lo, hi)   # noqa: E731
    data = w99.load(con)
    raw_norm = {g for g, aj in con.execute(f"select ghsa_id, affected_json from {AR}").fetchall()
                if aj and any(normalise_pypi(n_) != n_.lower() for n_ in re.findall(r'"name"\s*:\s*"([^"]+)"', aj) if n_)}
    renamed_adv = {g for g, n_ in con.execute(f"select ghsa_id, count(distinct affected_packages::varchar) filter (where len(affected_packages) > 0) "
                                               f"from {AR} group by 1").fetchall() if n_ > 1}

    def meas(kind, lo, hi, C, pop=None, drop=None, drop_adv=None):
        """kind: M1, M1h90, M2n, B30, A90; pairs or advisories with t_pub in [lo, hi], read at C (as built when pop is None)."""
        if kind in ("M1", "M1h90", "M2n"):
            num = den = 0.0
            for g, p, tp, lk, d, w, h, e1, dn, e2n, cc, nist, wn in ma:
                if not inw(g, tp, lo, hi) or d is None or (drop and p in drop) or (drop_adv and g in drop_adv):
                    continue
                if pop is not None and g not in pop:
                    continue
                H = min(365.0, (C - tp).total_seconds() / DAY)
                lkC = lk if (lk is not None and lk <= C) else None
                wC = max(0.0, (lkC - tp).total_seconds() / DAY) if lkC else H
                if kind == "M1":
                    if w is None or tp < Ru.REPO_START_DT:
                        continue
                    num += d * min(wC, H) if pop is not None else e1
                    den += d * H if pop is not None else dn
                elif kind == "M1h90":
                    if w is None or tp < Ru.REPO_START_DT:
                        continue
                    if tp <= C - dt.timedelta(days=90):
                        num += d * min(wC if pop is not None else w, 90)
                        den += d * 90
                elif cc == "nvd_record":
                    nC = nist if (nist is not None and nist <= C) else None
                    wn2 = min((nC - tp).total_seconds() / DAY, H) if nC else H
                    num += d * wn2 if pop is not None else (e2n or 0)
                    den += d * H if pop is not None else (dn or 0)
            return num / den if den else None
        if kind == "B30":
            n = u = 0
            for g, p, tp, cc, wd_, wm, nist in mr:
                # 30 days after publication by both dates (study_rules.has_30_days)
                if not inw(g, tp, lo, hi) or wd_ or cc != "nvd_record" or not Ru.has_30_days(own.get(g), tp, C) or (drop and p in drop) or (drop_adv and g in drop_adv):
                    continue
                if pop is not None and g not in pop:
                    continue
                n += 1
                u += nist is None or nist > tp + dt.timedelta(days=30)
            return u / n if n else None
        lags = []
        for g, p, tp, cc, wd_, wm, nist in mr:
            if not inw(g, tp, lo, hi) or wd_ or wm is None or (drop and p in drop) or (drop_adv and g in drop_adv):
                continue
            if pop is not None:
                if g not in pop:
                    continue
                lags.append(w99.lag_days(pop[g][0], pop[g][1], C))
            else:
                lags.append(wm)
        return float(np.quantile(lags, 0.9)) if lags else None

    D_ = lambda y, m, d: dt.datetime(y, m, d, tzinfo=UTC)  # noqa: E731
    WIN = {"2025": (D_(2025, 1, 1), D_(2025, 12, 31) + dt.timedelta(seconds=86399), (D_(2024, 1, 1), D_(2024, 12, 31) + dt.timedelta(seconds=86399))),
           "2026_before_15_Apr": (D_(2026, 1, 1), D_(2026, 4, 15) - dt.timedelta(seconds=1), (D_(2025, 1, 1), D_(2025, 4, 15) - dt.timedelta(seconds=1))),
           "2026_from_15_Apr": (D_(2026, 4, 15), V2026, (D_(2025, 4, 15), P25))}
    MK = [("record.B_nist.2026_from_15_Apr.share_unscored_at_30d", "B30", "2026_from_15_Apr"),
          ("record.B_nist.2025.share_unscored_at_30d", "B30", "2025"),
          ("measures.T1.M1.2025.share", "M1", "2025"), ("measures.T1.M1.2026_before_15_Apr.share", "M1", "2026_before_15_Apr"),
          ("measures.T1.M1.2026_from_15_Apr.share_h90", "M1h90", "2026_from_15_Apr"), ("measures.T1.M1.2025.share_h90", "M1h90", "2025"),
          ("measures.T1.M2_nist.2026_from_15_Apr.share", "M2n", "2026_from_15_Apr"),
          ("measures.T1.M2_nist.2026_before_15_Apr.share", "M2n", "2026_before_15_Apr"),
          ("record.A.2026_from_15_Apr.p90_w_map_days", "A90", "2026_from_15_Apr")]
    for key, kind, win in MK:
        lo, hi, (plo, phi) = WIN[win]
        val = reg(key)
        built = meas(kind, lo, hi, V2026)
        control(f"{key} recomputed", built, val)
        unit = "days" if kind == "A90" else "share"
        tag = re.sub(r"[^a-z0-9]+", "_", key.lower())
        popP = w99.state_at(data[0], data[1], data[2], P25, plo, min(phi, P25))
        th, nw = meas(kind, plo, min(phi, P25), P25, pop=popP), meas(kind, plo, min(phi, P25), V2026)
        ce = (f"applies; the window one year earlier read at the 2025 pseudo cut-off: as then " + c(tag + ".end.then", th, unit)
              + ", as now " + c(tag + ".end.now", nw, unit))
        pks = {r[1] for r in (ma if kind != "B30" and kind != "A90" else mr) if inw(r[0], r[2], lo, hi)}
        best = (0.0, None)
        for p in pks:
            v2 = meas(kind, lo, hi, V2026, drop={p})
            if v2 is not None and abs(v2 - built) > best[0]:
                best = (abs(v2 - built), p)
        su = "applies; largest change " + c(tag + ".unit.max_change", best[0], unit) + f" (`{best[1]}`)"
        touched = {r[0] for r in (mr if kind in ("B30", "A90") else ma) if inw(r[0], r[2], lo, hi) and (r[0] in raw_norm or r[0] in renamed_adv)}
        it = (f"applies; advisories with a renamed or normalised package name: {c(tag + '.id.touched', len(touched))}; value without them "
              + c(tag + ".id.value", meas(kind, lo, hi, V2026, drop_adv=touched), unit) + "; withdrawn advisories are already left out")
        rows.append([f"`{key}`", REG[newest(key)]["display"], "does not apply: the advisories are published from 2025, after the start of the version history", ce, su, it])
    # shape top1
    X = read_table("exposure_shape")
    xr = con.execute(f"select ghsa_id, package, e_map, pub_year from {X}").fetchall()
    tp_ = {g: t for g, t in con.execute(f"select ghsa_id, t_pub from {AL}").fetchall()}

    def top1(rowsx):
        s = collections.defaultdict(float)
        for g, p, em, y in rowsx:
            s[p] += em
        x = sorted(s.values(), reverse=True)
        return sum(x[:max(1, round(0.01 * len(x)))]) / sum(x)
    b = top1(xr)
    control("shape top1 recomputed", b, reg("shape.tails.e_pkg.top1"))
    pk_ = sorted({r[1] for r in xr})
    best = max(((abs(top1([r for r in xr if r[1] != p]) - b), p) for p in pk_))
    tch = [r for r in xr if r[0] in raw_norm or r[0] in renamed_adv]
    rows.append(["`shape.tails.e_pkg.top1`", REG[newest("shape.tails.e_pkg.top1")]["display"],
                 "does not apply: advisories of 2023 to 2026",
                 "applies; the 2025 pseudo comparison is not computed (the span 2023 to 2026 has no counterpart at that date); without the "
                 "pairs published in the last 90 days " + c("shape_top1.end.value", top1([r for r in xr if tp_[r[0]] <= V2026 - dt.timedelta(days=90)]), "share"),
                 "applies; largest change " + c("shape_top1.unit.max_change", best[0], "share") + f" (`{best[1]}`)",
                 "applies; pairs with a renamed or normalised name " + c("shape_top1.id.touched", len(tch)) + "; value without them "
                 + c("shape_top1.id.value", top1([r for r in xr if r not in tch]), "share")])
    D.md += ["# Edge audit of the headline numbers", "",
             f"Written by `{SCRIPT}`. Rules in the script's docstring. Each check: \"applies\" with its result, or \"does not "
             "apply\" with the reason."]
    D.table("Edge audit", ["key (newest version)", "value", "1 history start", "2 cut-off end", "3 single unit", "4 identity"], rows)
    keys_ = [x[0] for x in D.cells]
    bad = D.bad_displays() + len(keys_) - len(set(keys_)) + sum("@" in x for x in keys_)
    for k, v, u, d in D.cells:
        print(f"    {k} = {d}")
    print(f"rows {len(rows)}; keys {len(keys_)}; failures {bad}; control failures {FAILS}")
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or FAILS else 0)
    # control failures against keys of the test of review orders (the R1 and R5 orders, the
    # unweighted outcome, the decision test), which leave with the third research question and are not rerun, are lifted
    # under STUDY_LIFT_STOP_RULES=1; every other failure still stops the run
    _rq3 = [x for x in FAILS if re.search(r"\bR[15]\b|unweighted|decision", str(x))]
    if bad or [x for x in FAILS if x not in _rq3]:
        stop("checks failed; nothing written")
    if _rq3:
        lifted_stop(f"{len(_rq3)} control failure(s) against keys of the test of review orders, not rerun: {_rq3[:3]}",
                    "controls against values of scripts not rerun")
    new, ver = D.write(md, csvp, "edge_audit_view", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")


if __name__ == "__main__":
    main()
