r"""Evidence states. No existing key, table or script
changes.

Run:   python -B scripts\90_evidence_states.py
Check: ... --check   (recompute in memory; compare every key with the registry; write no file; make the folder results/evidence when absent)
Force: ... --force   (overwrite this script's own results files; registry keys are appended or reused, never changed)

The rule: young-silent packages are a third state, "not assessed", outside both classes;
strong means examined with no weak clause true. Four evidence states per package at a cut-off date V:
  examined, no clause     named at any revision at or before V by an advisory not withdrawn by V with a reviewed revision
                          at or before V (17's rule), and none of the three gap clauses true   -> strong
  examined, a clause      examined and at least one gap clause true (slow link, widened range, unscored at 30 days) -> weak
  long silent             not examined, first upload at least 5 x 365.25 days before V (the clause of the case assignment and 25) -> weak
  young silent            not examined, first upload known and less than 5 x 365.25 days before V -> not assessed
Two further lines, printed so that the states add to the population: a young-silent package with a gap clause (through an
unreviewed or withdrawn advisory) and a silent package with no first upload
in package_age (neither long nor young). Both are counted and printed for every unit set.


Seeds: the decision test's draws are 27's own (seed 42, replayed by its build). The event intervals replay 34's
generators: event-level, one generator seeded 42 drawn for the KEV group, the severe group, then both classes;
package-level, one generator seeded 42 drawn for the KEV group, then the severe group, then (new here) both classes.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import json
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    RESULTS, UTC, V2023, V2026, KeyDoc, check_keydocs, current_build_log, disk_report, duck, free_memory_bytes,
    missing_input, other_study_processes, read_table, same_value, stop,
)
import study_rules as Ru  # noqa: E402  (the clause rule, the states, the windows and thresholds, one copy)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)
LIFTABLE = ("1.3 ", "1.4 ", "1.5 moved under 3c")   # the third prefix matches no control line of this script


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SCRIPT = "scripts/90_evidence_states.py"
OUTDIR = RESULTS / "evidence"
STEM = "evidence_states_report"
VINT = {"V2023": V2023, "V2026": V2026}
VLAB = {"V2023": "2023", "V2026": "2026"}
SETS = ["p90", "p99", "top1000"]
CASES = ["manage", "caution", "learn", "monitor"]
SEED, DRAWS = 42, 1000
STATES = Ru.STATES   # the states and their class from study_rules
SLAB = {"examined_strong": "examined, no clause true (strong)", "examined_gap": "examined, a clause true (weak)",
        "long_silent": "long silent (weak)", "young_silent": "young silent (not assessed)",
        "young_silent_gap": "young silent with a gap clause (not assessed)",
        "silent_no_first_upload": "silent, no first upload (not assessed)"}
# a young-silent package is not assessed whatever
# its gap clauses (the case assignment and 25: young silent -> not assessed), and a silent package with no first upload is not assessed.
# The map lives in study_rules (CLASS_OF), read here
CLASS_OF = Ru.CLASS_OF
INPUTS = ["dependents", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve", "package_age",
          "case_v2023", "shocks", "events_prior_state"]
_REG = None   # the registry, read on first use by reg(), not when the module loads


def reg() -> dict:
    """The registry, read on the first call and kept."""
    global _REG
    if _REG is None:
        _REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
    return _REG


def __getattr__(name):   # REG, as the scripts that load this module read it, through reg()
    if name == "REG":
        return reg()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
CONTROL_FAILS: list = []


# ---------------------------------------------------------------- registry controls

def newest(k: str) -> str:
    return newest_key(reg(), k)


def reg_value(k: str):
    kk = newest(k)
    if kk not in reg():
        stop(f"control key {k} is not in the registry")
    return kk, reg()[kk]["value"], reg()[kk]["display"]


def control(label: str, key: str, value, fmt=None) -> bool:
    kk, v, d = reg_value(key)
    if fmt is not None and isinstance(value, float):
        ok = fmt(value) == d
    else:
        ok = same_value(v, value)
    line = f"CONTROL {label}: recomputed {value!r} | registry {kk} = {v!r} ({d}) [{'ok' if ok else 'FAIL'}]"
    print(line)
    if not ok:
        CONTROL_FAILS.append(line)
    return ok


def marked(key: str) -> str:
    """A value printed from the registry with its key marker (an existing key, not a new one)."""
    kk, _, d = reg_value(key)
    return f"{d}<!--k:{kk}-->"


def coverage(tables: list[str]) -> str:
    log = current_build_log()
    return "; ".join(f"`{t}` (build_log: {log[t]['rows']:,} rows, built {log[t]['built_at']:%Y-%m-%d %H:%M} UTC by "
                     f"{log[t]['script']}, content checksum {log[t]['checksum_content']})" for t in tables)


# ---------------------------------------------------------------- shared SQL: the one copy of the rules

def ts(vt) -> str:
    return Ru.ts(vt)


def examined_sql(V: str) -> str:
    """Packages examined at V (study_rules.examined_sql)."""
    return Ru.examined_sql(read_table("advisory_revisions"), V)


def gap_sql(v: str, V: str, pkgs: str, lag_days: float = Ru.SLOW_LINK_DAYS, uns_days: int = Ru.UNSCORED_DAYS,
            widen: bool = True) -> str:
    """The three gap clauses per package at v over the packages of pkgs (study_rules.clause_flags_sql, the rule the case assignment and 25
    build with). Parameters for the variants of 93: slow link when the median lag is above lag_days;
    the unscored window of uns_days; widened range on or off. V is the instant of v (kept for the callers)."""
    AL, AR, MA, NV = (read_table(t) for t in ("advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve"))
    return Ru.clause_flags_sql(v, pkgs, AL, AR, MA, NV, lag_days, uns_days, widen)


def population(con, v: str, age_years: float = Ru.LONG_SILENT_YEARS, lag_days: float = Ru.SLOW_LINK_DAYS,
               uns_days: int = Ru.UNSCORED_DAYS, widen: bool = True, extra: str | None = None):
    """Every package of the snapshot at v (and, with extra, the packages of that subquery too) with reach, examined
    flag, age and gap clauses; thresholds p90, p99 and top1000 (study_rules.reach_thresholds)."""
    V = ts(VINT[v])
    DEP, PA = read_table("dependents"), read_table("package_age")
    thr = Ru.reach_thresholds(con, DEP, v)
    pk = f"select package from {DEP} where snapshot_role = '{v}'"
    if extra:
        pk = f"select package from ({pk} union {extra})"
    q = (f"with g as ({gap_sql(v, V, pk, lag_days, uns_days, widen)}), "
         f"d as (select package, n_dependents_transitive from {DEP} where snapshot_role = '{v}') "
         f"select g.package, coalesce(d.n_dependents_transitive, 0), d.package is not null as present, "
         f"e.package is null as silent, pa.first_upload_time is null as no_age, "
         f"coalesce(pa.first_upload_time <= {Ru.age_cut_sql(V, age_years)}, false) as old, g.c_lag, g.c_wid, g.c_uns "
         f"from g left join d using (package) left join {PA} pa using (package) "
         f"left join {examined_sql(V)} e on e.package = g.package order by g.package")
    cols = ["package", "reach", "present", "silent", "no_age", "old", "c_lag", "c_wid", "c_uns"]
    rows = con.execute(q).fetchall()
    data = {c: np.array(x) for c, x in zip(cols, zip(*rows))}
    data["gap"] = data["c_lag"] | data["c_wid"] | data["c_uns"]
    data["state"] = states(data)
    return data, thr


def states(d) -> np.ndarray:
    return Ru.evidence_states(d["silent"], d["old"], d["no_age"], d["gap"])


def class_3(state) -> str:
    return CLASS_OF[state]


def case_3c(state: str, exposure: bool) -> str:
    return Ru.case_of(CLASS_OF[state], exposure)


def clauses_named(r) -> str:
    return ", ".join(n for n, f in (("slow link", r["c_lag"]), ("widened range", r["c_wid"]), ("unscored", r["c_uns"])) if f) or "none"


# ---------------------------------------------------------------- 1.1 population states

def part_population(con, D: KeyDoc):
    print("\n== 1.1 evidence states of the population")
    pops = {}
    C23 = read_table("case_v2023")
    rows, crow = [], []
    for v in VINT:
        P, thr = population(con, v)
        pops[v] = (P, thr)
        pres = P["present"]
        print(f"{v}: packages in the snapshot {int(pres.sum()):,}; thresholds {thr}")
        if v == "V2023":   # control: every package of the 2023 snapshot against case_v2023 (all)
            # the class (young silent: not assessed; no first upload: not
            # assessed), against case_v2023's knowledge_class
            ref = {r[0]: r[1:] for r in con.execute(
                f"select package, {Ru.slow_link_sql('median_review_lag_days')}, n_widened_ranges > 0, n_unscored_30d_any > 0, "
                f"never_examined, young_silent, knowledge_class from {C23} where unit_set = 'all'").fetchall()}
            idx = {p: i for i, p in enumerate(P["package"])}
            mism = []
            for p_, (l_, w_, u_, ne_, ys_, kc_) in ref.items():
                i = idx.get(p_)
                st = P["state"][i] if i is not None else None
                mine = None if i is None else (bool(P["c_lag"][i]), bool(P["c_wid"][i]), bool(P["c_uns"][i]),
                                                st == "long_silent", st in ("young_silent", "young_silent_gap"),
                                                CLASS_OF[st])
                if mine != (l_, w_, u_, ne_, ys_, kc_):
                    mism.append(p_)
            ok = not mism and len(ref) == int(pres.sum())
            print(f"CONTROL 1.1 V2023 clause, long-silent, young-silent flags and class against "
                  f"case_v2023 all ({len(ref):,} packages): mismatches {len(mism)} {mism[:5]} [{'ok' if ok else 'FAIL'}]")
            if not ok:
                CONTROL_FAILS.append(f"1.1 V2023 against case_v2023: {len(mism)}")
        for s in SETS:
            m = pres & (P["reach"] >= thr[s])
            n = int(m.sum())
            st = P["state"][m]
            cnt = collections.Counter(st)
            k = f"states.{s}.{v}"
            row = [s, VLAB[v], D.c(f"{k}.units", n, "count")]
            for x in STATES:
                row.append(D.c(f"{k}.{x}", cnt.get(x, 0), "count") + " (" + D.c(f"{k}.{x}.share", cnt.get(x, 0) / n if n else None, "share") + ")")
            g = m & (P["state"] == "examined_gap")
            row.append(", ".join(f"{lab} " + D.c(f"{k}.examined_gap.{c}", int((P[c] & g).sum()), "count")
                                 for lab, c in (("slow link", "c_lag"), ("widened range", "c_wid"), ("unscored", "c_uns"))))
            combo = collections.Counter(clauses_named({"c_lag": P["c_lag"][i], "c_wid": P["c_wid"][i], "c_uns": P["c_uns"][i]})
                                        for i in np.where(g)[0])
            row.append("; ".join(f"{c}: `{combo[c]}`" for c in sorted(combo)))
            if sum(cnt.values()) != n:
                CONTROL_FAILS.append(f"1.1 {s} {v}: states do not add to the units")
            rows.append(row)
            weak = sum(cnt.get(x, 0) for x in STATES if CLASS_OF[x] == "weak")
            na_ = sum(cnt.get(x, 0) for x in STATES if CLASS_OF[x] == "not assessed")
            strong = sum(cnt.get(x, 0) for x in STATES if CLASS_OF[x] == "strong")
            crow.append([s, VLAB[v], f"{n:,}<!--k:{k}.units-->",
                         D.c(f"{k}.class.weak", weak, "count") + " (" + D.c(f"{k}.class.weak.share", weak / n, "share") + ")",
                         D.c(f"{k}.class.not_assessed", na_, "count") + " (" + D.c(f"{k}.class.not_assessed.share", na_ / n, "share") + ")",
                         D.c(f"{k}.class.strong", strong, "count") + " (" + D.c(f"{k}.class.strong.share", strong / n, "share") + ")",
                         D.c(f"{k}.class.strong_as_run.share", (strong + na_) / n, "share")])
            pre = f"measures.T4.{v}" + ("" if s == "p90" else f".{s}")
            control(f"1.1 {s} {v} units", f"{pre}.above_p90", n)
            control(f"1.1 {s} {v} long silent", f"{pre}.never_examined", cnt.get("long_silent", 0))
            control(f"1.1 {s} {v} examined", f"{pre}.above_with_advisory", cnt.get("examined_strong", 0) + cnt.get("examined_gap", 0))
            control(f"1.1 {s} {v} young silent or no first upload", f"{pre}.above_no_advisory_under_five_years",
                    cnt.get("young_silent", 0) + cnt.get("young_silent_gap", 0) + cnt.get("silent_no_first_upload", 0))
            if v == "V2023":
                w23 = con.execute(f"select count(*) filter (where knowledge_class = 'weak'), count(*) from {C23} "
                                  f"where unit_set = '{s}'").fetchone()
                ok = w23 == (weak, n)
                print(f"CONTROL 1.1 {s} V2023 weak units against case_v2023: {weak} of {n} | {w23[0]} of {w23[1]} "
                      f"[{'ok' if ok else 'FAIL'}]")
                if not ok:
                    CONTROL_FAILS.append(f"1.1 {s} V2023 weak units")
            rng = np.random.default_rng(SEED)
            for x in ("examined_strong", "examined_gap", "long_silent", "young_silent"):
                ids = np.where(m & (P["state"] == x))[0]
                pick = sorted(rng.choice(ids, size=min(10, len(ids)), replace=False)) if len(ids) else []
                print(f"  {s} {v} ten random {x} (seed 42): "
                      + ", ".join(f"{P['package'][i]} ({P['reach'][i]:,})" for i in pick))
    D.md += ["", "## 1.1 Evidence states of the packages at or above each threshold", "",
             "Base: the packages of the deps.dev snapshot at the cut-off date with reach at or above the threshold (Table `3`'s "
             "population; no package excluded). Each cell: count (share of the base). The states are disjoint and add to the "
             "base on every line (checked). Clause counts of the examined-with-a-clause state overlap; the combinations are "
             "exact."]
    D.table("Evidence states by unit set and cut-off date (packages)",
            ["unit set", "cut-off date", "base (packages)"] + [SLAB[x] for x in STATES]
            + ["examined with a clause: by clause (overlapping)", "examined with a clause: combinations"], rows)
    D.table("Classes under the rule (weak, not assessed, strong) and the strong share as run (strong plus not assessed)",
            ["unit set", "cut-off date", "base (packages)", "weak", "not assessed", "strong", "strong as run (share)"], crow)
    return pops


# ---------------------------------------------------------------- 1.3 decision test

def part_review_order_test(con, D: KeyDoc, pops):
    print("\n== 1.3 decision test")
    t27 = _load("t27", "27_review_order_test.py")
    D27, _ = t27.build(con)       # 27's own build, in memory: its every key against the registry
    diff, absent = [], []
    for k, v, u, d in D27.cells:
        if newest(k) not in reg():
            absent.append(k)
            continue
        kk, rv, rd = reg_value(k)
        if not (rv == v or (same_value(rv, v) and rd == d)):
            diff.append((kk, rv, v, d))
    print(f"CONTROL 1.3 decision test recomputed by 27's build: keys {len(D27.cells):,}; differing {len(diff)} {diff[:3]}; "
          f"absent {len(absent)} {absent[:3]} [{'ok' if not diff and not absent else 'FAIL'}]")
    if diff or absent:
        CONTROL_FAILS.append(f"1.3 27's build: {len(diff)} differ, {len(absent)} absent")
    P, _ = pops["V2023"]
    idx = {p: i for i, p in enumerate(P["package"])}
    rows, urows, frows = [], [], []
    n_cmp, n_diff, maxd = 0, 0, 0.0
    for us in SETS:
        U = t27.units(con, us)
        pk = [str(p) for p in U["package"]]
        A, _ = t27.aggregates(con, us, pk)
        st = np.array([P["state"][idx[p]] for p in pk], dtype=object)
        cl = np.array([CLASS_OF[x] for x in st], dtype=object)
        weak = (cl == "weak").astype(int)
        mm = int((weak != np.asarray(U["weak"]).astype(int)).sum())
        print(f"CONTROL 1.3 {us} weak flag from the states against case_v2023.knowledge_class: mismatches {mm} "
              f"[{'ok' if not mm else 'FAIL'}]")
        if mm:
            CONTROL_FAILS.append(f"1.3 {us} weak flag: {mm}")
        n = len(pk)
        budgets = sorted({min(N, n) for N in t27.BUDGETS})
        totals = {e: A[:, t27.ENDPOINTS.index(e) + 2].sum() for e in t27.ENDPOINTS}
        name_rank = np.argsort(np.argsort(np.array(pk)))
        grp = np.where(cl == "weak", 0, np.where(cl == "not assessed", 1, 2))
        o5 = np.lexsort((name_rank, -U["reach"], -weak))
        o5b = np.lexsort((name_rank, -U["reach"], grp))
        r5 = t27.outcomes(o5, A, budgets, totals)
        r5b = t27.outcomes(o5b, A, budgets, totals)
        r1 = t27.outcomes(np.lexsort((name_rank, -U["reach"])), A, budgets, totals)
        first = next((i + 1 for i in range(n) if o5[i] != o5b[i]), None)
        k0 = f"review_order_test.{us}"
        urows.append([us, D.c(f"{k0}.units", n, "count"), D.c(f"{k0}.weak", int((cl == 'weak').sum()), "count"),
                      D.c(f"{k0}.not_assessed", int((cl == 'not assessed').sum()), "count"),
                      D.c(f"{k0}.strong", int((cl == 'strong').sum()), "count"),
                      D.c(f"{k0}.R5b.first_position_differing", first, "count") if first else "none (the orders are equal)"])
        for e in t27.ENDPOINTS:
            for N in budgets:
                key5 = f"review_order_test.{us}.{e}.R5.N{N}.share"
                kk, rv, rd = reg_value(key5)
                v5 = r5[N][f"share_{e}"]
                n_cmp += 1
                d_ = abs(float(v5) - float(rv)) if v5 is not None and rv is not None else (0.0 if v5 == rv else 1.0)
                maxd = max(maxd, d_)
                if not (same_value(rv, v5) and t27.fmt(v5, "share") == rd):
                    n_diff += 1
                    print(f"    R5 recomputed differs: {kk} registry {rv!r}, recomputed {v5!r}")
                cnt = "n_any" if e == "e_score_any" else "n_nist" if e == "e_score_nist" else "shocks"
                kb = f"{k0}.{e}.R5b.N{N}"
                rows.append([us, e, f"`{N}`", marked(f"review_order_test.{us}.{e}.R1.N{N}.share"), marked(key5),
                             D.c(f"{kb}.share", r5b[N][f"share_{e}"], "share"),
                             D.c(f"{kb}.shocks", r5b[N][cnt], "count"), D.c(f"{kb}.kev", r5b[N]["kev"], "count"),
                             marked(f"review_order_test.{us}.{e}.R4.N{N}.share") + " (" + marked(f"review_order_test.{us}.{e}.R4.N{N}.share_low")
                             + " to " + marked(f"review_order_test.{us}.{e}.R4.N{N}.share_high") + ")"])
                if abs(r1[N][f"share_{e}"] - float(reg_value(f"review_order_test.{us}.{e}.R1.N{N}.share")[1])) > 1e-9:
                    CONTROL_FAILS.append(f"1.3 R1 recomputed differs {us} {e} N{N}")
    print(f"CONTROL 1.3 R5 from the states against the registry: shares compared {n_cmp}, differing {n_diff}, largest "
          f"absolute difference {maxd!r} [{'ok' if not n_diff else 'FAIL'}]")
    if n_diff:
        CONTROL_FAILS.append(f"1.3 R5 recomputed: {n_diff} differ")
    D.md += ["", "## 1.3 Decision test: R5 as specified, recomputed, and the variant R5b", "",
             "Unit sets (packages at or above each threshold at the 2023 cut-off). R5 as specified orders the weak "
             "class first and every other unit after it, by reach within each part, so the not-assessed units sit with the "
             "strong ones; recomputed from this script's states, its shares equal the registry's: shares compared "
             + D.c("review_order_test.R5.recomputed.shares_compared", n_cmp, "count") + ", differing "
             + D.c("review_order_test.R5.recomputed.shares_differing", n_diff, "count") + " (largest absolute difference `"
             + f"{maxd:.1e}" + "`). Every key of the decision test was also recomputed by 27's own build in memory: keys "
             + D.c("review_order_test.recomputed_27.keys", len(D27.cells), "count") + ", differing "
             + D.c("review_order_test.recomputed_27.differing", len(diff), "count") + ". R5b orders the weak units first, then "
             "the not-assessed units, then the strong ones, each by reach (ties by name). Review sizes above the unit count are "
             "capped at it. R1, R5 and R4 are printed from the registry with their keys; R4's interval is the middle `95%` of "
             "27's `1,000` random orders, as scripts/27 registers it. R5b's own order is deterministic, as R5's."]
    D.table("Units by class at the 2023 cut-off and the first position at which R5b's order differs from R5's",
            ["unit set", "units", "weak", "not assessed", "strong", "first position where R5b differs from R5"], urows)
    D.table("Share captured at each review size: R1, R5 (registry), R5b (new), R4 mean and interval (registry)",
            ["unit set", "outcome", "review size", "R1", "R5", "R5b", "R5b shocks with the outcome", "R5b KEV entries",
             "R4 mean (interval)"], rows)


# ---------------------------------------------------------------- 1.4 Table 4 by evidence state

def part_events(con, D: KeyDoc, pops):
    print("\n== 1.4 Table 4 by evidence state")
    S = read_table("events_prior_state")
    ABS = "absent from the V2023 snapshot"
    cols = ["event_class", "cve_id", "package", "event_day", "case_v2023", "prior_vintage", "knowledge_class_v2023"]
    R = [dict(zip(cols, r)) for r in con.execute(
        f"select {', '.join(cols)} from {S} order by event_class, event_day, cve_id, package").fetchall()]
    P, _ = pops["V2023"]
    idx = {p: i for i, p in enumerate(P["package"])}
    pres = P["present"]
    base = collections.Counter(P["state"][pres])
    nb = int(pres.sum())
    for r in R:
        r["state"] = (P["state"][idx[r["package"]]] if (r["prior_vintage"] == "V2023" and r["case_v2023"] != ABS
                                                          and r["package"] in idx) else None)
    # control: the state's class equals the event's knowledge_class_v2023 (the class as decided, with
    # not assessed; before, young silent was read as strong)
    bad = [r for r in R if r["state"] is not None and CLASS_OF[r["state"]] != r["knowledge_class_v2023"]]
    print(f"CONTROL 1.4 event states against knowledge_class_v2023: mismatches {len(bad)} [{'ok' if not bad else 'FAIL'}]")
    if bad:
        CONTROL_FAILS.append(f"1.4 event states: {len(bad)}")
    # replay 34's event-level generator: KEV group, severe group, both classes
    rng = np.random.default_rng(SEED)
    groups = {}
    for g, sel in (("kev", lambda r: r["event_class"] == "kev"), ("severe_late", lambda r: r["event_class"] == "severe_late"),
                   ("both_classes", lambda r: True)):
        ev = [r for r in R if sel(r) and r["prior_vintage"] == "V2023"]
        groups[g] = (ev, rng.integers(0, len(ev), size=(DRAWS, len(ev))))
    ev, idxe = groups["both_classes"]
    # control: Table 4's case ratios and intervals from the same draws
    cs = np.array([r["case_v2023"] for r in ev], dtype=object)
    present = cs != ABS
    C23 = read_table("case_v2023")
    bcase = dict(con.execute(f"select \"case\", count(*) from {C23} where unit_set = 'all' group by 1").fetchall())
    for c in CASES:
        bsh = bcase.get(c, 0) / nb
        num, den = (cs[idxe] == c).sum(axis=1), present[idxe].sum(axis=1)
        rb = (np.where(den > 0, num / np.maximum(den, 1), np.nan) / bsh)
        rb = rb[~np.isnan(rb)]
        control(f"1.4 Table 4 {c} ratio low (replayed draws)", f"events_prior.case.both_classes.{c}.ratio_low",
                float(np.percentile(rb, 2.5)), fmt=lambda x: f"{x:,.3f}")
        control(f"1.4 Table 4 {c} ratio high (replayed draws)", f"events_prior.case.both_classes.{c}.ratio_high",
                float(np.percentile(rb, 97.5)), fmt=lambda x: f"{x:,.3f}")
    stt = np.array([r["state"] if r["state"] is not None else "absent" for r in ev], dtype=object)
    npres = int(present.sum())
    # package-level: 34's generator (KEV, severe), then both classes
    rng_pk = np.random.default_rng(SEED)
    pk_draws = {}
    for g, cls in (("kev", "kev"), ("severe", "severe_late"), ("both", None)):
        evg = [r for r in R if (cls is None or r["event_class"] == cls) and r["prior_vintage"] == "V2023"]
        pk = sorted({r["package"] for r in evg})
        pki = {p: i for i, p in enumerate(pk)}
        M = np.zeros((len(pk), len(STATES) + 1))
        # 34's case list with "not assessed" (study_rules.CASES), so that the share is over
        # every event whose package was in the snapshot
        Mc = np.zeros((len(pk), len(Ru.CASES) + 1))
        for r in evg:
            M[pki[r["package"]], STATES.index(r["state"]) if r["state"] in STATES else len(STATES)] += 1
            Mc[pki[r["package"]], Ru.CASES.index(r["case_v2023"]) if r["case_v2023"] in Ru.CASES else len(Ru.CASES)] += 1
        sel = rng_pk.integers(0, len(pk), size=(DRAWS, len(pk)))
        pk_draws[g] = (evg, pk, M[sel].sum(axis=1), Mc[sel].sum(axis=1))
    for g in ("kev", "severe"):   # control: the group package-level intervals of Table 4 by group
        _, _, _, Mcb = pk_draws[g]
        for j, c in enumerate(CASES):
            lo_, hi_ = Ru.package_level_interval(Mcb, j, len(Ru.CASES))   # 34's interval rule
            control(f"1.4 group {g} {c} package-level low", f"events_prior.case.group.{g}.{c}.pkg_low", lo_,
                    fmt=lambda x: f"{100 * x:.2f}%")
            control(f"1.4 group {g} {c} package-level high", f"events_prior.case.group.{g}.{c}.pkg_high", hi_,
                    fmt=lambda x: f"{100 * x:.2f}%")
    rows = []
    _, pkb, Mb, _ = pk_draws["both"]
    denb = Mb[:, :len(STATES)].sum(axis=1)
    for j, x in enumerate(STATES):
        n_x = int((stt == x).sum())
        k = f"events.state.{x}"
        bsh = base.get(x, 0) / nb
        share = n_x / npres if npres else None
        num, den = (stt[idxe] == x).sum(axis=1), present[idxe].sum(axis=1)
        sh = np.where(den > 0, num / np.maximum(den, 1), np.nan)
        sh = sh[~np.isnan(sh)]
        sp = np.where(denb > 0, Mb[:, j] / np.maximum(denb, 1), np.nan)
        sp = sp[~np.isnan(sp)]
        npk = len({r["package"] for r in ev if r["state"] == x})
        if bsh:
            ratio = share / bsh
            rr = [D.c(f"{k}.ratio", ratio, "stat"),
                  D.c(f"{k}.ratio.event_low", np.percentile(sh, 2.5) / bsh, "stat") + " to " + D.c(f"{k}.ratio.event_high", np.percentile(sh, 97.5) / bsh, "stat"),
                  D.c(f"{k}.ratio.pkg_low", np.percentile(sp, 2.5) / bsh, "stat") + " to " + D.c(f"{k}.ratio.pkg_high", np.percentile(sp, 97.5) / bsh, "stat")]
        else:
            rr = ["undefined (no package of the snapshot in the state)", "", ""]
        rows.append([SLAB[x], D.c(f"{k}.rows", n_x, "count"), D.c(f"{k}.packages", npk, "count"),
                     D.c(f"{k}.share_present", share, "share"),
                     D.c(f"{k}.share.event_low", np.percentile(sh, 2.5), "share") + " to " + D.c(f"{k}.share.event_high", np.percentile(sh, 97.5), "share"),
                     D.c(f"{k}.share.pkg_low", np.percentile(sp, 2.5), "share") + " to " + D.c(f"{k}.share.pkg_high", np.percentile(sp, 97.5), "share"),
                     D.c(f"events.base.{x}.packages", base.get(x, 0), "count"), D.c(f"events.base.{x}.share", bsh, "share")] + rr)
    rows.append(["absent from the 2023 snapshot", D.c("events.absent.rows", int((~present).sum()), "count"), "", "", "", "", "", "", "", "", ""])
    rows.append(["events after the 2023 cut-off", D.c("events.rows", len(ev), "count"), "",
                 D.c("events.present", npres, "count") + " in the snapshot", "", "",
                 D.c("events.base.packages", nb, "count") + " packages", "", "", "", ""])
    control("1.4 events after the cut-off", "events_prior.case.both_classes.events_v2023", len(ev))
    control("1.4 events present", "events_prior.case.both_classes.present", npres)
    # by group
    grows = []
    for g, cls in (("kev", "kev"), ("severe", "severe_late")):
        evg, idxg = groups[cls]
        sg = np.array([r["state"] if r["state"] is not None else "absent" for r in evg], dtype=object)
        pg = sg != "absent"
        _, _, Mg, _ = pk_draws[g]
        deng = Mg[:, :len(STATES)].sum(axis=1)
        for j, x in enumerate(STATES):
            n_x = int((sg == x).sum())
            if n_x == 0 and x in ("young_silent_gap", "silent_no_first_upload"):
                continue
            num, den = (sg[idxg] == x).sum(axis=1), pg[idxg].sum(axis=1)
            sh = np.where(den > 0, num / np.maximum(den, 1), np.nan)
            sh = sh[~np.isnan(sh)]
            sp = np.where(deng > 0, Mg[:, j] / np.maximum(deng, 1), np.nan)
            sp = sp[~np.isnan(sp)]
            k = f"events.group.{g}.{x}"
            grows.append([g, SLAB[x], D.c(f"{k}.rows", n_x, "count"),
                          D.c(f"{k}.share", n_x / int(pg.sum()) if pg.sum() else None, "share"),
                          D.c(f"{k}.event_low", np.percentile(sh, 2.5), "share") + " to " + D.c(f"{k}.event_high", np.percentile(sh, 97.5), "share"),
                          D.c(f"{k}.pkg_low", np.percentile(sp, 2.5), "share") + " to " + D.c(f"{k}.pkg_high", np.percentile(sp, 97.5), "share")])
    D.md += ["", "## 1.4 Table 4 by evidence state", "",
             "Base: the events of Table `4` dated after the 2023 cut-off (one row per event and package); the share is over the "
             "events whose package was in the 2023 snapshot; the share of all packages is over the packages of the 2023 snapshot. "
             "State at the 2023 cut-off, as in 1.1. Intervals: `2.5` and `97.5` percentiles of `1,000` resamples; event-level, "
             "the events resampled with the very draws of Table `4` (34's generator, seed `42`, drawn for the KEV group, the "
             "severe group, then both classes); package-level, the packages resampled with all their events (34's package "
             "generator, seed `42`, drawn for the KEV group, the severe group, then, here, both classes). Control lines in the log "
             "reproduce Table `4`'s case intervals from the same draws."]
    D.table("Events after the 2023 cut-off by the evidence state of their package (both groups)",
            ["state at the 2023 cut-off", "events", "packages", "share of the events in the snapshot", "share, event-level interval",
             "share, package-level interval", "packages of the snapshot in the state", "share of all packages", "ratio",
             "ratio, event-level interval", "ratio, package-level interval"], rows)
    D.table("By group: share of the group's events in the snapshot by state, event-level and package-level intervals",
            ["group", "state", "events", "share", "event-level interval", "package-level interval"], grows)
    # the strong-record events of the abstract: each event in the manage or monitor case, with its state
    strong_ev = [r for r in ev if r["case_v2023"] in ("manage", "monitor")]
    lrows = [[r["event_class"], f"`{r['cve_id']}`", f"`{r['package']}`", f"`{r['event_day']}`", r["case_v2023"], SLAB[r["state"]]]
             for r in sorted(strong_ev, key=lambda r: (r["state"], r["package"], r["event_day"], r["cve_id"]))]
    sc = collections.Counter(r["state"] for r in strong_ev)
    D.md += ["", "The events in packages with a strong record as run (manage or monitor at the 2023 cut-off; Section `5.3`'s "
             + marked("events_prior.case.both_classes.strong.rows") + "): examined with no clause true "
             + D.c("events.strong_as_run.examined_strong", sc.get("examined_strong", 0), "count") + ", young silent "
             + D.c("events.strong_as_run.young_silent", sc.get("young_silent", 0), "count") + ", other states "
             + D.c("events.strong_as_run.other", sum(v for k_, v in sc.items() if k_ not in ("examined_strong", "young_silent")), "count")
             + ". The examined count as printed: " + marked("events_prior.case.both_classes.strong.examined_v2023.rows") + "."]
    control("1.4 strong-record events", "events_prior.case.both_classes.strong.rows", len(strong_ev))
    control("1.4 strong-record events examined", "events_prior.case.both_classes.strong.examined_v2023.rows", sc.get("examined_strong", 0))
    D.table("The strong-record events, each with its state (listed in full)",
            ["group", "CVE", "package", "event day", "case at 2023 as run", "state at 2023"], lrows)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.table_out:   # the option runs the --check path, which writes no file (it makes results/evidence when absent)
        a.check = True
    t0 = time.time()
    others = other_study_processes()
    print(f"free memory {free_memory_bytes() / 2**30:.1f} GB; other study scripts running: {len(others)} {others}")
    if others:
        stop("another study script is running; not started (one job at a time)")
    log = current_build_log()
    miss = sorted(set(INPUTS) - set(log))
    if miss:
        missing_input(miss[0])
    OUTDIR.mkdir(exist_ok=True)
    md, csv = OUTDIR / f"{STEM}.md", OUTDIR / f"{STEM}.csv"
    if not a.check and not a.force and (md.exists() or csv.exists()):
        stop("output files exist; use --check, or --force to overwrite")
    con = duck()
    D = KeyDoc()
    D.md += ["# Evidence states", "",
             f"Written by `{SCRIPT}`. The rule: young-silent packages are a third state, not assessed, outside both "
             "classes; strong means examined with no weak clause true. Every new number is a registry key; numbers "
             "copied from existing keys carry their key marker. Definitions are in the script's docstring; parameters are in "
             "code spans; the sources are at the end."]
    pops = part_population(con, D)
    part_review_order_test(con, D, pops)
    part_events(con, D, pops)
    D.md += ["", "## Sources", "", "Generated from build_log: " + coverage(INPUTS) + "."]
    print(f"\ncomputed in {time.time() - t0:.1f} s")
    keys = [c[0] for c in D.cells]
    existing = [k for k in keys if k in reg()]
    bad = D.bad_displays()
    print(f"CHECK displays differing from their values: {bad}")
    print(f"CHECK duplicate keys: {len(keys) - len(set(keys))}")
    print(f"CHECK control lines failed: {len(CONTROL_FAILS)}")
    for x in CONTROL_FAILS:
        print("    " + x)
    print(f"keys: {len(keys):,}; already in the registry: {len(existing)}")
    # the weak flag of 1.3 is a control against case_v2023 (a table): never lifted
    lift = [x for x in CONTROL_FAILS if (x.startswith(tuple("CONTROL " + y for y in LIFTABLE)) or x.startswith(LIFTABLE))
            and "weak flag" not in x]
    nfail = bad + len(keys) - len(set(keys)) + len(CONTROL_FAILS) - len(lift)
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [D] for c in _d.cells], SCRIPT, a.table_out))
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        sys.exit(2 if nfail or rc else 0)
    if nfail:
        stop(f"{nfail} check(s) failed; nothing written")
    if lift:
        lifted_stop(f"{len(lift)} control line(s) against values of scripts not rerun failed "
                    f"(listed above: 1.3 27's decision test, 1.4 34's event groups replayed)",
                    "controls against values of scripts not rerun")
    if existing and not a.force:
        stop(f"{len(existing)} key(s) exist in the registry already; a first run writes new keys only")
    would_change = [k for k, v, u, d in D.cells if k in reg() and not (
        (reg()[newest(k)]["value"] == v or same_value(reg()[newest(k)]["value"], v)) and reg()[newest(k)].get("display") == d)]
    if would_change:
        lifted_stop(f"{len(would_change)} key(s) would change in the registry (stop rule): {would_change[:5]}", "")
    built_at = dt.datetime.now(UTC).isoformat()
    new, ver = D.write(md, csv, "p1", SCRIPT, built_at, inputs=INPUTS)
    print(f"written {md.relative_to(RESULTS.parent).as_posix()} ({md.stat().st_size:,} B), {csv.name} ({csv.stat().st_size:,} B)")
    print(f"registry.json: {new:,} keys appended, {ver:,} versioned")
    if ver:
        lifted_stop(f"{ver} key(s) versioned: a merge changed an existing key (stop rule)", "")
    print(f"runtime {time.time() - t0:.1f} s")
    disk_report(md.stat().st_size + csv.stat().st_size)


if __name__ == "__main__":
    main()
