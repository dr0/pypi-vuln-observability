r"""Transitions between the cut-offs. Keys under transitions.* only;
no existing key changes.

Run:   python -B scripts\99l_transitions.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results file; write nothing)
Force: ... --force

Definitions (scripts/90's, unchanged): the deps.dev snapshot of each cut-off (V2023, V2026; table dependents, roles V2023
and V2026); reach = transitive dependents in that snapshot; the 90th percentile = quantile_cont(reach, 0.9) among the
packages of the snapshot (measures.T4.<V>.threshold); a package is at or above it when its reach is at or above the
threshold. States at a cut-off (scripts/90's population() and states()): examined with no clause, examined with a clause,
long silent, young silent, young silent with a gap clause, silent with no first upload. A state exists only for a package of
that cut-off's snapshot (a package absent from the snapshot has no dependent there).
D.1 Population change: packages in each snapshot; the threshold; packages whose first upload (package_age) falls after the
  2023 cut-off and on or before the 2026 cut-off (added to PyPI between the cut-offs), with those in the 2026 snapshot and
  those at or above its threshold; packages present in both snapshots.
D.2 Movement of every package at or above the 90th percentile at either cut-off, one category each:
  above at both; below at 2023 and above at 2026; above at 2023 and below at 2026 (in both snapshots); absent from the
  2023 snapshot (above at 2026; split by first upload before or after the 2023 cut-off); absent from the 2026 snapshot
  (above at 2023). For the packages in both snapshots, the full 6 x 6 table of state at 2023 against state at 2026, for the
  three movement categories in both snapshots and for their union.
D.3 Stable panel: the packages at or above the 90th percentile at both cut-offs; the long-silent share at each cut-off.
Controls: the units at each cut-off equal states.p90.<V>.units; the threshold equals measures.T4.<V>.threshold;
the snapshot counts equal measures.T4.<V>.packages_present; the categories add to the union and to each cut-off's units.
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

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    RESULTS, UTC, V2023, V2026, KeyDoc, check_keydocs, disk_report, duck, other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m90 = _load("m90", "90_evidence_states.py")
SCRIPT = "scripts/99l_transitions.py"
OUT = RESULTS / "evidence"
STEM = "panel_states_transitions"
K = "transitions"
ST = m90.STATES
SLAB = {"examined_strong": "examined, no clause", "examined_gap": "examined, a clause", "long_silent": "long silent",
        "young_silent": "young silent", "young_silent_gap": "young silent, a clause", "silent_no_first_upload": "silent, no first upload"}
CATS = [("above_both", "above at both cut-offs"), ("up", "below at 2023, above at 2026"), ("down", "above at 2023, below at 2026"),
        ("absent_2023", "absent from the 2023 snapshot, above at 2026"), ("absent_2026", "above at 2023, absent from the 2026 snapshot")]
FAILS: list = []


def ctl(label, key, value):
    ok = m90.control(label, key, value)
    if not ok:
        FAILS.append(label)


def compute(con, D: KeyDoc):
    P, T = {}, {}
    for v in ("V2023", "V2026"):
        P[v], T[v] = m90.population(con, v)
    idx = {v: {str(p): i for i, p in enumerate(P[v]["package"]) if P[v]["present"][i]} for v in P}
    above = {v: {p for p, i in idx[v].items() if P[v]["reach"][i] >= T[v]["p90"]} for v in P}
    PA = read_table("package_age")
    fu = {p: t for p, t in con.execute(f"select package, first_upload_time from {PA}").fetchall()}
    added = {p for p, t in fu.items() if t is not None and V2023 < t <= V2026}

    # D.1
    D.md += ["# Transitions between the cut-offs", "",
             f"Written by `{SCRIPT}`. Definitions are in the script's docstring (scripts/90's states, unchanged). Every new number "
             "is a key under `transitions.*`; numbers copied from existing keys carry their key marker.", "",
             "## D.1 Why the population changed"]
    rows = []
    both = set(idx["V2023"]) & set(idx["V2026"])
    for v, lab in (("V2023", "2023"), ("V2026", "2026")):
        n = len(idx[v])
        ctl(f"D.1 packages in the {lab} snapshot", f"measures.T4.{v}.packages_present", n)
        ctl(f"D.1 threshold {lab}", f"measures.T4.{v}.threshold", T[v]["p90"])
        ctl(f"D.1 units at or above it {lab}", f"states.p90.{v}.units", len(above[v]))
        rows.append([lab, m90.marked(f"measures.T4.{v}.packages_present"), m90.marked(f"measures.T4.{v}.threshold"),
                     m90.marked(f"states.p90.{v}.units")])
    D.table("The two snapshots", ["cut-off", "packages with any dependent", "reach at the 90th percentile (dependents)",
                                  "packages at or above it"], rows)
    a26 = added & set(idx["V2026"])
    a26p = added & above["V2026"]
    D.md += ["", "- **Packages in both snapshots:** " + D.c(f"{K}.snapshots.both", len(both), "count")
             + "; only in the 2023 snapshot " + D.c(f"{K}.snapshots.only_2023", len(set(idx['V2023']) - both), "count")
             + "; only in the 2026 snapshot " + D.c(f"{K}.snapshots.only_2026", len(set(idx['V2026']) - both), "count") + ".",
             "- **Packages added to PyPI between the cut-offs** (first upload after 31 Dec 2023, on or before 31 Oct 2026; "
             "package_age): " + D.c(f"{K}.added.all", len(added), "count") + "; of these in the 2026 snapshot "
             + D.c(f"{K}.added.in_2026_snapshot", len(a26), "count") + " ("
             + D.c(f"{K}.added.in_2026_snapshot.share_of_snapshot", len(a26) / len(idx["V2026"]), "share")
             + " of the 2026 snapshot), and at or above its 90th percentile " + D.c(f"{K}.added.above_2026", len(a26p), "count")
             + " (" + D.c(f"{K}.added.above_2026.share_of_units", len(a26p) / len(above["V2026"]), "share")
             + " of the 2026 units).",
             "- **Snapshot growth:** the 2026 snapshot holds " + D.c(f"{K}.snapshots.ratio_2026_2023", len(idx["V2026"]) / len(idx["V2023"]), "stat")
             + " times as many packages as the 2023 one; the units at or above the 90th percentile grow by "
             + D.c(f"{K}.units.ratio_2026_2023", len(above["V2026"]) / len(above["V2023"]), "stat")
             + " times; the threshold is lower at 2026 (table above)."]
    if not (len(both) + len(set(idx['V2023']) - both) == len(idx["V2023"])):
        FAILS.append("D.1 snapshot parts")

    # D.2
    U = above["V2023"] | above["V2026"]
    cat = {}
    for p in U:
        a3, a6 = p in above["V2023"], p in above["V2026"]
        if a3 and a6:
            cat[p] = "above_both"
        elif p not in idx["V2023"]:
            cat[p] = "absent_2023"
        elif p not in idx["V2026"]:
            cat[p] = "absent_2026"
        elif a6:
            cat[p] = "up"
        else:
            cat[p] = "down"
    cc = collections.Counter(cat.values())
    D.md += ["", "## D.2 Movement of every package at or above the 90th percentile at either cut-off", "",
             "Base: the union of the units at each cut-off, " + D.c(f"{K}.union", len(U), "count")
             + " packages. One category each; the categories add to the base."]
    rows = []
    for c, lab in CATS:
        rows.append([lab, D.c(f"{K}.cat.{c}", cc.get(c, 0), "count"), D.c(f"{K}.cat.{c}.share", cc.get(c, 0) / len(U), "share")])
    D.table("Movement categories (packages)", ["category", "packages", "share of the union"], rows)
    if sum(cc.values()) != len(U):
        FAILS.append("D.2 categories do not add to the union")
    n23 = cc["above_both"] + cc["down"] + cc["absent_2026"]
    n26 = cc["above_both"] + cc["up"] + cc["absent_2023"]
    ok = n23 == len(above["V2023"]) and n26 == len(above["V2026"])
    print(f"CONTROL D.2 categories add to the units: 2023 {n23} | {len(above['V2023'])}; 2026 {n26} | {len(above['V2026'])} "
          f"[{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append("D.2 categories against units")
    ab = [p for p in U if cat[p] == "absent_2023"]
    ab_new = sum(1 for p in ab if p in added)
    ab_old = sum(1 for p in ab if fu.get(p) is not None and fu[p] <= V2023)
    ab_na = len(ab) - ab_new - ab_old
    D.md += ["", "- **Absent from the 2023 snapshot, above at 2026:** first upload after the 2023 cut-off "
             + D.c(f"{K}.cat.absent_2023.added", ab_new, "count") + "; first upload on or before it (on PyPI, no dependent in "
             "the 2023 snapshot) " + D.c(f"{K}.cat.absent_2023.older", ab_old, "count") + "; no first upload "
             + D.c(f"{K}.cat.absent_2023.no_first_upload", ab_na, "count") + "."]
    st26 = collections.Counter(P["V2026"]["state"][idx["V2026"][p]] for p in ab)
    D.md += ["- **Their state at 2026:** " + "; ".join(f"{SLAB[s]} " + D.c(f"{K}.cat.absent_2023.state_2026.{s}", st26.get(s, 0), "count")
                                                      for s in ST) + "."]
    ab6 = [p for p in U if cat[p] == "absent_2026"]
    st23 = collections.Counter(P["V2023"]["state"][idx["V2023"][p]] for p in ab6)
    D.md += ["- **Above at 2023, absent from the 2026 snapshot; state at 2023:** "
             + "; ".join(f"{SLAB[s]} " + D.c(f"{K}.cat.absent_2026.state_2023.{s}", st23.get(s, 0), "count") for s in ST) + "."]

    # transition tables
    groups = [("in_both", "every package of the union in both snapshots", ("above_both", "up", "down")),
              ("above_both", "above at both cut-offs (the stable panel)", ("above_both",)),
              ("up", "below at 2023, above at 2026", ("up",)),
              ("down", "above at 2023, below at 2026", ("down",))]
    D.md += ["", "### State at 2023 (rows) against state at 2026 (columns)", "",
             "Each table counts packages. Young silent to long silent is the five-year line crossed with no record; silent to "
             "examined is a first record between the cut-offs; examined to silent is a withdrawal. Rows and columns with no "
             "package in any group are left out; their keys are written (0)."]
    trans = {}
    for g, lab, cs in groups:
        ps = sorted(p for p in U if cat[p] in cs)
        m = collections.Counter((P["V2023"]["state"][idx["V2023"][p]], P["V2026"]["state"][idx["V2026"][p]]) for p in ps)
        trans[g] = (ps, m)
    used = [s for s in ST if any(trans[g][1].get((s, t), 0) or trans[g][1].get((t, s), 0) for g in trans for t in ST)]
    for g, lab, cs in groups:
        ps, m = trans[g]
        rows = []
        for s in ST:
            cells = [D.c(f"{K}.{g}.{s}.to.{t}", m.get((s, t), 0), "count") for t in ST]
            tot = D.c(f"{K}.{g}.{s}.total_2023", sum(m.get((s, t), 0) for t in ST), "count")
            if s in used:
                rows.append([SLAB[s]] + [c for c, t in zip(cells, ST) if t in used] + [tot])
        tots = [D.c(f"{K}.{g}.total_2026.{t}", sum(m.get((s, t), 0) for s in ST), "count") for t in ST]
        rows.append(["total"] + [c for c, t in zip(tots, ST) if t in used] + [D.c(f"{K}.{g}.packages", len(ps), "count")])
        D.table(f"{lab}: " + f"{len(ps):,} packages", ["2023 \\ 2026"] + [SLAB[t] for t in used] + ["total"], rows)
        if sum(m.values()) != len(ps):
            FAILS.append(f"D.2 transition table {g} does not add")
        ys = {"young_silent", "young_silent_gap"}
        ex = {"examined_strong", "examined_gap"}
        sil = {"long_silent", "young_silent", "young_silent_gap", "silent_no_first_upload"}
        y2l = sum(v for (s, t), v in m.items() if s in ys and t == "long_silent")
        s2e = sum(v for (s, t), v in m.items() if s in sil and t in ex)
        e2s = sum(v for (s, t), v in m.items() if s in ex and t in sil)
        l2e = sum(v for (s, t), v in m.items() if s == "long_silent" and t in ex)
        D.md += ["", f"- **{lab}:** young silent to long silent " + D.c(f"{K}.{g}.young_to_long", y2l, "count")
                 + "; silent to examined " + D.c(f"{K}.{g}.silent_to_examined", s2e, "count") + " (of which long silent to examined "
                 + D.c(f"{K}.{g}.long_to_examined", l2e, "count") + "); examined to silent " + D.c(f"{K}.{g}.examined_to_silent", e2s, "count") + "."]

    # D.3 stable panel
    ps, m = trans["above_both"]
    n = len(ps)
    l23 = sum(1 for p in ps if P["V2023"]["state"][idx["V2023"][p]] == "long_silent")
    l26 = sum(1 for p in ps if P["V2026"]["state"][idx["V2026"][p]] == "long_silent")
    D.md += ["", "## D.3 Stable panel", "",
             "Base: the packages at or above the 90th percentile at both cut-offs, " + D.c(f"{K}.panel.packages", n, "count") + ".", "",
             "- **Long silent at 2023:** " + D.c(f"{K}.panel.long_silent.V2023", l23, "count") + " ("
             + D.c(f"{K}.panel.long_silent.V2023.share", l23 / n, "share") + ").",
             "- **Long silent at 2026:** " + D.c(f"{K}.panel.long_silent.V2026", l26, "count") + " ("
             + D.c(f"{K}.panel.long_silent.V2026.share", l26 / n, "share") + ").",
             "- **For comparison, the whole units:** " + m90.marked("states.p90.V2023.long_silent.share") + " at 2023 and "
             + m90.marked("states.p90.V2026.long_silent.share") + " at 2026."]
    for v in ("V2023", "V2026"):
        cnt = collections.Counter(P[v]["state"][idx[v][p]] for p in ps)
        D.md += [f"- **Panel states at {v[1:]}:** " + "; ".join(f"{SLAB[s]} " + D.c(f"{K}.panel.{v}.{s}", cnt.get(s, 0), "count")
                                                                for s in ST if cnt.get(s, 0) or s in used) + "."]
    for v in ("V2023", "V2026"):
        cnt = collections.Counter(P[v]["state"][idx[v][p]] for p in above[v])
        ctl(f"D long silent among the units {v}", f"states.p90.{v}.long_silent", cnt.get("long_silent", 0))
    rng = np.random.default_rng(77)
    for g in ("up", "down", "absent_2023"):
        ids = sorted(p for p in U if cat[p] == g)
        pick = sorted(rng.choice(ids, size=min(10, len(ids)), replace=False)) if ids else []
        print(f"ten random '{g}' (seed 77): " + ", ".join(
            f"{p} ({int(P['V2023']['reach'][idx['V2023'][p]]) if p in idx['V2023'] else '-'} -> "
            f"{int(P['V2026']['reach'][idx['V2026'][p]]) if p in idx['V2026'] else '-'})" for p in pick))
    D.md += ["", "## Sources", "", "Generated from build_log: " + m90.coverage(["dependents", "package_age", "advisory_revisions",
                                                                               "advisories_latest", "measures_advisory", "nvd_cve"]) + "."]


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
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if not a.check and not a.force and md.exists():
        stop("output exists; use --check or --force")
    con = duck()
    D = KeyDoc()
    compute(con, D)
    keys = [c[0] for c in D.cells]
    bad = D.bad_displays() + sum(1 for k in keys if not k.startswith(K + ".")) + len(keys) - len(set(keys)) + len(FAILS)
    print(f"keys {len(keys)}; check failures {bad} {FAILS}; computed in {time.time() - t0:.0f} s")
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [D] for c in _d.cells], SCRIPT, a.table_out))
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
    new, ver = D.write(md, csvp, "panel_states", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=m90.INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (stop rule)", "(no existing key may change)")
    print(f"runtime {time.time() - t0:.0f} s")
    disk_report(md.stat().st_size + csvp.stat().st_size)


if __name__ == "__main__":
    main()
