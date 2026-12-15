r"""Events and KEV listings after the 2023 cut-off in packages absent from the 2023
dependency snapshot or with no dependent in it. Keys under deployed.* only; no existing key changes.

Run:   python -B scripts\99y_deployed.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results file; write nothing)
Force: ... --force

Events: the rows of events_prior_state (Table 4 and Table R4.1) with prior_vintage V2023 (the events after the 2023 cut-off; control:
events_prior.case.both_classes.events_v2023). A package is absent from the 2023 snapshot when dependents holds no row of it
with snapshot_role V2023, and has no dependent in it when its row there has n_dependents_transitive 0 (counted apart, both
make up "absent"). KEV listings: the events of class kev among them. Every package named, with its events.

Controls: the events after the cut-off against events_prior.case.both_classes.events_v2023; the absent count against
events_prior.case.both_classes.absent_from_the_V2023_snapshot.rows; the sum of the lines against the total.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99y_deployed.py"
OUT = RESULTS / "robustness"
STEM = "deployed_view_deployed"
K = "deployed"
INPUTS = ["events_prior_state", "dependents"]
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def newest(k):
    return newest_key(REG, k)


def control(label, key, value):
    rv = REG.get(newest(key), {}).get("value")
    ok = rv is not None and same_value(rv, value)
    print(f"CONTROL {label}: computed {value!r}, against {key} {rv!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(f"{label}: {value!r} against {rv!r}")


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
    con.execute("set timezone = 'UTC'")
    SU, DEP = read_table("events_prior_state"), read_table("dependents")
    ev = con.execute(
        f"select s.event_class, s.cve_id, s.package, s.event_day, d.n_dependents_transitive from {SU} s left join "
        f"(select package, n_dependents_transitive from {DEP} where snapshot_role = 'V2023') d using (package) "
        f"where s.prior_vintage = 'V2023' order by s.event_day, s.cve_id, s.package").fetchall()
    control("events after the 2023 cut-off", "events_prior.case.both_classes.events_v2023", len(ev))
    cat = lambda n: "absent" if n is None else "no_dependent" if n == 0 else "present"  # noqa: E731
    D = KeyDoc()
    D.md += ["# Events after the 2023 cut-off in packages without dependents at that snapshot", "",
             f"Written by `{SCRIPT}`. Rules and controls are in the script's docstring. A package absent from "
             "the 2023 dependency snapshot, or present with no dependent, had no dependent package on PyPI there."]
    rows = []
    for cls, lab in (("all", "events"), ("kev", "KEV listings"), ("severe_late", "severe late links")):
        sel = [e for e in ev if cls == "all" or e[0] == cls]
        c = collections.Counter(cat(e[4]) for e in sel)
        k = f"{K}.{'events' if cls == 'all' else cls}"
        if c["absent"] + c["no_dependent"] + c["present"] != len(sel):
            FAILS.append(f"{cls}: lines do not add to the total")
        rows.append([lab, D.c(f"{k}.total", len(sel), "count"), D.c(f"{k}.absent", c["absent"] + c["no_dependent"], "count"),
                     D.c(f"{k}.absent_from_snapshot", c["absent"], "count"), D.c(f"{k}.no_dependent", c["no_dependent"], "count"),
                     D.c(f"{k}.present", c["present"], "count"),
                     D.c(f"{k}.absent_packages", len({e[2] for e in sel if cat(e[4]) != "present"}), "count")])
        if cls == "all":
            control("events absent from the 2023 snapshot", "events_prior.case.both_classes.absent_from_the_V2023_snapshot.rows", c["absent"])
    D.table("Events after the 2023 cut-off by the package's place in the 2023 snapshot",
            ["events", "total", "absent or without a dependent", "absent from the snapshot", "present, no dependent",
             "present with a dependent", "packages absent or without a dependent"], rows)
    by_pkg = collections.defaultdict(list)
    for e in ev:
        if cat(e[4]) != "present":
            by_pkg[e[2]].append(e)
    D.table("Every package absent from the 2023 snapshot or without a dependent in it, with its events after the cut-off",
            ["package", "KEV listings", "severe late links", "events (CVE, date)"],
            [[f"`{p}`", D.c(f"{K}.pkg.{p}.kev", sum(e[0] == "kev" for e in es), "count"),
              D.c(f"{K}.pkg.{p}.severe_late", sum(e[0] == "severe_late" for e in es), "count"),
              "; ".join(f"{e[1]} {e[3]}" for e in es)] for p, es in sorted(by_pkg.items())])
    D.md += ["", "### Download weight", "",
             "No table or raw file of the release holds a download count per package; Table 2 weighted by downloads is not "
             "computed, and BigQuery was not queried."]
    keys_ = [c[0] for c in D.cells]
    bad = D.bad_displays() + len(keys_) - len(set(keys_)) + sum("@" in x for x in keys_)
    print(f"keys {len(keys_)}; display or key failures {bad}; control failures {len(FAILS)} {FAILS}; {time.time() - t0:.0f} s")
    for k, v, u, d in D.cells:
        print(f"    {k} = {d}")
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or FAILS else 0)
    if bad or FAILS:
        stop("checks failed; nothing written")
    new, ver = D.write(md, csvp, "deployed_view", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")
    disk_report(md.stat().st_size + csvp.stat().st_size)


if __name__ == "__main__":
    main()
