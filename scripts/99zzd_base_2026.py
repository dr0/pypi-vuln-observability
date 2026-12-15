r"""The base shares and the case counts at the 2026 cut-off, defined exactly as the 2023 ones.

Run:   python -B scripts\99zzd_base_2026.py --force   (register the keys; append-only)
Check: ... --check   (compute, run the controls, compare with the registry's newest versions; write nothing)

Definitions (the 2023 keys' rules, applied at V2026):
  base       every package present in the dependency snapshot of the cut-off date (scripts/90 population(): present), by
             its evidence state (study_rules.evidence_states); the 2023 keys are events.base.* (scripts/90
             part_events: Counter of P["state"][present], over the packages present).
             events.base.V2026.packages, .V2026.<state>.packages and .share (share of the packages present), for
             every state of study_rules.STATES.
  cases      every package present in the snapshot, by its case (study_rules.case_of over the state's class and material
             exposure, a reach at or above the 90th percentile of the packages with at least one dependent; the rule of
             scripts/25 case_v2023, unit set "all", which scripts/34 counts for events_prior.case.base.*).
             events_prior.case.base.V2026.packages, .V2026.<case>.packages and .share, for the five cases of study_rules.CASES
             (the case "not assessed" as not_assessed).
  top tenth  caution (the case "caution") in the top tenth at 2026 as one count:
             top_tenth.V2026.caution.packages: the packages at or above the 90th percentile whose class is weak.
Controls (each must hold; exit 2 otherwise, nothing written):
  C1 the same code at V2023 reproduces every 2023 key above (newest version), value for value: the 2023 keys were written
     by scripts/90 and scripts/34 by other code paths (the Counter of 90, case_v2023's SQL read by 34);
  C2 at V2026 the parts add to the whole: the states and the cases each sum to the packages present;
  C3 the packages present at V2026 equal measures.T4.V2026.packages_present (scripts/18);
  C4 the top-tenth count equals thresholds.specified.V2026.examined_gap plus .long_silent (scripts/93) and the
     2026 count of the case caution (material exposure is the top tenth);
  C5 the population's long silent at the 90th percentile equals states.p90.V2026.long_silent (scripts/90).
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    RESULTS, UTC, disk_report, duck, other_study_processes, register_cells, same_value, stop,
)
import study_rules as Ru  # noqa: E402
from study_render import newest_key  # noqa: E402

SCRIPT = "scripts/99zzd_base_2026.py"
TABLE = "base_2026"
INPUTS = ["dependents", "package_age", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve"]
SLUG = {c: c.replace(" ", "_") for c in Ru.CASES}


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def counts(m90, con, v: str) -> dict:
    """The base by state, the cases and the top tenth's weak count at cut-off v (one population() call)."""
    P, thr = m90.population(con, v)
    pres = P["present"]
    st = P["state"][pres]
    reach = P["reach"][pres]
    expo = reach >= thr["p90"]
    states = collections.Counter(str(s) for s in st)
    cases = collections.Counter(Ru.case_of(Ru.CLASS_OF[str(s)], bool(e)) for s, e in zip(st, expo))
    top_weak = sum(1 for s, e in zip(st, expo) if e and Ru.CLASS_OF[str(s)] == "weak")
    ls90 = sum(1 for s, e in zip(st, expo) if e and str(s) == "long_silent")
    return dict(n=int(pres.sum()), states=states, cases=cases, top_weak=top_weak, ls90=ls90, thr=thr)


def cells_2026(c: dict) -> list:
    n = c["n"]
    out = [("events.base.V2026.packages", n, "count", f"{n:,}")]
    for s in Ru.STATES:
        k = c["states"].get(s, 0)
        out += [(f"events.base.V2026.{s}.packages", k, "count", f"{k:,}"),
                (f"events.base.V2026.{s}.share", k / n, "share", f"{100 * k / n:.2f}%")]
    out.append(("events_prior.case.base.V2026.packages", n, "count", f"{n:,}"))
    for cs in Ru.CASES:
        k = c["cases"].get(cs, 0)
        out += [(f"events_prior.case.base.V2026.{SLUG[cs]}.packages", k, "count", f"{k:,}"),
                (f"events_prior.case.base.V2026.{SLUG[cs]}.share", k / n, "share", f"{100 * k / n:.2f}%")]
    out.append(("top_tenth.V2026.caution.packages", c["top_weak"], "count", f"{c['top_weak']:,}"))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if not a.check and not a.force:
        stop("use --check or --force")
    others = other_study_processes()
    if others:
        stop(f"another study script is running; not started (one job at a time): {others}")
    reg = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
    rv = lambda k: reg[newest_key(reg, k)]["value"]  # noqa: E731
    m90 = _load("m90", "90_evidence_states.py")
    con = duck()
    con.execute("set timezone = 'UTC'")
    c23, c26 = counts(m90, con, "V2023"), counts(m90, con, "V2026")
    con.close()
    fails = []

    def control(name, got, want):
        ok = same_value(got, want)
        print(f"CONTROL {name}: {got!r} against {want!r} [{'ok' if ok else 'FAIL'}]")
        if not ok:
            fails.append(name)

    # C1: the 2023 keys reproduced by this code
    control("C1 2023 packages present (events.base.packages)", c23["n"], rv("events.base.packages"))
    control("C1 2023 packages present (events_prior.case.base.packages)", c23["n"], rv("events_prior.case.base.packages"))
    for s in Ru.STATES:
        control(f"C1 2023 base {s}.packages", c23["states"].get(s, 0), rv(f"events.base.{s}.packages"))
        control(f"C1 2023 base {s}.share", c23["states"].get(s, 0) / c23["n"], rv(f"events.base.{s}.share"))
    for cs in Ru.CASES:
        control(f"C1 2023 case {cs}.packages", c23["cases"].get(cs, 0), rv(f"events_prior.case.base.{SLUG[cs]}.packages"))
        control(f"C1 2023 case {cs}.share", c23["cases"].get(cs, 0) / c23["n"], rv(f"events_prior.case.base.{SLUG[cs]}.share"))
    # C2 to C5 at V2026
    control("C2 2026 states sum to the packages present", sum(c26["states"].values()), c26["n"])
    control("C2 2026 cases sum to the packages present", sum(c26["cases"].values()), c26["n"])
    control("C3 2026 packages present (measures.T4.V2026.packages_present)", c26["n"], rv("measures.T4.V2026.packages_present"))
    control("C4 2026 top-tenth weak = examined_gap + long_silent (scripts/93)", c26["top_weak"],
            rv("thresholds.specified.V2026.examined_gap") + rv("thresholds.specified.V2026.long_silent"))
    control("C4 2026 top-tenth weak = the case caution", c26["top_weak"], c26["cases"].get("caution", 0))
    control("C5 2026 long silent at the 90th percentile (states.p90.V2026.long_silent)", c26["ls90"],
            rv("states.p90.V2026.long_silent"))
    cells = cells_2026(c26)
    for k, v, u, d in cells:
        print(f"  {k} = {d}")
    if fails:
        stop(f"{len(fails)} control(s) failed; nothing written: {fails}")
    if a.check:
        bad = 0
        for k, v, u, d in cells:
            e = reg.get(newest_key(reg, k))
            ok = e is not None and same_value(e["value"], v) and e.get("display") == d
            bad += not ok
            print(f"CHECK {k} = {d}: registry {e['display'] if e else 'absent'} [{'ok' if ok else 'FAIL'}]")
        disk_report(0)
        sys.exit(2 if bad else 0)
    bt = dt.datetime.now(UTC).isoformat()
    out, new, ver = register_cells(cells, TABLE, SCRIPT, bt, inputs=INPUTS)
    print(f"registry.json: keys appended {new}, versioned {ver}")
    disk_report(0)


if __name__ == "__main__":
    main()
