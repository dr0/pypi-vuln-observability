r"""The full transition matrix of the stable panel from the
2023 to the 2026 cut-off. Keys under panel.* only.

Run:   python -B scripts\99zo_panel.py
Check: ... --check

Panel (scripts/99l's D.3): the packages present in both snapshots and at or above the 90th percentile of reach at both
cut-offs. States at each cut-off: scripts/90's population() and states(), grouped into four: examined strong
(examined_strong), examined with a gap (examined_gap), long silent (long_silent), young silent (young_silent and
young_silent_gap); a panel package in state silent_no_first_upload is counted apart and stops the run if any.
Keys panel.trans.<from>.<to> (16 cells), the row and column totals, panel.packages.
Checks that must be 0: the matrix not summing to the panel; the panel differing from transitions.panel.packages;
a cell differing from the sum of scripts/99l's cells (transitions.above_both.<s>.to.<t>, newest versions) that it
groups; a display that differs from its value.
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
from study_common import RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, same_value, stop  # noqa: E402
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99zo_panel.py"
OUT = RESULTS / "cross_database"
STEM = "panel"
K = "panel"
INPUTS = ["dependents", "package_age", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve"]
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
FOUR = [("examined_strong", "examined strong", ("examined_strong",)), ("examined_gap", "examined with a gap", ("examined_gap",)),
        ("long_silent", "long silent", ("long_silent",)), ("young_silent", "young silent", ("young_silent", "young_silent_gap"))]
OF = {s: g for g, _, ss in FOUR for s in ss}


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def newest(key):
    return newest_key(REG, key)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    m90 = _load("m90", "90_evidence_states.py")
    con = duck()
    st, fails = {}, []
    for v in ("V2023", "V2026"):
        P, T = m90.population(con, v)
        st[v] = {str(p): s for p, s, pr, r in zip(P["package"], P["state"], P["present"], P["reach"]) if pr and r >= T["p90"]}
    panel = sorted(set(st["V2023"]) & set(st["V2026"]))
    odd = [p for p in panel if st["V2023"][p] not in OF or st["V2026"][p] not in OF]
    if odd:
        fails.append(f"panel packages outside the four states: {len(odd)} ({odd[:5]})")
    m = collections.Counter((OF.get(st["V2023"][p]), OF.get(st["V2026"][p])) for p in panel)
    D = KeyDoc()
    D.md += ["# Transitions of the stable panel, 2023 to 2026", "",
             f"Written by `{SCRIPT}`. Panel: the packages at or above the 90th percentile of reach at both cut-offs (scripts/99l, "
             "D.3). States: scripts/90's, grouped into four (young silent includes young silent with a gap clause). Rows: state "
             "at the 2023 cut-off; columns: state at the 2026 cut-off."]
    rows = []
    for g, lab, _ in FOUR:
        r = [lab] + [D.c(f"{K}.trans.{g}.{h}", m.get((g, h), 0), "count") for h, _, _ in FOUR]
        r.append(D.c(f"{K}.total_2023.{g}", sum(m.get((g, h), 0) for h, _, _ in FOUR), "count"))
        rows.append(r)
    rows.append(["total"] + [D.c(f"{K}.total_2026.{h}", sum(m.get((g, h), 0) for g, _, _ in FOUR), "count") for h, _, _ in FOUR]
                + [D.c(f"{K}.packages", len(panel), "count")])
    D.table("Panel packages by state at 2023 (rows) and 2026 (columns)", ["2023 \\ 2026"] + [lab for _, lab, _ in FOUR] + ["total"], rows)
    D.md += ["", "Population: packages present in both deps.dev snapshots and at or above each cut-off's 90th percentile of "
                 "reach. Packages leaving or entering the stratum are not in the panel (scripts/99l, D.2)."]
    # controls
    if sum(m.values()) != len(panel):
        fails.append("the matrix does not sum to the panel")
    kp = newest("transitions.panel.packages")
    if REG[kp]["value"] != len(panel):
        fails.append(f"panel {len(panel)} against {kp} = {REG[kp]['value']}")
    print(f"CONTROL panel {len(panel)} against {kp} = {REG[kp]['value']}")
    nc = 0
    for g, _, ss in FOUR:
        for h, _, tt in FOUR:
            want = sum(REG[newest(f"transitions.above_both.{s}.to.{t}")]["value"] for s in ss for t in tt)
            nc += 1
            if want != m.get((g, h), 0):
                fails.append(f"cell {g} to {h}: {m.get((g, h), 0)} against 99l's {want}")
    print(f"CONTROL {nc} cells against scripts/99l's keys: differing {sum(1 for f in fails if f.startswith('cell'))}")
    for r in rows:
        print("   " + " | ".join(r))
    keys_ = [x[0] for x in D.cells]
    bad = D.bad_displays() + len(keys_) - len(set(keys_))
    print(f"keys {len(keys_)}; display failures {D.bad_displays()}; control failures {len(fails)}")
    for f in fails:
        print("   FAIL", f)
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or fails else 0)
    if bad or fails:
        stop("checks failed; nothing written")
    if md.exists() and not a.force:
        stop(f"{md.name} exists; rerun with --force")
    new, ver = D.write(md, csvp, "panel", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name}; keys appended {new}, versioned {ver}")
    disk_report(md.stat().st_size + csvp.stat().st_size)
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")


if __name__ == "__main__":
    main()
