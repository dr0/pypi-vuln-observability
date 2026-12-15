r"""The inspection sample's record state and age at the 2026 cut-off. Descriptive only;
no new comparison. Keys under inspect.* only.

Run:   python -B scripts\99zp_inspect.py
Check: ... --check

Population: the selected packages of the inspection (code_sample, status 'selected'; scripts/42's packages()): 150 silent
(stratum S) and 150 examined (stratum E) packages of the 1,000 largest by reach at the 2026 cut-off.
State at the 2026 cut-off: scripts/90's population() and states(), grouped: examined (examined_strong, examined_gap), long
silent (long_silent), young silent (young_silent, young_silent_gap), silent with no first upload (silent_no_first_upload),
not in the snapshot.
Age: years from the first upload (package_age.first_upload_time) to the 2026 cut-off (31 October 2026 23:59:59 UTC), a year
being 365.25 days (scripts/90's rule); minimum, quartiles (linear interpolation, as DuckDB's quantile_cont) and maximum per
group; packages with no first upload counted.
Checks that must be 0: a group size other than 150; the states of a group not adding to its size; a display that differs.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import RESULTS, UTC, V2026, KeyDoc, check_keydocs, disk_report, duck, read_table, stop  # noqa: E402
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)

SCRIPT = "scripts/99zp_inspect.py"
OUT = RESULTS / "cross_database"
STEM = "inspect"
K = "inspect"
INPUTS = ["code_sample", "dependents", "package_age", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve"]
GROUPS = [("silent", "S"), ("examined", "E")]
STATES = [("examined", ("examined_strong", "examined_gap")), ("long_silent", ("long_silent",)),
          ("young_silent", ("young_silent", "young_silent_gap")), ("silent_no_first_upload", ("silent_no_first_upload",))]
OF = {s: g for g, ss in STATES for s in ss}


class KD(KeyDoc):
    FORMATS = {**KeyDoc.FORMATS, "years": lambda v: f"{v:.1f}"}   # the registry's years keys print one decimal


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    m90 = _load("m90", "90_evidence_states.py")
    con = duck()
    sel = con.execute(f"select package, stratum from {read_table('code_sample')} where status = 'selected' "
                      f"order by stratum, draw_order").fetchall()
    P, T = m90.population(con, "V2026")
    st = {str(p): s for p, s, pr in zip(P["package"], P["state"], P["present"]) if pr}
    fu = dict(con.execute(f"select package, first_upload_time from {read_table('package_age')}").fetchall())
    D = KD()
    fails = []
    srows, arows = [], []
    for g, s in GROUPS:
        ps = [p for p, x in sel if x == s]
        if len(ps) != 150:
            fails.append(f"group {g}: {len(ps)} packages, not 150")
        c = collections.Counter(OF.get(st.get(p), "not_in_snapshot") for p in ps)
        if sum(c.values()) != len(ps) or any(k not in OF.values() and k != "not_in_snapshot" for k in c):
            fails.append(f"group {g}: states do not add up")
        srows.append([g, D.c(f"{K}.{g}.packages", len(ps), "count")]
                     + [D.c(f"{K}.{g}.{h}", c.get(h, 0), "count") for h, _ in STATES]
                     + [D.c(f"{K}.{g}.not_in_snapshot", c.get("not_in_snapshot", 0), "count")])
        ages = np.array([(V2026 - fu[p]).total_seconds() / (365.25 * 86400) for p in ps if fu.get(p) is not None])
        q = np.percentile(ages, [0, 25, 50, 75, 100], method="linear") if len(ages) else [None] * 5
        arows.append([g, D.c(f"{K}.{g}.age.packages_with_first_upload", len(ages), "count")]
                     + [D.c(f"{K}.{g}.age.{n}", v, "years") for n, v in zip(("min", "q1", "median", "q3", "max"), q)]
                     + [D.c(f"{K}.{g}.age.under_five_years", int((ages < 5).sum()), "count")])
    D.md += ["# The inspection sample at the 2026 cut-off", "",
             f"Written by `{SCRIPT}`. The 150 silent and 150 examined packages of the inspection (code_sample, selected), "
             "their record state at the 2026 cut-off (scripts/90's states) and their years from first upload to the cut-off. "
             "Descriptive only."]
    D.table("Record state at the 2026 cut-off", ["group", "packages", "examined", "long silent", "young silent",
                                                 "silent, no first upload", "not in the snapshot"], srows)
    D.table("Years from first upload to the 2026 cut-off", ["group", "packages with a first upload", "minimum", "first quartile",
                                                            "median", "third quartile", "maximum", "under five years"], arows)
    for r in srows + arows:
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
    new, ver = D.write(md, csvp, "inspect", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name}; keys appended {new}, versioned {ver}")
    disk_report(md.stat().st_size + csvp.stat().st_size)
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")


if __name__ == "__main__":
    main()
