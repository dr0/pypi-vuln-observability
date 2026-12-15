r"""The inspection's replacements by group and reason, and Fisher's exact test of
the replacement share between the groups. Keys under replacements.* only;
no existing key changes.

Run:   python -B scripts\99n_replacements.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results file; write nothing)
Force: ... --force

Population: the candidates of code_sample (scripts/39), by group (stratum S silent,
E examined). A candidate drawn and not selected is replaced by the next draw; its skip_reason is the reason.
Reason classes (four; this script's mapping of the recorded skip reasons, printed in full beside it):
  no source         the source could not be had: "no V2026 release", "no sdist at the V2026 release"
  no Python files   "no Python file in the material"
  no repository     "no GitHub URL"
  other             every other recorded reason ("repository archived", "sdist above 100 MB", any further one)
Test: Fisher's exact test (scipy, two-sided) of replaced against selected, silent against examined; the odds ratio is
scipy's sample odds ratio.
Reasons in no class: the recorded reasons outside the four classes, counted by group (keys).
Controls: candidates, selected and skipped equal inspection.skips.<group>.candidates, .selected, .skipped.
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import re
import sys
import time
from pathlib import Path

from scipy.stats import fisher_exact

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, other_study_processes, read_table, same_value, stop,
)


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m90 = _load("m90", "90_evidence_states.py")
SCRIPT = "scripts/99n_replacements.py"
OUT = RESULTS / "evidence"
STEM = "inspection_skips_replacements"
K = "replacements"
CLASS = {"no V2026 release": "no_source", "no sdist at the V2026 release": "no_source",
         "no Python file in the material": "no_python", "no GitHub URL": "no_repository"}
CLAB = {"no_source": "no source", "no_python": "no Python files", "no_repository": "no repository", "other": "other"}
GROUPS = (("S", "silent"), ("E", "examined"))
FAILS: list = []


def compute(con, D: KeyDoc):
    PS = read_table("code_sample")
    res = {}
    D.md += ["# Inspection replacements", "",
             f"Written by `{SCRIPT}`. Definitions and the mapping of the recorded reasons to the four classes are in the "
             "script's docstring. New numbers are keys under `replacements.*`; numbers copied from existing keys carry "
             "their key marker.", "", "## F.1 Candidates, replacements and the final count"]
    rows, drows = [], []
    for g, lab in GROUPS:
        rs = con.execute(f"select status, skip_reason, count(*) from {PS} where stratum = '{g}' group by 1, 2 order by 1, 2").fetchall()
        n = sum(r[2] for r in rs)
        sel = sum(r[2] for r in rs if r[0] == "selected")
        rep = sum(r[2] for r in rs if r[0] != "selected")
        oth = sorted({r[0] for r in rs} - {"selected", "skipped"})
        if oth:
            FAILS.append(f"{g}: statuses other than selected and skipped {oth}")
        m90.control(f"F {lab} candidates", f"inspection.skips.{g}.candidates", n) or FAILS.append(f"{g} candidates")
        m90.control(f"F {lab} selected", f"inspection.skips.{g}.selected", sel) or FAILS.append(f"{g} selected")
        m90.control(f"F {lab} skipped", f"inspection.skips.{g}.skipped", rep) or FAILS.append(f"{g} skipped")
        by = {c: 0 for c in CLAB}
        for st, why, k in rs:
            if st == "selected":
                continue
            c = CLASS.get(why, "other")
            by[c] += k
            drows.append([lab, why or "none recorded", CLAB[c], D.c(f"{K}.{g}.reason.{re.sub(r'[^a-z0-9]+', '_', (why or 'none').lower()).strip('_')}", k, "count")])
        if sum(by.values()) != rep:
            FAILS.append(f"{g} classes do not add")
        shd = D.c(f"{K}.{g}.replaced.share", rep / n, "share")
        res[g] = (n, sel, rep, by, shd)
        rows.append([lab, m90.marked(f"inspection.skips.{g}.candidates"), m90.marked(f"inspection.skips.{g}.skipped")
                     + " (" + shd + ")"]
                    + [D.c(f"{K}.{g}.{c}", by[c], "count") for c in CLAB] + [m90.marked(f"inspection.skips.{g}.selected")])
        if n - rep != sel:
            FAILS.append(f"{g}: candidates minus replaced differ from the final count")
    D.table("Candidates drawn, replaced by reason class, final count (packages)",
            ["group", "candidates drawn", "replaced (share of drawn)"] + [f"replaced: {CLAB[c]}" for c in CLAB] + ["final count"], rows)
    D.table("Every recorded reason and its class", ["group", "recorded reason", "class", "candidates"], drows)
    (nS, sS, rS, _, dS), (nE, sE, rE, _, dE) = res["S"], res["E"]
    orr, p = fisher_exact([[rS, sS], [rE, sE]], alternative="two-sided")
    D.md += ["", "## F.2 Fisher's exact test of the replacement share", "",
             "Table: replaced and selected, silent against examined. Two-sided p "
             + D.c(f"{K}.fisher.p", p, "p") + "; sample odds ratio " + D.c(f"{K}.fisher.odds_ratio", orr, "stat")
             + " (silent over examined). Replacement shares: silent " + dS
             + ", examined " + dE + "; difference "
             + D.c(f"{K}.share_difference", rS / nS - rE / nE, "share") + " (silent minus examined)."]
    # the recorded reasons the inspection rule does not name come from the data and stay
    # in the path that writes the keys
    rec = sorted({r[0] for (r) in con.execute(f"select distinct skip_reason from {PS} where status <> 'selected' "
                                                f"and stratum in ('S', 'E')").fetchall()})
    unnamed = [w for w in rec if CLASS.get(w) is None]
    D.md += ["", "## F.3 Recorded reasons outside the four classes", "",
             "- **Recorded reasons in no class of the rule:** " + "; ".join(
                 f"\"{w}\" (silent " + D.c(f"{K}.unnamed.{re.sub(r'[^a-z0-9]+', '_', w.lower()).strip('_')}.S",
                                          con.execute(f"select count(*) from {PS} where stratum = 'S' and skip_reason = ?", [w]).fetchone()[0], "count")
                 + ", examined " + D.c(f"{K}.unnamed.{re.sub(r'[^a-z0-9]+', '_', w.lower()).strip('_')}.E",
                                       con.execute(f"select count(*) from {PS} where stratum = 'E' and skip_reason = ?", [w]).fetchone()[0], "count") + ")"
                 for w in unnamed) + ".",
             "", "## Sources", "", "Generated from build_log: " + m90.coverage(["code_sample"]) + "."]
    print(f"recorded reasons {rec}; in no class {unnamed}")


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
        stop(f"{len(moved)} key(s) would change (stop rule): {moved[:5]}")
    new, ver = D.write(md, csvp, "inspection_skips", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=["code_sample"])
    print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        stop("a key was versioned (stop rule)")
    print(f"runtime {time.time() - t0:.0f} s")
    disk_report(md.stat().st_size + csvp.stat().st_size)


if __name__ == "__main__":
    main()
