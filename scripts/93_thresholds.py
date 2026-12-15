r"""Threshold stability of the weak class and the evidence states. No existing
key, table or script changes.

Run:   python -B scripts\93_thresholds.py
Check: ... --check   (recompute in memory; compare every key with the registry; write no file; make the folder results/evidence when absent)
Force: ... --force   (overwrite this script's own results files; registry keys are appended or reused, never changed)

Populations: the p90 unit sets at both cut-off dates (packages of the snapshot at or above the 90th percentile of reach;
the reach threshold does not move). States and classes as in
scripts/90_evidence_states.py (imported; its SQL with the thresholds as parameters): weak (examined with a
clause, or long silent), not assessed (young silent, with or without a gap clause), strong (examined, no clause).

Thresholds, changed one at a time, the others as specified:
  long-silent age       3, 5 (specified), 7 years (5 x 365.25 days is the specified boundary; y x 365.25 days here)
  slow link             median lag above 7, 14 (specified), 30 days
  unscored              no score from any source within 14, 30 (specified), 60 days of publication (the advisory counts
                        only when both its own publication date and t_pub lie that many days or more before the cut-off, the specified rule's censoring)
  widened range         on (specified), off
Extremes (reading fixed here, before any result was read): all strictest = each threshold at the value
that makes its clause hold most often (age 3, slow link 7, unscored 14, widened on); all most lenient = each at the value
that makes it hold least often (age 7, slow link 30, unscored 60, widened off).
Per variant: the weak share of the assessed units (weak and strong; not assessed left out); the share of units whose class (weak, not assessed, strong) equals the
specified one; Cohen's kappa of the three-class assignment against the specified one; the four states. Control: the
specified run reproduces the keys of scripts/90_evidence_states.py.
For the age variants 3 and 7 years at the 2026 cut-off date, also the long-silent share,
thresholds.<age3|age7>.V2026.long_silent.share = .long_silent over .units of the same row (long_silent_share);
controls: the share equals that quotient, and the units equal measures.T4.V2026.above_p90 in the registry.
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
    RESULTS, UTC, KEY_DESCRIPTIONS, KeyDoc, check_keydocs, current_build_log, disk_report, duck, free_memory_bytes,
    missing_input, other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m90 = _load("m90", "90_evidence_states.py")

SCRIPT = "scripts/93_thresholds.py"
OUTDIR = RESULTS / "evidence"
STEM = "thresholds_report"
INPUTS = ["dependents", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve", "package_age",
]
SPEC = {"age": 5, "lag": 14, "uns": 30, "widen": True}
VARIANTS = [("specified", "as specified", {}),
            ("age3", "long-silent age 3 years", {"age": 3}), ("age7", "long-silent age 7 years", {"age": 7}),
            ("lag7", "slow link above 7 days", {"lag": 7}), ("lag30", "slow link above 30 days", {"lag": 30}),
            ("uns14", "unscored at 14 days", {"uns": 14}), ("uns60", "unscored at 60 days", {"uns": 60}),
            ("widen_off", "widened-range clause off", {"widen": False}),
            ("strictest", "all strictest (3 years, 7, 14 days, widened on)", {"age": 3, "lag": 7, "uns": 14, "widen": True}),
            ("lenient", "all most lenient (7 years, 30, 60 days, widened off)", {"age": 7, "lag": 30, "uns": 60, "widen": False})]
CLASSES = ["weak", "not assessed", "strong"]
STATES = ["examined_strong", "examined_gap", "long_silent", "young_silent", "young_silent_gap", "silent_no_first_upload"]
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
CONTROL_FAILS: list = []


def newest(k: str) -> str:
    return newest_key(REG, k)


def control(label: str, key: str, value) -> bool:
    kk = newest(key)
    if kk not in REG:
        stop(f"control key {key} is not in the registry (scripts/90_evidence_states.py must run first)")
    ok = same_value(REG[kk]["value"], value)
    print(f"CONTROL {label}: recomputed {value!r} | registry {kk} = {REG[kk]['value']!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        CONTROL_FAILS.append(label)
    return ok


def weak_share(classes):
    """Weak share over assessed packages
    (weak + strong; not assessed left out of the denominator)."""
    w = sum(1 for x in classes if x == "weak")
    a = sum(1 for x in classes if x in ("weak", "strong"))
    return None if not a else w / a


def long_silent_share(states) -> float | None:
    """The long-silent share of a unit set, the units in state long_silent over all units of
    the set (the count `.long_silent` over `.units` of the same variant and cut-off date); None when the set is empty."""
    n = len(states)
    return None if not n else sum(1 for x in states if x == "long_silent") / n


# the variants and the cut-off date whose long-silent share is a key (the sensitivity table)
SHARE_VARIANTS = ("age3", "age7")
SHARE_VINTAGE = "V2026"
for _t, _y in (("age3", 3), ("age7", 7)):
    KEY_DESCRIPTIONS[f"thresholds.{_t}.{SHARE_VINTAGE}.long_silent.share"] = (
        f"the long-silent share of the p90 unit set at the 2026 cut-off date with the long-silent "
        f"age threshold at {_y} years (the other thresholds as specified): the units in state long silent "
        f"(thresholds.{_t}.{SHARE_VINTAGE}.long_silent) over the units of the set "
        f"(thresholds.{_t}.{SHARE_VINTAGE}.units, equal to measures.T4.V2026.above_p90). Written by script 93.")


def coverage(tables: list[str]) -> str:
    log = current_build_log()
    return "; ".join(f"`{t}` (build_log: {log[t]['rows']:,} rows, built {log[t]['built_at']:%Y-%m-%d %H:%M} UTC by "
                     f"{log[t]['script']}, content checksum {log[t]['checksum_content']})" for t in tables)


from study_stats import cohen_kappa  # noqa: E402  (one copy of each helper)
from study_render import newest_key  # noqa: E402  (one rule)


def kappa(a: np.ndarray, b: np.ndarray) -> float | None:
    return cohen_kappa(a, b, CLASSES)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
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
    D.md += ["# Threshold stability", "",
             f"Written by `{SCRIPT}`. Every new number is a registry key. Thresholds, extremes and measures are "
             "defined in the script's docstring; parameters are in code spans; the sources are at the end.", "",
             "Reading of the extremes, fixed before any result was read: all strictest takes each threshold at the value "
             "that makes its clause hold most often (age `3` years, slow link above `7` days, unscored at `14` days, widened "
             "range on); all most lenient takes the opposite (`7` years, `30` days, `60` days, widened off)."]
    res = {}
    for name, lab, ch in VARIANTS:
        p = {**SPEC, **ch}
        res[name] = {}
        for v in ("V2023", "V2026"):
            P, thr = m90.population(con, v, p["age"], p["lag"], p["uns"], p["widen"])
            msk = P["present"] & (P["reach"] >= thr["p90"])
            pk = P["package"][msk]
            st = P["state"][msk]
            cl = np.array([m90.CLASS_OF[x] for x in st], dtype=object)
            order = np.argsort(pk)
            res[name][v] = {"pk": pk[order], "st": st[order], "cl": cl[order]}
        print(f"{name}: computed ({time.time() - t0:.1f} s)")
    # control: the specified run against the keys of scripts/90_evidence_states.py
    for v in ("V2023", "V2026"):
        cnt = collections.Counter(res["specified"][v]["st"])
        for x in STATES:
            control(f"specified p90 {v} {x}", f"states.p90.{v}.{x}", cnt.get(x, 0))
    rows, srows = [], []
    for name, lab, ch in VARIANTS:
        for v in ("V2023", "V2026"):
            r, s = res[name][v], res["specified"][v]
            if not np.array_equal(r["pk"], s["pk"]):
                CONTROL_FAILS.append(f"{name} {v}: unit set differs from the specified one")
                continue
            n = len(r["pk"])
            k = f"thresholds.{name}.{v}"
            cnt = collections.Counter(r["st"])
            ccl = collections.Counter(r["cl"])
            same = float((r["cl"] == s["cl"]).mean())
            kp = kappa(r["cl"], s["cl"])
            rows.append([lab, m90.VLAB[v], D.c(f"{k}.units", n, "count"),
                         D.c(f"{k}.weak_share", weak_share(r["cl"]), "share"),
                         D.c(f"{k}.not_assessed_share", ccl.get("not assessed", 0) / n, "share"),
                         D.c(f"{k}.strong_share", ccl.get("strong", 0) / n, "share"),
                         D.c(f"{k}.class_unchanged_share", same, "share"), D.c(f"{k}.kappa", kp, "stat"),
                         D.c(f"{k}.moved", int((r["cl"] != s["cl"]).sum()), "count")]
                        + [D.c(f"{k}.{x}", cnt.get(x, 0), "count") for x in ("examined_strong", "examined_gap", "long_silent", "young_silent")])
            if name in SHARE_VARIANTS and v == SHARE_VINTAGE:
                sh = long_silent_share(r["st"])
                if sh is None or abs(sh - cnt.get("long_silent", 0) / n) > 1e-12:
                    CONTROL_FAILS.append(f"{name} {v}: long-silent share differs from its count over its units")
                u = REG.get(newest("measures.T4.V2026.above_p90"), {}).get("value")
                ok_u = u == n
                print(f"CONTROL {name} {v} units {n:,} equal to measures.T4.V2026.above_p90 {u!r} [{'ok' if ok_u else 'FAIL'}]")
                if not ok_u:
                    CONTROL_FAILS.append(f"{name} {v}: units {n} differ from measures.T4.V2026.above_p90 {u!r}")
                srows.append([lab, m90.VLAB[v], D.c(f"{k}.long_silent.share", sh, "share")])
            if cnt.get("young_silent_gap", 0) or cnt.get("silent_no_first_upload", 0):
                print(f"NOTE {name} {v}: young silent with a gap clause {cnt.get('young_silent_gap', 0)}, silent without a first "
                      f"upload {cnt.get('silent_no_first_upload', 0)}")
    D.md += ["", "## Units of material exposure (p90) by threshold", "",
             "Base: the packages at or above the 90th percentile of reach at each cut-off date (Table `3`'s p90 population; "
             "no package excluded). Class under the rule: weak, not assessed (young silent), strong (examined, no clause). "
             "Unchanged share and kappa compare each unit's class with its class under the specified thresholds."]
    D.table("Weak share, class agreement and evidence states, p90 unit sets",
            ["thresholds", "cut-off date", "units", "weak share", "not-assessed share", "strong share",
             "class unchanged (share)", "Cohen's kappa", "units whose class changed", "examined, no clause",
             "examined, a clause", "long silent", "young silent"], rows)
    D.md += ["", "Long-silent share under the two age thresholds of the sensitivity table: the "
             "long-silent units over all units of the same row of the table above (its columns long silent and units)."]
    D.table("Long-silent share of the p90 unit set by age threshold", ["thresholds", "cut-off date", "long-silent share"], srows)
    D.md += ["", "## Sources", "", "Generated from build_log: " + coverage(INPUTS) + "."]
    print(f"\ncomputed in {time.time() - t0:.1f} s")
    keys = [c[0] for c in D.cells]
    existing = [k for k in keys if k in REG]
    bad = D.bad_displays()
    print(f"CHECK displays differing from their values: {bad}")
    print(f"CHECK duplicate keys: {len(keys) - len(set(keys))}")
    print(f"CHECK control lines failed: {len(CONTROL_FAILS)} {CONTROL_FAILS[:5]}")
    print(f"keys: {len(keys):,}; already in the registry: {len(existing)}")
    nfail = bad + len(keys) - len(set(keys)) + len(CONTROL_FAILS)
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        sys.exit(2 if nfail or rc else 0)
    if nfail:
        stop(f"{nfail} check(s) failed; nothing written")
    if existing and not a.force:
        stop(f"{len(existing)} key(s) exist in the registry already; a first run writes new keys only")
    would_change = [k for k, v, u, d in D.cells if k in REG and not (
        (REG[newest(k)]["value"] == v or same_value(REG[newest(k)]["value"], v)) and REG[newest(k)].get("display") == d)]
    if would_change:
        lifted_stop(f"{len(would_change)} key(s) would change in the registry (stop rule): {would_change[:5]}", "")
    built_at = dt.datetime.now(UTC).isoformat()
    new, ver = D.write(md, csv, "p4", SCRIPT, built_at, inputs=INPUTS)
    print(f"written {md.relative_to(RESULTS.parent).as_posix()} ({md.stat().st_size:,} B), {csv.name} ({csv.stat().st_size:,} B)")
    print(f"registry.json: {new:,} keys appended, {ver:,} versioned")
    if ver:
        lifted_stop(f"{ver} key(s) versioned: a merge changed an existing key (stop rule)", "")
    print(f"runtime {time.time() - t0:.1f} s")
    disk_report(md.stat().st_size + csv.stat().st_size)


if __name__ == "__main__":
    main()
