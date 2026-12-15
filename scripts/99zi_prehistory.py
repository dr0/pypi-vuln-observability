r"""Events dated before the version history (15 February 2022), the record of the day before dated
from the advisory's own fields. Keys under events.prehistory.*; Table 4 and Table R4.1 are not changed.

Run:   python -B scripts\99zi_prehistory.py
Check: ... --check

Events: the rows of events_prior_state (both groups). Kind (Section 4.4): known, named and scored high or critical;
judged negligible, named and scored low or medium; unknown known, not named, or named and unscored.
Held days under the rule: the event day less the earliest published time of the advisories carrying the CVE. Kinds and held days of the other events are
as built. Table 4's state shares count the events after the 2023 cut-off, of which none is dated before 2022-02-15; they are
counted to show it. Controls: the present kinds and held days against events_prior.kinds.kev.* and events_prior.held.kev.*.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import RESULTS, UTC, V2026, KeyDoc, check_keydocs, duck, read_table, same_value, stop  # noqa: E402
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99zi_prehistory.py"
OUT = RESULTS / "robustness"
STEM = "table6_prehistory_rule"
K = "events.prehistory"
INPUTS = ["events_prior_state", "advisory_revisions", "nvd_cve"]
START = Ru.REPO_START_DT.date()
KINDS = ["known", "judged negligible", "unknown known"]
KSLUG = {"known": "known", "judged negligible": "judged_negligible", "unknown known": "unknown_known"}
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def reg(k):
    return REG[newest_key(REG, k)]["value"]


def control(label, key, value):
    rv = reg(key)
    ok = same_value(rv, value)
    print(f"CONTROL {label}: computed {value!r}, against {key} {rv!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(label)


def is_prehistory_day(day: dt.date) -> bool:
    """The record of the day before lies before 15 February 2022 when day <= START."""
    return day <= START


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    a = ap.parse_args()
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    con = duck()
    con.execute("set timezone = 'UTC'")
    SU, AR, NV = read_table("events_prior_state"), read_table("advisory_revisions"), read_table("nvd_cve")
    ev = con.execute(f"select event_class, cve_id, package, event_day, kind, days_held_before_event, score_category_before, "
                     f"prior_vintage from {SU} order by event_class, event_day, cve_id, package").fetchall()
    kev = [e for e in ev if e[0] == "kev"]
    for kd in KINDS:
        control(f"present KEV kind {kd}", f"events_prior.kinds.kev.{KSLUG[kd]}", sum(e[4] == kd for e in kev))
    control("present KEV held median", "events_prior.held.kev.median", float(np.median([e[5] for e in kev])))
    control("present KEV held not positive", "events_prior.held.kev.not_positive", sum(e[5] <= 0 for e in kev))
    D = KeyDoc()
    D.md += ["# Events before the version history, dated from the advisory's own fields", "",
             f"Written by `{SCRIPT}`. Rules in the script's docstring. Table 4 and Table R4.1 are not changed here."]
    new_kind, new_held, rows = {}, {}, []
    for e in ev:
        cls, cve, pkg, day, kind, held, cat, pv = e
        if not is_prehistory_day(day):
            continue
        advs = con.execute(f"select ghsa_id, min(published), arg_max(withdrawn, commit_time), arg_max(affected_packages, commit_time) "
                           f"from {AR} where list_contains(cve_ids, ?) and commit_time <= timestamptz '{V2026.isoformat()}' group by 1 "
                           f"order by 2", [cve]).fetchall()
        dstart = dt.datetime.combine(day, dt.time(0, 0), UTC)
        live = [x for x in advs if x[1] < dstart and (x[2] is None or x[2] >= dstart)]
        named = [x for x in live if pkg in (x[3] or [])]
        nv = con.execute(f"select nvd_published, first_cvss_time_any, first_cvss_time_nist from {NV} where cve_id = ?", [cve]).fetchone()
        scored = nv is not None and nv[1] is not None and nv[1] < dstart
        k2 = ("unknown known" if not named or not scored else "known" if cat in ("high", "critical") else
              "judged negligible")
        pub = min(x[1] for x in advs) if advs else None
        h2 = (dstart - pub).total_seconds() / 86400 if pub else held
        new_kind[(cls, cve, pkg)], new_held[(cls, cve, pkg)] = k2, h2
        rows.append([cls, cve, f"`{pkg}`", str(day), ", ".join(f"{x[0]} published {x[1]:%Y-%m-%d}" for x in advs) or "none",
                     "yes" if named else "no", f"{cat} ({'NIST ' + format(nv[2], '%Y-%m-%d') if nv and nv[2] else 'no NIST score'})" if scored else "no",
                     kind, k2, D.c(f"{K}.held.{cve}.{pkg}", h2, "days")])
    D.table("Every event dated before 15 February 2022", ["group", "CVE", "package", "event day", "advisories carrying the CVE",
            "named the day before (advisory's fields)", "scored the day before", "kind as built", "kind under the rule",
            "held days under the rule"], rows)
    D.md += ["", "Events dated before 15 February 2022: KEV listings " + D.c(f"{K}.kev.events", sum(k[0] == "kev" for k in new_kind), "count")
             + ", severe late links " + D.c(f"{K}.severe_late.events", sum(k[0] == "severe_late" for k in new_kind), "count")
             + "; with a case or state at the 2023 cut-off (Table 4's state shares): "
             + D.c(f"{K}.with_prior_case", sum(1 for e in ev if (e[0], e[1], e[2]) in new_kind and e[7] == "V2023"), "count")
             + ", so Table 4's state shares do not move."]
    rows = []
    for kd in KINDS:
        now = sum(e[4] == kd for e in kev)
        rule = sum(new_kind.get((e[0], e[1], e[2]), e[4]) == kd for e in kev)
        rows.append([kd, D.c(f"{K}.kev.kind.{KSLUG[kd]}.as_built", now, "count"), D.c(f"{K}.kev.kind.{KSLUG[kd]}.rule", rule, "count"),
                     D.c(f"{K}.kev.kind.{KSLUG[kd]}.rule.share", rule / len(kev), "share")])
    D.table("Kinds of the KEV listings, as built and under the rule", ["kind", "as built", "under the rule", "share under the rule"], rows)
    hb = [e[5] for e in kev]
    hr = [new_held.get((e[0], e[1], e[2]), e[5]) for e in kev]
    nadv = sum(1 for e in kev if e[3] >= START and e[5] <= 0)
    D.md += ["", "Held days of the KEV listings: median as built " + D.c(f"{K}.kev.held.median.as_built", float(np.median(hb)), "days")
             + ", under the rule " + D.c(f"{K}.kev.held.median.rule", float(np.median(hr)), "days") + "; listings whose first advisory "
             "came on or after the KEV date, as built " + D.c(f"{K}.kev.not_positive.as_built", sum(h <= 0 for h in hb), "count")
             + ", under the rule " + D.c(f"{K}.kev.not_positive.rule", sum(h <= 0 for h in hr), "count")
             + ". KEV listings dated from 15 February 2022 for which the record held no advisory the day before: "
             + D.c(f"{K}.kev.from_history_start.no_advisory", nadv, "count") + "."]
    keys_ = [c[0] for c in D.cells]
    bad = D.bad_displays() + len(keys_) - len(set(keys_))
    for k, v, u, d in D.cells:
        print(f"    {k} = {d}")
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [D] for c in _d.cells], SCRIPT, a.table_out))
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or FAILS else 0)
    if bad or FAILS:
        stop(f"checks failed; nothing written {FAILS}")
    new, ver = D.write(md, csvp, "prehistory_view", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")


if __name__ == "__main__":
    main()
