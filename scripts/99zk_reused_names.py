r"""Reused package names: the long release gaps of BigQuery's distribution metadata against the silent packages.
Keys under reused_name.* (the other reused_name.* keys, from the local release tables, stay as written).

Run:   python -B scripts\99zk_reused_names.py
Check: ... --check

Input: data\raw\release_gaps\release_gaps.csv, the export of sql/release_gaps_report.sql on
bigquery-public-data.pypi.distribution_metadata, which keeps deleted releases and projects: one row per PEP 503 name with a
gap of more than 1,095 whole days between the first uploads of two consecutive versions, with the first upload, the largest
gap, the end of the last such gap and the release count. Read through study_rules.read_release_gaps by its SHA-256,
recorded in results/robustness/release_gaps_input.json on first sight and compared on every later run. The query
reads every upload to the day it ran, so a gap can end after the 2026 cut-off; and it gives only the last long gap of a name.
Sets: every package long silent or young silent at or above the 90th percentile at each cut-off date (scripts/90's
population() and states()); checked: those with a first upload in package_age.

Sign at cut-off C (Part R5): the package is in the file and its last long gap ends after its first upload and at or before C.
A package whose last long gap ends after C has no sign at C here; an earlier long gap ending before C, if any, is not in the
file (counted). Alternative age: the end of that gap. State at C under it, for a silent package (an examined package
keeps its state): a first upload less than five years (5 x 365.25 days) before C: young silent; otherwise long silent. A sign is no proof (Part R5): one maintainer
can resume a project after a pause.
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import hashlib
import importlib.util
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import DATA, RESULTS, UTC, V2023, V2026, KeyDoc, check_keydocs, duck, read_table, same_value, stop  # noqa: E402
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99zk_reused_names.py"
SRC = DATA / "raw" / "release_gaps" / "release_gaps.csv"
REC = RESULTS / "robustness" / "release_gaps_input.json"
OUT = RESULTS / "robustness"
STEM = "reused_names"
K = "reused_name"
INPUTS = ["dependents", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve", "package_age"]
CUTS = {"V2023": V2023, "V2026": V2026}
AGE = Ru.age_seconds()
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def reg(k):
    return REG[newest_key(REG, k)]["value"]


def ts(s):
    s = s.replace(" UTC", "")
    return dt.datetime.fromisoformat(s).replace(tzinfo=UTC)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    a = ap.parse_args()
    __import__("study_common").require_inputs(*INPUTS)
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    if not REC.exists() and a.check:
        stop("no recorded SHA-256 for the input; run without --check first")
    if not REC.exists():   # first sight: the SHA-256 is recorded before the one reader checks it
        body = SRC.read_bytes()
        h = hashlib.sha256(body).hexdigest()
        REC.write_text(json.dumps({"file": "data/raw/bigquery/release_gaps.csv", "sha256": h, "bytes": len(body),
                                   "rows": len(body.decode("utf-8").splitlines()) - 1,
                                   "query": "sql/release_gaps_report.sql",
                                   "recorded_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}, indent=1) + "\n", encoding="utf-8")
    # the export through the one reader, study_rules.read_release_gaps (its SHA-256,
    # the calendar rule, the release history on disk including the PyPI history of the names it could not settle)
    G = Ru.read_release_gaps()
    h, rows, gaps, settled = G["sha256"], G["rows"], G["gaps"], G["settled"]
    # a long release gap is more than three calendar years, decided from the
    # file's columns by study_rules.long_gap_calendar: exact for a name with two releases (the gap runs from the first upload
    # to the end of the gap); with more, from the end of the last gap and the export's lower bound of its length (more than
    # 1,095 whole days). A name the columns cannot settle (only a gap of exactly 1,096 days to the microsecond would not be
    # more than three calendar years) keeps the 1,095-day state; a name whose gap is not more than three calendar years
    # leaves the file's set.
    # a name the columns leave open is settled from the release dates on disk (releases_bq and
    # releases_pypi_api, one upload per version): the upload before the export's end is the gap's start, and the calendar
    # rule decides exactly (study_rules.settle_release_gaps, read by 99zj too); a name with no history on disk stays open
    # and keeps the 1,095-day state. A settled gap that is not long gives way to the last earlier long gap on disk, or the
    # name leaves the set.
    cal = {p_: s_["state"] for p_, s_ in settled.items()}
    cal_n = {"differing": sum(1 for x in cal.values() if x is False), "undetermined": sum(1 for x in cal.values() if x is None),
             "exact": sum(1 for p_, x in cal.items() if gaps[p_][3] == 2),
             "on_disk": sum(1 for s_ in settled.values() if s_["source"] == "history"),
             "on_disk_differs": sum(1 for s_ in settled.values() if s_["source"] == "history differs")}
    gaps = G["long"]
    con = duck()
    con.execute("set timezone = 'UTC'")
    m90 = _load("m90", "90_evidence_states.py")
    PA = read_table("package_age")
    fu = {p: t for p, t in con.execute(f"select package, first_upload_time from {PA}").fetchall()}
    pops = {v: m90.population(con, v) for v in CUTS}

    def sign(p, cut):
        g = gaps.get(p)
        return g is not None and g[0] < g[1] <= cut

    def alt(p, st, cut):
        if st not in ("long_silent", "young_silent") or not sign(p, cut):
            return st
        return "young_silent" if (cut - gaps[p][1]).total_seconds() < AGE else "long_silent"
    D = KeyDoc()
    D.md += ["# Reused package names", "",
             f"Written by `{SCRIPT}`. Rules in the script's docstring. Input `data/raw/release_gaps/release_gaps.csv` (saved in `data/raw/bigquery/`, moved unchanged), SHA-256 `{h}`, "
             + D.c(f"{K}.input_rows", len(rows), "count") + " names (BigQuery's distribution metadata, which keeps deleted releases). "
             "A gap of more than three years is a sign and no proof: one maintainer can resume a project after a pause.",
             "", "The long gap is more than three calendar years, decided from the file's columns: names whose "
             "state differs from the rule of more than 1,095 whole days " + D.c(f"{K}.calendar_rule.names_differing", cal_n["differing"], "count")
             + "; settled exactly (two releases) " + D.c(f"{K}.calendar_rule.names_exact", cal_n["exact"], "count")
             + "; not settled by the columns and settled exactly from the release dates on disk "
             + D.c(f"{K}.calendar_rule.names_settled_on_disk", cal_n["on_disk"], "count")
             + "; not settled, with a history on disk that does not hold the export's end of the gap "
             + D.c(f"{K}.calendar_rule.names_history_differs", cal_n["on_disk_differs"], "count")
             + "; not settled, so kept in the 1,095-day state (only a last gap of exactly 1,096 days would differ) "
             + D.c(f"{K}.calendar_rule.names_undetermined", cal_n["undetermined"], "count") + "."]
    trows, named = [], {}
    for v, cut in CUTS.items():
        P, thr = pops[v]
        msk = [(str(p), str(st)) for p, r, pr, st in zip(P["package"], P["reach"], P["present"], P["state"]) if pr and r >= thr["p90"]]
        units = len(msk)
        sil = [(p, st) for p, st in msk if st in ("long_silent", "young_silent")]
        chk = [x for x in sil if fu.get(x[0]) is not None]
        sg = [x for x in chk if sign(x[0], cut)]
        later = [x for x in chk if x[0] in gaps and gaps[x[0]][1] > cut]
        ls_now = sum(st == "long_silent" for _, st in msk)
        ls_alt = sum(alt(p, st, cut) == "long_silent" for p, st in msk)
        if ls_now != reg(f"states.p90.{v}.long_silent"):
            FAILS.append(f"{v}: long silent {ls_now}")
        moves = sum(1 for p, st in sg if alt(p, st, cut) != st)
        k = f"{K}.{v}"
        trows.append([v[1:], D.c(f"{k}.silent", len(sil), "count"), D.c(f"{k}.checked", len(chk), "count"),
                      D.c(f"{k}.sign", len(sg), "count"), D.c(f"{k}.sign.long_silent", sum(st == "long_silent" for _, st in sg), "count"),
                      D.c(f"{k}.long_to_young", moves, "count"), D.c(f"{k}.gap_ends_after_cutoff", len(later), "count"),
                      D.c(f"{k}.long_silent", ls_now, "count"), D.c(f"{k}.long_silent.alt", ls_alt, "count"),
                      D.c(f"{k}.long_silent.share.now", ls_now / units, "share"), D.c(f"{k}.long_silent.share.alt", ls_alt / units, "share")])
        for p, st in sg:
            named.setdefault(p, []).append(f"{v[1:]}: {st.replace('_', ' ')} to {alt(p, st, cut).replace('_', ' ')}")
    D.table("Silent packages at or above the 90th percentile (long or young silent): checked, with the sign at the cut-off "
            "date, and the long-silent share under the alternative age", ["cut-off", "silent packages", "checked", "with the sign",
            "of which long silent", "long silent to young silent", "last long gap ends after the cut-off (no sign here)",
            "long silent, as built", "long silent, alternative age", "long-silent share, as built", "long-silent share, alternative age"], trows)
    lst = []
    for p in sorted(set(named)):
        f_, e_, g_, n_ = gaps[p]
        lst.append([f"`{p}`", f"{f_:%Y-%m-%d}", f"{e_:%Y-%m-%d}", str(g_), str(n_), "; ".join(named.get(p, [])) or "product component"])
    D.table("Every package of the sets with the sign (first upload, end of the last long gap, largest gap in days, releases)",
            ["package", "first upload", "first upload after the last long gap", "largest gap (days)", "releases",
             "state at or above the 90th percentile, as built to alternative age"], lst)
    keys_ = [x[0] for x in D.cells]
    bad = D.bad_displays() + len(keys_) - len(set(keys_))
    for k, v_, u, d in D.cells:
        print(f"    {k} = {d}")
    print(f"listed packages {len(lst)}; keys {len(keys_)}; failures {bad}; control failures {FAILS}")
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
        stop("checks failed; nothing written")
    new, ver = D.write(md, csvp, "reused_names_view", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")


if __name__ == "__main__":
    main()
