r"""The inspection's commit measure without the commits near an advisory, and the
medium-or-above share by size. Keys under inspect.* only; no existing key changes.

Run:   python -B scripts\99z_inspection.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results file; write nothing)
Force: ... --force

Packages: the 300 selected packages of Table R3.1 (scripts/42's packages(), imported unchanged). Commits: code_sample_commits (the
default branch, author dates 2023-01-01 to the 2026 cut-off). Advisories of a package: advisories_latest, not withdrawn,
naming the package (scripts/42's rule for matches_without_advisory).
5.1/5.2 A commit is near an advisory when its author date is within w days of an advisory's t_pub, before or after
    (|author_date - t_pub| <= w days; the reading of scripts/42's "more than 30 days from every t_pub"), w = 30 and 90.
    The near commits are removed from both counts of the package (commits and matching commits); per package the share of
    matching commits (undefined when no commit is left) and at least one match. The ratio silent (S) over examined (E) of the
    group means with its 95% bootstrap interval, by scripts/42's compare(): numpy default_rng(42) for the resamples and for
    the permutations, the four measures of Table R3.1 in 42's order (high-high rate, medium-or-above rate, then the two commit
    measures), so that each interval uses the draws of Table R3.1's row. Control: with nothing removed the replay gives
    code_sample.compare.match_share.* and code_sample.compare.any_match.* (ratio, low, high).
5.3 Lines of code (bandit's count, as Table R3.1): tercile cut points over the 300 packages pooled (numpy quantile, linear, at
    1/3 and 2/3); tercile 1 at or below the first cut, 3 above the second. Per group and tercile: packages, packages with at
    least one finding of medium or higher severity and confidence, share. Control: the packages with such a finding per
    group against code_sample.stratum.<S|E>.mm_any.packages.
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
    RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99z_inspection.py"
OUT = RESULTS / "robustness"
STEM = "inspection_view_inspection"
K = "inspect"
INPUTS = ["code_sample", "code_sample_findings", "code_sample_commits", "code_sample_population", "advisories_latest"]
WINDOWS = (30, 90)
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def newest(k):
    return newest_key(REG, k)


def control(label, key, value):
    rv = REG.get(newest(key), {}).get("value")
    ok = rv is not None and value is not None and same_value(rv, value)
    print(f"CONTROL {label}: computed {value!r}, against {key} {rv!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(f"{label}: {value!r} against {rv!r}")


def replay(m42, R, sub):
    """42's compare() over the four measures of Table R3.1 in order, with the commit measures taken from sub (package ->
    (match_share, any_match)) where given."""
    rng_b, rng_p = np.random.default_rng(m42.SEED), np.random.default_rng(m42.SEED)
    out = {}
    for k, _, _ in m42.MEASURES:
        def val(r):
            if k in ("match_share", "any_match") and sub is not None:
                return sub[r["package"]][0 if k == "match_share" else 1]
            return r[k]
        s = [val(r) for r in R if r["stratum"] == "S"]
        e = [val(r) for r in R if r["stratum"] == "E"]
        out[k] = m42.compare(s, e, rng_b, rng_p) + (m42.mean(s), m42.mean(e), sum(x is not None for x in s), sum(x is not None for x in e))
    return out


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
    m42 = _load("m42", "42_code_sample_tables.py")
    con = duck()
    con.execute("set timezone = 'UTC'")
    R = m42.packages(con)
    st = {r["package"]: r["stratum"] for r in R}
    PC, AL = read_table("code_sample_commits"), read_table("advisories_latest")
    adv = collections.defaultdict(list)
    for p, t in con.execute(f"select unnest(affected_packages), t_pub from {AL} where not withdrawn").fetchall():
        adv[p].append(t)
    commits = collections.defaultdict(list)
    for p, ad, m in con.execute(f"select package, author_date, matched from {PC} order by package, author_date, commit_hash").fetchall():
        if p in st:
            commits[p].append((ad, bool(m)))
    base = replay(m42, R, None)
    for k in ("match_share", "any_match"):
        for i, f in enumerate(("ratio", "low", "high")):
            control(f"replay, nothing removed: {k}.{f}", f"code_sample.compare.{k}.{f}", base[k][i])
    D = KeyDoc()
    D.md += ["# Inspection: commits near an advisory left out, and findings by size", "",
             f"Written by `{SCRIPT}`. Rules and controls are in the script's docstring. Groups as Table R3.1: "
             "the silent group S and the examined group E, from the 1,000 packages of largest reach at the 2026 cut-off."]
    rows, crow = [], []
    for w in WINDOWS:
        sub, rem = {}, collections.Counter()
        for r in R:
            p = r["package"]
            ts = adv.get(p, [])
            keep = [(ad, m) for ad, m in commits.get(p, []) if all(abs((ad - t).total_seconds()) > w * 86400 for t in ts)]
            gone = len(commits.get(p, [])) - len(keep)
            n, mm = len(keep), sum(m for _, m in keep)
            rem[(r["stratum"], "commits")] += gone
            rem[(r["stratum"], "matches")] += sum(m for _, m in commits.get(p, [])) - mm
            rem[(r["stratum"], "packages")] += gone > 0
            sub[p] = ((mm / n) if n else None, 1.0 if mm else 0.0)
        res = replay(m42, R, sub)
        kk = f"{K}.commits_away.w{w}"
        for g in ("S", "E"):
            crow.append([f"`{w}`", g, D.c(f"{kk}.{g}.commits_removed", rem[(g, "commits")], "count"),
                         D.c(f"{kk}.{g}.matches_removed", rem[(g, "matches")], "count"),
                         D.c(f"{kk}.{g}.packages_with_removal", rem[(g, "packages")], "count")])
        for k, lab, u in (("match_share", "share of commits matching a keyword", "share"), ("any_match", "at least one matching commit", "share")):
            ratio, lo, hi, p, reading, left, ms, me, ns, ne = res[k]
            rows.append([f"`{w}`", lab, D.c(f"{kk}.{k}.S_mean", ms, u), D.c(f"{kk}.{k}.E_mean", me, u),
                         D.c(f"{kk}.{k}.ratio", ratio, "stat") + " (" + D.c(f"{kk}.{k}.low", lo, "stat") + " to "
                         + D.c(f"{kk}.{k}.high", hi, "stat") + ")", D.c(f"{kk}.{k}.S_n", ns, "count"), D.c(f"{kk}.{k}.E_n", ne, "count")])
    D.table("Commits removed (within the window of an advisory's publication date, before or after)",
            ["window (days)", "group", "commits removed", "matching commits removed", "packages with a commit removed"], crow)
    D.table("The commit measures without the commits near an advisory; ratio S over E of the group means (95% bootstrap "
            "interval, Table R3.1's draws)", ["window (days)", "measure", "S mean", "E mean", "ratio S over E (95% interval)",
                                            "S packages with commits", "E packages with commits"], rows)
    # 5.3 size terciles
    loc = np.array([r["loc"] for r in R], dtype=float)
    c1, c2 = (float(x) for x in np.quantile(loc, [1 / 3, 2 / 3]))
    terc = lambda x: 1 if x <= c1 else 2 if x <= c2 else 3  # noqa: E731
    rows = []
    tot = collections.Counter()
    for t in (1, 2, 3):
        row = [str(t)]
        for g in ("S", "E"):
            rr = [r for r in R if r["stratum"] == g and terc(r["loc"]) == t]
            w_ = sum(1 for r in rr if r["mm"] > 0)
            tot[g] += w_
            row += [D.c(f"{K}.mm_by_size.t{t}.{g}.packages", len(rr), "count"), D.c(f"{K}.mm_by_size.t{t}.{g}.with_mm", w_, "count"),
                    D.c(f"{K}.mm_by_size.t{t}.{g}.share", w_ / len(rr) if rr else None, "share")]
        rows.append(row)
    for g in ("S", "E"):
        control(f"5.3 packages with a medium-or-above finding, {g}", f"code_sample.stratum.{g}.mm_any.packages", tot[g])
    D.md += ["", "### Packages with a finding of medium or higher severity and confidence, by tercile of lines of code", "",
             "Cut points over the 300 packages pooled: " + D.c(f"{K}.mm_by_size.cut1", c1, "count_median") + " and "
             + D.c(f"{K}.mm_by_size.cut2", c2, "count_median") + " lines of code."]
    D.table("By tercile of lines of code (1 the smallest)", ["tercile", "S packages", "S with a finding", "S share",
            "E packages", "E with a finding", "E share"], rows)
    keys_ = [c[0] for c in D.cells]
    bad = D.bad_displays() + len(keys_) - len(set(keys_)) + sum("@" in x for x in keys_)
    print(f"keys {len(keys_)}; display or key failures {bad}; control failures {len(FAILS)} {FAILS}; {time.time() - t0:.0f} s")
    for k, v, u, d in D.cells:
        print(f"    {k} = {d}")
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
    new, ver = D.write(md, csvp, "inspection_view", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")
    disk_report(md.stat().st_size + csvp.stat().st_size)


if __name__ == "__main__":
    main()
