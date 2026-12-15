"""Never examined, table never_examined, both vintages,
three reach thresholds.

Run:   python -B scripts\\17_never_examined.py
Check: ... --check   (checks on the existing table and files)
Force: ... --force   (rebuild never_examined.parquet and the result files)

Rule (never_examined): per vintage (V2023, V2026) and threshold kind,
packages present in dependents at that snapshot with n_dependents_transitive at or above
the threshold; not examined at the vintage: no reviewed revision at or before the vintage of an
advisory that is reviewed and not withdrawn at the vintage names the package (normalised name
against every entry of affected_packages of those revisions in advisory_revisions; a package named only by unreviewed revisions, or only by advisories
withdrawn or never reviewed by the vintage, is never examined); and first_upload_time in
package_age at least five years (5 x 365.25 days) before the vintage. The examined rule, the age and the thresholds come from the one copy of the rules
(scripts/study_rules.py: examined_sql, age_cut_sql, reach_threshold).
Threshold kinds:
  p90      the 90th percentile (linear interpolation) among packages present,
           the measure and the threshold of the case assignment rule
  p99      the 99th percentile, same method (addition)
  top1000  the n_dependents_transitive of the 1,000th package by reach; ties at the
           threshold included (addition)
All set operations in DuckDB.

Writes results/never_examined_lists_<vintage>.md (p90) and results/never_examined_lists_by_threshold_<kind>_<vintage>.md
(p99, top1000): the full list when at most 500 rows; otherwise the full list goes to
data\\exports\\ and the top 100 by reach to results/. results/never_examined_lists.json holds the
counts (p90 fields at the top level of each vintage, every kind under "by_kind").

Checks that must be 0:
  - listed packages named by an examining advisory (reviewed, not withdrawn by the vintage) at a reviewed revision
    at or before the vintage, recomputed independently (names read from the raw affected_json, normalised)
  - listed packages younger than five years, or without a first_upload_time
  - listed packages below their threshold
  - counts in the files differing from the table, per vintage and kind
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import missing_input, require_inputs  # noqa: E402  (one line for a missing input)
from study_common import (  # noqa: E402
    PARQUET, RESULTS, UTC, V2023, V2026, append_build_log, assert_unchanged, current_build_log, disk_report, duck,
    normalise_pypi, other_tables_snapshot, register_view, stop, table_fingerprint,
)
import study_rules as Ru  # noqa: E402  (one copy of each rule)

TABLE = "never_examined"
OUT = PARQUET / f"{TABLE}.parquet"
SCRIPT = "scripts/17_never_examined.py"
EXPORTS = PARQUET.parent / "exports"
VINTAGES = {"V2023": V2023, "V2026": V2026}
KINDS = ["p90", "p99", "top1000"]
FULL_MAX = 500
INPUTS = ["dependents", "advisory_revisions", "package_age"]
JSON = RESULTS / "never_examined_lists.json"


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def md_path(v, kind):
    return RESULTS / (f"never_examined_lists_{v}.md" if kind == "p90" else f"never_examined_lists_by_threshold_{kind}_{v}.md")


def threshold(con, v, kind) -> float:
    # the percentiles over the packages with at least one dependent on that day
    # study_rules.reach_threshold
    return Ru.reach_threshold(con, f"(select n_dependents_transitive n from {P('dependents')} where snapshot_role = '{v}')", kind)


def build(con, built_at) -> dict:
    stats, parts = {}, []
    for v, vt in VINTAGES.items():
        ts = vt.isoformat()
        # a package is examined at the vintage when an advisory that is not withdrawn by the
        # vintage (its latest revision at or before it carries no withdrawn time at or before it) and has a reviewed
        # revision at or before it names the package at a reviewed revision at or before the vintage; a package whose
        # only advisories are withdrawn or unreviewed is never examined
        # the examined rule of study_rules (examined_sql)
        # and its age rule (age_cut_sql)
        T = Ru.ts(vt)
        named = Ru.examined_sql(P('advisory_revisions'), T)
        age_ok = f"g.first_upload_time <= {Ru.age_cut_sql(T)}"
        n_present = con.execute(f"select count(*) from {P('dependents')} where snapshot_role = '{v}'").fetchone()[0]
        for kind in KINDS:
            thr = threshold(con, v, kind)
            base = (f"from {P('dependents')} d left join {P('package_age')} g using (package) "
                    f"where d.snapshot_role = '{v}' and d.n_dependents_transitive >= {thr}")
            parts.append(f"select d.package, '{v}' as vintage, '{kind}' as threshold_kind, {thr}::double as threshold, "
                         f"d.n_dependents_transitive, d.n_dependents_direct, g.first_upload_time, "
                         f"epoch(timestamptz '{ts}' - g.first_upload_time) / 86400.0 / 365.25 as age_years "
                         f"{base} and d.package not in {named} and {age_ok}")
            q = lambda w: con.execute(f"select count(*) {base} and {w}").fetchone()[0]  # noqa: E731
            stats[(v, kind)] = {"threshold": thr, "packages_present": n_present, "above_p90": q("true"),
                                "above_with_advisory": q(f"d.package in {named}"),
                                "above_no_advisory_under_five_years_or_no_age":
                                    q(f"d.package not in {named} and not coalesce({age_ok}, false)"),
                                "above_without_package_age": q("g.package is null")}
    tmp = OUT.with_suffix(".tmp")
    con.execute(f"copy (select *, timestamptz '{built_at.isoformat()}' as built_at from ({' union all '.join(parts)}) "
                f"order by vintage, threshold_kind, n_dependents_transitive desc, package) "
                f"to '{tmp.as_posix()}' (format parquet, compression zstd)")
    tmp.replace(OUT)
    return stats


def write_files(con, stats):
    out = {}
    for (v, kind), s in stats.items():
        rows = con.execute(f"select package, n_dependents_transitive, n_dependents_direct, first_upload_time, "
                           f"round(age_years, 2) from {P(TABLE)} where vintage = '{v}' and threshold_kind = '{kind}' "
                           f"order by n_dependents_transitive desc, package").fetchall()
        tot = sum(r[1] for r in rows)
        share = (len(rows) / s["above_p90"]) if s["above_p90"] else None
        label = {"p90": "the 90th percentile", "p99": "the 99th percentile",
                 "top1000": "the reach of the 1,000th package (ties included)"}[kind]
        head = (f"# Never examined, {v}, threshold {kind} ({'the measure' if kind == 'p90' else 'an added threshold'})\n\n"
                f"Written by {SCRIPT}. Population: packages present in dependents at the {v} snapshot "
                f"({s['packages_present']:,}); at or above {label} of n_dependents_transitive ({s['threshold']:g}): "
                f"{s['above_p90']:,}. Of these: examined (named by an advisory that is reviewed and not withdrawn by the vintage, "
                f"at a reviewed revision at or before it) "
                f"{s['above_with_advisory']:,}; without one but younger than five years or without a first upload in "
                f"package_age {s['above_no_advisory_under_five_years_or_no_age']:,}; never examined {len(rows):,} (share "
                f"of packages above the threshold {'undefined' if share is None else f'{share:.4f}'}), sum of their "
                f"transitive dependents {tot:,}. Packages above the threshold without a package_age row: "
                f"{s['above_without_package_age']:,}.\n\n")
        tab = ["| package | n_dependents_transitive | n_dependents_direct | first_upload_time | age_years |",
               "| --- | --- | --- | --- | --- |"]
        fmt = lambda r: f"| {r[0]} | {r[1]:,} | {r[2]:,} | {r[3]:%Y-%m-%d} | {r[4]} |"  # noqa: E731
        if len(rows) <= FULL_MAX:
            body = "Listed in full.\n\n" + "\n".join(tab + [fmt(r) for r in rows])
        else:
            EXPORTS.mkdir(parents=True, exist_ok=True)
            cp = EXPORTS / (f"never_examined_lists_{v}.csv" if kind == "p90" else f"never_examined_lists_by_threshold_{kind}_{v}.csv")
            with open(cp, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["package", "n_dependents_transitive", "n_dependents_direct", "first_upload_time", "age_years"])
                w.writerows([(r[0], r[1], r[2], r[3].isoformat(), r[4]) for r in rows])
            body = (f"Full list ({len(rows):,} rows) in `{cp}`. The 100 largest by reach:\n\n"
                    + "\n".join(tab + [fmt(r) for r in rows[:100]]))
        md_path(v, kind).write_text(head + body + "\n", encoding="utf-8")
        rec = {"count": len(rows), "share_of_above_p90": share, "sum_dependents": tot, **s}
        out.setdefault(v, {"by_kind": {}})["by_kind"][kind] = rec
        if kind == "p90":
            out[v].update(rec)
        print(f"{v} {kind}: threshold {s['threshold']:g}; above {s['above_p90']:,}; with advisory {s['above_with_advisory']:,}; "
              f"never examined {len(rows):,} (share {share:.4f}); sum of dependents {tot:,}; "
              f"top ten {[(r[0], r[1]) for r in rows[:10]]}")
    return out


def run_checks(con) -> int:
    t = P(TABLE)
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    for v, vt in VINTAGES.items():
        ts = vt.isoformat()
        # recomputed in Python from the raw affected JSON (a second path), under the definition:
        # names of every reviewed revision at or before the vintage, kept
        # for advisories not withdrawn by the vintage (latest revision's withdrawn time) with a reviewed revision at or
        # before it; all names kept apart to count the moves
        names, names_any, last, rev = set(), set(), {}, collections.defaultdict(bool)
        per = collections.defaultdict(set)
        for g, ct, rv, wd, aj in con.execute(f"select ghsa_id, commit_time, reviewed, withdrawn, affected_json from "
                                             f"{P('advisory_revisions')} where commit_time <= timestamptz '{ts}' "
                                             f"order by ghsa_id, commit_time, commit_sha").fetchall():
            last[g] = wd
            rev[g] = rev[g] or bool(rv)
            for e in json.loads(aj or "[]"):
                nm = normalise_pypi((e.get("package") or {}).get("name") or "")
                if rv:   # the naming revision itself reviewed
                    per[g].add(nm)
                names_any.add(nm)
        for g, ns in per.items():
            if rev[g] and (last[g] is None or last[g] > vt):
                names |= ns
        for kind in KINDS:
            w = f"vintage = '{v}' and threshold_kind = '{kind}'"
            listed = {r[0] for r in con.execute(f"select package from {t} where {w}").fetchall()}
            check(f"{v} {kind}: listed packages named by an examining advisory (reviewed, not withdrawn by the vintage) at or "
                  f"before the vintage (recomputed)", len(listed & names))
            print(f"REPORTED {v} {kind}: listed packages named only by withdrawn or unreviewed advisories (never examined "
                  f"since): {len(listed & (names_any - names))} {sorted(listed & (names_any - names))}")
            check(f"{v} {kind}: listed packages younger than five years or without first_upload_time", con.execute(
                f"select count(*) from {t} where {w} and (first_upload_time is null or age_years < 5)").fetchone()[0])
            thr = threshold(con, v, kind)
            check(f"{v} {kind}: listed packages below the threshold ({thr:g})", con.execute(
                f"select count(*) from {t} where {w} and n_dependents_transitive < {thr}").fetchone()[0])
            p = md_path(v, kind)
            if p.exists():
                n_file = int(p.read_text(encoding="utf-8").split("never examined ")[1].split(" ")[0].replace(",", ""))
                check(f"{v} {kind}: count in {p.name} minus table rows", n_file - len(listed))
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    log = current_build_log()
    miss = [t for t in INPUTS if t not in log]
    if miss:
        missing_input(miss[0])
    con = duck()
    if a.check:
        fails = run_checks(con)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    before = other_tables_snapshot({TABLE})
    built_at = dt.datetime.now(UTC)
    stats = build(con, built_at)
    out = write_files(con, stats)
    JSON.write_text(json.dumps(out, indent=1, default=str) + "\n", encoding="utf-8")
    fails = run_checks(con)
    con.close()
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    nbytes = OUT.stat().st_size
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, content checksum {cs}")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    inputs = {"checksum_kind_of_inputs": "content (built_at excluded)",
              "per_vintage_and_kind": {f"{v} {k}": {"count": out[v]["by_kind"][k]["count"],
                                                    "threshold": out[v]["by_kind"][k]["threshold"]}
                                       for v in out for k in out[v]["by_kind"]}}
    for t in INPUTS:
        tn, tcs = table_fingerprint(PARQUET / f"{t}.parquet")
        inputs[f"{t}_rows"], inputs[f"{t}_checksum"] = tn, tcs
    append_build_log(TABLE, SCRIPT, n, nbytes, built_at, inputs)
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(nbytes + sum(md_path(v, k).stat().st_size for v in VINTAGES for k in KINDS))


if __name__ == "__main__":
    main()
