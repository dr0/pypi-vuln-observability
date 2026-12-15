"""Load the BigQuery exports into dependents, releases_bq and package_age.

Run:   python -B scripts\\13_load_bigquery_exports.py
Check: ... --check   (checks on the existing tables; reads the CSVs only if present)
Force: ... --force   (rebuild the three tables from the CSVs)

Inputs in data\\raw\\bigquery\\ (the exports of the queries in sql/): snapshots.csv,
schema.csv, dependents_latest.csv, releases_bq.csv, package_age.csv, and optionally
dependents_v2023.csv and a job list with the rows of each export (read when present). The CSVs are read by DuckDB
as streams.

Tables:
  dependents   dependents_latest.csv with snapshot_role V2026 and, when
               dependents_v2023.csv exists, its rows with snapshot_role V2023;
               without it the latest rows get latest_only
  releases_bq  releases_bq.csv as exported (one row per package and version)
  package_age  package_age.csv as exported
Times in the CSVs end in " UTC" and are stored as UTC timestamps.

Checks that must be 0:
  - required input files absent
  - table rows minus CSV records, per table and file; CSV records minus the rows the job list states
  - package values that differ from normalise_pypi(package_raw) (dependents, releases_bq)
  - package values that differ from their own normalisation (package_age)
  - duplicate (package, snapshot_role) in dependents; duplicate (package, version) in
    releases_bq (if the export was made with the old SQL this stops the script);
    duplicate package in package_age
  - snapshot roles with more than one snapshot time; snapshot times that are not the last snapshot of snapshots.csv
    at or before the vintage
  - names of results/affected_packages.csv neither in dependents (V2026) nor in the
    missing list; names of the missing list with no reason
Reported: the two-sources comparison of releases_bq against releases_pypi_api for the
affected packages, in a Markdown file under results/; snapshots, schema, counts
and the missing list in a second one.
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import (
    heavy_job_guard,  # noqa: E402
    PARQUET, RAW, RESULTS, UTC, V2023, V2026, append_build_log, assert_unchanged, current_build_log,
    disk_report, duck, normalise_pypi, other_tables_snapshot, register_view, sha256_file, stop,
    table_fingerprint,
)

SCRIPT = "scripts/13_load_bigquery_exports.py"
BQ = RAW / "bigquery"
REQUIRED = ["snapshots.csv", "schema.csv", "dependents_latest.csv", "releases_bq.csv", "package_age.csv"]
TABLES = ["dependents", "releases_bq", "package_age"]
AFFECTED = RESULTS / "affected_packages.csv"
LOAD_MD = RESULTS / "004_bigquery_load.md"
TWO_MD = RESULTS / "004_releases_two_sources.md"
EXPORTS = PARQUET.parent / "exports"
FULL_MAX = 500
JOBS_FILES = {"dependents_latest.csv", "dependents_v2023.csv", "releases_bq.csv", "package_age.csv",
              "snapshots.csv", "schema.csv"}


def ts(col: str) -> str:
    return f"replace({col}, ' UTC', '+00')::timestamptz"


def src(name: str) -> str:
    return f"read_csv('{(BQ / name).as_posix()}', header=true, all_varchar=true)"


def jobs_rows() -> dict:
    """CSV file -> rows as the job list states them."""
    out = {}
    for line in (BQ / "JOBS.md").read_text(encoding="utf-8").splitlines():
        cells = [c.strip().strip("`") for c in line.split("|")]
        for i, c in enumerate(cells):
            if c in JOBS_FILES and i + 1 < len(cells):
                m = re.fullmatch(r"[\d,]+", cells[i + 1])
                if m:
                    out[c] = int(cells[i + 1].replace(",", ""))
    return out


def snapshots(con) -> list:
    return [r[0] for r in con.execute(f"select {ts('Time')} from {src('snapshots.csv')} order by 1").fetchall()]


def build(con, built_at, has_v2023: bool) -> dict:
    out = {}
    role_latest = "V2026" if has_v2023 else "latest_only"
    parts = [f"select package_raw, package, n_dependents_direct::bigint n_dependents_direct, "
             f"n_dependents_transitive::bigint n_dependents_transitive, {ts('snapshot_at')} snapshot_time, "
             f"'{role_latest}' snapshot_role from {src('dependents_latest.csv')}"]
    if has_v2023:
        parts.append(f"select package_raw, package, n_dependents_direct::bigint, n_dependents_transitive::bigint, "
                     f"{ts('snapshot_at')}, 'V2023' from {src('dependents_v2023.csv')}")
    queries = {
        "dependents": " union all ".join(parts),
        "releases_bq": f"select package, package_raw, version, {ts('upload_time')} upload_time, "
                       f"nullif(requires_python, '') requires_python, n_files::bigint n_files from {src('releases_bq.csv')}",
        "package_age": f"select package, {ts('first_upload_time')} first_upload_time, "
                       f"{ts('last_upload_time')} last_upload_time, n_versions::bigint n_versions "
                       f"from {src('package_age.csv')}",
    }
    for t, q in queries.items():
        o = PARQUET / f"{t}.parquet"
        tmp = o.with_suffix(".tmp")
        con.execute(f"copy (select *, timestamptz '{built_at.isoformat()}' built_at from ({q}) order by all) "
                    f"to '{tmp.as_posix()}' (format parquet, compression zstd)")
        tmp.replace(o)
        out[t] = o
    return out


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def run_checks(con, has_v2023: bool, csv_present: bool, report: list) -> int:
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0

    q = lambda s: con.execute(s).fetchone()[0]  # noqa: E731
    # row counts against CSV records and the job list
    files = {"dependents_latest.csv": ("dependents", "snapshot_role <> 'V2023'"),
             "releases_bq.csv": ("releases_bq", "true"), "package_age.csv": ("package_age", "true")}
    if has_v2023:
        files["dependents_v2023.csv"] = ("dependents", "snapshot_role = 'V2023'")
    jr = jobs_rows() if (BQ / "JOBS.md").exists() else {}
    counts = []
    for f, (t, w) in files.items():
        n_t = q(f"select count(*) from {P(t)} where {w}")
        if csv_present:
            n_c = q(f"select count(*) from {src(f)}")
            check(f"{t} rows ({w}) minus records of {f}", n_t - n_c)
            if f in jr:
                check(f"records of {f} minus rows stated in JOBS.md ({jr[f]:,})", n_c - jr[f])
            counts.append((f, t, n_c, n_t, jr.get(f)))
        else:
            counts.append((f, t, None, n_t, jr.get(f)))
    report.append(("counts", counts))
    # normalisation (one rule, ours)
    for t in ("dependents", "releases_bq"):
        bad = []
        for pk, raw in con.execute(f"select distinct package, package_raw from {P(t)}").fetchall():
            raws = raw.split("|") if raw is not None else []
            if not raws or any(normalise_pypi(r) != pk for r in raws):
                bad.append((pk, raw))
        check(f"{t}: package differs from normalise_pypi(package_raw)", len(bad))
        for b in bad[:10]:
            print(f"    {b}")
    bad = [r[0] for r in con.execute(f"select package from {P('package_age')}").fetchall() if normalise_pypi(r[0]) != r[0]]
    check("package_age: package differs from its normalisation", len(bad))
    for b in bad[:10]:
        print(f"    {b}")
    # duplicates
    check("duplicate (package, snapshot_role) in dependents",
          q(f"select count(*) - count(distinct (package, snapshot_role)) from {P('dependents')}"))
    dup = q(f"select count(*) - count(distinct (package, version)) from {P('releases_bq')}")
    check("duplicate (package, version) in releases_bq", dup)
    if dup:
        print("    the export was probably made with the old sql/02_releases.sql: rerun the query")
    check("duplicate package in package_age", q(f"select count(*) - count(distinct package) from {P('package_age')}"))
    # snapshots
    if csv_present:
        snaps = snapshots(con)
        used = dict(con.execute(f"select snapshot_role, min(snapshot_time) from {P('dependents')} group by 1").fetchall())
        n_t = q(f"select count(distinct (snapshot_role, snapshot_time)) - count(distinct snapshot_role) from {P('dependents')}")
        check("snapshot roles with more than one snapshot time", n_t)
        for role, vint in (("V2026", V2026), ("V2023", V2023)):
            if role in used:
                last = max(s for s in snaps if s <= vint)
                check(f"{role}: snapshot {used[role]} is not the last at or before the vintage ({last})",
                      int(used[role] != last))
        report.append(("snapshots", (len(snaps), snaps[0], snaps[-1], used,
                                     [s for s in snaps if s <= V2023][-1] if any(s <= V2023 for s in snaps) else None)))
    # affected packages
    aff = [l.strip() for l in AFFECTED.read_text(encoding="utf-8").splitlines()[1:] if l.strip()]
    role = "V2026" if has_v2023 else "latest_only"
    have = {r[0] for r in con.execute(f"select package from {P('dependents')} where snapshot_role = '{role}'").fetchall()}
    have23 = {r[0] for r in con.execute(f"select package from {P('dependents')} where snapshot_role = 'V2023'").fetchall()}
    reg = dict(con.execute(f"select package, exists from {P('registry_check')}").fetchall())
    rel_bq = {r[0] for r in con.execute(f"select distinct package from {P('releases_bq')}").fetchall()}
    age = {r[0] for r in con.execute(
        f"select package from {P('package_age')} where package in (select unnest(?))", [aff]).fetchall()}
    missing = []
    for n in aff:
        if n in have:
            continue
        if reg.get(n) is False:
            why = "not on PyPI (registry_check: HTTP 404)"
        elif n in age:
            why = "on PyPI, no dependent at the snapshot (absent from the export)"
        else:
            why = "absent from the export and from package_age"
        missing.append((n, why))
    listed = {m[0] for m in missing}
    check("affected names neither in dependents nor in the missing list", len(set(aff) - have - listed))
    check("affected names with no reason", sum(1 for m in missing if not m[1]))
    report.append(("affected", (aff, have, have23, missing, rel_bq, age, reg)))
    return fails


def two_sources(con) -> dict:
    """releases_bq against releases_pypi_api for the affected packages."""
    from packaging.version import InvalidVersion, Version
    A = P("releases_pypi_api")
    B = P("releases_bq")
    base = con.execute(
        f"select coalesce(a.package, b.package), coalesce(a.version, b.version), a.upload_time, b.upload_time, "
        f"a.package is not null, b.package is not null, a.yanked, a.fetched_at "
        f"from {A} a full outer join {B} b on a.package = b.package and a.version = b.version").fetchall()
    both = [r for r in base if r[4] and r[5]]
    only_b = [r for r in base if r[5] and not r[4]]
    only_a = [r for r in base if r[4] and not r[5]]
    only_a_files = [r for r in only_a if r[2] is not None]
    only_a_nofiles = [r for r in only_a if r[2] is None]
    # versions on one side only that match a version of the other side under PEP 440

    def key(v):
        try:
            return str(Version(v))
        except InvalidVersion:
            return "s:" + v
    vers_a = collections.defaultdict(set)      # PEP 440 keys of the PyPI API versions per package
    for r in base:
        if r[4]:
            vers_a[r[0]].add(key(r[1]))
    pep_b = sum(1 for r in only_b if key(r[1]) in vers_a[r[0]])
    fetched = max((r[7] for r in only_a + both if r[7] is not None), default=None)
    after_fetch = [r for r in only_b if fetched is not None and r[3] > fetched]
    with_time = [r for r in both if r[2] is not None and r[3] is not None]
    diffs = [(r[3] - r[2]).total_seconds() for r in with_time]
    nz = sorted([(r, d) for r, d in zip(with_time, diffs) if abs(d) >= 1.0], key=lambda x: -abs(x[1]))
    a_null_b = [r for r in both if r[2] is None]
    return {"base": base, "both": both, "only_b": only_b, "only_a_files": only_a_files,
            "only_a_nofiles": only_a_nofiles, "pep_b": pep_b, "after_fetch": after_fetch, "fetched": fetched,
            "diffs": diffs, "nz": nz, "a_null_b": a_null_b}


def q3(xs):
    xs = sorted(xs)
    if not xs:
        return "n 0, undefined"
    pick = lambda f: xs[min(len(xs) - 1, int(f * (len(xs) - 1)))]  # noqa: E731
    return (f"n {len(xs):,}, min {xs[0]:.3f}, p1 {pick(0.01):.3f}, median {pick(0.5):.3f}, p99 {pick(0.99):.3f}, "
            f"max {xs[-1]:.3f} s; equal within 1 s {sum(1 for x in xs if abs(x) < 1):,}; exactly 0 {sum(1 for x in xs if x == 0):,}")


def write_two(two) -> int:
    fmt = lambda r: f"| {r[0]} | {r[1]} | {r[2] if r[2] is not None else ''} | {r[3] if r[3] is not None else ''} |"  # noqa: E731
    head = "| package | version | upload_time (PyPI API) | upload_time (BigQuery) |\n| --- | --- | --- | --- |"
    lines = ["# releases_bq against releases_pypi_api", "",
             f"Written by {SCRIPT}. Population: the full outer join on (package, version) of releases_pypi_api "
             f"(PyPI JSON API, latest fetched_at {two['fetched']}) and releases_bq "
             f"(bigquery-public-data.pypi.distribution_metadata), both for the affected names "
             f"(results/affected_packages.csv). Pairs: {len(two['base']):,}. Values are not changed.", "",
             "| class | pairs |", "| --- | --- |",
             f"| in both | {len(two['both']):,} |",
             f"| in both, PyPI API release without files (upload_time null) | {len(two['a_null_b']):,} |",
             f"| only in BigQuery | {len(two['only_b']):,} |",
             f"| only in BigQuery, version equal under PEP 440 to a PyPI API version of the package | {two['pep_b']:,} |",
             f"| only in BigQuery, uploaded after the PyPI API fetch | {len(two['after_fetch']):,} |",
             f"| only in the PyPI API, release with files | {len(two['only_a_files']):,} |",
             f"| only in the PyPI API, release without files | {len(two['only_a_nofiles']):,} |", "",
             f"upload_time difference (BigQuery minus PyPI API) where both have one: {q3(two['diffs'])}.", ""]
    big = []
    for title, rows in [("Pairs whose upload times differ by 1 second or more", [x[0] for x in two["nz"]]),
                        ("Only in BigQuery", sorted(two["only_b"])),
                        ("Only in the PyPI API, release with files", sorted(two["only_a_files"]))]:
        lines += [f"## {title}", "", f"Rows: {len(rows):,}."]
        if len(rows) <= FULL_MAX:
            lines += ["Listed in full.", "", head] + [fmt(r) for r in rows] + [""]
        else:
            EXPORTS.mkdir(parents=True, exist_ok=True)
            fn = EXPORTS / ("004_two_sources_" + re.sub(r"[^a-z]+", "_", title.lower()).strip("_") + ".csv")
            with open(fn, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["package", "version", "upload_time_pypi_api", "upload_time_bigquery"])
                w.writerows([r[:4] for r in rows])
            big.append(fn)
            rnd = sorted(random.Random(42).sample(rows, 20))
            lines += [f"Full list in `{fn}` ({fn.stat().st_size:,} B). Twenty random rows (seed 42):", "", head]
            lines += [fmt(r) for r in rnd] + [""]
    TWO_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"written {TWO_MD} ({TWO_MD.stat().st_size:,} B); exports: {[str(b) for b in big]}")
    return TWO_MD.stat().st_size + sum(b.stat().st_size for b in big)


def write_load(con, report) -> int:
    r = dict(report)
    out = ["# BigQuery exports loaded", "",
           f"Written by {SCRIPT}. Inputs: `data\\raw\\bigquery\\` as listed in its JOBS.md. "
           f"This file keeps the facts from "
           f"snapshots.csv and schema.csv.", ""]
    out += ["## Row counts", "", "| file | table | CSV records | table rows | rows in JOBS.md |", "| --- | --- | --- | --- | --- |"]
    out += [f"| {f} | {t} | {'' if c is None else f'{c:,}'} | {n:,} | {'' if j is None else f'{j:,}'} |" for f, t, c, n, j in r["counts"]]
    if "snapshots" in r:
        n, first, last, used, last23 = r["snapshots"]
        out += ["", "## Snapshots", "",
                f"deps.dev keeps {n:,} snapshots, {first} to {last}. Last at or before V2023: {last23}. "
                f"Used: " + "; ".join(f"{k} {v}" for k, v in sorted(used.items())) + ".", ""]
        out += ["| snapshot time (UTC) |", "| --- |"] + [f"| {s} |" for s in snapshots(con)]
        sch = con.execute(f"select * from {src('schema.csv')}").fetchall()
        out += ["", "## Schema of the tables read (schema.csv)", "", "| table | column | type |", "| --- | --- | --- |"]
        out += [f"| {a} | {b} | {str(c).replace('|', '/')} |" for a, b, c in sch]
    aff, have, have23, missing, rel_bq, age, reg = r["affected"]
    why = collections.Counter(m[1] for m in missing)
    out += ["", "## Affected packages in the BigQuery tables", "",
            f"Population: the {len(aff):,} names of results/affected_packages.csv.", "",
            "| table | names present | names absent |", "| --- | --- | --- |",
            f"| dependents, V2026 | {len(set(aff) & have):,} | {len(set(aff) - have):,} |",
            f"| dependents, V2023 | {len(set(aff) & have23):,} | {len(set(aff) - have23):,} |",
            f"| releases_bq | {len(set(aff) & rel_bq):,} | {len(set(aff) - rel_bq):,} |",
            f"| package_age | {len(set(aff) & age):,} | {len(set(aff) - age):,} |", "",
            f"Absent from dependents (V2026), by reason: " + "; ".join(f"{k} {v:,}" for k, v in why.most_common()) + ".", ""]
    if len(missing) <= FULL_MAX:
        out += ["Listed in full.", "", "| package | reason |", "| --- | --- |"] + [f"| {a} | {b} |" for a, b in missing]
    else:
        EXPORTS.mkdir(parents=True, exist_ok=True)
        fn = EXPORTS / "004_affected_not_in_dependents.csv"
        with open(fn, "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows([["package", "reason"]] + missing)
        out += [f"Full list in `{fn}`. Twenty random rows (seed 42):", "", "| package | reason |", "| --- | --- |"]
        out += [f"| {a} | {b} |" for a, b in sorted(random.Random(42).sample(missing, 20))]
    out += ["", "Absent from releases_bq: " + ", ".join(sorted(set(aff) - rel_bq)) + "."]
    LOAD_MD.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"written {LOAD_MD} ({LOAD_MD.stat().st_size:,} B)")
    return LOAD_MD.stat().st_size


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    heavy_job_guard("scripts/13_load_bigquery_exports.py", "loads the BigQuery exports, package_age over 1 million rows", streaming=True)
    csv_present = all((BQ / f).exists() for f in REQUIRED)
    has_v2023 = (BQ / "dependents_v2023.csv").exists()
    con = duck()
    con.execute("set preserve_insertion_order=false")
    if a.check:
        report = []
        fails = run_checks(con, has_v2023 if csv_present else
                           bool(con.execute(f"select count(*) from {P('dependents')} where snapshot_role='V2023'").fetchone()[0]),
                           csv_present, report)
        disk_report(0)
        sys.exit(2 if fails else 0)
    absent = [f for f in REQUIRED if not (BQ / f).exists()]
    if absent:
        stop(f"BLOCKED: input files absent in {BQ}: {absent}")
    if any((PARQUET / f"{t}.parquet").exists() for t in TABLES) and not a.force:
        stop("output tables exist; use --check, or --force to rebuild")
    print(f"inputs: " + ", ".join(f"{p.name} {p.stat().st_size:,} B" for p in sorted(BQ.iterdir())))
    print(f"dependents_v2023.csv present: {has_v2023}; snapshot_role of the latest export: "
          f"{'V2026' if has_v2023 else 'latest_only'}")
    before = other_tables_snapshot(set(TABLES))
    built_at = dt.datetime.now(UTC)
    outs = build(con, built_at, has_v2023)
    report = []
    fails = run_checks(con, has_v2023, True, report)
    print("raw distributions: n_dependents_transitive by role (min, median, p90, p99, max, rows):")
    for r in con.execute(f"select snapshot_role, min(n_dependents_transitive), median(n_dependents_transitive), "
                         f"quantile_cont(n_dependents_transitive, 0.9), quantile_cont(n_dependents_transitive, 0.99), "
                         f"max(n_dependents_transitive), count(*) from {P('dependents')} group by 1 order by 1").fetchall():
        print(f"    {r}")
    print("  first_upload_time per year (package_age): " + ", ".join(f"{y} {n:,}" for y, n in con.execute(
        f"select year(first_upload_time), count(*) from {P('package_age')} group by 1 order by 1").fetchall()))
    print("  releases_bq upload_time per year: " + ", ".join(f"{y} {n:,}" for y, n in con.execute(
        f"select year(upload_time), count(*) from {P('releases_bq')} group by 1 order by 1").fetchall()))
    two = two_sources(con)
    print(f"two sources: pairs {len(two['base']):,}; both {len(two['both']):,}; only BigQuery {len(two['only_b']):,} "
          f"(PEP 440 equal to an API version {two['pep_b']:,}; uploaded after the API fetch {len(two['after_fetch']):,}); "
          f"only API with files {len(two['only_a_files']):,}, without files {len(two['only_a_nofiles']):,}")
    print(f"  upload_time difference: {q3(two['diffs'])}")
    for rr, d in two["nz"][:10]:
        print(f"    {rr[0]} {rr[1]}: API {rr[2]}, BigQuery {rr[3]}, {d:,.1f} s")
    nbytes = write_two(two) + write_load(con, report)
    for t in TABLES:
        print(f"ten random rows of {t} (seed 42):")
        for r in con.execute(f"select * exclude (built_at) from {P(t)} using sample reservoir(10 rows) repeatable (42) "
                             f"order by all").fetchall():
            print(f"    {r}")
    con.close()
    assert_unchanged(before, other_tables_snapshot(set(TABLES)))
    fp = {}
    for t, o in outs.items():
        fp[t] = table_fingerprint(o)
        nbytes += o.stat().st_size
        print(f"output {o}: {fp[t][0]:,} rows, {o.stat().st_size:,} B, content checksum {fp[t][1]}")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; tables written for inspection, build_log not updated")
    sums = {p.name: sha256_file(p) for p in sorted(BQ.glob("*.csv"))}
    jobs = sha256_file(BQ / "JOBS.md") if (BQ / "JOBS.md").exists() else None
    srcs = {"dependents": ["dependents_latest.csv"] + (["dependents_v2023.csv"] if has_v2023 else []),
            "releases_bq": ["releases_bq.csv"], "package_age": ["package_age.csv"]}
    for t, o in outs.items():
        append_build_log(t, SCRIPT, fp[t][0], o.stat().st_size, built_at,
                         {"source": "BigQuery exports, data\\raw\\bigquery (JOBS.md)", "jobs_md_sha256": jobs,
                          "csv_sha256": {f: sums[f] for f in srcs[t]},
                          "sql": {"dependents": "sql/01_dependents.sql, sql/01b_dependents_v2023.sql",
                                  "releases_bq": "sql/02_releases.sql", "package_age": "sql/03_package_age.sql"}[t]})
        register_view(t)
    register_view("build_log")
    print(f"build_log rows written: {', '.join(outs)}")
    disk_report(nbytes)


if __name__ == "__main__":
    main()
