"""CISA Known Exploited Vulnerabilities, table kev.

Run:   python -B scripts\\06_kev.py
Check: ... --check   (checks on the existing table; downloads nothing)
Force: ... --force   (rebuild kev.parquet from the newest kept raw file; downloads
                      only when no raw file is kept)
New:   ... --force --download  (download the feed to raw_file() first unless that file exists, then rebuild)

Downloads https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
to data\\raw\\kev\\known_exploited_vulnerabilities.json (streamed to
disk; read back by DuckDB, not loaded whole into Python). This file is the
archive of the source and is kept.

kev: cve_id, date_added, vendor_project, product, due_date,
in_vintage_v2026 (date_added at or before 2026-10-31, the date of V2026).
date_added and due_date are calendar dates in the source and are stored as dates.
All entries are kept; measures use in_vintage_v2026 rows only.
On a rebuild the columns of the previous table are compared row by row.

Checks that must be 0:
  - rows minus the file's count field
  - rows with cve_id null
  - rows with in_vintage_v2026 null or not equal to date_added <= 2026-10-31
  - KEV CVEs with more than one KEV row (kev_alias_check)
Reported: duplicate cve_id, entries whose cve_id is in advisories_latest (listed
in full in results/kev_in_advisories.md).
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import urllib.robotparser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import (  # noqa: E402
    PARQUET, RAW, RESULTS, UTC, append_build_log, kev_match_ctes, assert_unchanged, build_log_path, disk_report, duck,
    other_tables_snapshot, register_view, sha256_file, stop, table_fingerprint,
)

TABLE = "kev"
OUT = PARQUET / f"{TABLE}.parquet"
LATEST = PARQUET / "advisories_latest.parquet"
SCRIPT = "scripts/06_kev.py"
URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HOST = "https://www.cisa.gov"
USER_AGENT = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"   # set STUDY_USER_AGENT to your own contact
RAWDIR = RAW / "kev"
KEV_FILE = os.environ.get("STUDY_KEV_FILE", "known_exploited_vulnerabilities.json")
LIST_MD = RESULTS / "kev_in_advisories.md"


def raw_file() -> Path:
    return RAWDIR / KEV_FILE


def latest_raw() -> Path | None:
    """The raw KEV file of the current build: the one named in kev's build_log row (raw_file), never chosen by file-name
    order. None when kev has no build_log row or the named file is not on disk (a new build then
    downloads to raw_file(), the name STUDY_KEV_FILE gives, by default known_exploited_vulnerabilities.json)."""
    import json as _json
    from study_common import current_build_log
    row = current_build_log().get("kev")
    if row is None:
        return None
    name = _json.loads(row["input_checksums"] or "{}").get("raw_file")
    p = RAWDIR / name if name else None
    return p if p is not None and p.exists() else None


def download(path: Path) -> int:
    import requests
    r = requests.get(HOST + "/robots.txt", headers={"User-Agent": USER_AGENT}, timeout=30)
    print(f"robots.txt {HOST}: HTTP {r.status_code}")
    if r.status_code == 200:
        rp = urllib.robotparser.RobotFileParser()
        rp.parse(r.text.splitlines())
        ok = rp.can_fetch(USER_AGENT, URL)
        print(f"  feed path allowed for our user agent: {ok}")
        if not ok:
            stop("BLOCKED: robots.txt disallows the feed path")
    elif r.status_code == 404:
        print("  404 means no restriction")
    else:
        stop(f"BLOCKED: robots.txt answered HTTP {r.status_code} (possible bot check); nothing downloaded")
    RAWDIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    with requests.get(URL, headers={"User-Agent": USER_AGENT}, timeout=120, stream=True) as resp:
        ctype = resp.headers.get("Content-Type", "")
        print(f"feed: HTTP {resp.status_code}, Content-Type {ctype}")
        if resp.status_code != 200 or "json" not in ctype.lower():
            stop(f"BLOCKED: feed answered HTTP {resp.status_code}, {ctype} (possible bot check); nothing kept")
        n = 0
        with open(tmp, "wb") as fh:
            for chunk in resp.iter_content(1 << 16):
                fh.write(chunk)
                n += len(chunk)
    tmp.replace(path)
    print(f"downloaded {path} ({n:,} B, sha256 {sha256_file(path)})")
    return n


def build(path: Path, built_at) -> dict:
    con = duck()
    src = f"read_json('{path.as_posix()}', maximum_object_size=200000000)"
    meta = con.execute(f"select count, catalogVersion, dateReleased, len(vulnerabilities) from {src}").fetchone()
    print(f"file: count field {meta[0]}, catalogVersion {meta[1]}, dateReleased {meta[2]}, entries {meta[3]}")
    tmp = OUT.with_suffix(".tmp")
    con.execute(
        f"copy (select v.cveID as cve_id, v.dateAdded::date as date_added, v.vendorProject as vendor_project, "
        f"v.product as product, v.dueDate::date as due_date, "
        f"(v.dateAdded::date <= date '2026-10-31') as in_vintage_v2026, "
        f"timestamptz '{built_at.isoformat()}' as built_at "
        f"from (select unnest(vulnerabilities) v from {src}) order by cve_id) "
        f"to '{tmp.as_posix()}' (format parquet, compression zstd)")
    con.close()
    tmp.replace(OUT)
    return {"count_field": int(meta[0]), "catalog_version": str(meta[1]), "date_released": str(meta[2])}


MATCH_MD = RESULTS / "007b_kev_matches.md"


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def kev_alias_check(con, check) -> int:
    """KEV joined to the advisories through every alias and across withdrawn copies
    (study_common.kev_match_ctes). Check that must be 0: KEV rows per CVE above 1. Counted and listed: KEV CVEs
    matched by the alias join but not by cve_id alone, or the reverse; KEV CVEs
    matched through a dropped alias, another alias or a withdrawn copy; KEV CVEs matching only withdrawn advisories
    with no surviving copy (they carry to no package). Full list in results/007b_kev_matches.md."""
    W = "with " + kev_match_ctes(P)
    n0 = 0
    multi = con.execute(f"select count(*) from (select cve_id from {P('kev')} group by 1 having count(*) > 1)").fetchone()[0]
    check("KEV CVEs with more than one KEV row", multi)
    hit = con.execute(W + " select cve_id, ghsa_id, withdrawn, via from kev_hit order by 1, 2").fetchall()
    adv = con.execute(W + " select cve_id, ghsa_id, via from kev_adv order by 1, 2").fetchall()
    pkg = con.execute(W + " select cve_id, date_added, package, ghsa_ids, vias from kev_pkg order by 1, 3").fetchall()
    by_cve_id = {r[0] for r in con.execute(
        f"select distinct k.cve_id from {P('kev')} k join {P('advisories_latest')} l on l.cve_id = k.cve_id "
        f"where k.in_vintage_v2026 and len(l.affected_packages) > 0").fetchall()}
    cves_hit = {r[0] for r in hit}
    cves_pkg = {r[0] for r in pkg}
    via = {}
    for c, g, w, v in hit:
        via.setdefault(c, set()).add("withdrawn advisory" if w else v)
    special = sorted(c for c in cves_hit if via[c] - {"cve_id"})
    carried = sorted({c for c, g, v in adv if v == "withdrawn copy"})
    only_wd = sorted(c for c in cves_hit if all(w for cc, g, w, v in hit if cc == c) and c not in {a[0] for a in adv})
    print(f"KEV at V2026 joined through every alias: CVEs matching an advisory {len(cves_hit):,}; with a package of a "
          f"surviving advisory {len(cves_pkg):,} ({len(pkg):,} (CVE, package) rows); by cve_id alone (any advisory "
          f"naming a PyPI package) {len(by_cve_id):,}")
    print(f"REPORTED KEV CVEs matched through a dropped alias, another alias or a withdrawn advisory: {len(special):,} "
          f"{special}; carried from a withdrawn copy to its surviving advisory: {len(carried):,} {carried}; matching only "
          f"withdrawn advisories with no surviving copy: {len(only_wd):,} {only_wd}")
    diff = sorted(cves_pkg ^ by_cve_id)
    print(f"REPORTED KEV CVEs differing between the alias join and cve_id alone: {len(diff):,} {diff}")
    lines = ["# KEV joined to the advisories through every alias", "",
             f"Written by {SCRIPT} --check. Rule: the join takes every CVE alias any revision ever carried, the "
             "dropped aliases included; a withdrawn advisory's KEV CVE carried to the surviving advisory of its pair. "
             "KEV entries at or before V2026 only.", "",
             f"- KEV CVEs matching an advisory: {len(cves_hit):,}; with a package of a surviving advisory: {len(cves_pkg):,}; "
             f"(CVE, package) rows: {len(pkg):,}",
             f"- by `cve_id` alone: {len(by_cve_id):,}; differing from the alias join: {len(diff):,}",
             f"- matched through a dropped alias, another alias or a withdrawn advisory: {len(special):,}",
             f"- carried from a withdrawn copy to its surviving advisory: {len(carried):,}",
             f"- matching only withdrawn advisories, no surviving copy: {len(only_wd):,}",
             f"- KEV CVEs with more than one KEV row: {multi:,}", "",
             "| KEV CVE | date added | package | surviving advisories | matched via |", "| --- | --- | --- | --- | --- |"]
    lines += [f"| {c} | {d} | {p} | {' '.join(g)} | {', '.join(v)} |" for c, d, p, g, v in pkg]
    lines += ["", "Advisories each KEV CVE matches (withdrawn ones included):", "",
              "| KEV CVE | advisory | withdrawn | matched via |", "| --- | --- | --- | --- |"]
    lines += [f"| {c} | {g} | {'yes' if w else 'no'} | {v} |" for c, g, w, v in hit]
    MATCH_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"  full list: results/{MATCH_MD.name}")
    return n0


def run_checks(path: Path) -> int:
    con = duck()
    t = f"read_parquet('{OUT.as_posix()}')"
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0

    count_field = con.execute(f"select count from read_json('{path.as_posix()}', maximum_object_size=200000000)").fetchone()[0]
    n = con.execute(f"select count(*) from {t}").fetchone()[0]
    print(f"table {OUT}: {n:,} rows; count field in {path.name}: {count_field:,}")
    check("rows minus the count field", n - int(count_field))
    check("rows with cve_id null", con.execute(f"select count(*) from {t} where cve_id is null").fetchone()[0])
    check("rows with in_vintage_v2026 null or not equal to date_added <= 2026-10-31", con.execute(
        f"select count(*) from {t} where in_vintage_v2026 is null "
        f"or in_vintage_v2026 <> (date_added <= date '2026-10-31')").fetchone()[0])
    out_v = con.execute(f"select cve_id, date_added from {t} where not in_vintage_v2026 order by 2, 1").fetchall()
    print(f"REPORTED entries with date_added after V2026 (in_vintage_v2026 false, kept): {len(out_v)}")
    for r in out_v:
        print(f"    {r[0]} {r[1]}")
    dup = con.execute(f"select count(*) - count(distinct cve_id) from {t}").fetchone()[0]
    print(f"REPORTED duplicate cve_id rows: {dup}")
    print(f"date_added from {con.execute(f'select min(date_added), max(date_added) from {t}').fetchone()}")
    print("entries by year added: " + ", ".join(f"{r[0]} {r[1]}" for r in con.execute(
        f"select year(date_added), count(*) from {t} group by 1 order by 1").fetchall()))
    L = f"read_parquet('{LATEST.as_posix()}')"
    rows = con.execute(
        f"select k.cve_id, k.date_added, k.vendor_project, k.product, string_agg(l.ghsa_id, ' ' order by l.ghsa_id), "
        f"min(l.t_pub)::date, string_agg(distinct array_to_string(l.affected_packages, ' '), '; ' order by array_to_string(l.affected_packages, ' ')) "
        f"from {t} k join {L} l on l.cve_id = k.cve_id group by all order by k.cve_id").fetchall()
    print(f"KEV entries whose cve_id appears in advisories_latest: {len(rows):,} "
          f"(advisories: {con.execute(f'select count(*) from {L} l join (select distinct cve_id from {t}) k using (cve_id)').fetchone()[0]:,})")
    by_year = con.execute(
        f"select year(l.t_pub), count(distinct k.cve_id) from {t} k join {L} l on l.cve_id = k.cve_id "
        f"group by 1 order by 1").fetchall()
    print("  by t_pub year of the advisory: " + ", ".join(f"{y} {c}" for y, c in by_year))
    lines = ["| cve_id | date_added | vendor_project | product | ghsa_id | t_pub (earliest) | affected packages |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    lines += ["| " + " | ".join(str(x) if x is not None else "" for x in r) + " |" for r in rows]
    LIST_MD.write_text(
        f"# KEV entries whose CVE is in advisories_latest\n\nPopulation: table kev ({n:,} rows, from {path.name}) "
        f"joined to advisories_latest.cve_id. Entries listed: {len(rows):,} (all). Written by {SCRIPT}.\n\n"
        + "\n".join(lines) + "\n", encoding="utf-8")
    print(f"  full list: results/{LIST_MD.name}")
    fails += kev_alias_check(con, check)
    print("ten random rows (seed 42):")
    for r in con.execute(f"select * exclude (built_at) from {t} using sample reservoir(10 rows) repeatable (42) "
                         f"order by cve_id").fetchall():
        print(f"    {r}")
    con.close()
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--offline", action="store_true", help="no request; build from the kept raw file "
                    "recorded in kev's build_log row, else stop with its name")
    a = ap.parse_args()
    import pyarrow.parquet as pq
    if not build_log_path().exists() or "advisories_latest" not in {
            r["table"] for r in pq.read_table(build_log_path()).to_pylist()}:
        stop("advisories_latest has no build_log row; run 03 to completion first")
    if a.check:
        p = latest_raw()
        if not OUT.exists() or p is None:
            stop("kev.parquet or the raw KEV file missing")
        fails = run_checks(p)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    nb = 0
    path = latest_raw()
    if a.offline and (a.download or path is None):
        stop(f"OFFLINE: no kept KEV file to build from (expected the file recorded in kev's build_log row; "
             f"--download is not allowed offline)")
    if a.download or path is None:
        path = raw_file()
        if path.exists():
            print(f"raw file exists, not downloaded again: {path}")
        else:
            nb = download(path)
    else:
        # the kept file is read only when its SHA-256 equals kev's recorded raw_sha256
        from study_common import verify_raw
        verify_raw(path, "kev", "raw_sha256")
        print(f"rebuilding from the kept raw file {path} (sha256 {sha256_file(path)})")
    before = other_tables_snapshot({TABLE})
    previous = None
    if OUT.exists():
        import pyarrow.parquet as pq
        previous = pq.read_table(OUT).to_pylist()
    built_at = dt.datetime.now(UTC)
    meta = build(path, built_at)
    fails = run_checks(path)
    if previous is not None:
        now = pq.read_table(OUT).to_pylist()
        cols = [c for c in previous[0] if c != "built_at"] if previous else []
        key = lambda r: tuple(str(r[c]) for c in cols)  # noqa: E731
        diff = sorted(set(map(key, previous)) ^ set(map(key, now)))
        print(f"against the previous kev: rows before {len(previous):,}, now {len(now):,}; columns compared {cols}; "
              f"rows differing {len(diff):,}")
        for d in diff[:10]:
            print(f"    {d}")
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    nbytes = OUT.stat().st_size
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, checksum {cs}; raw {path.name} {path.stat().st_size:,} B")
    if fails:
        disk_report(nbytes + nb)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    append_build_log(TABLE, SCRIPT, n, nbytes, built_at,
                     {"source_url": URL, "raw_file": path.name, "raw_sha256": sha256_file(path), **meta})
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(nbytes + nb)


if __name__ == "__main__":
    main()
