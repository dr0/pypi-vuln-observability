"""The packages of advisories_latest that releases_pypi_api lacks: each is requested from the PyPI JSON API and its
releases added; a name PyPI does not serve is taken from releases_bq when that table holds it, and is otherwise
counted as having no release data.

Run:   python -B scripts\\08b_pypi_releases_add.py
Check: ... --check   (checks on the tables; fetches nothing)
Force: ... --force   (fetch every missing name again, and rebuild both tables)

Requests: GET https://pypi.org/pypi/<name>/json, PyPI's documented JSON API (https://docs.pypi.org/api/json/), for each missing name, at most
one request a second, User-Agent from STUDY_USER_AGENT (default "pypi-vuln-observability (research)", the repository's name),
no other host. pypi.org's robots.txt disallows the paths /pypi/*/json for crawlers. Raw responses of status 200 go
to data\\raw\\pypi_additions\\<name>.json (the folder STUDY_PYPI_ADD_FOLDER names), every request (name, status,
time, SHA-256 of the body) to its _fetch_log.jsonl; results/pypi_missing_packages.md and .csv list the names.

Tables (a new build of each; every earlier row kept as it is):
  releases_pypi_api  the rows of the current build, column source = "pypi_api"; plus, for each missing name, its releases
                     from the response under 08's rules (earliest file's upload time, yanked when every file is yanked,
                     requires_python of the earliest file; fetched_at the response's time; source "pypi_api"), or, when
                     PyPI answers other than 200, the rows of releases_bq for the name (version, upload_time,
                     requires_python; yanked null: the export has no yank flag; fetched_at the time of the PyPI request;
                     source "releases_bq")
  registry_check     the rows of the current build; the missing names' rows replaced by the new request's status
                     (exists, http_status, canonical_name, fetched_at)
Checks that must be 0:
  - affected names without a registry_check row; duplicate package in registry_check
  - duplicate (package, version) in releases_pypi_api
  - rows of the earlier build changed or lost (every column but source and built_at)
  - releases_pypi_api rows from the API whose package is not exists = true in registry_check
Reported: the names without release data (neither PyPI nor releases_bq).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import (  # noqa: E402
    PARQUET, RAW, RESULTS, UTC, append_build_log, assert_unchanged, current_build_log, disk_report, duck,
    other_tables_snapshot, parse_ts, read_table, register_view, stop, table_fingerprint,
)

SCRIPT = "scripts/08b_pypi_releases_add.py"
T_REG, T_REL = "registry_check", "releases_pypi_api"
RAWDIR = RAW / __import__("os").environ.get("STUDY_PYPI_ADD_FOLDER", "pypi_additions")
FETCH_LOG = RAWDIR / "_fetch_log.jsonl"
HOST = "https://pypi.org"
USER_AGENT = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"
LIST_MD, LIST_CSV = RESULTS / "pypi_missing_packages.md", RESULTS / "pypi_missing_packages.csv"


def missing_names(con) -> list[str]:
    return [r[0] for r in con.execute(
        f"select distinct p from (select unnest(affected_packages) p from {read_table('advisories_latest')}) "
        f"where p not in (select package from {read_table(T_REL)}) order by 1").fetchall()]


def fetch(names: list[str]) -> dict:
    import requests
    RAWDIR.mkdir(parents=True, exist_ok=True)
    out, last = {}, time.monotonic()
    for name in names:
        wait = 1.0 - (time.monotonic() - last)
        if wait > 0:
            time.sleep(wait)
        last = time.monotonic()
        t = dt.datetime.now(UTC)
        try:
            resp = requests.get(f"{HOST}/pypi/{name}/json", headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, timeout=120)
            st, body = resp.status_code, resp.content
        except requests.RequestException as e:
            st, body = f"error:{type(e).__name__}", b""
        sha = hashlib.sha256(body).hexdigest() if st == 200 else None
        if st == 200:
            (RAWDIR / f"{name}.json").write_bytes(body)
        rec = {"name": name, "status": st, "t": t.isoformat(timespec="seconds"), "sha256": sha}
        with open(FETCH_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        out[name] = rec
        print(f"  {name}: HTTP {st} at {rec['t']}")
    return out


def last_fetch(names) -> dict:
    out = {}
    if FETCH_LOG.exists():
        for line in FETCH_LOG.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            if r["name"] in names:
                out[r["name"]] = r
    return out


def api_rows(name: str, fetched, built_at) -> list[dict]:
    js = json.loads((RAWDIR / f"{name}.json").read_text(encoding="utf-8"))
    rows = []
    for ver, files in (js.get("releases") or {}).items():
        files = files or []
        ups = sorted(((parse_ts(f.get("upload_time_iso_8601") or f.get("upload_time")), f) for f in files
                      if (f.get("upload_time_iso_8601") or f.get("upload_time"))), key=lambda x: (x[0], x[1].get("filename") or ""))
        rows.append({"package": name, "version": ver, "upload_time": ups[0][0] if ups else None,
                     "yanked": bool(files) and all(bool(f.get("yanked")) for f in files),
                     "requires_python": (ups[0][1].get("requires_python") or None) if ups else None,
                     "fetched_at": fetched, "source": "pypi_api", "built_at": built_at})
    return rows, (js.get("info") or {}).get("name")


def run_checks(con, names_all: list[str]) -> int:
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    R_, L_ = f"read_parquet('{(PARQUET / (T_REG + '.parquet')).as_posix()}')", f"read_parquet('{(PARQUET / (T_REL + '.parquet')).as_posix()}')"
    have = {r[0] for r in con.execute(f"select package from {R_}").fetchall()}
    check("affected names without a registry_check row", len(set(names_all) - have))
    check("duplicate package in registry_check", con.execute(f"select count(*) - count(distinct package) from {R_}").fetchone()[0])
    check("duplicate (package, version) in releases_pypi_api",
          con.execute(f"select count(*) - count(distinct (package, version)) from {L_}").fetchone()[0])
    check("releases_pypi_api rows from the API whose package is not exists = true in registry_check", con.execute(
        f"select count(*) from {L_} l where source = 'pypi_api' and package not in (select package from {R_} where exists)").fetchone()[0])
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    con = duck()
    names_all = [r[0] for r in con.execute(
        f"select distinct p from (select unnest(affected_packages) p from {read_table('advisories_latest')}) order by 1").fetchall()]
    if a.check:
        fails = run_checks(con, names_all)
        disk_report(0)
        sys.exit(2 if fails else 0)
    log = current_build_log()
    rel_row, reg_row = log[T_REL], log[T_REG]
    if rel_row["script"] == SCRIPT and not a.force:
        stop(f"{T_REL} is already this script's build; use --check, or --force")
    prev_rel = con.execute(f"select * exclude (built_at) from {read_table(T_REL)}").fetchdf()
    if "source" in prev_rel.columns:
        prev_rel = prev_rel[prev_rel["source"] == "pypi_api"].drop(columns=["source"])
    names = missing_names(con) if rel_row["script"] != SCRIPT else sorted(set(last_fetch(set(names_all))))
    print(f"advisories_latest names {len(names_all):,}; names without releases_pypi_api rows {len(names)}: {names}")
    if not names:
        stop("no name is missing; nothing to do")
    before = other_tables_snapshot({T_REG, T_REL})
    todo = [n for n in names if not (RAWDIR / f"{n}.json").exists() or a.force]
    fr = fetch(todo) if todo else {}
    lf = {**last_fetch(set(names)), **fr}
    built_at = dt.datetime.now(UTC)
    import pyarrow as pa
    import pyarrow.parquet as pq
    old_rel = con.execute(f"select package, version, upload_time, yanked, requires_python, fetched_at from {read_table(T_REL)}"
                          f" where package not in ({', '.join(repr(n) for n in names)})").fetchall()
    new_rel = [{"package": p, "version": v, "upload_time": u, "yanked": y, "requires_python": rq, "fetched_at": f,
                "source": "pypi_api", "built_at": built_at} for p, v, u, y, rq, f in old_rel]
    bq = con.execute(f"select package, version, upload_time, requires_python from {read_table('releases_bq')} "
                     f"where package in ({', '.join(repr(n) for n in names)}) order by 1, 2").fetchall()
    reg = {r[0]: dict(zip(("package", "exists", "http_status", "canonical_name", "fetched_at"), r)) for r in con.execute(
        f"select package, exists, http_status, canonical_name, fetched_at from {read_table(T_REG)}").fetchall()}
    listing = []
    for n in names:
        f = lf.get(n) or {}
        t = parse_ts(f["t"]) if f.get("t") else None
        if f.get("status") == 200:
            rows, canon = api_rows(n, t, built_at)
            reg[n] = {"package": n, "exists": True, "http_status": "200", "canonical_name": canon, "fetched_at": t}
            src = "pypi_api"
        else:
            rows = [{"package": p, "version": v, "upload_time": u, "yanked": None, "requires_python": rq, "fetched_at": t,
                     "source": "releases_bq", "built_at": built_at} for p, v, u, rq in bq if p == n]
            reg[n] = {"package": n, "exists": False, "http_status": str(f.get("status")), "canonical_name": None, "fetched_at": t}
            src = "releases_bq" if rows else "no release data"
        new_rel += rows
        listing.append((n, str(f.get("status")), f.get("t"), src, len(rows)))
    ts = pa.timestamp("us", tz="UTC")
    sch_rel = pa.schema([("package", pa.string()), ("version", pa.string()), ("upload_time", ts), ("yanked", pa.bool_()),
                         ("requires_python", pa.string()), ("fetched_at", ts), ("source", pa.string()), ("built_at", ts)])
    sch_reg = pa.schema([("package", pa.string()), ("exists", pa.bool_()), ("http_status", pa.string()),
                         ("canonical_name", pa.string()), ("fetched_at", ts), ("built_at", ts)])
    for p_, rows, sch in ((PARQUET / f"{T_REL}.parquet", new_rel, sch_rel),
                          (PARQUET / f"{T_REG}.parquet", [{**r, "built_at": built_at} for _, r in sorted(reg.items())], sch_reg)):
        tmp = p_.with_suffix(".tmp")
        pq.write_table(pa.Table.from_pylist(rows, schema=sch), tmp, compression="zstd")
        tmp.replace(p_)
    fails = run_checks(con, names_all)
    # every row of the earlier build kept (every column but source and built_at)
    now = con.execute(f"select * exclude (built_at, source) from read_parquet('{(PARQUET / (T_REL + '.parquet')).as_posix()}') "
                      f"where source = 'pypi_api' and package not in ({', '.join(repr(n) for n in names)})").fetchdf()
    key = ["package", "version"]
    lost = len(prev_rel.merge(now, how="left", on=list(prev_rel.columns), indicator=True).query("_merge == 'left_only'"))
    print(f"CHECK rows of the earlier build changed or lost: {lost} [{'ok' if lost == 0 else 'FAIL'}] (earlier {len(prev_rel):,}, kept {len(now):,})")
    fails += 1 if lost else 0
    nodata = [x for x in listing if x[3] == "no release data"]
    print(f"names without release data (neither PyPI nor releases_bq): {len(nodata)} {[x[0] for x in nodata]}")
    LIST_CSV.write_text("package,http_status,fetched_at,source,release_rows\n" + "".join(f"{a_},{b},{c},{d},{e}\n" for a_, b, c, d, e in listing),
                        encoding="utf-8")
    LIST_MD.write_text("# The packages of advisories_latest that releases_pypi_api lacked\n\nWritten by "
                       f"{SCRIPT}. Population: the {len(names)} names of advisories_latest (latest revision) without releases_pypi_api "
                       "rows at the start. Each was requested from the PyPI JSON API; a name PyPI does not serve is "
                       "taken from releases_bq when that table holds it, otherwise counted as having no release data.\n\n"
                       "| package | HTTP status | fetched at (UTC) | source of the rows | release rows |\n| --- | --- | --- | --- | --- |\n"
                       + "".join(f"| {a_} | {b} | {c} | {d} | {e:,} |\n" for a_, b, c, d, e in listing), encoding="utf-8")
    assert_unchanged(before, other_tables_snapshot({T_REG, T_REL}))
    if fails:
        stop(f"{fails} check(s) failed; tables written for inspection, build_log not updated")
    al_n, al_cs = table_fingerprint(PARQUET / "advisories_latest.parquet")
    bq_n, bq_cs = table_fingerprint(PARQUET / "releases_bq.parquet")
    fetches = {n: {"status": str((lf.get(n) or {}).get("status")), "fetched_at": (lf.get(n) or {}).get("t"),
                   "sha256": (lf.get(n) or {}).get("sha256")} for n in names}
    dates = sorted(x["fetched_at"] for x in fetches.values() if x["fetched_at"])
    common = {"advisories_latest_rows": al_n, "advisories_latest_checksum": al_cs, "missing_names": names, "fetches": fetches,
              "source": "PyPI JSON API (https://pypi.org/pypi/<name>/json)", "fetched_date": dates[-1][:10] if dates else None,
              "previous_build_rows": None}
    for t_, prev in ((T_REL, rel_row), (T_REG, reg_row)):
        n, cs = table_fingerprint(PARQUET / f"{t_}.parquet")
        ic = dict(common, previous_build_checksum=prev["checksum_content"], previous_build_rows=prev["rows"],
                  previous_build_fetched="the earlier fetch of 08_pypi_releases.py")
        if t_ == T_REL:
            ic.update(releases_bq_rows=bq_n, releases_bq_checksum=bq_cs, rows_from_releases_bq=sum(x[4] for x in listing if x[3] == "releases_bq"),
                      rows_from_api=sum(x[4] for x in listing if x[3] == "pypi_api"))
        append_build_log(t_, SCRIPT, n, (PARQUET / f"{t_}.parquet").stat().st_size, built_at, ic,
                         note=f"the earlier build's rows plus the {len(names)} names it lacked")
        register_view(t_)
        print(f"build_log row written: {t_}, {n:,} rows, content checksum {cs}")
    register_view("build_log")
    disk_report(sum((PARQUET / f"{t}.parquet").stat().st_size for t in (T_REG, T_REL)) + sum(p.stat().st_size for p in RAWDIR.iterdir()))


if __name__ == "__main__":
    main()
