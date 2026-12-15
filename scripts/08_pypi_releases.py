"""PyPI JSON API for every affected package; tables
registry_check and releases_pypi_api.

Run:   python -B scripts\\08_pypi_releases.py
Check: ... --check   (checks on the existing tables; fetches nothing)
Force: ... --force   (rebuild both tables from the raw files; names whose raw
                      file exists are never fetched again)

Resumable: raw responses go to data\\raw\\pypi\\<name>.json; a rerun skips names
whose file exists. A 404 is recorded in data\\raw\\pypi\\_fetch_log.jsonl and the
name is asked again on a rerun.

Requests: GET https://pypi.org/pypi/<name>/json, PyPI's documented JSON API (https://docs.pypi.org/api/json/), header
User-Agent from STUDY_USER_AGENT (default "pypi-vuln-observability (research)", the repository's name), at most one request
per second (start to start); pypi.org's robots.txt disallows the paths /pypi/*/json for crawlers; on 429 or 5xx wait 30 seconds and retry once; on
404 record the status and move on; any other failure is recorded and retried
on a rerun.

registry_check: one row per distinct name in advisories_latest.affected_packages:
  exists (HTTP 200), http_status (last status), canonical_name (info.name), fetched_at.
releases_pypi_api: one row per (package, version) in the response's "releases":
  upload_time   earliest upload_time_iso_8601 among the release's files; null
                when the release lists no files
  yanked        true when the release has files and every file is yanked
  requires_python  requires_python of the earliest file (null if none)
  fetched_at    time of the response

Checks that must be 0:
  - affected names without a registry_check row
  - duplicate package in registry_check; duplicate (package, version) in releases_pypi_api
  - releases with files and upload_time null
  - releases_pypi_api packages from the API (source 'pypi_api') that are not in registry_check with exists true
  - packages from releases_bq (source 'releases_bq', 08b) whose registry_check row is not exists = false;
    rows with any other source
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import random
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import (
    heavy_job_guard,  # noqa: E402
    DISK_STOP_BYTES, PARQUET, RAW, RESULTS, UTC, append_build_log, assert_unchanged, build_log_path,
    disk_report, duck, normalise_pypi, other_tables_snapshot, parse_ts, register_view, stop,
    table_fingerprint,
)

T_REG, T_REL = "registry_check", "releases_pypi_api"
OUT_REG, OUT_REL = PARQUET / f"{T_REG}.parquet", PARQUET / f"{T_REL}.parquet"
LATEST = PARQUET / "advisories_latest.parquet"
SCRIPT = "scripts/08_pypi_releases.py"
RAWDIR = RAW / "pypi"
FETCH_LOG = RAWDIR / "_fetch_log.jsonl"
HOST = "https://pypi.org"
USER_AGENT = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"   # set STUDY_USER_AGENT to your own contact
MIN_INTERVAL, RETRY_WAIT = 1.0, 30.0
NOT_ON_PYPI = RESULTS / "003_names_not_on_pypi.md"


def names() -> list[str]:
    import pyarrow.parquet as pq
    if not build_log_path().exists() or "advisories_latest" not in {
            r["table"] for r in pq.read_table(build_log_path()).to_pylist()}:
        stop("advisories_latest has no build_log row; run 03 to completion first")
    con = duck()
    out = [r[0] for r in con.execute(
        f"select distinct p from (select unnest(affected_packages) p from read_parquet('{LATEST.as_posix()}')) "
        f"order by 1").fetchall()]
    con.close()
    return out


def raw_path(name: str) -> Path:
    return RAWDIR / f"{name}.json"


def log(rec: dict) -> None:
    rec = {"t": dt.datetime.now(UTC).isoformat(timespec="seconds"), **rec}
    with open(FETCH_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def fetch_all(ns: list[str]) -> dict:
    import requests
    RAWDIR.mkdir(parents=True, exist_ok=True)
    todo = [n for n in ns if not raw_path(n).exists()]
    print(f"names: {len(ns):,}; to fetch: {len(todo):,}")
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "application/json"})
    last = 0.0
    n_req = nbytes = 0
    statuses = collections.Counter()
    t0 = time.time()
    log({"event": "run_start", "to_fetch": len(todo)})
    interrupted = False
    try:
        for i, name in enumerate(todo, 1):
            for attempt in (1, 2):
                wait = MIN_INTERVAL - (time.monotonic() - last)
                if wait > 0:
                    time.sleep(wait)
                last = time.monotonic()
                n_req += 1
                tmp = raw_path(name).with_suffix(".json.tmp")
                try:
                    with s.get(f"{HOST}/pypi/{name}/json", timeout=120, stream=True) as r:
                        status = r.status_code
                        if status == 200:
                            with open(tmp, "wb") as fh:
                                for chunk in r.iter_content(1 << 16):
                                    fh.write(chunk)
                                    nbytes += len(chunk)
                except requests.RequestException as e:
                    status = f"error:{type(e).__name__}"
                if (status == 429 or (isinstance(status, int) and status >= 500)) and attempt == 1:
                    log({"event": "retry_wait", "name": name, "status": status})
                    time.sleep(RETRY_WAIT)
                    continue
                break
            if status == 200:
                tmp.replace(raw_path(name))
            elif tmp.exists():
                tmp.unlink()  # partial download of a failed request, inside data\raw
            statuses[str(status)] += 1
            log({"event": "fetch", "name": name, "status": status})
            if nbytes > DISK_STOP_BYTES:
                stop("raw PyPI files exceed 25 GB; stopped")
            if i % 200 == 0:
                el = time.time() - t0
                print(f"  {i:,} of {len(todo):,}, {el:,.0f} s, about {el / i * (len(todo) - i) / 60:,.0f} min left, "
                      f"{nbytes / 1e6:,.0f} MB, statuses {dict(statuses)}", flush=True)
    except KeyboardInterrupt:
        interrupted = True
        print("interrupted; rerun the same command to continue")
    el = time.time() - t0
    log({"event": "run_end", "requests": n_req, "seconds": round(el, 1), "bytes": nbytes, "interrupted": interrupted})
    print(f"this run: {n_req:,} requests, {el:,.0f} s, {nbytes:,} B; statuses {dict(statuses)}")
    return {"interrupted": interrupted, "bytes": nbytes}


def last_log(ns: set[str]) -> dict:
    out = {}
    if FETCH_LOG.exists():
        with open(FETCH_LOG, encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                if r.get("event") == "fetch" and r["name"] in ns:
                    out[r["name"]] = (r["status"], parse_ts(r["t"]))
    return out


def build(ns: list[str], built_at):
    import pyarrow as pa
    import pyarrow.parquet as pq
    ts = pa.timestamp("us", tz="UTC")
    lg = last_log(set(ns))
    reg, rel = [], []
    n_nofiles = n_req_py_differ = 0
    for name in ns:
        p = raw_path(name)
        if p.exists():
            fetched = lg.get(name, (200, None))[1] or dt.datetime.fromtimestamp(p.stat().st_mtime, UTC)
            with open(p, encoding="utf-8") as fh:
                js = json.load(fh)
            reg.append({"package": name, "exists": True, "http_status": 200,
                        "canonical_name": (js.get("info") or {}).get("name"), "fetched_at": fetched,
                        "built_at": built_at})
            for ver, files in (js.get("releases") or {}).items():
                files = files or []
                if not files:
                    n_nofiles += 1
                ups = sorted(((parse_ts(f.get("upload_time_iso_8601") or f.get("upload_time")), f) for f in files
                              if (f.get("upload_time_iso_8601") or f.get("upload_time"))),
                             key=lambda x: (x[0], x[1].get("filename") or ""))
                rp = {f.get("requires_python") for f in files}
                if len(rp) > 1:
                    n_req_py_differ += 1
                rel.append({"package": name, "version": ver,
                            "upload_time": ups[0][0] if ups else None,
                            "yanked": bool(files) and all(bool(f.get("yanked")) for f in files),
                            "requires_python": (ups[0][1].get("requires_python") or None) if ups else None,
                            "fetched_at": fetched, "built_at": built_at, "_n_files": len(files)})
        else:
            st, t = lg.get(name, ("not requested", None))
            reg.append({"package": name, "exists": False, "http_status": str(st), "canonical_name": None,
                        "fetched_at": t, "built_at": built_at})
    sch_reg = pa.schema([("package", pa.string()), ("exists", pa.bool_()), ("http_status", pa.string()),
                         ("canonical_name", pa.string()), ("fetched_at", ts), ("built_at", ts)])
    for r in reg:
        r["http_status"] = str(r["http_status"])
    sch_rel = pa.schema([("package", pa.string()), ("version", pa.string()), ("upload_time", ts),
                         ("yanked", pa.bool_()), ("requires_python", pa.string()), ("fetched_at", ts),
                         ("built_at", ts)])
    for tbl, rows, sch in [(OUT_REG, reg, sch_reg), (OUT_REL, rel, sch_rel)]:
        tmp = tbl.with_suffix(".tmp")
        pq.write_table(pa.Table.from_pylist([{k: v for k, v in r.items() if not k.startswith("_")} for r in rows],
                                            schema=sch), tmp, compression="zstd")
        tmp.replace(tbl)
    print(f"releases listed with no files (upload_time null by rule): {n_nofiles:,}")
    print(f"releases whose files state different requires_python (earliest file's value kept): {n_req_py_differ:,}")
    with_files_null = sum(1 for r in rel if r["_n_files"] and r["upload_time"] is None)
    return with_files_null


def run_checks(ns: list[str], with_files_null: int | None) -> int:
    con = duck()
    R, V = f"read_parquet('{OUT_REG.as_posix()}')", f"read_parquet('{OUT_REL.as_posix()}')"
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0

    have = {r[0] for r in con.execute(f"select package from {R}").fetchall()}
    print(f"registry_check: {len(have):,} rows; affected names {len(ns):,}")
    check("affected names without a registry_check row", len(set(ns) - have))
    check("duplicate package in registry_check", con.execute(f"select count(*) - count(distinct package) from {R}").fetchone()[0])
    check("duplicate (package, version) in releases_pypi_api",
          con.execute(f"select count(*) - count(distinct (package, version)) from {V}").fetchone()[0])
    if with_files_null is not None:
        check("releases with files and upload_time null", with_files_null)
    else:
        print("CHECK releases with files and upload_time null: needs the raw files; ran when the table was built")
    # rows from releases_bq are marked source = 'releases_bq' and have exists = false in registry_check; the check holds the rows
    # taken from the API (source 'pypi_api', or every row of a build without the column) to exists = true, as 08b's does
    has_src = "source" in [c[0] for c in con.execute(f"describe select * from {V}").fetchall()]
    api = f"{V} where source = 'pypi_api'" if has_src else V
    check("releases_pypi_api packages from the API without a registry_check row with exists true",
          con.execute(f"select count(distinct package) from {api} {'and' if has_src else 'where'} package not in "
                      f"(select package from {R} where exists)").fetchone()[0])
    if has_src:
        bq = con.execute(f"select package, count(*) from {V} where source = 'releases_bq' group by 1 order by 1").fetchall()
        bq_ok = con.execute(f"select count(distinct package) from {V} where source = 'releases_bq' and package in "
                            f"(select package from {R} where not exists)").fetchone()[0]
        print(f"releases_pypi_api packages from releases_bq (PyPI answers other than 200, 08b): {len(bq)}, "
              f"of which exists = false in registry_check: {bq_ok}; {', '.join(f'{p} ({n})' for p, n in bq)}")
        check("releases_pypi_api packages from releases_bq whose registry_check row is not exists = false", len(bq) - bq_ok)
        check("releases_pypi_api rows with a source other than pypi_api or releases_bq",
              con.execute(f"select count(*) from {V} where source is null or source not in ('pypi_api', 'releases_bq')").fetchone()[0])
    # 404 and other non-existing names, listed in full
    miss = con.execute(f"select package, http_status, fetched_at from {R} where not exists order by 1").fetchall()
    print(f"names with exists = false: {len(miss):,} (by status: "
          f"{dict(collections.Counter(m[1] for m in miss))}); full list results/{NOT_ON_PYPI.name}")
    L = f"read_parquet('{LATEST.as_posix()}')"
    lines = ["| package | http_status | fetched_at (UTC) | advisories naming it | ghsa_id (first 5) |",
             "| --- | --- | --- | --- | --- |"]
    for pkg, st, t in miss:
        adv = [r[0] for r in con.execute(f"select ghsa_id from {L} where list_contains(affected_packages, ?) "
                                         f"order by 1", [pkg]).fetchall()]
        lines.append(f"| {pkg} | {st} | {t} | {len(adv)} | {' '.join(adv[:5])} |")
    NOT_ON_PYPI.write_text(
        f"# Affected package names not found on PyPI\n\nPopulation: distinct names in advisories_latest.affected_packages "
        f"({len(ns):,}). Not found: {len(miss):,}. None is dropped: these names stay in every table, with "
        f"exists = false in registry_check. Written by {SCRIPT}.\n\n" + "\n".join(lines) + "\n", encoding="utf-8")
    # canonical-name comparison
    rows = con.execute(f"select package, canonical_name from {R} where exists").fetchall()
    same = [p for p, c in rows if c == p]
    norm_only = [(p, c) for p, c in rows if c != p and c is not None and normalise_pypi(c) == p]
    other = [(p, c) for p, c in rows if c is None or normalise_pypi(c) != p]
    print(f"canonical_name equal to the normalised name: {len(same):,}; differs only by case, '-', '_' or '.': "
          f"{len(norm_only):,}; together {len(same) + len(norm_only):,} of {len(rows):,}")
    print(f"canonical_name differing otherwise: {len(other):,}")
    for p, c in other:
        print(f"    {p} -> {c}")
    for p, c in random.Random(42).sample(norm_only, min(10, len(norm_only))):
        print(f"    example case/separator difference: {p} -> {c}")
    n_rel, n_pkg, n_null, n_y, tmin, tmax = con.execute(
        f"select count(*), count(distinct package), count(*) filter (where upload_time is null), "
        f"count(*) filter (where yanked), min(upload_time), max(upload_time) from {V}").fetchone()
    print(f"releases: {n_rel:,} in {n_pkg:,} packages; upload_time null {n_null:,}; yanked {n_y:,}; "
          f"upload_time from {tmin} to {tmax}")
    print("releases per package: " + str(con.execute(
        f"select min(c), median(c), quantile_cont(c, 0.9), max(c) from (select count(*) c from {V} group by package)").fetchone()))
    print("ten random releases (seed 42, UTC):")
    for r in con.execute(f"select * exclude (built_at) from {V} using sample reservoir(10 rows) repeatable (42) "
                         f"order by package, version").fetchall():
        print(f"    {r}")
    con.close()
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    heavy_job_guard("scripts/08_pypi_releases.py", "over 100 PyPI API requests", streaming=True)
    ns = names()
    if a.check:
        if not (OUT_REG.exists() and OUT_REL.exists()):
            stop("tables missing")
        fails = run_checks(ns, None)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if (OUT_REG.exists() or OUT_REL.exists()) and not a.force:
        stop("tables exist; use --check, or --force to rebuild from the raw files")
    res = fetch_all(ns)
    if res["interrupted"]:
        disk_report(res["bytes"])
        stop("INCOMPLETE: fetching stopped before the end; no table built. Rerun the same command.", code=3)
    before = other_tables_snapshot({T_REG, T_REL})
    built_at = dt.datetime.now(UTC)
    wfn = build(ns, built_at)
    fails = run_checks(ns, wfn)
    assert_unchanged(before, other_tables_snapshot({T_REG, T_REL}))
    out = {}
    for t, p in [(T_REG, OUT_REG), (T_REL, OUT_REL)]:
        n, cs = table_fingerprint(p)
        out[t] = (n, cs, p.stat().st_size)
        print(f"output {p}: {n:,} rows, {p.stat().st_size:,} B, checksum {cs}")
    raw_bytes = sum(x.stat().st_size for x in RAWDIR.iterdir())
    print(f"raw folder {RAWDIR}: {raw_bytes:,} B")
    nbytes = sum(v[2] for v in out.values()) + res["bytes"]
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; tables written for inspection, build_log not updated")
    lt = table_fingerprint(LATEST)
    for t, (n, cs, b) in out.items():
        append_build_log(t, SCRIPT, n, b, built_at,
                         {"advisories_latest_rows": lt[0], "advisories_latest_checksum": lt[1],
                          "names": len(ns), "source": "https://pypi.org/pypi/<name>/json", "rows_checksum": cs})
        register_view(t)
    register_view("build_log")
    print(f"build_log rows written: {', '.join(out)}")
    disk_report(nbytes)


if __name__ == "__main__":
    main()
