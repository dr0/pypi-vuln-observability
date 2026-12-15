"""The release history from PyPI of the long-gap names that the data on disk could
not settle (the list data/records/release_gap_names.tsv, read by its recorded SHA-256).

Fetch (only with --fetch; every other mode makes no request): GET https://pypi.org/pypi/<name>/json, PyPI's documented
JSON API (https://docs.pypi.org/api/json/), at most one request a second (start to start); on 429 or 5xx wait 30 seconds and retry once; any other status is
recorded. User-Agent "pypi-vuln-observability (research)", the repository's name, with no contact. pypi.org's
robots.txt disallows the paths /pypi/*/json for crawlers. A name whose file exists is not fetched again.
One file per name in data/raw/pypi_release_history/<name>.json: the name, the fetch time (UTC), the HTTP status, the
canonical name PyPI gives, and for each version the earliest upload time of its files (upload_time_iso_8601) when it is
before the end of the 2026 cut-off date (study_common.cutoff_end(V2026)); versions with no files and later uploads are
counted, not kept. Nothing else of the response is kept (no maintainer fields).

Tables (--force rebuilds them from the raw files):
  pypi_gap_history: one row per (package, version) kept: package, version, upload_time, fetched_at.
  pypi_gap_names:   one row per raw file: package, http_status, canonical_name, fetched_at, versions_kept,
                    versions_no_files, versions_after_cutoff.
Checks that must be 0: raw files that do not parse; names (pypi_gap_names) differing from the raw files; rows of
pypi_gap_history differing from the sum of versions_kept; duplicate (package, version); upload_time null or after the
cut-off; canonical names that do not normalise to the name (counted and listed: a mismatch is listed, never
dropped, and is not a failure).

Run:   python -B scripts\\99zja_pypi_gap_history.py --fetch     (fetch the missing names, then build)
Check: ... --check   (checks on the existing tables; no request)
Force: ... --force   (rebuild both tables from the raw files; no request)
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import (  # noqa: E402
    PARQUET, RAW, REPO, UTC, V2026, append_build_log, heavy_job_guard, assert_unchanged, cutoff_end, disk_report, duck,
    normalise_pypi, other_tables_snapshot, parse_ts, register_view, stop, table_fingerprint,
)

SCRIPT = "scripts/99zja_pypi_gap_history.py"
T_HIST, T_NAMES = "pypi_gap_history", "pypi_gap_names"
OUT_HIST, OUT_NAMES = PARQUET / f"{T_HIST}.parquet", PARQUET / f"{T_NAMES}.parquet"
RAWDIR = RAW / "pypi_release_history"
FETCH_LOG = RAWDIR / "_fetch_log.jsonl"
NAMES_FILE = RAW.parent / "records" / "release_gap_names.tsv"
NAMES_SHA256 = "2df6848fe4d485da5ae5be68df1201039e99036f87740a140dc30590fd2b0ac6"
HOST = "https://pypi.org"
USER_AGENT = "pypi-vuln-observability (research)"
MIN_INTERVAL, RETRY_WAIT = 1.0, 30.0
CUT_END = cutoff_end(V2026)


def names_to_fetch() -> list[str]:
    body = NAMES_FILE.read_bytes()
    h = hashlib.sha256(body).hexdigest()
    if NAMES_SHA256 is None or h != NAMES_SHA256:
        stop(f"{NAMES_FILE.name}: SHA-256 {h} differs from the recorded {NAMES_SHA256}")
    rows = list(csv.DictReader(body.decode("utf-8").splitlines(), delimiter="\t"))
    return sorted(r["package"] for r in rows)


def raw_path(name: str) -> Path:
    return RAWDIR / f"{name}.json"


def log(rec: dict) -> None:
    rec = {"t": dt.datetime.now(UTC).isoformat(timespec="seconds"), **rec}
    with open(FETCH_LOG, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec) + "\n")


def keep(name: str, status, js: dict | None, fetched: dt.datetime) -> dict:
    """The record saved for one name: the upload times on or before the 2026 cut-off date, one per version."""
    out = {"name": name, "url": f"{HOST}/pypi/{name}/json", "http_status": status,
           "fetched_at": fetched.isoformat(), "cutoff_end": CUT_END.isoformat(), "canonical_name": None,
           "versions_no_files": 0, "versions_after_cutoff": 0, "uploads": []}
    if js is None:
        return out
    out["canonical_name"] = (js.get("info") or {}).get("name")
    for ver, files in sorted((js.get("releases") or {}).items()):
        ts = sorted(parse_ts(f.get("upload_time_iso_8601") or f.get("upload_time")) for f in (files or [])
                    if (f.get("upload_time_iso_8601") or f.get("upload_time")))
        if not ts:
            out["versions_no_files"] += 1
        elif ts[0] < CUT_END:
            out["uploads"].append({"version": ver, "upload_time": ts[0].isoformat()})
        else:
            out["versions_after_cutoff"] += 1
    out["uploads"].sort(key=lambda u: (u["upload_time"], u["version"]))
    return out


def fetch_all(ns: list[str]) -> dict:
    import requests
    RAWDIR.mkdir(parents=True, exist_ok=True)
    todo = [n for n in ns if not raw_path(n).exists()]
    print(f"names: {len(ns):,}; to fetch: {len(todo):,}")
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "application/json"})
    n_req = nbytes = 0
    statuses = collections.Counter()
    last = 0.0
    t0 = time.time()
    log({"event": "run_start", "to_fetch": len(todo)})
    for i, name in enumerate(todo, 1):
        js = None
        for attempt in (1, 2):
            wait = MIN_INTERVAL - (time.monotonic() - last)
            if wait > 0:
                time.sleep(wait)
            last = time.monotonic()
            n_req += 1
            try:
                r = s.get(f"{HOST}/pypi/{name}/json", timeout=120)
                status = r.status_code
                for h in r.history:
                    if not h.url.startswith(HOST + "/"):
                        stop(f"a redirect left {HOST}; the run stops")
                if not r.url.startswith(HOST + "/"):
                    stop(f"a redirect left {HOST}; the run stops")
                nbytes += len(r.content)
                if status == 200:
                    js = r.json()
            except requests.RequestException as e:
                status = f"error:{type(e).__name__}"
            if (status == 429 or (isinstance(status, int) and status >= 500)) and attempt == 1:
                log({"event": "retry_wait", "name": name, "status": status})
                time.sleep(RETRY_WAIT)
                continue
            break
        statuses[str(status)] += 1
        log({"event": "fetch", "name": name, "status": status})
        if isinstance(status, int) and status in (200, 404, 410):
            rec = keep(name, status, js, dt.datetime.now(UTC))
            tmp = raw_path(name).with_suffix(".json.tmp")
            tmp.write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8", newline="\n")
            tmp.replace(raw_path(name))
        if i % 100 == 0:
            el = time.time() - t0
            print(f"  {i:,} of {len(todo):,}, {el:,.0f} s, statuses {dict(statuses)}", flush=True)
    el = time.time() - t0
    log({"event": "run_end", "requests": n_req, "seconds": round(el, 1), "bytes": nbytes})
    print(f"this run: {n_req:,} requests, {el:,.0f} s, {nbytes:,} B received; statuses {dict(statuses)}")
    left = [n for n in ns if not raw_path(n).exists()]
    return {"bytes": nbytes, "requests": n_req, "left": left}


def build(built_at: dt.datetime) -> dict:
    import pyarrow as pa
    import pyarrow.parquet as pq
    ts = pa.timestamp("us", tz="UTC")
    hist, names, bad = [], [], []
    for p in sorted(RAWDIR.glob("*.json")):
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            bad.append(p.name)
            continue
        f = parse_ts(rec["fetched_at"])
        names.append({"package": rec["name"], "http_status": str(rec["http_status"]), "canonical_name": rec["canonical_name"],
                      "fetched_at": f, "versions_kept": len(rec["uploads"]), "versions_no_files": rec["versions_no_files"],
                      "versions_after_cutoff": rec["versions_after_cutoff"]})
        for u in rec["uploads"]:
            hist.append({"package": rec["name"], "version": u["version"], "upload_time": parse_ts(u["upload_time"]),
                         "fetched_at": f})
    sch_h = pa.schema([("package", pa.string()), ("version", pa.string()), ("upload_time", ts), ("fetched_at", ts)])
    sch_n = pa.schema([("package", pa.string()), ("http_status", pa.string()), ("canonical_name", pa.string()),
                       ("fetched_at", ts), ("versions_kept", pa.int64()), ("versions_no_files", pa.int64()),
                       ("versions_after_cutoff", pa.int64())])
    for out, rows, sch in ((OUT_HIST, hist, sch_h), (OUT_NAMES, names, sch_n)):
        tmp = out.with_suffix(".tmp")
        pq.write_table(pa.Table.from_pylist(rows, schema=sch), tmp, compression="zstd")
        tmp.replace(out)
    return {"bad": bad, "files": len(names), "kept": sum(n["versions_kept"] for n in names)}


def run_checks(built: dict | None) -> int:
    con = duck()
    H, N = f"read_parquet('{OUT_HIST.as_posix()}')", f"read_parquet('{OUT_NAMES.as_posix()}')"
    fails = 0

    def check(label, n):
        nonlocal fails
        print(f"CHECK {label}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0

    files = sorted(p.stem for p in RAWDIR.glob("*.json"))
    tn = [r[0] for r in con.execute(f"select package from {N} order by 1").fetchall()]
    if built is not None:
        check("raw files that do not parse", len(built["bad"]))
    check("names in pypi_gap_names differing from the raw files", len(set(files) ^ set(tn)) + abs(len(files) - len(tn)))
    nh, sk = con.execute(f"select (select count(*) from {H}), (select coalesce(sum(versions_kept), 0) from {N})").fetchone()
    print(f"pypi_gap_history rows {nh:,}; sum of versions_kept {sk:,}")
    check("rows of pypi_gap_history differing from the sum of versions_kept (row-count check)", abs(nh - sk))
    check("duplicate (package, version)", con.execute(f"select count(*) - count(distinct (package, version)) from {H}").fetchone()[0])
    check("upload_time null or not before the end of the 2026 cut-off date",
          con.execute(f"select count(*) from {H} where upload_time is null or upload_time >= ?", [CUT_END]).fetchone()[0])
    st = con.execute(f"select http_status, count(*) from {N} group by 1 order by 1").fetchall()
    print(f"names by HTTP status: {dict(st)}")
    cn = con.execute(f"select package, canonical_name from {N} where canonical_name is not null").fetchall()
    mism = [(p, c) for p, c in cn if normalise_pypi(c) != p]
    print(f"canonical names that do not normalise to the name (listed): {len(mism)}")
    for p, c in mism:
        print(f"    {p} -> {c}")
    z = con.execute(f"select count(*) from {N} where http_status = '200' and versions_kept = 0").fetchone()[0]
    print(f"names served with no upload on or before the cut-off: {z}")
    print("ten random rows (seed 42):")
    for r in con.execute(f"select package, version, upload_time from {H} using sample reservoir(10 rows) repeatable (42) "
                         f"order by 1, 2").fetchall():
        print(f"    {r}")
    con.close()
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--fetch", action="store_true", help="fetch the names that have no raw file (network: pypi.org)")
    a = ap.parse_args()
    if a.check:
        if not (OUT_HIST.exists() and OUT_NAMES.exists()):
            stop("tables missing")
        fails = run_checks(None)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if (OUT_HIST.exists() or OUT_NAMES.exists()) and not (a.force or a.fetch):
        stop("tables exist; use --check, or --force to rebuild from the raw files")
    nbytes = 0
    ins = {"source": f"{HOST}/pypi/<name>/json", "raw_folder": "raw/pypi_release_history"}
    if a.fetch:
        heavy_job_guard(SCRIPT, "over 100 PyPI API requests", streaming=True)
        ns = names_to_fetch()
        res = fetch_all(ns)
        nbytes += res["bytes"]
        ins.update(names=len(ns), names_sha256=NAMES_SHA256)
        if res["left"]:
            print(f"names left without a raw file (a status other than 200, 404 or 410): {len(res['left'])} {res['left'][:20]}")
    elif not RAWDIR.exists() or not any(RAWDIR.glob("*.json")):
        stop("the raw folder is empty and --fetch was not given; nothing is fetched")
    before = other_tables_snapshot({T_HIST, T_NAMES})
    built_at = dt.datetime.now(UTC)
    b = build(built_at)
    fails = run_checks(b)
    assert_unchanged(before, other_tables_snapshot({T_HIST, T_NAMES}))
    out = {}
    for t, p in ((T_HIST, OUT_HIST), (T_NAMES, OUT_NAMES)):
        n, cs = table_fingerprint(p)
        out[t] = (n, cs, p.stat().st_size)
        print(f"output {t}: {n:,} rows, {p.stat().st_size:,} B, checksum {cs}")
    raw = sorted(RAWDIR.glob("*.json"))
    man = hashlib.sha256("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in raw).encode()).hexdigest()
    rb = sum(p.stat().st_size for p in raw)
    print(f"raw folder: {len(raw):,} files, {rb:,} B; manifest sha256 {man}")
    nbytes += sum(v[2] for v in out.values())
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; tables written for inspection, build_log not updated")
    ins.update(raw_files=len(raw), raw_manifest_sha256=man)
    for t, (n, cs, sz) in out.items():
        append_build_log(t, SCRIPT, n, sz, built_at, dict(ins, rows_checksum=cs))
        register_view(t)
    register_view("build_log")
    print(f"build_log rows written: {', '.join(out)}")
    disk_report(nbytes)


if __name__ == "__main__":
    main()
