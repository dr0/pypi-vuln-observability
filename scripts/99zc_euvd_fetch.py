r"""Fetch the European vulnerability database (ENISA's EUVD), read-only, through its
public search interface. No key; nothing outside data\raw\euvd\ and this script's log and manifest is written.

Run:    python -B scripts\99zc_euvd_fetch.py
Resume: the same command; every window already on disk with its complete record count is skipped. --from YYYY-MM
        starts at that month and leaves the earlier windows as they are.
Check:  ... --check   (the files on disk against the manifest results/robustness/euvd_fetch.json; no request)

Interface: https://euvdservices.enisa.europa.eu/api/search?fromDate=<d>&toDate=<d>&size=100&page=<n> (both dates inclusive,
the record's publication date; 100 records a page, the most the interface returns). robots.txt of euvd.enisa.europa.eu
("User-agent: *" with an empty Disallow) and of euvdservices.enisa.europa.eu (404, no restriction) as read before
the run; the script does not read them again and writes these readings into its manifest. One request a second, a generic
User-Agent with no contact details (STUDY_USER_AGENT overrides it), three tries with a pause on an error.
Windows: each calendar month from January 1999 to October 2026 (the interface returns no record published before 1999); a
window whose total exceeds 9,000 records is split into halves by day. Each window's pages are read until every record of
its total is held; a window that ends short is split, down to one day, and a day that ends short stops the run.
Files: data\raw\euvd\<from>_<to>.jsonl.gz, one record a line as the interface returned it; written to a temporary name,
then renamed. data\raw\euvd\_windows.json holds each finished window (total, records, SHA-256, fetched at), written after
each window, so that a stopped run resumes. 
Controls: the records of the windows add to the interface's total for the records published to 31 October 2026 (fetched
at the start and again at the end); no identifier twice across the windows.
"""
from __future__ import annotations

import argparse
import calendar
import datetime as dt
import gzip
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import DATA, OUTBOX, RESULTS, UTC, disk_report, free_disk_bytes, stop, take_lock  # noqa: E402

SCRIPT = "scripts/99zc_euvd_fetch.py"
API = "https://euvdservices.enisa.europa.eu/api/search"
UA = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"
RAWDIR = DATA / "raw" / "euvd"
STATE = RAWDIR / "_windows.json"
MANIFEST = RESULTS / "robustness" / "euvd_fetch.json"
CHAIN = OUTBOX / "logs" / "euvd_match_fetch_chain.log"
LOCK = OUTBOX / "logs" / "euvd_match_fetch.lock"
SPLIT_AT, PAGE, PAUSE = 9000, 100, 1.0
S = requests.Session()
S.headers.update({"User-Agent": UA, "Accept": "application/json"})
NREQ = 0


def get(params) -> dict:
    global NREQ
    for i in range(3):
        try:
            time.sleep(PAUSE)
            NREQ += 1
            r = S.get(API, params=params, timeout=120)
            if r.status_code == 200:
                return r.json()
            print(f"  HTTP {r.status_code} for {params}; try {i + 1}")
        except Exception as e:  # noqa: BLE001
            print(f"  {type(e).__name__} for {params}; try {i + 1}")
        time.sleep(10 * (i + 1))
    stop(f"the interface did not answer for {params} after three tries; finished windows are kept (resume with the same command)")


def total(a: dt.date, b: dt.date) -> int:
    return int(get({"fromDate": a.isoformat(), "toDate": b.isoformat(), "size": 1, "page": 0})["total"])


def chain(step, start, end, code):
    with open(CHAIN, "a", encoding="utf-8") as fh:
        fh.write(f"{step}\t{start}\t{end}\t{code}\n")


def fetch_window(a: dt.date, b: dt.date, state: dict, bytes_w: list):
    key = f"{a.isoformat()}_{b.isoformat()}"
    t0 = dt.datetime.now(UTC).isoformat(timespec="seconds")
    n = total(a, b)
    if n > SPLIT_AT and a < b:
        mid = a + (b - a) // 2
        fetch_window(a, mid, state, bytes_w)
        fetch_window(mid + dt.timedelta(days=1), b, state, bytes_w)
        return
    items, page = [], 0
    while len(items) < n:
        got = get({"fromDate": a.isoformat(), "toDate": b.isoformat(), "size": PAGE, "page": page}).get("items") or []
        if not got:
            break
        items += got
        page += 1
    ids = [x.get("id") for x in items]
    if len(items) != n or len(set(ids)) != len(ids):
        if a < b:
            print(f"  window {key}: {len(items):,} records ({len(set(ids)):,} distinct) against a total of {n:,}; split")
            mid = a + (b - a) // 2
            fetch_window(a, mid, state, bytes_w)
            fetch_window(mid + dt.timedelta(days=1), b, state, bytes_w)
            return
        chain(key, t0, dt.datetime.now(UTC).isoformat(timespec="seconds"), 2)
        stop(f"day {key}: {len(items):,} records ({len(set(ids)):,} distinct) against a total of {n:,}")
    p = RAWDIR / f"{key}.jsonl.gz"
    tmp = p.with_name(p.name + ".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8") as fh:
        for x in items:
            fh.write(json.dumps(x, ensure_ascii=False, separators=(",", ":")) + "\n")
    os.replace(tmp, p)
    h = hashlib.sha256(p.read_bytes()).hexdigest()
    bytes_w[0] += p.stat().st_size
    state[key] = {"from": a.isoformat(), "to": b.isoformat(), "total": n, "records": len(items), "file": p.name,
                  "sha256": h, "bytes": p.stat().st_size, "fetched_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}
    STATE.write_text(json.dumps(state, indent=1) + "\n", encoding="utf-8")
    chain(key, t0, dt.datetime.now(UTC).isoformat(timespec="seconds"), 0)
    print(f"  window {key}: {n:,} records, {p.stat().st_size:,} B", flush=True)


def months(start: str | None):
    y, m = 1999, 1
    while (y, m) <= (2026, 10):
        if start is None or f"{y:04d}-{m:02d}" >= start:
            yield dt.date(y, m, 1), dt.date(y, m, calendar.monthrange(y, m)[1])
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)


def check() -> int:
    if not MANIFEST.exists():
        print("CHECK manifest: absent [FAIL]")
        return 1
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    bad, n = 0, 0
    for k, w in man["windows"].items():
        p = RAWDIR / w["file"]
        ok = p.exists() and hashlib.sha256(p.read_bytes()).hexdigest() == w["sha256"]
        bad += not ok
        n += w["records"]
    print(f"CHECK window files against the manifest's SHA-256: {bad} differ of {len(man['windows'])} [{'ok' if not bad else 'FAIL'}]")
    print(f"CHECK records {n:,} against the manifest's total {man['records']:,} [{'ok' if n == man['records'] else 'FAIL'}]")
    return int(bad > 0 or n != man["records"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--from", dest="start")
    a = ap.parse_args()
    if a.check:
        sys.exit(check())
    if free_disk_bytes() < 30 * 10**9:
        stop("less than 30 GB free; not started")
    take_lock(LOCK, "EUVD fetch")
    try:
        code = run(a)
    finally:
        LOCK.unlink(missing_ok=True)
    sys.exit(code)


def run(a) -> int:
    RAWDIR.mkdir(parents=True, exist_ok=True)
    state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
    started = dt.datetime.now(UTC).isoformat(timespec="seconds")
    t_all = int(get({"size": 1, "page": 0})["total"])
    t_cut = int(get({"toDate": "2026-10-31", "size": 1, "page": 0})["total"])
    t_after = int(get({"fromDate": "2026-11-01", "size": 1, "page": 0})["total"])
    print(f"interface totals at the start: all {t_all:,}; published to 2026-10-31 {t_cut:,}; from 2026-11-01 {t_after:,}")
    bytes_w = [0]
    done_months = {k[:7] for k in state}
    for a_, b_ in months(a.start):
        mk = a_.isoformat()[:7]
        covered = [w for w in state.values() if w["from"] >= a_.isoformat() and w["to"] <= b_.isoformat()]
        if covered and sum(w["records"] for w in covered) == total(a_, b_):
            continue
        for k in [k for k, w in state.items() if w["from"] >= a_.isoformat() and w["to"] <= b_.isoformat()]:
            state.pop(k)
        fetch_window(a_, b_, state, bytes_w)
    n = sum(w["records"] for w in state.values())
    t_cut2 = int(get({"toDate": "2026-10-31", "size": 1, "page": 0})["total"])
    ids = set()
    dup = 0
    for w in state.values():
        with gzip.open(RAWDIR / w["file"], "rt", encoding="utf-8") as fh:
            for line in fh:
                i = json.loads(line)["id"]
                dup += i in ids
                ids.add(i)
    ok1, ok2 = n == t_cut2, dup == 0
    print(f"CONTROL records of the windows {n:,} against the interface's total published to 2026-10-31 at the end {t_cut2:,} "
          f"(at the start {t_cut:,}) [{'ok' if ok1 else 'FAIL'}]")
    print(f"CONTROL identifiers held twice across the windows: {dup:,} [{'ok' if ok2 else 'FAIL'}]")
    man = {"interface": API, "robots": {"euvd.enisa.europa.eu": "User-agent: * with an empty Disallow",
                                        "euvdservices.enisa.europa.eu": "404 (no restriction)"},
           "user_agent": UA, "started": started, "finished": dt.datetime.now(UTC).isoformat(timespec="seconds"),
           "requests_this_run": NREQ, "totals_at_start": {"all": t_all, "to_2026_10_31": t_cut, "from_2026_11_01": t_after},
           "total_to_2026_10_31_at_end": t_cut2, "records": n, "distinct_ids": len(ids), "duplicates": dup,
           "windows": dict(sorted(state.items())), "controls_ok": ok1 and ok2}
    MANIFEST.write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
    print(f"requests this run {NREQ:,}; manifest {MANIFEST.name} ({MANIFEST.stat().st_size:,} B)")
    disk_report(bytes_w[0])
    return 0 if ok1 and ok2 else 2


if __name__ == "__main__":
    main()
