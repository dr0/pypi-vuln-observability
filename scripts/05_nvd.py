"""NVD CVE records and change history, table nvd_cve.

Run:   python -B scripts\\05_nvd.py
Check: ... --check   (checks on the existing table and the measured shares; fetches nothing)
Force: ... --force   (rebuild nvd_cve.parquet from the raw files; raw files that
                      exist are never fetched again)
Trial: ... --max-fetch N  (stop cleanly after N network requests; no table built)

Resumable. Raw responses go to data\\raw\\nvd\\<cve_id>.json (CVE API) and
<cve_id>.history.json (change-history API). A rerun skips files that exist.
Stopping the script at any time (Ctrl+C, end of review) loses at most the
request in flight; rerun the same command to continue.

Requests: for every distinct cve_id in advisories_latest,
  https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<id>
  https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=<id>
The key is read from .env (NVD_API_KEY) into the header apiKey. It is never
printed or logged. On HTTP 503
or 429 from any worker, all workers pause 60 seconds and the call is repeated;
after three such pauses in a row the run stops cleanly (exit 3, rerun the same
command). On HTTP 403, ReadTimeout or ConnectionError wait 30 seconds and retry
once, then record the status and move on. Any other failure is
recorded and not retried in this run (a rerun of the same command retries every
CVE without a raw file). Requests per minute and files done are printed
every 500 requests. Raw files are kept.

CVE records missing on disk come
from the NVD yearly feeds (scripts/05b_nvd_feeds.py, run before this script); the
change history always comes from the API. The older CVEs (the early_fetch rows)
are fetched again and rebuilt with --run-b.
Order: CVEs in descending order of the latest t_pub of their
advisories, record and history together. CVEs complete per t_pub year are
printed every 500 files. --years 2023-2026 fetches only the CVEs whose latest
t_pub falls in those years and builds an interim nvd_cve in which the other CVEs
keep their early-fetch rows, or are listed as missing without one; a later run without
--years fetches the rest and builds the full table.

nvd_cve, from the raw files:
  nvd_published, nvd_last_modified   from the CVE record as fetched
  vuln_status_fetched  vulnStatus of the record as fetched
  vuln_status_v2026    the last status set by a "CVE Status Change" event at or
                       before V2026; the fetched value where no such event
                       carries a status; vuln_status_v2026_source says which
  first_cvss_time_any  created time of the first change-history event, at or
                       before V2026, with a detail of type "CVSS V<n>..." and
                       action Added, from any source; when there is no
                       such event, the record carries a cvssMetric and
                       nvd_published is before 2015-01-01: nvd_published
  first_cvss_source_kind  history | record_fallback | none
  first_cvss_time_nist the same first event restricted to sourceIdentifier
                       nvd@nist.gov; when there is no such event, the
                       record carries a cvssMetric whose source is nvd@nist.gov
                       and nvd_published is before 2015-01-01: nvd_published
  first_cvss_nist_source_kind  history | record_fallback | none
  first_cpe_time   same for type "CPE Configuration", action Added
  n_cvss_changes   change-history events at or before V2026 with a CVSS detail
                   whose action is Added or Changed
Checks that must be 0 (run_checks; --check adds those of record_copies_check and refresh_checks):
  - CVEs with neither a record nor a line in the missing list (with status), and CVEs in both
  - duplicate cve_id rows; rows minus (distinct cve_id minus missing); rows with nvd_published null
  - rows with first_cvss_time_any before nvd_published
  - rows with first_cvss_time_nist before first_cvss_time_any, or set while it is null
  - main_fetch and refetch rows with vuln_status_v2026 null, or without record_source or record_as_of
  - rows with nvd_build other than main_fetch, refetch or early_fetch, or early_fetch rows with a column of the
    main fetch set; rows whose first_cvss_source_kind or first_cvss_nist_source_kind disagrees with its time
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import datetime as dt
import json
import random
import re
import os
import sys
import threading
import time
import urllib.robotparser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import (
    heavy_job_guard,  # noqa: E402
    DISK_STOP_BYTES, PARQUET, RAW, REPO, RESULTS, UTC, V2026, append_build_log, assert_unchanged,
    build_log_path, disk_report, duck, other_tables_snapshot, parse_ts, register_view, stop,
    table_fingerprint,
)

TABLE = "nvd_cve"
OUT = PARQUET / f"{TABLE}.parquet"
LATEST = PARQUET / "advisories_latest.parquet"
SCRIPT = "scripts/05_nvd.py"
RAWDIR = RAW / "nvd"
FETCH_LOG = RAWDIR / "_fetch_log.jsonl"
HOST = "https://services.nvd.nist.gov"
ENDPOINTS = {"cve": ("/rest/json/cves/2.0", ".json"), "history": ("/rest/json/cvehistory/2.0", ".history.json")}
USER_AGENT = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"   # set STUDY_USER_AGENT to your own contact
RATE_N, RATE_WINDOW, SLEEP_AFTER, RETRY_WAIT = 45, 30.0, 0.7, 30.0
WORKERS, PAUSE_WAIT, MAX_PAUSES = 20, 60.0, 3   # requests in flight, pause seconds, pauses in a row
WORKERS_REDUCED, PAUSE_WINDOW = 10, 600.0       # more than one pause in ten minutes -> 10
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CVSS_TYPE_RE = re.compile(r"^CVSS V\d")
CPE_TYPE = "CPE Configuration"
NIST = "nvd@nist.gov"
FALLBACK_BEFORE = dt.datetime(2015, 1, 1, tzinfo=UTC)
STATUS_EVENT = "CVE Status Change"
MISSING_CSV = RESULTS / "nvd_missing.csv"
MISSING_MD = RESULTS / "nvd_missing.md"
RUN_JSON = RESULTS / "nvd_run.json"


# ---------------------------------------------------------------- inputs

def cve_ids() -> list[str]:
    import pyarrow.parquet as pq
    if not build_log_path().exists() or "advisories_latest" not in {
            r["table"] for r in pq.read_table(build_log_path()).to_pylist()}:
        stop("advisories_latest has no build_log row; run 03 to completion first")
    con = duck()
    ids = [r[0] for r in con.execute(
        f"select distinct cve_id from read_parquet('{LATEST.as_posix()}') where cve_id is not null order by 1").fetchall()]
    con.close()
    return ids


def cve_tpub() -> dict:
    """cve_id -> latest t_pub over the advisories holding it (order)."""
    con = duck()
    d = dict(con.execute(f"select cve_id, max(t_pub) from read_parquet('{LATEST.as_posix()}') "
                         f"where cve_id is not null group by 1").fetchall())
    con.close()
    return d


def cve_complete(cve: str) -> bool:
    """Both raw files exist, or the CVE file says the API knows no such CVE (no history call)."""
    if not raw_path(cve, "cve").exists():
        return False
    if raw_path(cve, "history").exists():
        return True
    try:
        with open(raw_path(cve, "cve"), encoding="utf-8") as fh:
            return not (json.load(fh).get("vulnerabilities") or [])
    except (OSError, ValueError):
        return False


def year_progress(ids, tp) -> str:
    tot, done = collections.Counter(), collections.Counter()
    for c in ids:
        y = tp[c].year if tp.get(c) else None
        k = str(y) if y and y >= 2019 else "before 2019"
        tot[k] += 1
        done[k] += cve_complete(c)
    keys = sorted((k for k in tot if k != "before 2019"), reverse=True) + ["before 2019"]
    return "; ".join(f"{k} {done[k]:,}/{tot[k]:,}" for k in keys if k in tot)


def read_key() -> str | None:
    env = REPO / ".env"
    if not env.exists():
        return None
    for line in env.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("NVD_API_KEY") and "=" in line:
            v = line.split("=", 1)[1].strip().strip('"').strip("'")
            return v or None
    return None


def robots_allows() -> bool:
    import requests
    r = requests.get(HOST + "/robots.txt", headers={"User-Agent": USER_AGENT}, timeout=30)
    print(f"robots.txt {HOST}: HTTP {r.status_code}")
    if r.status_code == 404:
        print("  404 means no restriction")
        return True
    if r.status_code != 200:
        print("  robots.txt not readable; treated as not allowed")
        return False
    rp = urllib.robotparser.RobotFileParser()
    rp.parse(r.text.splitlines())
    ok = all(rp.can_fetch(USER_AGENT, HOST + p) for p, _ in ENDPOINTS.values())
    print(f"  API paths allowed for our user agent: {ok}")
    return ok


def raw_path(cve: str, endpoint: str) -> Path:
    return RAWDIR / f"{cve}{ENDPOINTS[endpoint][1]}"


# ---------------------------------------------------------------- fetching

class StopFetch(Exception):
    """Raised in a worker when the run must stop cleanly (three pauses in a row, Ctrl+C, --max-fetch)."""


class Fetcher:
    """Up to WORKERS requests in flight; at most RATE_N starts per rolling RATE_WINDOW seconds
    over all workers; on HTTP 503 or 429 every worker pauses PAUSE_WAIT seconds; after
    MAX_PAUSES such pauses in a row the run stops cleanly."""

    def __init__(self, key: str, max_fetch: int | None):
        import requests
        self._key = key
        self._local = threading.local()
        self.lock = threading.Lock()
        self.starts: collections.deque = collections.deque()
        self.n_requests = 0
        self.bytes = 0
        self.pause_until = 0.0
        self.pauses_in_row = 0
        self.n_pauses = 0
        self.stop_reason = None
        self.max_fetch = max_fetch
        self.t0 = time.monotonic()
        self.files_done = 0
        self.requests_mod = requests
        self.limit = WORKERS
        self.in_flight = 0
        self.pause_times: list = []
        self.reduced_at = None
        self.progress = None          # callable printing per-year completeness

    def client(self):
        s = getattr(self._local, "s", None)
        if s is None:
            s = self.requests_mod.Session()
            s.headers.update({"User-Agent": USER_AGENT, "apiKey": self._key})
            self._local.s = s
        return s

    def _wait_turn(self):
        """Wait for a pause to end and for a slot in the rate window; reserve the slot."""
        while True:
            if self.stop_reason:
                raise StopFetch(self.stop_reason)
            with self.lock:
                now = time.monotonic()
                if now < self.pause_until:
                    wait = self.pause_until - now
                else:
                    while self.starts and now - self.starts[0] >= RATE_WINDOW:
                        self.starts.popleft()
                    if len(self.starts) < RATE_N and self.in_flight < self.limit:
                        if self.max_fetch is not None and self.n_requests >= self.max_fetch:
                            self.stop_reason = f"--max-fetch {self.max_fetch} reached"
                            raise StopFetch(self.stop_reason)
                        self.starts.append(now)
                        self.in_flight += 1
                        self.n_requests += 1
                        n = self.n_requests
                        break
                    wait = (RATE_WINDOW - (now - self.starts[0]) + 0.05) if len(self.starts) >= RATE_N else 0.05
            time.sleep(min(wait, 1.0))
        if n % 500 == 0:
            el = time.monotonic() - self.t0
            print(f"  {n:,} requests, {n / el * 60:,.1f} requests per minute, files done {self.files_done:,}, "
                  f"pauses {self.n_pauses}", flush=True)

    def _pause(self, status, endpoint, cve):
        with self.lock:
            now = time.monotonic()
            if now < self.pause_until:
                return      # a pause is already running; it counts once
            self.pauses_in_row += 1
            self.n_pauses += 1
            self.pause_until = now + PAUSE_WAIT
            self.pause_times.append(now)
            recent = [t for t in self.pause_times if now - t <= PAUSE_WINDOW]
            reduce = len(recent) > 1 and self.limit > WORKERS_REDUCED
            if reduce:
                self.limit = WORKERS_REDUCED
                self.reduced_at = dt.datetime.now(UTC).isoformat(timespec="seconds")
            k = self.pauses_in_row
            if k >= MAX_PAUSES:
                self.stop_reason = f"{MAX_PAUSES} pauses in a row after HTTP {status}"
        log({"event": "pause", "endpoint": endpoint, "id": cve, "status": status, "pauses_in_row": k})
        print(f"  pause {PAUSE_WAIT:.0f} s after HTTP {status} ({endpoint} {cve}); pauses in a row {k}", flush=True)
        if reduce:
            log({"event": "workers_reduced", "to": WORKERS_REDUCED})
            print(f"  WORKERS REDUCED to {WORKERS_REDUCED}: more than one pause within {PAUSE_WINDOW / 60:.0f} minutes", flush=True)

    def get(self, endpoint: str, params: dict):
        """One call with the retry rules. Returns (status, json or None)."""
        requests = self.requests_mod
        url = HOST + ENDPOINTS[endpoint][0]
        cve = params.get("cveId")
        other_retry_used = False
        while True:
            self._wait_turn()
            try:
                r = self.client().get(url, params=params, timeout=60)
                status = r.status_code
                retry_err = False
            except requests.RequestException as e:
                status, r = f"error:{type(e).__name__}", None
                # ReadTimeout and ConnectionError (and their subclasses) get the one retry
                retry_err = isinstance(e, (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError))
            finally:
                with self.lock:
                    self.in_flight -= 1
            time.sleep(SLEEP_AFTER)
            if status in (503, 429):
                self._pause(status, endpoint, cve)   # all workers pause, then the call is repeated
                continue
            if (retry_err or status == 403) and not other_retry_used:
                other_retry_used = True
                log({"event": "retry_wait", "endpoint": endpoint, "id": cve, "status": status})
                time.sleep(RETRY_WAIT)
                continue
            if status == 200:
                with self.lock:
                    self.pauses_in_row = 0
                try:
                    return status, r.json()
                except ValueError:
                    return "200 not JSON", None
            return status, None


_log_lock = threading.Lock()


def log(rec: dict) -> None:
    rec = {"t": dt.datetime.now(UTC).isoformat(timespec="seconds"), **rec}
    with _log_lock:
        with open(FETCH_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")


WRITTEN: list = []      # raw files written by this process, for the manifest


def write_json(path: Path, obj) -> int:
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    tmp = path.with_suffix(path.suffix + f".{threading.get_ident()}.tmp")
    tmp.write_bytes(data)
    tmp.replace(path)
    WRITTEN.append(path)
    return len(data)


def fetch_one(f: Fetcher, cve: str, endpoint: str):
    """Fetch one endpoint for one CVE, following pages. Returns status (200 on success)."""
    params = {"cveId": cve}
    status, js = f.get(endpoint, params)
    if status != 200 or js is None:
        return status
    if endpoint == "history":
        changes = list(js.get("cveChanges") or [])
        total = int(js.get("totalResults") or 0)
        while len(changes) < total:
            st2, js2 = f.get(endpoint, {"cveId": cve, "startIndex": len(changes)})
            if st2 != 200 or js2 is None:
                return f"page {len(changes)}: {st2}"
            got = js2.get("cveChanges") or []
            if not got:
                return f"page {len(changes)}: empty"
            changes += got
        js["cveChanges"] = changes
        js["resultsPerPage"] = len(changes)
    if endpoint == "cve":
        js["source"] = "api"     # api or feed:<file>
    n = write_json(raw_path(cve, endpoint), js)
    with f.lock:
        f.bytes += n
        f.files_done += 1
        k = f.files_done
    if k % 500 == 0 and f.progress is not None:
        print(f"  files done {k:,}; CVEs complete per t_pub year (done/all): {f.progress()}", flush=True)
    return 200


RUNB_FAILS: list = []


def feed_fill(scope: set) -> dict:
    """Records of the scope CVEs missing on disk from the yearly feeds already on disk,
    written as 05b writes them ("source": "feed:<file>"); a CVE whose year has no feed on disk is left for the API."""
    import gzip  # noqa: F401
    spec = importlib.util.spec_from_file_location("nvd_feeds_module", Path(__file__).resolve().parent / "05b_nvd_feeds.py")
    nvd_feeds_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(nvd_feeds_module)
    need = sorted(c for c in scope if not raw_path(c, "cve").exists())
    by_year = collections.defaultdict(set)
    for c in need:
        by_year[int(c.split("-")[1])].add(c)
    out = {"needed": len(need), "written": 0, "years_without_feed": {}}
    feeds = RAW / "nvd_feeds"
    for y in sorted(by_year):
        gz = feeds / f"nvdcve-2.0-{y}.json.gz"
        if not gz.exists():
            out["years_without_feed"][y] = len(by_year[y])
            continue
        header, dig = {}, hashlib.sha256()
        for item in nvd_feeds_module.stream_items(gz, header, dig):
            cve = (item.get("cve") or {}).get("id")
            if cve in by_year[y] and not raw_path(cve, "cve").exists():
                write_json(raw_path(cve, "cve"), {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
                                                  "format": header.get("format"), "version": header.get("version"),
                                                  "timestamp": header.get("timestamp"), "source": f"feed:{gz.name}",
                                                  "vulnerabilities": [item]})
                out["written"] += 1
        print(f"  feed {gz.name}: needed {len(by_year[y]):,}; record files now on disk "
              f"{sum(1 for c in by_year[y] if raw_path(c, 'cve').exists()):,}", flush=True)
    print(f"the refetch feed fill: records needed {out['needed']:,}, written from feeds {out['written']:,}; CVE years without a "
          f"feed on disk (left for the API): {out['years_without_feed']}", flush=True)
    return out


def fetch_all(ids: list[str], max_fetch: int | None, years: tuple | None = None, only: set | None = None) -> dict:
    from concurrent.futures import ThreadPoolExecutor
    key = read_key()
    if key is None:
        stop("BLOCKED: NVD_API_KEY not found in .env; the rate rule assumes a key")
    print("NVD_API_KEY: present (value not shown)")
    if not robots_allows():
        stop("BLOCKED: robots.txt does not allow the API paths")
    RAWDIR.mkdir(parents=True, exist_ok=True)
    tp = cve_tpub()
    epoch0 = dt.datetime(1970, 1, 1, tzinfo=UTC)
    # descending t_pub (latest advisory of the CVE); record and history together
    order = sorted((c for c in ids if CVE_RE.match(c)), key=lambda c: (tp.get(c) or epoch0, c), reverse=True)
    if years is not None:
        order = [c for c in order if tp.get(c) and years[0] <= tp[c].year <= years[1]]
        print(f"--years {years[0]}-{years[1]}: {len(order):,} CVEs in scope")
    if only is not None:
        order = [c for c in order if c in only]
        print(f"--run-b: {len(order):,} CVEs in scope (the early_fetch rows of nvd_cve)")
    todo = [(c, e) for c in order for e in ENDPOINTS if not raw_path(c, e).exists()]
    by_cve = collections.OrderedDict()
    for c, e in todo:
        by_cve.setdefault(c, []).append(e)
    print(f"CVEs complete per t_pub year before the run (done/all): {year_progress(ids, tp)}")
    print(f"CVE ids: {len(ids):,}; malformed (not requested): {sum(1 for c in ids if not CVE_RE.match(c))}; "
          f"raw files to fetch: {len(todo):,} for {len(by_cve):,} CVEs; workers {WORKERS}, at most {RATE_N} "
          f"requests per {RATE_WINDOW:.0f} s", flush=True)
    f = Fetcher(key, max_fetch)
    f.progress = lambda: year_progress(ids, tp)
    del key
    t0 = time.time()
    log({"event": "run_start", "files_to_fetch": len(todo), "workers": WORKERS})
    statuses = collections.Counter()
    failed = {}
    st_lock = threading.Lock()

    def one_cve(cve, eps):
        """The CVE record first; a CVE the CVE API does not know needs no history call."""
        for ep in eps:
            try:
                st = fetch_one(f, cve, ep)
            except StopFetch:
                return
            with st_lock:
                statuses[(ep, str(st))] += 1
            log({"event": "fetch", "endpoint": ep, "id": cve, "status": st})
            if st != 200:
                with st_lock:
                    failed[cve] = (ep, st)
                return
            if f.bytes > DISK_STOP_BYTES:
                f.stop_reason = "raw NVD files exceed 25 GB"
                return

    interrupted = False
    ex = ThreadPoolExecutor(max_workers=WORKERS)
    futs = [ex.submit(one_cve, c, eps) for c, eps in by_cve.items()]
    try:
        for fu in futs:
            while not fu.done():
                time.sleep(0.5)
            fu.result()
    except KeyboardInterrupt:
        f.stop_reason = "interrupted (Ctrl+C)"
        print("interrupted; rerun the same command to continue", flush=True)
    for fu in futs:
        fu.cancel()
    ex.shutdown(wait=True)
    if f.stop_reason:
        interrupted = True
        print(f"STOPPED CLEANLY: {f.stop_reason}", flush=True)
    el = time.time() - t0
    log({"event": "run_end", "requests": f.n_requests, "seconds": round(el, 1), "bytes": f.bytes,
         "interrupted": interrupted, "pauses": f.n_pauses, "stop_reason": f.stop_reason,
         "workers_reduced_at": f.reduced_at})
    print(f"workers: started {WORKERS}, at the end {f.limit}"
          + (f" (reduced to {WORKERS_REDUCED} at {f.reduced_at} UTC)" if f.reduced_at else ""))
    print(f"CVEs complete per t_pub year after the run (done/all): {year_progress(ids, tp)}")
    if years is not None:
        left = [c for c in order if not cve_complete(c)]
        print(f"CVEs in --years scope still incomplete: {len(left):,} {left[:20]}")
    print(f"this run: {f.n_requests:,} requests, {el:,.0f} s, {f.n_requests / max(el, 1) * 60:,.1f} requests per "
          f"minute, {f.files_done:,} files, {f.bytes:,} B written, pauses {f.n_pauses}; "
          f"statuses {dict((f'{k[0]} {k[1]}', v) for k, v in sorted(statuses.items()))}")
    for cve, (ep, st) in list(failed.items())[:20]:
        print(f"    failed {cve} {ep}: {st}")
    return {"interrupted": interrupted, "bytes": f.bytes}


# ---------------------------------------------------------------- building

def last_status(ids: set[str]) -> dict:
    """Last recorded HTTP status per (cve, endpoint) from the fetch log."""
    out = {}
    if FETCH_LOG.exists():
        with open(FETCH_LOG, encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue  # a line cut off by a stopped run
                if r.get("event") == "fetch" and r["id"] in ids:
                    out[(r["id"], r["endpoint"])] = r["status"]
    return out


def is_cvss(d) -> bool:
    return isinstance(d.get("type"), str) and bool(CVSS_TYPE_RE.match(d["type"]))


def parse_cve(cve: str):
    """Return (row, missing_reason, diagnostics) for one CVE from its raw files."""
    with open(raw_path(cve, "cve"), encoding="utf-8") as fh:
        js = json.load(fh)
    vulns = js.get("vulnerabilities") or []
    if not vulns:
        return None, f"200, totalResults {js.get('totalResults')}", None
    rec = vulns[0]["cve"]
    if rec.get("id") != cve:
        return None, f"200, record id {rec.get('id')} differs", None
    if not raw_path(cve, "history").exists():
        return None, "history file absent", None
    with open(raw_path(cve, "history"), encoding="utf-8") as fh:
        hj = json.load(fh)
    changes = sorted((c["change"] for c in (hj.get("cveChanges") or [])),
                     key=lambda c: (parse_ts(c.get("created")), c.get("cveChangeId") or ""))
    first_cvss = first_cpe = None
    first_cvss_any = None
    first_cvss_ev = first_cpe_ev = None
    first_nist = first_nist_ev = None
    n_cvss = 0
    n_after = 0
    nist_cvss = False
    status_v2026 = None          # last status set by a CVE Status Change event to V2026
    status_events = []           # (created, details) of every CVE Status Change event, all times
    status_unreadable = 0        # such events to V2026 with no detail whose type names a status
    for c in changes:
        t = parse_ts(c.get("created"))
        dets = c.get("details") or []
        add_cvss = any(is_cvss(d) and d.get("action") == "Added" for d in dets)
        if add_cvss and first_cvss_any is None:
            first_cvss_any = t
        if c.get("eventName") == STATUS_EVENT:
            status_events.append((c.get("created"), [(d.get("type"), d.get("action"), d.get("oldValue"),
                                                       d.get("newValue")) for d in dets]))
        if t > V2026:
            n_after += 1
            continue
        if c.get("eventName") == STATUS_EVENT:
            vals = [d.get("newValue") for d in dets
                    if isinstance(d.get("type"), str) and "status" in d["type"].lower() and d.get("newValue")]
            if vals:
                status_v2026 = str(vals[-1])
            else:
                status_unreadable += 1
        if add_cvss and c.get("sourceIdentifier") == NIST:
            nist_cvss = True
            if first_nist is None:
                first_nist, first_nist_ev = t, c
        if add_cvss and first_cvss is None:
            first_cvss, first_cvss_ev = t, c
        if any(d.get("type") == CPE_TYPE and d.get("action") == "Added" for d in dets) and first_cpe is None:
            first_cpe, first_cpe_ev = t, c
        if any(is_cvss(d) and d.get("action") in ("Added", "Changed") for d in dets):
            n_cvss += 1
    metrics = rec.get("metrics") or {}
    has_metric = any(k.startswith("cvssMetric") and v for k, v in metrics.items())
    nvd_pub = parse_ts(rec.get("published"))
    # History first; record fallback only before 2015 when the record carries a metric
    if first_cvss is not None:
        kind, t_any = "history", first_cvss
    elif has_metric and nvd_pub is not None and nvd_pub < FALLBACK_BEFORE:
        kind, t_any = "record_fallback", nvd_pub
    else:
        kind, t_any = "none", None
    nist_metric = any(isinstance(m_, dict) and m_.get("source") == NIST
                      for k, v in metrics.items() if k.startswith("cvssMetric") and v for m_ in v)
    # The same fallback for NIST when the record's metric comes from nvd@nist.gov
    if first_nist is not None:
        kind_n, t_nist = "history", first_nist
    elif nist_metric and nvd_pub is not None and nvd_pub < FALLBACK_BEFORE:
        kind_n, t_nist = "record_fallback", nvd_pub
    else:
        kind_n, t_nist = "none", None
    # A NIST score is a score of any source; when the NIST fallback is earlier than the first
    # any-source event, first_cvss_time_any takes it (pre-2015 CVEs rescored later by another source)
    any_from_nist = kind_n == "record_fallback" and (t_any is None or t_nist < t_any)
    if any_from_nist:
        kind, t_any = "record_fallback", t_nist
    fetched = rec.get("vulnStatus")
    row = {"cve_id": cve, "nvd_published": nvd_pub,
           "nvd_last_modified": parse_ts(rec.get("lastModified")),
           "first_cvss_time_any": t_any, "first_cvss_time_nist": t_nist,
           "first_cvss_source_kind": kind, "first_cvss_nist_source_kind": kind_n, "first_cpe_time": first_cpe,
           "vuln_status_fetched": fetched,
           "vuln_status_v2026": status_v2026 if status_v2026 is not None else fetched,
           "vuln_status_v2026_source": "history" if status_v2026 is not None else "fetched",
           "n_cvss_changes": n_cvss,
           "record_source": js.get("source") or "api", "record_as_of": parse_ts(js.get("timestamp")),
           "nvd_build": "main_fetch"}
    metric_sources = sorted({m_.get("source") for k, v in metrics.items() if k.startswith("cvssMetric") and v
                             for m_ in v if isinstance(m_, dict)} - {None})
    diag = {"n_events": len(changes), "n_after_v2026": n_after, "first_cvss_any": first_cvss_any,
            "nist_cvss": nist_cvss, "first_nist_ev": first_nist_ev, "status_events": status_events,
            "status_unreadable": status_unreadable, "metric_sources": metric_sources,
            "any_from_nist": any_from_nist and first_cvss is not None,
            "metric_keys": sorted(k for k, v in metrics.items() if v),
            "detail_types": collections.Counter((d.get("type"), d.get("action")) for c in changes
                                                for d in (c.get("details") or [])),
            "event_names": collections.Counter(c.get("eventName") for c in changes),
            "first_cvss_ev": first_cvss_ev, "first_cpe_ev": first_cpe_ev}
    return row, None, diag


def schema():
    import pyarrow as pa
    ts = pa.timestamp("us", tz="UTC")
    return pa.schema([("cve_id", pa.string()), ("nvd_published", ts), ("nvd_last_modified", ts),
                      ("first_cvss_time_any", ts), ("first_cvss_time_nist", ts),
                      ("first_cvss_source_kind", pa.string()), ("first_cvss_nist_source_kind", pa.string()),
                      ("first_cpe_time", ts),
                      ("vuln_status_fetched", pa.string()), ("vuln_status_v2026", pa.string()),
                      ("vuln_status_v2026_source", pa.string()),
                      ("n_cvss_changes", pa.int64()), ("record_source", pa.string()), ("record_as_of", ts),
                      ("nvd_build", pa.string()), ("built_at", ts)])


def short_event(c) -> str:
    if c is None:
        return "none"
    dets = [f"{d.get('type')}/{d.get('action')}: {str(d.get('newValue'))[:70]!r}" for d in (c.get("details") or [])
            if is_cvss(d) or d.get("type") == CPE_TYPE]
    return f"{c.get('eventName')} {c.get('created')} source {c.get('sourceIdentifier')} | " + " ; ".join(dets[:2])


def early_fetch_row(old: dict) -> dict:
    """A row of the early fetch table in the main fetch schema: renamed columns keep their
    values, the columns added in the main fetch stay null."""
    if old.get("nvd_build") == "early_fetch":
        return {k: v for k, v in old.items() if k != "built_at"}
    return {"cve_id": old["cve_id"], "nvd_published": old["nvd_published"], "nvd_last_modified": old["nvd_last_modified"],
            "first_cvss_time_any": old["first_cvss_time"], "first_cvss_time_nist": None,
            "first_cvss_source_kind": None, "first_cvss_nist_source_kind": None, "first_cpe_time": old["first_cpe_time"],
            "vuln_status_fetched": old["vuln_status"], "vuln_status_v2026": None, "vuln_status_v2026_source": None,
            "n_cvss_changes": old["n_cvss_changes"], "record_source": None, "record_as_of": None, "nvd_build": "early_fetch"}


def build(ids: list[str], built_at, not_yet=frozenset(), previous=None, relabel=frozenset()) -> tuple[list, list]:
    import pyarrow as pa
    import pyarrow.parquet as pq
    st = last_status(set(ids))
    rows, missing = [], []
    types, events = collections.Counter(), collections.Counter()
    diags = {}
    for cve in ids:
        if not CVE_RE.match(cve):
            missing.append((cve, "malformed id, not requested"))
            continue
        if cve in not_yet:
            # the refetch deferred; the early-fetch values stay
            old = (previous or {}).get(cve)
            if old is None or (old.get("nvd_build") not in (None, "early_fetch")):
                missing.append((cve, "no early-fetch row; the refetch deferred"))
            else:
                r = early_fetch_row(old)
                r["built_at"] = built_at
                rows.append(r)
            continue
        if not raw_path(cve, "cve").exists():
            missing.append((cve, f"CVE API {st.get((cve, 'cve'), 'not requested')}"))
            continue
        if not raw_path(cve, "history").exists():
            missing.append((cve, f"history API {st.get((cve, 'history'), 'not requested')}"))
            continue
        row, why, diag = parse_cve(cve)
        if row is None:
            missing.append((cve, why))
            continue
        row["built_at"] = built_at
        rows.append(row)
        diags[cve] = diag
        types.update(diag["detail_types"])
        events.update(diag["event_names"])
    # the refetch's CVEs are labelled refetch before the file is written
    for r in rows:
        if r["cve_id"] in relabel and r["nvd_build"] == "main_fetch":
            r["nvd_build"] = "refetch"
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(rows, schema=schema()), tmp, compression="zstd")
    tmp.replace(OUT)

    # raw distributions before the V2026 cut; examples of each class
    print("change-history detail (type, action) counts over all events, before the V2026 cut:")
    for k, v in sorted(types.items(), key=lambda x: -x[1]):
        mark = " <- CVSS" if k[0] and CVSS_TYPE_RE.match(k[0]) else " <- CPE" if k[0] == CPE_TYPE else ""
        print(f"    {k}: {v:,}{mark}")
    print(f"event names: {dict(events.most_common())}")
    n_after = sum(1 for d in diags.values() if d["n_after_v2026"])
    print(f"CVEs with change-history events after V2026: {n_after:,} "
          f"(events: {sum(d['n_after_v2026'] for d in diags.values()):,})")
    by_cve = {r["cve_id"]: r for r in rows}
    dif = [c for c, d in diags.items() if d["first_cvss_any"] is not None and d["first_cvss_ev"] is None]
    print(f"CVEs whose first CVSS addition is after V2026 (no history event by the cut): {len(dif):,}")
    no_ev = [c for c, d in diags.items() if d["n_events"] == 0]
    print(f"CVEs with zero change-history events: {len(no_ev):,} {no_ev[:10]}")
    metr_no_add = [c for c, d in diags.items() if any(k.startswith("cvssMetric") for k in d["metric_keys"])
                   and d["first_cvss_ev"] is None]
    add_no_metr = [c for c, d in diags.items() if not any(k.startswith("cvssMetric") for k in d["metric_keys"])
                   and d["first_cvss_ev"] is not None]
    print(f"CVE record has a cvssMetric now but no CVSS Added event to V2026: {len(metr_no_add):,} {metr_no_add[:10]}")
    print("  of those, by nvd_published year: " + str(dict(sorted(collections.Counter(
        by_cve[c]["nvd_published"].year for c in metr_no_add).items()))))
    print(f"CVSS Added event to V2026 but no cvssMetric in the record now: {len(add_no_metr):,} {add_no_metr[:10]}")
    # who supplied the first CVSS score: the event's sourceIdentifier (measured only)
    print("source of the first CVSS Added event to V2026, by nvd_published year "
          "(nist = nvd@nist.gov; other = any other source; none = no CVSS Added event to V2026); "
          "and CVEs with any CVSS Added event from nvd@nist.gov to V2026:")
    tab = collections.defaultdict(collections.Counter)
    for c, d in diags.items():
        y = by_cve[c]["nvd_published"].year
        ev = d["first_cvss_ev"]
        src = "none" if ev is None else "nist" if ev.get("sourceIdentifier") == "nvd@nist.gov" else "other"
        tab[y][src] += 1
        tab[y]["any_nist"] += 1 if d["nist_cvss"] else 0
        tab[y]["all"] += 1
    for y in sorted(tab):
        if y >= 2019:
            t = tab[y]
            print(f"    {y}: CVEs {t['all']:,}; first from nist {t['nist']:,}, other {t['other']:,}, none {t['none']:,}; "
                  f"any nist CVSS {t['any_nist']:,}")
    print("  sources of first CVSS events, all years: " + str(dict(collections.Counter(
        (d["first_cvss_ev"] or {}).get("sourceIdentifier", "none") for d in diags.values()).most_common(8))))
    # First_cvss_source_kind, with the record's metric sources for the fallback rows
    print("first_cvss_source_kind by nvd_published year (history / record_fallback / none):")
    kt = collections.defaultdict(collections.Counter)
    for r in rows:
        kt[r["nvd_published"].year][r["first_cvss_source_kind"]] += 1
    for y in sorted(kt):
        print(f"    {y}: {dict(kt[y])}")
    print(f"  totals: {dict(collections.Counter(r['first_cvss_source_kind'] for r in rows))}")
    fb = [c for c in by_cve if by_cve[c]["first_cvss_source_kind"] == "record_fallback"]
    print(f"  record_fallback rows by the record's cvssMetric sources: "
          f"{dict(collections.Counter(tuple(diags[c]['metric_sources']) for c in fb).most_common())}")
    left = [c for c in metr_no_add if by_cve[c]["first_cvss_source_kind"] == "none"]
    print(f"  metric in the record, no event to V2026, nvd_published 2015 or later (stay null): {len(left):,} "
          f"by year {dict(sorted(collections.Counter(by_cve[c]['nvd_published'].year for c in left).items()))}")
    for c in left:
        print(f"      {c} published {by_cve[c]['nvd_published'].isoformat()} metric sources {diags[c]['metric_sources']}")
    afn = sorted(c for c, d in diags.items() if d["any_from_nist"])
    print(f"first_cvss_time_any moved from a later history event to the NIST record fallback: {len(afn):,} "
          f"by nvd_published year {dict(sorted(collections.Counter(by_cve[c]['nvd_published'].year for c in afn).items()))}")
    for c in sorted(random.Random(42).sample(afn, min(10, len(afn)))):
        print(f"    {c}: published {by_cve[c]['nvd_published'].isoformat()} | first event {short_event(diags[c]['first_cvss_ev'])[:150]}")
    print("first_cvss_nist_source_kind by nvd_published year:")
    kn = collections.defaultdict(collections.Counter)
    for r in rows:
        kn[r["nvd_published"].year][r["first_cvss_nist_source_kind"]] += 1
    for y in sorted(kn):
        print(f"    {y}: {dict(kn[y])}")
    # NIST against any source
    both = [c for c in by_cve if by_cve[c]["first_cvss_time_nist"] is not None]
    later = [c for c in both if by_cve[c]["first_cvss_time_nist"] > by_cve[c]["first_cvss_time_any"]]
    print(f"first_cvss_time_nist not null: {len(both):,}; later than first_cvss_time_any: {len(later):,}; equal: "
          f"{len(both) - len(later):,}")
    # CVE Status Change events (shapes and examples)
    se = [(c, ev) for c, d in diags.items() for ev in d["status_events"]]
    print(f"{STATUS_EVENT} events, all times: {len(se):,} in {len({c for c, _ in se}):,} CVEs")
    print("  detail (type, action) shapes of those events: " + str(dict(collections.Counter(
        tuple(sorted((x[0], x[1]) for x in ev[1])) for _, ev in se).most_common(12))))
    print("  status values set (newValue of a detail whose type names a status): " + str(dict(collections.Counter(
        str(x[3]) for _, ev in se for x in ev[1] if isinstance(x[0], str) and "status" in x[0].lower()).most_common())))
    unread = sum(d["status_unreadable"] for d in diags.values())
    print(f"  events to V2026 with no detail naming a status (value not readable): {unread:,} in "
          f"{sum(1 for d in diags.values() if d['status_unreadable']):,} CVEs")
    for c, ev in sorted(random.Random(42).sample(se, min(10, len(se)))):
        print(f"    {c} {ev[0]} {[(x[0], x[1], str(x[2])[:30], str(x[3])[:30]) for x in ev[1]][:3]}")
    src = collections.Counter(r["vuln_status_v2026_source"] for r in rows)
    print(f"vuln_status_v2026 source: {dict(src)}")
    differ = [r for r in rows if r["nvd_build"] == "main_fetch" and r["vuln_status_v2026"] != r["vuln_status_fetched"]]
    print(f"vuln_status_v2026 differs from vuln_status_fetched: {len(differ):,}; pairs (v2026 -> fetched): "
          f"{dict(collections.Counter((r['vuln_status_v2026'], r['vuln_status_fetched']) for r in differ).most_common())}")
    for r in sorted(random.Random(42).sample(differ, min(10, len(differ))), key=lambda r: r["cve_id"]):
        print(f"    {r['cve_id']}: v2026 {r['vuln_status_v2026']}, fetched {r['vuln_status_fetched']}, "
              f"last modified {r['nvd_last_modified'].isoformat()}")
    rnd = random.Random(42)
    with_cvss = sorted(c for c, d in diags.items() if d["first_cvss_ev"] is not None)
    print("ten random first-CVSS events (seed 42):")
    for c in sorted(rnd.sample(with_cvss, min(10, len(with_cvss)))):
        print(f"    {c}: published {by_cve[c]['nvd_published'].isoformat()} | {short_event(diags[c]['first_cvss_ev'])}")
    with_cpe = sorted(c for c, d in diags.items() if d["first_cpe_ev"] is not None)
    print("ten random first-CPE events (seed 42):")
    for c in sorted(rnd.sample(with_cpe, min(10, len(with_cpe)))):
        print(f"    {c}: published {by_cve[c]['nvd_published'].isoformat()} | {short_event(diags[c]['first_cpe_ev'])}")
    return rows, missing


def write_missing(missing: list) -> None:
    MISSING_CSV.write_text("cve_id,status\n" + "".join(f"{c},{s}\n" for c, s in missing), encoding="utf-8")
    lines = ["| cve_id | status |", "| --- | --- |"] + [f"| {c} | {s} |" for c, s in missing]
    MISSING_MD.write_text(
        f"# CVEs without an nvd_cve row\n\nPopulation: distinct cve_id in advisories_latest. Missing: {len(missing):,}. "
        f"Written by {SCRIPT}; status is the last HTTP status recorded for the request, or the reason the "
        f"response gave no record.\n\n" + "\n".join(lines) + "\n", encoding="utf-8")


def read_missing() -> list:
    if not MISSING_CSV.exists():
        return []
    return [tuple(l.split(",", 1)) for l in MISSING_CSV.read_text(encoding="utf-8").splitlines()[1:] if l]


# ---------------------------------------------------------------- checks and measures

def run_checks(ids: list[str], missing: list) -> int:
    con = duck()
    t = f"read_parquet('{OUT.as_posix()}')"
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0

    n = con.execute(f"select count(*) from {t}").fetchone()[0]
    have = {r[0] for r in con.execute(f"select cve_id from {t}").fetchall()}
    miss = {c for c, _ in missing}
    print(f"table {OUT}: {n:,} rows; distinct cve_id in advisories_latest {len(ids):,}; missing {len(miss):,}")
    check("CVEs with neither a record nor a line in the missing list", len(set(ids) - have - miss))
    check("CVEs both in the table and in the missing list", len(have & miss))
    check("duplicate cve_id rows", con.execute(f"select count(*) - count(distinct cve_id) from {t}").fetchone()[0])
    exc = con.execute(f"select cve_id, nvd_published, first_cvss_time_any from {t} "
                      f"where first_cvss_time_any < nvd_published order by 1").fetchall()
    check("rows with first_cvss_time_any before nvd_published", len(exc))
    for r in exc[:20]:
        print(f"    {r}")
    check("rows minus (distinct cve_id minus missing)", n - (len(ids) - len(miss)))
    check("rows with nvd_published null", con.execute(f"select count(*) from {t} where nvd_published is null").fetchone()[0])
    check("main_fetch rows with vuln_status_v2026 null",
          con.execute(f"select count(*) from {t} where nvd_build in ('main_fetch', 'refetch') and vuln_status_v2026 is null").fetchone()[0])
    check("rows with nvd_build not main_fetch, refetch or early_fetch, or early_fetch rows with a column of the main fetch set", con.execute(
        f"select count(*) from {t} where nvd_build not in ('main_fetch', 'refetch', 'early_fetch') or nvd_build is null or "
        f"(nvd_build = 'early_fetch' and (first_cvss_time_nist is not null or vuln_status_v2026 is not null "
        f"or first_cvss_source_kind is not null or record_source is not null))").fetchone()[0])
    check("main_fetch rows without record_source or record_as_of", con.execute(
        f"select count(*) from {t} where nvd_build in ('main_fetch', 'refetch') and (record_source is null or record_as_of is null)").fetchone()[0])
    print("rows by nvd_build and record source: " + str(con.execute(
        f"select nvd_build, split_part(coalesce(record_source, 'none'), ':', 1), count(*) from {t} group by all order by all").fetchall()))
    exc = con.execute(f"select cve_id, first_cvss_time_any, first_cvss_time_nist from {t} "
                      f"where first_cvss_time_nist < first_cvss_time_any "
                      f"or (first_cvss_time_nist is not null and first_cvss_time_any is null) order by 1").fetchall()
    check("rows with first_cvss_time_nist before first_cvss_time_any (or any null)", len(exc))
    for r in exc[:20]:
        print(f"    {r}")
    check("rows whose first_cvss_source_kind disagrees with first_cvss_time_any", con.execute(
        f"select count(*) from {t} where (first_cvss_source_kind = 'none') <> (first_cvss_time_any is null) "
        f"or first_cvss_source_kind not in ('history', 'record_fallback', 'none') "
        f"or (first_cvss_source_kind = 'record_fallback' and (first_cvss_time_any <> nvd_published "
        f"or nvd_published >= timestamptz '2015-01-01 00:00:00+00'))").fetchone()[0])
    check("rows whose first_cvss_nist_source_kind disagrees with first_cvss_time_nist", con.execute(
        f"select count(*) from {t} where (first_cvss_nist_source_kind = 'none') <> (first_cvss_time_nist is null) "
        f"or first_cvss_nist_source_kind not in ('history', 'record_fallback', 'none') "
        f"or (first_cvss_nist_source_kind = 'record_fallback' and (first_cvss_time_nist <> nvd_published "
        f"or nvd_published >= timestamptz '2015-01-01 00:00:00+00'))").fetchone()[0])
    con.close()
    print(f"checks failed: {fails}")
    return fails


COPIES_MD = RESULTS / "nvd_record_copies.md"
FEED_ID_RE = re.compile(r'"cve"\s*:\s*\{\s*"id"\s*:\s*"(CVE-\d+-\d+)"')


# the refresh's own detail types on its two dates (NIST's timestamp refresh, 17 June 2026;
# embedded affected-history JSON replaced by GitHub references, 26 August 2026)
REFRESH_TYPES = {"2026-06-17": {("Affected", "Added"), ("SSVC", "Added"), ("SSVC", "Changed")},
                 "2026-08-26": {("Reference", "Added"), ("Reference", "Removed"), ("Reference Type", "Added"),
                                ("Reference Type", "Removed")}}


def refresh_checks() -> int:
    """(1) Events of 2026-06-17 and 2026-08-26 whose details are all of the refresh's types, read by a lag
    or score measure (the event time is a CVE's first_cvss_time_any, first_cvss_time_nist or first_cpe_time within 1
    second): must be 0. (2) Daily NVD publications (study_common.nvd_daily_flags: above 5 times the larger of the trailing 90-day median and 5):
    the listed days, each CVE verified against the CVE Program's datePublished (data\\raw\\cvelist\\, written by
    scripts/55_cve_published_check.py --flagged); must be 0: CVEs of a listed day without a CVE Program record on disk,
    or whose datePublished is more than one day earlier than nvd_published (a re-stamp not corrected)."""
    from study_common import nvd_daily_flags, refresh_days
    con = duck()
    con.execute("set TimeZone = 'UTC'")
    t = f"read_parquet('{OUT.as_posix()}')"
    m = {r[0]: r for r in con.execute(f"select cve_id, first_cvss_time_any, first_cvss_time_nist, first_cpe_time, "
                                      f"nvd_published from {t}").fetchall()}
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    refresh_read, modified_read, n_refresh = [], [], collections.Counter()
    for f in sorted(RAWDIR.glob("*.history.json")):
        cve = f.name[:-len(".history.json")].upper()
        with open(f, encoding="utf-8") as fh:
            js = json.load(fh)
        r = m.get(cve)
        for ch in [x.get("change") or {} for x in js.get("cveChanges") or []]:
            d = (ch.get("created") or "")[:10]
            if d not in REFRESH_TYPES:
                continue
            types = {(x.get("type"), x.get("action")) for x in ch.get("details") or []}
            refresh = bool(types) and types <= REFRESH_TYPES[d]
            n_refresh[(d, refresh)] += 1
            if r is None:
                continue
            t0 = dt.datetime.fromisoformat(ch["created"]).replace(tzinfo=UTC)
            for name, col in (("first_cvss_time_any", 1), ("first_cvss_time_nist", 2), ("first_cpe_time", 3)):
                if r[col] is not None and abs((r[col] - t0).total_seconds()) < 1:
                    (refresh_read if refresh else modified_read if ch.get("eventName") == "CVE Modified" else []).append(
                        (cve, d, ch.get("eventName"), name, ch.get("sourceIdentifier"), sorted(types)))
    print("events of the two dates by date and whether all their details are of the refresh's types: "
          + str({f"{d} {'refresh' if rf else 'other'}": n for (d, rf), n in sorted(n_refresh.items())}))
    check("events of 2026-06-17 and 2026-08-26 of the refresh's own types read by a lag or score measure",
          len(refresh_read))
    print(f"listed: CVE Modified events of those days read by a measure: {len(modified_read)}")
    for x in modified_read:
        print(f"    {x}")
    flags, zero = nvd_daily_flags(con)
    rdays = set(refresh_days())
    cl = RAW / "cvelist"
    unverified, lag_ordinary, no_record, restamp = [], [], [], []
    for d, n, med in flags:
        for (cve, pub) in con.execute(f"select cve_id, nvd_published from {t} where cast(nvd_published as date) = ?", [d]).fetchall():
            f = cl / f"{cve}.json"
            if not f.exists():
                no_record.append((cve, f"{d}", "no CVE Program record on disk"))
                continue
            dp = (json.loads(f.read_text(encoding="utf-8")).get("cveMetadata") or {}).get("datePublished")
            if not dp:
                unverified.append((cve, f"{d}", "no datePublished (unverified, listed)"))
                continue
            dpt = dt.datetime.fromisoformat(dp.replace("Z", "+00:00"))
            dpt = dpt if dpt.tzinfo else dpt.replace(tzinfo=UTC)
            gap = (pub - dpt).total_seconds() / 86400
            if gap > 1 and f"{d}" in rdays:
                restamp.append((cve, f"{d}", f"CVE Program datePublished {dpt:%Y-%m-%d}: re-stamped on a refresh day"))
            elif gap > 1:
                lag_ordinary.append((cve, f"{d}", f"NVD ingestion lag {gap:.2f} days"))
    print(f"daily NVD publications (2023-01-01 to V2026): days above 5 times max(trailing 90-day median, 5) {len(flags)}; "
          f"days with a trailing median below the floor {zero:,}; CVEs of the listed days {sum(n for _, n, _ in flags):,}; "
          f"refresh days {sorted(rdays)}")
    check("CVEs of a flagged day without a CVE Program record on disk", len(no_record))
    check("CVEs of a flagged refresh day re-stamped (CVE Program date more than one day earlier than NVD's)",
          len(restamp))
    print(f"REPORTED NVD ingestion lag above one day on ordinary flagged days: {len(lag_ordinary)}; unverified (no "
          f"datePublished): {len(unverified)}")
    for x in no_record[:10] + restamp[:10] + lag_ordinary[:20] + unverified:
        print(f"    {x}")
    con.close()
    return fails


def record_copies_check(scan_feeds: bool) -> int:
    """One NVD record per CVE. Rule (nvd_cve): when both an API
    response and a feed entry exist for a CVE, the API response wins; record_source says which was used.
The lists go to results/nvd_record_copies.md."""
    import gzip
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    files = collections.defaultdict(list)
    src_of, bad_id = {}, []
    for f in sorted(RAWDIR.glob("*.json")):
        if f.name.endswith(".history.json") or not f.name.upper().startswith("CVE-"):
            continue
        cve = f.name[:-5].upper()
        files[cve].append(f.name)
        with open(f, encoding="utf-8") as fh:
            js = json.load(fh)
        v = js.get("vulnerabilities") or []
        rid = v[0]["cve"].get("id") if v else None
        if rid is not None and rid.upper() != cve:
            bad_id.append((f.name, rid))
        src_of[cve] = js.get("source") or "api"
    multi = {c: fs for c, fs in files.items() if len(fs) > 1}
    by_src = collections.Counter(x.split(":")[0] for x in src_of.values())
    n_files = sum(len(v) for v in files.values())
    print(f"record files on disk: {n_files:,} for {len(files):,} CVEs; by source {dict(by_src)}")
    check("CVEs with more than one record file on disk", len(multi))
    for c, fs in sorted(multi.items())[:20]:
        print(f"    {c}: {fs}")
    check("record files whose CVE id differs from the file name", len(bad_id))
    con = duck()
    t = f"read_parquet('{OUT.as_posix()}')"
    held_twice = con.execute(f"select count(*) from (select cve_id from {t} group by 1 having count(*) > 1)").fetchone()[0]
    check("CVEs held twice in nvd_cve (rows per CVE above 1)", held_twice)
    tab = {r[0]: (r[1], r[2]) for r in con.execute(f"select cve_id, record_source, nvd_build from {t}").fetchall()}
    con.close()
    mism = sorted(c for c, (rs, b) in tab.items() if b in ("main_fetch", "refetch") and c in src_of and rs != src_of[c])
    check("main_fetch and refetch rows whose record_source differs from the record file's source", len(mism))
    for c in mism[:20]:
        print(f"    {c}: table {tab[c][0]}, file {src_of[c]}")
    no_file = sorted(c for c, (rs, b) in tab.items() if b in ("main_fetch", "refetch") and c not in src_of)
    no_hist = sorted(c for c, (rs, b) in tab.items() if b in ("main_fetch", "refetch") and not raw_path(c, "history").exists())
    check("main_fetch and refetch rows without a history file on disk", len(no_hist))
    bad_h = []
    for f in sorted(RAWDIR.glob("*.history.json")):
        cve = f.name[:-len(".history.json")].upper()
        with open(f, encoding="utf-8") as fh:
            hj = json.load(fh)
        if any(((c.get("change") or {}).get("cveId") or cve).upper() != cve for c in hj.get("cveChanges") or []):
            bad_h.append(f.name)
    check("history files whose CVE id differs from the file name", len(bad_h))
    for c in no_hist[:10]:
        print(f"    {c}")
    check("main_fetch and refetch rows without a record file on disk", len(no_file))
    t_early = sum(1 for rs, b in tab.values() if b == "early_fetch")
    print(f"early_fetch rows (the refetch deferred; record from the API in the early fetch, raw file deleted by the early fetch cleanup, "
          f"one record each): {t_early:,}")
    both, api_lost, twice_in_feeds, n_in_feed = [], [], [], 0
    if scan_feeds:
        want = set(tab)
        in_feed = collections.defaultdict(list)
        for g in sorted((RAW / "nvd_feeds").glob("nvdcve-2.0-*.json.gz")):
            tail = ""
            with gzip.open(g, "rt", encoding="utf-8") as fh:      # read as a stream, 4 MB at a time
                while True:
                    chunk = fh.read(1 << 22)
                    if not chunk:
                        break
                    buf = tail + chunk
                    for m in FEED_ID_RE.finditer(buf):
                        c = m.group(1)
                        if c in want and (not in_feed[c] or in_feed[c][-1] != g.name):
                            in_feed[c].append(g.name)
                    tail = buf[-300:]
        n_in_feed = len(in_feed)
        both = sorted(c for c in in_feed if src_of.get(c, "").split(":")[0] == "api")
        api_lost = sorted(c for c in both if tab[c][0] != "api")
        twice_in_feeds = sorted(c for c, fs in in_feed.items() if len(set(fs)) > 1)
        print(f"CVEs of nvd_cve found in the kept yearly feeds: {n_in_feed:,}; of them with an API record file: "
              f"{len(both):,}; in two feed files: {len(twice_in_feeds):,}")
        check("CVEs held as an API response and a feed entry whose row does not use the API response", len(api_lost))
        check("CVEs in more than one yearly feed file", len(twice_in_feeds))
    lines = ["# NVD record copies", "",
             "Written by scripts/05_nvd.py --check" + (" --scan-feeds" if scan_feeds else "") + ". Rule: one record per "
             "CVE; when an API response and a feed entry both exist, the API response wins.", "",
             f"- record files on disk: {n_files:,} for {len(files):,} CVEs; by source {dict(sorted(by_src.items()))}",
             f"- CVEs with more than one record file on disk: {len(multi):,}",
             f"- CVEs held twice in nvd_cve: {held_twice:,}",
             f"- main_fetch and refetch rows whose record_source differs from the record file: {len(mism):,}",
             f"- early_fetch rows (no raw file kept, one record each): {t_early:,}",
             f"- feed scan run: {'yes' if scan_feeds else 'no (needs --scan-feeds, behind the heavy-job guard)'}"]
    if scan_feeds:
        lines += [f"- CVEs of nvd_cve in the kept yearly feeds: {n_in_feed:,}; also held as an API response: "
                  f"{len(both):,}; rows not using the API response: {len(api_lost):,}; in two feed files: "
                  f"{len(twice_in_feeds):,}", "", "CVEs held as an API response and as a feed entry (the API response "
                  "is the row's record for every one):", "", ", ".join(both) if both else "none"]
    COPIES_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"written {COPIES_MD} ({COPIES_MD.stat().st_size:,} B)")
    return fails


def measures() -> dict:
    con = duck()
    t = f"read_parquet('{OUT.as_posix()}')"
    L = f"read_parquet('{LATEST.as_posix()}')"
    out = {}
    for col in ("vuln_status_fetched", "vuln_status_v2026", "first_cvss_source_kind", "first_cvss_nist_source_kind"):
        print(f"{col} distribution:")
        out[col] = {r[0]: r[1] for r in con.execute(
            f"select coalesce({col}, 'null'), count(*) from {t} group by 1 order by 2 desc").fetchall()}
        for k, v in out[col].items():
            print(f"    {k}: {v:,}")
    print("first CVSS score, any source against NIST only, by t_pub year of the advisory "
          "(distinct CVEs per year; t_pub as in advisories_latest now; days from nvd_published):")
    print("    year | CVEs of advisories | not in nvd_cve | in nvd_cve | any within 30 d | share | "
          "NIST within 30 d | share | any by V2026 | NIST by V2026 | median days any | median days NIST | "
          "nvd_published + 30 d after V2026")
    rows = con.execute(
        f"with a as (select distinct year(t_pub) y, cve_id from {L} where cve_id is not null "
        f"and year(t_pub) between 2023 and 2026) "
        f"select a.y, count(*), count(*) filter (where n.cve_id is null), count(n.cve_id), "
        f"count(*) filter (where n.first_cvss_time_any <= n.nvd_published + interval 30 day), "
        f"count(*) filter (where n.first_cvss_time_nist <= n.nvd_published + interval 30 day), "
        f"count(n.first_cvss_time_any), count(n.first_cvss_time_nist), "
        f"median(epoch(n.first_cvss_time_any - n.nvd_published) / 86400.0), "
        f"median(epoch(n.first_cvss_time_nist - n.nvd_published) / 86400.0), "
        f"count(*) filter (where n.nvd_published + interval 30 day > timestamptz '2026-10-31 23:59:59+00') "
        f"from a left join {t} n using (cve_id) group by a.y order by a.y").fetchall()
    out["cvss_within_30d_by_tpub_year"] = {}
    fmt = lambda x: "null" if x is None else f"{x:.2f}"  # noqa: E731
    for y, tot, miss, have, w30, n30, nany, nnist, mda, mdn, cens in rows:
        sh = lambda k: f"{k / have:.4f}" if have else "undefined (denominator 0)"  # noqa: E731
        print(f"    {y} | {tot:,} | {miss:,} | {have:,} | {w30:,} | {sh(w30)} | {n30:,} | {sh(n30)} | {nany:,} | "
              f"{nnist:,} | {fmt(mda)} | {fmt(mdn)} | {cens:,}")
        out["cvss_within_30d_by_tpub_year"][str(y)] = {
            "cves": tot, "not_in_nvd_cve": miss, "in_nvd_cve": have, "any_within_30d": w30,
            "nist_within_30d": n30, "any_by_v2026": nany, "nist_by_v2026": nnist,
            "share_any": (w30 / have) if have else None, "share_nist": (n30 / have) if have else None,
            "median_days_any": mda, "median_days_nist": mdn, "window_past_v2026": cens}
    print("ten random rows (seed 42, UTC):")
    for r in con.execute(f"select * exclude (built_at) from {t} using sample reservoir(10 rows) repeatable (42) "
                         f"order by cve_id").fetchall():
        print(f"    {r}")
    con.close()
    return out


def feeds_summary() -> dict:
    """File name, timestamp and SHA-256 of every yearly feed used, from results/nvd_feeds.json."""
    f = RESULTS / "nvd_feeds.json"
    if not f.exists():
        return {}
    m = json.loads(f.read_text(encoding="utf-8"))
    return {k: {"timestamp": v["timestamp"], "gzip_sha256": v["gzip_sha256"], "unpacked_sha256": v["unpacked_sha256"],
                "cves_written": v["cves_written"]} for k, v in m.get("feeds", {}).items()}


def load_previous():
    """Rows of the table about to be overwritten, keyed by cve_id."""
    if not OUT.exists():
        return None
    import pyarrow.parquet as pq
    return {r["cve_id"]: r for r in pq.read_table(OUT).to_pylist()}


def compare_previous(previous, rows) -> None:
    """What the refetch changed against the table of the early fetch (measured, not a check)."""
    if previous is None:
        print("previous nvd_cve: none")
        return
    now = {r["cve_id"]: r for r in rows}
    print(f"against the previous nvd_cve: rows before {len(previous):,}, now {len(now):,}; "
          f"only before {sorted(set(previous) - set(now))}; only now {sorted(set(now) - set(previous))}")
    pairs = [  # (name, old column, new column, restriction)
        ("nvd_published", "nvd_published", "nvd_published", None),
        ("nvd_last_modified", "nvd_last_modified", "nvd_last_modified", None),
        ("first_cvss_time vs first_cvss_time_any, rows with kind history or none",
         "first_cvss_time", "first_cvss_time_any", lambda r: r["first_cvss_source_kind"] != "record_fallback"),
        ("first_cpe_time", "first_cpe_time", "first_cpe_time", None),
        ("n_cvss_changes", "n_cvss_changes", "n_cvss_changes", None),
        ("vuln_status vs vuln_status_fetched", "vuln_status", "vuln_status_fetched", None),
    ]
    for name, oc, nc, cond in pairs:
        common = [c for c in now if c in previous and oc in previous[c] and (cond is None or cond(now[c]))]
        diff = [c for c in common if previous[c][oc] != now[c][nc]]
        print(f"  {name}: compared {len(common):,}, differ {len(diff):,}")
        for c in diff[:10]:
            print(f"      {c}: before {previous[c][oc]}, now {now[c][nc]}")


def run_totals() -> dict:
    tot = {"runs": 0, "requests": 0, "seconds": 0.0, "bytes": 0, "retry_waits": 0}
    if FETCH_LOG.exists():
        with open(FETCH_LOG, encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue  # a line cut off by a stopped run
                if r.get("event") == "run_start":
                    tot["runs_started"] = tot.get("runs_started", 0) + 1
                if r.get("event") == "fetch":
                    # one line per CVE and endpoint, written by every run, also one that was stopped
                    tot["fetch_lines"] = tot.get("fetch_lines", 0) + 1
                    tot["first_fetch"] = tot.get("first_fetch") or r["t"]
                    tot["last_fetch"] = r["t"]
                if r.get("event") == "run_end":
                    tot["runs"] += 1
                    tot["requests"] += r["requests"]
                    tot["seconds"] += r["seconds"]
                    tot["bytes"] += r["bytes"]
                elif r.get("event") == "retry_wait":
                    tot["retry_waits"] += 1
    return tot


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--max-fetch", type=int, default=None)
    ap.add_argument("--years", default=None, help="e.g. 2023-2026: fetch only CVEs whose latest t_pub is in these "
                    "years and build an interim table")
    ap.add_argument("--run-b", action="store_true", help="fetch and rebuild the early_fetch rows (nvd_build refetch)")
    ap.add_argument("--offline", action="store_true", help="read no .env, make no request; build from the raw "
                    "files when every file data\\raw\\nvd\\SHA256SUMS lists is present (and equals its SHA-256), else stop "
                    "with the missing names")
    ap.add_argument("--scan-feeds", action="store_true", help="with --check: also stream the kept yearly feeds and "
                    "count the CVEs whose record is held both as an API response and as a feed entry")
    a = ap.parse_args()
    years = tuple(int(x) for x in a.years.split("-")) if a.years else None
    ids = cve_ids()

    if a.check:
        if not OUT.exists():
            stop(f"{OUT} missing")
        if a.scan_feeds:
            heavy_job_guard("scripts/05_nvd.py --check --scan-feeds", "streams the NVD yearly feeds, over 1 GB unpacked", streaming=True)
        fails = run_checks(ids, read_missing())
        fails += record_copies_check(a.scan_feeds)
        fails += refresh_checks()
        measures()
        disk_report(0)
        sys.exit(2 if fails else 0)
    heavy_job_guard("scripts/05_nvd.py", "over 100 NVD API requests", streaming=True)
    # the lock, before the first request; the files written go into the manifest at the end
    from study_common import REPO, manifest_add, take_lock
    lock = __import__("study_common").DATA / "logs" / "05.lock"
    take_lock(lock, "05's fetch")
    try:
        _fetch_and_build(a, ids, years)
    finally:
        manifest_add(RAWDIR, WRITTEN, SCRIPT)
        lock.unlink(missing_ok=True)
        print(f"lock {lock} removed")


def offline_files() -> dict:
    """No key, no request. Every file the manifest lists (the manifest checked against
    build_log first) must be present and equal its SHA-256; otherwise stop with the names."""
    from study_common import load_manifest, sha256_file
    man = load_manifest(RAWDIR)
    missing = [n for n in sorted(man) if not (RAWDIR / n).exists()]
    if missing:
        stop(f"OFFLINE: {len(missing):,} files of the manifest are missing: {missing[:20]}")
    bad = [n for n in sorted(man) if sha256_file(RAWDIR / n) != man[n]]
    if bad:
        stop(f"OFFLINE: {len(bad):,} files differ from their SHA-256 in the manifest: {bad[:20]}")
    print(f"offline: every one of the {len(man):,} files of {RAWDIR}\\SHA256SUMS present and equal to its SHA-256; "
          f"no key read, no request made")
    return {"interrupted": False, "bytes": 0}


def _fetch_and_build(a, ids, years):
    """The raw files and the table nvd_cve: with --run-b the refetch population is first filled from the feeds on disk; the raw
    files are fetched (with --offline, checked against the manifest instead); nvd_cve is then built from them, checked,
    measured and written to build_log when every check passes."""
    if OUT.exists() and not (a.force or a.run_b):
        stop(f"{OUT} exists; use --check, --run-b, or --force to rebuild from the raw files")
    runb = None
    if a.run_b:
        con0 = duck()
        # The refetch population is every CVE in advisories_latest without an nvd_cve row of build
        # main_fetch (a CVE whose record says totalResults 0 gets no row)
        have_main = {r[0] for r in con0.execute(f"select cve_id from read_parquet('{OUT.as_posix()}') where nvd_build = 'main_fetch'").fetchall()}
        runb = {c for c in ids if CVE_RE.match(c) and c not in have_main}
        prev_refetch = {r[0] for r in con0.execute(f"select cve_id from read_parquet('{OUT.as_posix()}') where nvd_build = 'refetch'").fetchall()}
        src = (f"every CVE of advisories_latest without a main_fetch row; of them refetch rows now {len(prev_refetch & runb):,}, "
               f"no row now {len(runb - prev_refetch):,}")
        con0.close()
        print(f"the refetch population: {len(runb):,} CVEs ({src})", flush=True)
        feed_fill(runb)
    res = offline_files() if a.offline else fetch_all(ids, a.max_fetch, years, only=runb)
    if res["interrupted"]:
        disk_report(res["bytes"])
        stop("INCOMPLETE: fetching stopped before the end; no table built. Rerun the same command.", code=3)

    before = other_tables_snapshot({TABLE})
    previous = load_previous()
    built_at = dt.datetime.now(UTC)
    not_yet = frozenset()
    if years is not None:
        tp = cve_tpub()
        not_yet = frozenset(c for c in ids if not (tp.get(c) and years[0] <= tp[c].year <= years[1]))
        print(f"build: CVEs outside {years[0]}-{years[1]}: {len(not_yet):,}; they keep the early-fetch values "
              f"(nvd_build early_fetch); the refetch deferred")
    rows, missing = build(ids, built_at, not_yet, previous, relabel=frozenset(runb or ()))
    if runb is not None:
        prev = previous or {}
        cols = [c for c in (rows[0].keys() if rows else []) if c != "built_at"]
        diff_main = [r["cve_id"] for r in rows if r["cve_id"] not in runb and prev.get(r["cve_id"], {}).get("nvd_build") == "main_fetch"
                   and any(str(r[c]) != str(prev[r["cve_id"]].get(c)) for c in cols)]
        left_early = [r["cve_id"] for r in rows if r["nvd_build"] == "early_fetch"]
        print(f"CHECK main_fetch rows changed by the refetch rebuild: {len(diff_main)} [{'ok' if not diff_main else 'FAIL'}] {diff_main[:10]}")
        print(f"CHECK rows still early_fetch after the refetch: {len(left_early)} [{'ok' if not left_early else 'FAIL'}] {left_early[:10]}")
        RUNB_FAILS.extend(diff_main + left_early)
    print(f"nvd_build: {dict(collections.Counter(r['nvd_build'] for r in rows))}; record_source of main_fetch rows: "
          f"{dict(collections.Counter((r['record_source'] or '').split(':')[0] for r in rows if r['nvd_build'] == 'main_fetch'))}")
    compare_previous(previous, rows)
    write_missing(missing)
    print(f"missing CVEs: {len(missing):,} (full list results/{MISSING_MD.name}); by status: "
          f"{dict(collections.Counter(s for _, s in missing).most_common())}")
    fails = run_checks(ids, missing) + (1 if RUNB_FAILS else 0)
    m = measures()
    tot = run_totals()
    RUN_JSON.write_text(json.dumps({"distinct_cve_ids": len(ids), "rows": len(rows), "missing": len(missing),
                                    "fetch_totals_all_runs": tot, **m}, indent=2) + "\n", encoding="utf-8")
    print(f"fetch totals over all runs: {tot}")
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    nbytes = OUT.stat().st_size
    raw_bytes = sum(p.stat().st_size for p in RAWDIR.iterdir())
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, checksum {cs}; raw folder {raw_bytes:,} B")
    if fails:
        disk_report(nbytes + res["bytes"])
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    lt = table_fingerprint(LATEST)
    append_build_log(TABLE, SCRIPT, n, nbytes, built_at,
                     {"advisories_latest_rows": lt[0], "advisories_latest_checksum": lt[1],
                      "distinct_cve_ids": len(ids), "missing": len(missing), "rows_checksum": cs,
                      "api": "NVD CVE API 2.0 and CVE change-history API 2.0",
                      "fetched": f"{tot['runs']} run(s), {tot['requests']} requests",
                      "build": ("the early_fetch rows rebuilt from raw files (nvd_build refetch); the main_fetch "
                                "rows checked unchanged") if runb is not None else (
                          f"CVEs with latest t_pub in {years[0]}-{years[1]} rebuilt from raw files "
                          f"(nvd_build main_fetch); older CVEs keep the early-fetch values (nvd_build early_fetch), "
                          f"the refetch deferred") if years else "full",
                      "run_b_population": len(runb) if runb is not None else None,
                      "feeds": feeds_summary()})
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(nbytes + res["bytes"])


if __name__ == "__main__":
    main()
