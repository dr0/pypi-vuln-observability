r"""The NVD JSON 2.0 yearly feeds of CVE-ID years 2002 to 2016, which the paper's NVD copy
lacks. No registry key; scripts/99j indexes them with the paper's copy.

Run:    python -B scripts\99i_nvd_old.py            (fetch the years not yet held; verify every file)
Check:  ... --check   (no network: every file against the folder's manifest, its .meta SHA-256 and item count)
Resume: ... --from <year>

Hosts: nvd.nist.gov only (the feeds); services.nvd.nist.gov (the API 2.0) is on the list too, but no request goes to it:
a feed path that does not answer stops the run, naming the API as the fallback needed. No other host is ever
contacted (a URL outside the two stops the run). robots.txt of nvd.nist.gov is read
first and printed (a 404 means no restriction). Requests are 6 s apart. The NVD API key is not used here.
Per year: the .meta file, then the .json.gz; the gzip's unpacked SHA-256 must equal the .meta's sha256, and the number of
items read must equal the feed's totalResults.
Outputs: data\raw\nvd_sample_2_feeds\nvdcve-2.0-<year>.json.gz and .meta, the folder's manifest SHA256SUMS (a raw_manifest
build_log row), fetch_log.jsonl (URL, time, HTTP status, bytes, SHA-256 per request), and one build_log row per file
(table nvd_sample_2_feeds_file: URL, retrieval date, size and SHA-256). The raw files are not republished.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    DATA, OUTBOX, UTC, append_build_log, disk_report, heavy_job_guard, load_manifest, manifest_row, sha256_file, stop,
    write_manifest,
)

SCRIPT = "scripts/99i_nvd_old.py"
FOLDER = DATA / "raw" / "nvd_sample_2_feeds"
YEARS = list(range(2002, 2017))
SITE = "https://nvd.nist.gov"
FEED = SITE + "/feeds/json/cve/2.0/nvdcve-2.0-{y}.json.gz"
META = SITE + "/feeds/json/cve/2.0/nvdcve-2.0-{y}.meta"
HOSTS = {"nvd.nist.gov", "services.nvd.nist.gov"}
GAP = 6.0
CHAIN = OUTBOX / "logs" / "077_pB_chain.jsonl"
FLOG = FOLDER / "fetch_log.jsonl"


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m05b = _load("m05b", "05b_nvd_feeds.py")
UA = m05b.UA
_last = [0.0]


def get(url: str, stream: bool = False):
    import requests
    host = urllib.parse.urlsplit(url).hostname
    if host not in HOSTS:
        stop(f"STOP: host {host} is outside the study's list {sorted(HOSTS)}")
    wait = GAP - (time.time() - _last[0])
    if wait > 0:
        time.sleep(wait)
    r = requests.get(url, headers={"User-Agent": UA}, timeout=600, stream=stream)
    _last[0] = time.time()
    return r


def log_fetch(rec: dict) -> None:
    with open(FLOG, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


def fetch(url: str, path: Path) -> dict:
    t = dt.datetime.now(UTC).isoformat(timespec="seconds")
    r = get(url, stream=True)
    if r.status_code != 200:
        log_fetch({"url": url, "fetched_at": t, "http_status": r.status_code, "bytes": 0, "sha256": None})
        return {"status": r.status_code}
    tmp = path.with_name(path.name + ".tmp")
    h, n = hashlib.sha256(), 0
    with open(tmp, "wb") as fh:
        for ch in r.iter_content(1 << 20):
            fh.write(ch)
            h.update(ch)
            n += len(ch)
    tmp.replace(path)
    rec = {"url": url, "fetched_at": t, "http_status": 200, "bytes": n, "sha256": h.hexdigest()}
    log_fetch(rec)
    print(f"  {path.name}: HTTP 200, {n:,} B, SHA-256 {rec['sha256']}")
    return rec


def verify(y: int) -> dict:
    gz, me = FOLDER / f"nvdcve-2.0-{y}.json.gz", FOLDER / f"nvdcve-2.0-{y}.meta"
    meta = m05b.read_meta(me)
    hdr, dig = {}, hashlib.sha256()
    n = sum(1 for _ in m05b.stream_items(gz, hdr, dig))
    ok_sha = dig.hexdigest().upper() == meta.get("sha256", "").upper()
    ok_n = n == int(hdr.get("totalResults", -1))
    ok_gz = str(gz.stat().st_size) == meta.get("gzSize", "")
    print(f"  {y}: items {n:,}; totalResults {hdr.get('totalResults')} [{'ok' if ok_n else 'FAIL'}]; unpacked SHA-256 equal "
          f"to .meta [{'ok' if ok_sha else 'FAIL'}]; gzip size equal to .meta gzSize [{'ok' if ok_gz else 'FAIL'}]; "
          f"feed timestamp {hdr.get('timestamp')}")
    return {"year": y, "items": n, "total": hdr.get("totalResults"), "ok": ok_sha and ok_n and ok_gz,
            "timestamp": hdr.get("timestamp")}


def robots() -> None:
    r = get(SITE + "/robots.txt")
    has = any(l_.strip().lower().startswith(("user-agent", "disallow", "allow")) for l_ in r.text.splitlines())
    log_fetch({"url": SITE + "/robots.txt", "fetched_at": dt.datetime.now(UTC).isoformat(timespec="seconds"),
               "http_status": r.status_code, "bytes": len(r.content), "sha256": hashlib.sha256(r.content).hexdigest()})
    print(f"robots.txt {SITE}: HTTP {r.status_code}, {len(r.content):,} B, robots directives found: {has}")
    if has:
        import urllib.robotparser
        rp = urllib.robotparser.RobotFileParser()
        rp.parse(r.text.splitlines())
        if not rp.can_fetch(UA, FEED.format(y=2002)):
            stop("BLOCKED: robots.txt disallows the feed path")
    else:
        print("  no robots rule (the answer is not a robots file): no rule restricts the feed path")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--from", dest="frm", type=int)
    a = ap.parse_args()
    if a.check:
        sums = load_manifest(FOLDER)
        bad = [n for n, h in sums.items() if sha256_file(FOLDER / n) != h]
        res = [verify(y) for y in YEARS]
        fails = [r["year"] for r in res if not r["ok"]]
        print(f"CHECK files against the manifest: {len(sums)} lines, differing {len(bad)} [{'ok' if not bad else 'FAIL'}]")
        print(f"CHECK every year verified (items, .meta SHA-256, size): failures {fails} [{'ok' if not fails else 'FAIL'}]")
        sys.exit(2 if bad or fails else 0)
    heavy_job_guard(SCRIPT, "downloads 15 NVD yearly feeds (30 requests)", streaming=True)
    FOLDER.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    robots()
    years = [y for y in YEARS if a.frm is None or y >= a.frm]
    written, recs, res = 0, {}, []
    for y in years:
        st = dt.datetime.now(UTC).isoformat()
        gz, me = FOLDER / f"nvdcve-2.0-{y}.json.gz", FOLDER / f"nvdcve-2.0-{y}.meta"
        if gz.exists() and me.exists() and not a.force:
            print(f"year {y}: held; verified again")
        else:
            print(f"year {y}:")
            r1 = fetch(META.format(y=y), me)
            r2 = fetch(FEED.format(y=y), gz) if r1.get("status", 200) == 200 else r1
            if r1.get("status", 200) != 200 or r2.get("status", 200) != 200:
                stop(f"feed path of {y} answered HTTP {r1.get('status')} / {r2.get('status')}: the API fallback is needed "
                     f"(done before it: {[x for x in years if x < y]})")
            recs[me.name], recs[gz.name] = r1, r2
            written += r1["bytes"] + r2["bytes"]
        v = verify(y)
        res.append(v)
        with open(CHAIN, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"step": f"year {y}", "start": st, "end": dt.datetime.now(UTC).isoformat(),
                                 "exit": 0 if v["ok"] else 2}) + "\n")
        if not v["ok"]:
            stop(f"year {y} failed its verification; done before it: {[x['year'] for x in res[:-1]]}")
    for name, rec in sorted(recs.items()):
        p = FOLDER / name
        append_build_log("nvd_sample_2_feeds_file", SCRIPT, 1, rec["bytes"], dt.datetime.now(UTC),
                         {"url": rec["url"], "retrieved_at": rec["fetched_at"], "bytes": rec["bytes"], "sha256": rec["sha256"],
                          "file": f"data\\raw\\{FOLDER.name}\\{name}"},
                         checksum_kind="note", checksum_content="none", checksum_full="none",
                         note=f"{name} from {rec['url']}, retrieved {rec['fetched_at']}, {rec['bytes']:,} B, "
                              f"SHA-256 {rec['sha256']}; not republished")
    ents = {p.name: sha256_file(p) for p in sorted(FOLDER.glob("nvdcve-2.0-*")) if not p.name.endswith(".tmp")}
    mh, n = write_manifest(FOLDER, ents, SCRIPT, f"NVD 2.0 yearly feeds 2002 to 2016 and their .meta files "
                           f"({len(ents)} files, {sum(r['items'] for r in res):,} CVEs)",
                           {"years": YEARS, "items": {str(r["year"]): r["items"] for r in res},
                            "timestamps": {str(r["year"]): r["timestamp"] for r in res}})
    print(f"build_log rows per file: {len(recs)}; manifest {n} files, SHA-256 {mh}; manifest row found "
          f"{manifest_row(FOLDER) is not None}")
    print(f"CVEs in the 15 feeds: {sum(r['items'] for r in res):,}; runtime {time.time() - t0:.0f} s")
    disk_report(written)


if __name__ == "__main__":
    main()
