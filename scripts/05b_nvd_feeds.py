"""CVE records from the NVD 2.0 yearly feeds, for CVEs whose record file is not on disk.

Run:   python -B scripts\\05b_nvd_feeds.py --years 2023-2026
Check: ... --check   (reports coverage and the feed manifest; downloads and writes nothing)
Force: ... --force   (same as a run: feeds already on disk are not downloaded again and
                      record files already on disk are never overwritten)

Scope: CVEs whose advisories' latest
t_pub falls in --years (the same scope as 05_nvd.py --years). For every CVE in scope
without data\\raw\\nvd\\<cve>.json, the feed of its CVE-ID year,
https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz, is downloaded once
to data\\raw\\nvd_feeds\\ (kept) with its .meta file, verified (gzip size
and SHA-256 of the unpacked JSON against the .meta), and read as a stream. Each
needed CVE's record is written as the same per-CVE file the API path writes, with
"source": "feed:<file>" and the feed's "timestamp". CVEs not in their feed are left
for the API (05_nvd.py fetches record and history for them). The change history
always comes from the API. robots.txt of nvd.nist.gov is read first and printed.

Writes results/nvd_feeds.json: per feed file, timestamp, sizes, SHA-256 (gzip file and
unpacked JSON), the .meta values, CVEs written, needed CVEs absent from the feed.

Checks that must be 0:
  - feeds whose gzip size or unpacked SHA-256 differs from the .meta, or whose items read differ from totalResults
  - record files written that do not parse back with the right cve id
"""
from __future__ import annotations

import argparse
import codecs
import collections
import datetime as dt
import gzip
import hashlib
import importlib.util
import json
import re
import sys
import urllib.robotparser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import RAW, RESULTS, UTC, disk_report, sha256_file, stop, heavy_job_guard # noqa: E402

_spec = importlib.util.spec_from_file_location("nvd_module", Path(__file__).resolve().parent / "05_nvd.py")
nvd_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nvd_module)

SITE = "https://nvd.nist.gov"
FEED_URL = SITE + "/feeds/json/cve/2.0/nvdcve-2.0-{y}.json.gz"
META_URL = SITE + "/feeds/json/cve/2.0/nvdcve-2.0-{y}.meta"
FEEDS = RAW / "nvd_feeds"
MANIFEST = RESULTS / "nvd_feeds.json"
UA = nvd_module.USER_AGENT
CHUNK = 1 << 20


def robots() -> dict:
    import requests
    r = requests.get(SITE + "/robots.txt", headers={"User-Agent": UA}, timeout=60)
    ctype = r.headers.get("Content-Type", "")
    rp = urllib.robotparser.RobotFileParser()
    rp.parse(r.text.splitlines())
    path = "/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz"
    allowed = r.status_code == 404 or rp.can_fetch(UA, SITE + path)
    has_rules = any(l.strip().lower().startswith(("user-agent", "disallow", "allow")) for l in r.text.splitlines())
    out = {"url": SITE + "/robots.txt", "http_status": r.status_code, "content_type": ctype, "bytes": len(r.content),
           "robots_directives_found": has_rules, "feed_path_allowed": allowed,
           "checked_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}
    print(f"robots.txt {SITE}: HTTP {r.status_code}, {ctype}, {len(r.content):,} B; robots directives found: "
          f"{has_rules}; feed path allowed for our user agent: {allowed}")
    if not has_rules and r.status_code == 200:
        print("  the answer is the site's HTML page, no robots file: no rule restricts the feed path")
    return out


def download(url: str, path: Path) -> int:
    import requests
    tmp = path.with_suffix(path.suffix + ".tmp")
    n = 0
    with requests.get(url, headers={"User-Agent": UA}, timeout=300, stream=True) as r:
        if r.status_code != 200:
            stop(f"BLOCKED: {url} answered HTTP {r.status_code}; nothing kept")
        with open(tmp, "wb") as fh:
            for chunk in r.iter_content(CHUNK):
                fh.write(chunk)
                n += len(chunk)
    tmp.replace(path)
    print(f"  downloaded {path.name}: {n:,} B")
    return n


def read_meta(path: Path) -> dict:
    d = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d[k.strip()] = v.strip()
    return d


def stream_items(path: Path, header: dict, digest):
    """Yield the elements of the top-level "vulnerabilities" array, reading the gzip as a stream.

    header receives the scalar fields before the array (timestamp, totalResults, ...);
    digest receives every byte of the unpacked JSON (for the .meta SHA-256)."""
    dec = json.JSONDecoder()
    buf = ""
    eof = False
    raw = gzip.open(path, "rb")
    udec = codecs.getincrementaldecoder("utf-8")()

    def more():
        nonlocal buf, eof
        b = raw.read(CHUNK)
        if not b:
            eof = True
            return
        digest.update(b)
        buf += udec.decode(b)
    # the header up to the array
    while '"vulnerabilities"' not in buf and not eof:
        more()
    i = buf.find('"vulnerabilities"')
    if i < 0:
        raise ValueError("no vulnerabilities array")
    for k, v in re.findall(r'"(\w+)"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d+)', buf[:i]):
        header[k] = json.loads(v)
    j = buf.index("[", i) + 1
    buf = buf[j:]
    pos = 0
    while True:
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos < len(buf) or eof:
                break
            more()
        if pos >= len(buf):
            raise ValueError("feed ended inside the array")
        if buf[pos] == "]":
            break
        try:
            obj, end = dec.raw_decode(buf, pos)
        except json.JSONDecodeError:
            if eof:
                raise
            buf = buf[pos:]
            pos = 0
            more()
            continue
        yield obj
        pos = end
        if pos > CHUNK:
            buf = buf[pos:]
            pos = 0
    while not eof:      # the rest, for the digest
        more()
    raw.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--years", default="2023-2026")
    a = ap.parse_args()
    heavy_job_guard("scripts/05b_nvd_feeds.py", "streams the NVD yearly feeds, over 1 GB unpacked", streaming=True)
    y0, y1 = (int(x) for x in a.years.split("-"))
    ids = nvd_module.cve_ids()
    tp = nvd_module.cve_tpub()
    scope = [c for c in ids if nvd_module.CVE_RE.match(c) and tp.get(c) and y0 <= tp[c].year <= y1]
    need = [c for c in scope if not nvd_module.raw_path(c, "cve").exists()]
    by_year = collections.defaultdict(set)
    for c in need:
        by_year[int(c.split("-")[1])].add(c)
    print(f"CVEs in scope ({y0}-{y1}, latest t_pub): {len(scope):,}; record file absent: {len(need):,}; "
          f"by CVE-ID year: {dict(sorted((k, len(v)) for k, v in by_year.items()))}")
    if a.check:
        if MANIFEST.exists():
            print(MANIFEST.read_text(encoding="utf-8"))
        disk_report(0)
        sys.exit(0)
    rb = robots()
    if not rb["feed_path_allowed"]:
        stop("BLOCKED: robots.txt disallows the feed path")
    FEEDS.mkdir(parents=True, exist_ok=True)
    nvd_module.RAWDIR.mkdir(parents=True, exist_ok=True)
    man = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {"feeds": {}}
    man["robots"] = rb
    fails = 0
    written_all = 0
    nbytes = 0
    for y in sorted(by_year, reverse=True):
        gz = FEEDS / f"nvdcve-2.0-{y}.json.gz"
        meta_p = FEEDS / f"nvdcve-2.0-{y}.meta"
        if not gz.exists():
            nbytes += download(META_URL.format(y=y), meta_p)
            nbytes += download(FEED_URL.format(y=y), gz)
        else:
            print(f"  {gz.name} on disk, not downloaded again")
        meta = read_meta(meta_p)
        header = {}
        dig = hashlib.sha256()
        want = by_year[y]
        written, seen = [], 0
        for item in stream_items(gz, header, dig):
            seen += 1
            cve = (item.get("cve") or {}).get("id")
            if cve in want:
                p = nvd_module.raw_path(cve, "cve")
                if p.exists():          # never overwrite a record already on disk
                    continue
                rec = {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
                       "format": header.get("format"), "version": header.get("version"),
                       "timestamp": header.get("timestamp"), "source": f"feed:{gz.name}",
                       "vulnerabilities": [item]}
                nbytes += nvd_module.write_json(p, rec)
                written.append(cve)
        sha_unpacked = dig.hexdigest().upper()
        gz_size = gz.stat().st_size
        ok_size = str(gz_size) == meta.get("gzSize")
        ok_sha = sha_unpacked == meta.get("sha256", "").upper()
        print(f"  {gz.name}: timestamp {header.get('timestamp')}, totalResults {header.get('totalResults')}, "
              f"items read {seen:,}; gzip {gz_size:,} B (.meta {meta.get('gzSize')}) [{'ok' if ok_size else 'FAIL'}]; "
              f"unpacked SHA-256 equals .meta [{'ok' if ok_sha else 'FAIL'}]; needed {len(want):,}, written {len(written):,}, "
              f"absent from the feed {sum(1 for c in want if not nvd_module.raw_path(c, 'cve').exists()):,}")
        fails += (not ok_size) + (not ok_sha) + (seen != header.get("totalResults"))
        bad = 0
        for c in written:
            js = json.loads(nvd_module.raw_path(c, "cve").read_text(encoding="utf-8"))
            bad += js["vulnerabilities"][0]["cve"]["id"] != c
        fails += 1 if bad else 0
        absent = sorted(c for c in want if not nvd_module.raw_path(c, "cve").exists())
        man["feeds"][gz.name] = {"timestamp": header.get("timestamp"), "total_results": header.get("totalResults"),
                                 "items_read": seen, "gzip_bytes": gz_size, "gzip_sha256": sha256_file(gz),
                                 "unpacked_sha256": sha_unpacked, "meta": meta, "meta_file": meta_p.name,
                                 "cves_written": len(written), "needed_absent_from_feed": absent,
                                 "read_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}
        written_all += len(written)
    MANIFEST.write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
    left = [c for c in scope if not nvd_module.raw_path(c, "cve").exists()]
    print(f"record files written from feeds: {written_all:,}; CVEs in scope still without a record file "
          f"(left for the CVE API): {len(left):,} {left[:20]}")
    print(f"CVEs complete per t_pub year (done/all): {nvd_module.year_progress(ids, tp)}")
    print(f"manifest: results/{MANIFEST.name}")
    # the record files written here (through 05's write_json) go into data\\raw\\nvd\\SHA256SUMS
    from study_common import manifest_add
    manifest_add(nvd_module.RAWDIR, nvd_module.WRITTEN, "scripts/05b_nvd_feeds.py")
    disk_report(nbytes)
    if fails:
        stop(f"{fails} check(s) failed")


if __name__ == "__main__":
    main()
