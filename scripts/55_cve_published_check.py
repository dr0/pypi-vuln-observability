"""The NVD publication dates of the refresh day checked against the CVE Program.

Run:   python -B scripts\\55_cve_published_check.py --force
Check: ... --check   (reads the files on disk, fetches nothing, writes no file; makes the data folder's raw/cvelist when absent)

For every CVE of nvd_cve whose nvd_published falls on a listed day (--days, by default 2026-06-17, NIST's refresh; with
--flagged also every day the daily publication check lists, study_common.nvd_daily_flags), the CVE Program's own
record is read: the cvelistV5 repository, static JSON at
https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<n // 1000>xxx/CVE-<year>-<n>.json, field
cveMetadata.datePublished. robots.txt first: github.com and raw.githubusercontent.com are read and stored in
data\\raw\\cvelist\\robots.json (a 404 means no restriction); the files are fetched from
raw.githubusercontent.com (github.com's robots.txt disallows /*/raw/ for the agents it names), one request a second,
a generic client name, and kept in data\\raw\\cvelist\\ (raw input, kept). Verdict per CVE: genuine when datePublished
is within one day of nvd_published; when it is earlier by more than one day, re-stamped on a refresh day and NVD's
ingestion lag above one day on any other day; CVE Program later when it is later by more than one day; unverified
without a datePublished.
Output, a Markdown file under results/: CVE, NVD published, CVE Program datePublished, difference in days, whether an
advisory's t_pub rests on it (t_pub equal to nvd_published within 1 second), verdict.
Checks that must be 0: CVEs of the listed days without a CVE Program record read; records whose cveId differs from the
file name.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import RAW, RESULTS, disk_report, duck, stop  # noqa: E402

SCRIPT = "scripts/55_cve_published_check.py"
DIR = RAW / "cvelist"
OUT = RESULTS / "014_publication_check.md"
UA = {"User-Agent": "pypi-vuln-observability/1.0 (research script)"}
DAYS = ["2026-06-17"]


def P(t: str) -> str:
    from study_common import PARQUET
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def url_of(cve: str) -> str:
    _, y, n = cve.split("-")
    return f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{int(n) // 1000}xxx/{cve}.json"


def robots():
    out = {}
    for host in ("https://github.com", "https://raw.githubusercontent.com"):
        r = requests.get(host + "/robots.txt", headers=UA, timeout=30)
        out[host] = {"status": r.status_code, "read_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                     "text": r.text if r.status_code == 200 else None,
                     "reading": ("404: no restriction" if r.status_code == 404 else
                                 "disallows /*/raw/ and /*/tree/ for the agents it names; static files are read from "
                                 "raw.githubusercontent.com" if "Disallow: /*/raw/" in r.text else "read")}
        print(f"robots.txt {host}: HTTP {r.status_code}; {out[host]['reading']}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--days", default=",".join(DAYS), help="the listed days, comma separated")
    ap.add_argument("--flagged", action="store_true", help="the refresh day and every day the daily publication "
                    "check lists (study_common.nvd_daily_flags)")
    a = ap.parse_args()
    con = duck()
    days = [d for d in a.days.split(",") if d]
    if a.flagged:
        from study_common import nvd_daily_flags
        fl, _z = nvd_daily_flags(con)
        days = sorted(set(days) | {f"{d:%Y-%m-%d}" for d, n, m in fl})
        print(f"days listed by the daily publication check: {len(fl)}")

    rows = con.execute(
        f"select n.cve_id, n.nvd_published, strftime(n.nvd_published, '%Y-%m-%d') d, "
        f"count(l.ghsa_id) filter (where abs(epoch(l.t_pub) - epoch(n.nvd_published)) < 1) "
        f"from {P('nvd_cve')} n left join {P('advisories_latest')} l on l.cve_id = n.cve_id "
        f"where strftime(n.nvd_published, '%Y-%m-%d') in (select unnest(?::varchar[])) group by 1, 2, 3 order by 3, 1",
        [days]).fetchall()
    print(f"CVEs with nvd_published on {days}: {len(rows)}")
    DIR.mkdir(parents=True, exist_ok=True)
    to_fetch = [cve for cve, *_ in rows if a.force or not (DIR / f"{cve}.json").exists()]
    print(f"records to fetch: {len(to_fetch)}")
    if not a.check and len(to_fetch) > 100:
        # the memory and process guard before a script that makes more than 100 requests (only then)
        from study_common import heavy_job_guard
        heavy_job_guard(SCRIPT, f"{len(to_fetch)} requests to raw.githubusercontent.com", streaming=True)
    if not a.check:
        rb = robots()
        (DIR / "robots.json").write_text(json.dumps(rb, indent=1), encoding="utf-8")
        wrote = [DIR / "robots.json"]     # files written, for data\\raw\\cvelist\\SHA256SUMS
        if rb["https://raw.githubusercontent.com"]["status"] not in (200, 404):
            stop("raw.githubusercontent.com robots.txt not readable; nothing fetched")
        n_req = 0
        for cve, *_ in rows:
            f = DIR / f"{cve}.json"
            if f.exists() and not a.force:
                continue
            r = requests.get(url_of(cve), headers=UA, timeout=30)
            n_req += 1
            if r.status_code == 200:
                f.write_text(r.text, encoding="utf-8")
                wrote.append(f)
            else:
                print(f"    {cve}: HTTP {r.status_code}")
            time.sleep(1)
        print(f"requests: {n_req}")
        from study_common import manifest_add
        manifest_add(DIR, wrote, SCRIPT)
    out, missing, bad_id = [], [], 0
    for cve, pub, d, n_tpub in rows:
        f = DIR / f"{cve}.json"
        if not f.exists():
            missing.append(cve)
            continue
        js = json.loads(f.read_text(encoding="utf-8"))
        md = js.get("cveMetadata") or {}
        bad_id += 0 if md.get("cveId") == cve else 1
        dp = md.get("datePublished")
        dpt = dt.datetime.fromisoformat(dp.replace("Z", "+00:00")) if dp else None
        if dpt is not None and dpt.tzinfo is None:
            dpt = dpt.replace(tzinfo=dt.timezone.utc)
        diff = (pub - dpt).total_seconds() / 86400 if dpt else None
        from study_common import refresh_days
        verdict = ("no datePublished (unverified)" if dpt is None else "genuine" if abs(diff) <= 1 else
                   ("re-stamped (refresh day)" if d in refresh_days() else "NVD ingestion lag above one day") if diff > 1
                   else "CVE Program later")
        out.append((cve, pub, dpt, diff, n_tpub, verdict, md.get("assignerShortName")))
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    check("CVEs of the listed days without a CVE Program record read", len(missing))
    check("records whose cveId differs from the file name", bad_id)
    restamped = [x for x in out if x[5].startswith("re-stamped") or x[5].startswith("NVD ingestion lag")]
    print(f"verdicts: {dict(__import__('collections').Counter(x[5] for x in out))}; re-stamped with a t_pub resting on them: "
          f"{sum(1 for x in restamped if x[4])}")
    for x in out:
        print(f"    {x[0]}: NVD {x[1]:%Y-%m-%d %H:%M} CVE Program {x[2]:%Y-%m-%d %H:%M} diff {x[3]:+.2f} d; t_pub rests on it "
              f"{'yes' if x[4] else 'no'}; {x[5]}; assigner {x[6]}" if x[2] else f"    {x[0]}: {x[5]}")
    if not a.check and not fails:   # every run but --check writes the file; --force also fetches every record again
        md = ["# NVD publication dates of the refresh day against the CVE Program", "",
              f"Written by {SCRIPT}. For every CVE of `nvd_cve` whose NVD published date falls on {', '.join(days)}: the CVE "
              "Program's `cveMetadata.datePublished` from its cvelistV5 record (static JSON from raw.githubusercontent.com; "
              "robots.txt read first and stored in `data\\raw\\cvelist\\robots.json`). Genuine: within one day; re-stamped: "
              "the CVE Program's date earlier by more than one day.", "",
              f"CVEs: `{len(out)}`; genuine: `{sum(1 for x in out if x[5] == 'genuine')}`; re-stamped: `{len(restamped)}`; "
              f"with an advisory's t_pub resting on the NVD date: `{sum(1 for x in out if x[4])}`.", "",
              "| CVE | NVD published (UTC) | CVE Program datePublished (UTC) | difference (days, NVD minus CVE Program) | t_pub rests on it | verdict | assigner |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
        def line(x):
            return (f"| {x[0]} | {x[1]:%Y-%m-%d %H:%M} | {x[2]:%Y-%m-%d %H:%M} | {x[3]:+.2f} | {'yes' if x[4] else 'no'} | {x[5]} | {x[6]} |"
                    if x[2] else f"| {x[0]} | {x[1]:%Y-%m-%d %H:%M} | none | | {'yes' if x[4] else 'no'} | {x[5]} | {x[6]} |")
        md[-4:-2] = [f"CVEs of all listed days: `{len(out)}`; genuine: `{sum(1 for x in out if x[5] == 'genuine')}`; not genuine: "
                     f"`{sum(1 for x in out if x[5] != 'genuine')}`; with an advisory's t_pub resting on the NVD date: "
                     f"`{sum(1 for x in out if x[4])}`.", "", "## 2026-06-17 (the refresh day), every CVE", ""]
        md += [line(x) for x in out if f"{x[1]:%Y-%m-%d}" == "2026-06-17"]
        flag = {}
        if a.flagged:
            from study_common import nvd_daily_flags
            fl, zero = nvd_daily_flags(con)
            flag = {f"{d:%Y-%m-%d}": (n, m) for d, n, m in fl}
            md += ["", "## Days listed by the daily publication check (2023-01-01 to V2026; count above 5 times max(trailing "
                   "90-day median, 5))", "",
                   f"Days listed: `{len(fl)}`; days of the period with a trailing median below the floor of 5 (the floor applies): "
                   f"`{zero:,}`. A gap above one day is a re-stamp on a refresh day and "
                   "NVD's ingestion lag on any other day.", "",
                   "| day | CVEs | trailing median | genuine | not genuine |", "| --- | --- | --- | --- | --- |"]
            for d in sorted(flag):
                xs = [x for x in out if f"{x[1]:%Y-%m-%d}" == d]
                md.append(f"| {d} | {flag[d][0]} | {flag[d][1]:g} | {sum(1 for x in xs if x[5] == 'genuine')} | "
                          f"{sum(1 for x in xs if x[5] != 'genuine')} |")
        md += ["", "## Every CVE not genuine (all listed days)", "",
               "| CVE | NVD published (UTC) | CVE Program datePublished (UTC) | difference (days) | t_pub rests on it | verdict | assigner |",
               "| --- | --- | --- | --- | --- | --- | --- |"] + [line(x) for x in out if x[5] != "genuine"]
        OUT.write_text("\n".join(md) + "\n", encoding="utf-8")
        print(f"written {OUT} ({OUT.stat().st_size:,} B)")
    con.close()
    disk_report(sum(f.stat().st_size for f in DIR.glob("*.json")))
    sys.exit(2 if fails else 0)


if __name__ == "__main__":
    main()
