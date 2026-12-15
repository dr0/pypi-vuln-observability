r"""Other public sources, retrieval. Writes raw files under
<data>\raw\other_sources_screen\ (outside the repository) with a SHA-256 manifest and a request log, the frozen samples
results/evidence/silent_screen_1_sample.csv and results/evidence/silent_screen_1_sample_added.csv, and the hit list
<data>\raw\other_sources_screen\hits.jsonl for reading.

Run:     python -B scripts\95_other_sources.py              (every step in order)
Resume:  ... --from <step>                                           (steps: sample sample_draw2 robots pypi osv
                                                                      github_global github_repo nvd brotli hits)
Only:    ... --only <step>                                           (that step alone)
Check:   ... --check   (the sample redrawn in memory against the frozen file; the manifest against the raw files)

Network only to the five hosts of HOSTS; any other URL stops the run before the request. No
key or token is used: the NVD API key is not set in the environment, so the NVD is read at its public rate (one request
every 6.5 seconds); api.github.com is read without a token (60 requests an hour; this script makes few there).

Sample (seed 42, one random.Random drawn for strata A, B, C in that order, from each stratum's
long-silent packages sorted by name): the long-silent packages at the 2026 cut-off (the state of script 90) in three
disjoint reach strata: A the 1,000 largest (the reach of the 1,000th package, ties included); B the rest of the 99th
percentile; C the rest of the 90th percentile; 20 from each, or every package where fewer exist.
The sample is frozen by its identifiers in the CSV once written. A second draw (step sample_draw2): the first draw kept
as drawn, and 10 more packages in each of strata A and C, random.Random(74) drawn for A, then C, from the stratum's
long-silent packages not drawn the first time, sorted by name; frozen in silent_screen_1_sample_added.csv.

Sources per package, as the hosts allow (robots.txt read first, wildcards as RFC 9309):
  pypi           the project page https://pypi.org/project/<name>/ (robots.txt disallows /pypi/*/json): its project
                 links, the first github.com repository, and the changelog or release-note links on github.com,
                 which are fetched; a page answered with a client challenge (a bot check) is not read
  osv            POST https://api.osv.dev/v1/query {package: {name, ecosystem PyPI}}: every record type
  github_global  GET https://api.github.com/advisories?type=unreviewed&ecosystem=pip&affects=<names>: GitHub's
                 unreviewed advisories that name a package of the sample
  github_repo    https://github.com/<account>/<repo>/security, /security/advisories and /releases (the first page of
                 release notes, searched for security, vulnerab, CVE-), for packages whose repository is known:
                 code_sample_population.repo_url, else the first github.com link of the PyPI project page
  brotli         GitHub's global advisories of each type (reviewed, unreviewed, malware) naming brotli
  nvd            GET https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=<name> (every page), and the CPE
                 dictionary (cpes/2.0?keywordSearch=<name>): where a CPE product equals the package name (normalised),
                 the CVEs matching cpe:2.3:a:<vendor>:<product> (virtualMatchString).
Hits (hits step): one row per item a source returned for a package (an OSV record, an unreviewed advisory, an NVD CVE,
a repository advisory, a release whose notes match, a PyPI description or changelog passage that matches), with its
identifier, dates and text excerpt, for reading. The class of each hit is written by reading it
(results/evidence/silent_screen_1_hit_classes.csv), a step that is not in the release.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import os
import random
import re
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    DATA, OUTBOX, RESULTS, UTC, V2026, current_build_log, disk_report, duck, free_disk_bytes, heavy_job_guard, missing_input,
    normalise_pypi, other_study_processes, read_table, stop,
)
import importlib.util  # noqa: E402

SCRIPT = "scripts/95_other_sources.py"
RAW = DATA / "raw" / "other_sources_screen"
SAMPLE = RESULTS / "evidence" / "silent_screen_1_sample.csv"
SAMPLE2 = RESULTS / "evidence" / "silent_screen_1_sample_added.csv"   # 10 more in each of strata A and C, seed SEED2
CHAIN = OUTBOX / "logs" / "silent_screen_1_chain.jsonl"
LOCK = OUTBOX / "logs" / "silent_screen_1.lock"
FETCH_LOG = RAW / "fetch_log.jsonl"
HOSTS = {"api.osv.dev", "api.github.com", "services.nvd.nist.gov", "github.com", "pypi.org"}
UA = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"
STEPS = ["sample", "sample_draw2", "robots", "pypi", "osv", "github_global", "github_repo", "nvd", "brotli", "hits"]
GH_FIRST = {"sponsors", "orgs", "apps", "marketplace", "features", "topics", "settings", "login", "about", "site"}
CHANGELOG_RE = re.compile(r"change|release|history|news|what.?s.?new", re.I)
SEED, PER_STRATUM = 42, 20
SEED2, EXTRA = 74, 10        # a second draw with a new fixed seed
NVD_GAP, GH_GAP = 6.5, 2.0
WORDS = re.compile(r"security|vulnerab|CVE-\d", re.I)
INPUTS = ["dependents", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve", "package_age",
          "code_sample_population"]


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------- requests, hosts, robots

_ROBOTS: dict = {}
_LAST: dict = {}


def robots_rules(host: str):
    """(allow, disallow) patterns of the group User-agent: * (no group names this script's agent)."""
    p = RAW / "robots" / f"{host}.robots.txt"
    st = json.loads((RAW / "robots" / "status.json").read_text(encoding="utf-8")).get(host)
    if st is None:
        stop(f"robots.txt of {host} not read; run the robots step first")
    if st != 200:
        return [], []
    allow, dis, cur = [], [], False
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        k, v = (x.strip() for x in line.split(":", 1))
        k = k.lower()
        if k == "user-agent":
            cur = v == "*"
        elif cur and k == "allow" and v:
            allow.append(v)
        elif cur and k == "disallow" and v:
            dis.append(v)
    return allow, dis


def _pat(p: str) -> re.Pattern:
    end = p.endswith("$")
    body = re.escape(p[:-1] if end else p).replace(r"\*", ".*")
    return re.compile("^" + body + ("$" if end else ""))


def allowed(url: str) -> bool:
    u = urllib.parse.urlsplit(url)
    if u.hostname not in _ROBOTS:
        _ROBOTS[u.hostname] = robots_rules(u.hostname)
    allow, dis = _ROBOTS[u.hostname]
    path = u.path + (("?" + u.query) if u.query else "")
    best, verdict = -1, True
    for pats, ok in ((dis, False), (allow, True)):
        for p in pats:
            if _pat(p).match(path) and (len(p) > best or (len(p) == best and ok)):
                best, verdict = len(p), ok
    return verdict


def fetch(url: str, folder: str, name: str, method: str = "GET", body: dict | None = None, gap: float = 0.5,
          accept: str | None = None) -> tuple[int, bytes, dict]:
    """One request to an allowed host and path; the body is written to RAW/folder/name and logged with its SHA-256."""
    import requests
    host = urllib.parse.urlsplit(url).hostname
    if host not in HOSTS:
        stop(f"host outside the study's list: {host} ({url}); the run stops (stop rule)")
    if not allowed(url):
        print(f"    robots.txt disallows {url}; not fetched")
        return -1, b"", {}
    wait = _LAST.get(host, 0) + gap - time.time()
    if wait > 0:
        time.sleep(wait)
    hdr = {"User-Agent": UA}
    if accept:
        hdr["Accept"] = accept
    for attempt in range(4):
        try:
            r = requests.request(method, url, json=body, headers=hdr, timeout=60)
        except requests.RequestException as e:
            print(f"    {url}: {type(e).__name__}; retry {attempt + 1}")
            time.sleep(10 * (attempt + 1))
            continue
        _LAST[host] = time.time()
        if r.status_code in (429, 500, 502, 503, 504):
            print(f"    {url}: HTTP {r.status_code}; pause {30 * (attempt + 1)} s")
            time.sleep(30 * (attempt + 1))
            continue
        break
    else:
        return -2, b"", {}
    out = RAW / folder
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_bytes(r.content)
    rec = {"url": url, "method": method, "body": body, "status": r.status_code, "bytes": len(r.content),
           "sha256": hashlib.sha256(r.content).hexdigest(), "file": f"{folder}/{name}",
           "fetched_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}
    with FETCH_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return r.status_code, r.content, dict(r.headers)


def safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)


# ---------------------------------------------------------------- steps

def draw_sample(con):
    m90 = _load("m90", "90_evidence_states.py")
    P, thr = m90.population(con, "V2026")
    import numpy as np
    pres = P["present"]
    ls = pres & (P["state"] == "long_silent")
    A = ls & (P["reach"] >= thr["top1000"])
    B = ls & (P["reach"] >= thr["p99"]) & ~A
    C = ls & (P["reach"] >= thr["p90"]) & ~A & ~B
    rng = random.Random(SEED)
    rows = []
    for lab, m in (("A", A), ("B", B), ("C", C)):
        names = sorted(str(p) for p in P["package"][m])
        pick = sorted(rng.sample(names, min(PER_STRATUM, len(names))))
        print(f"stratum {lab}: long-silent packages {len(names):,}; drawn {len(pick)}")
        reach = dict(zip(P["package"], P["reach"]))
        rows += [(p, lab, int(reach[p])) for p in pick]
    st26 = dict(zip((str(p) for p in P["package"]), P["state"]))
    return rows, {k: int(v) for k, v in thr.items()}, {p: st26.get(p) for p, _, _ in rows}


def step_sample(con, check=False):
    rows, thr, st = draw_sample(con)
    text = "package,group,reach_2026,state_2026\n" + "".join(f"{p},{g},{r},{st[p]}\n" for p, g, r in rows)
    if SAMPLE.exists():
        old = SAMPLE.read_text(encoding="utf-8")
        old = "".join(x for i, x in enumerate(old.splitlines(keepends=True))
                      if i == 0 or x.split(",")[1] not in ("product", "brotli"))
        same = old == text
        print(f"CHECK sample redrawn equals the frozen file: {'yes' if same else 'NO'} [{'ok' if same else 'FAIL'}]")
        if not same and not check:
            print("the frozen sample is kept; the redraw is not written")
        return 0 if same else 2
    if check:
        print("no frozen sample yet")
        return 0
    SAMPLE.parent.mkdir(exist_ok=True)
    SAMPLE.write_text(text, encoding="utf-8")
    print(f"written {SAMPLE.relative_to(RESULTS.parent).as_posix()}: {len(rows)} rows; thresholds at 2026 {thr}")
    return 0


def sample_rows():
    """Packages of both draws and the added list, with their groups (a package can be in two)."""
    out = {}
    for f in (SAMPLE, SAMPLE2):
        if not f.exists():
            continue
        for l_ in f.read_text(encoding="utf-8").splitlines()[1:]:
            p, g, r, s = l_.split(",")[:4]
            out.setdefault(p, []).append(g)
    return out


def step_sample_draw2(con, check=False):
    """A second draw for strata A and C: the first draw (seed 42) kept as drawn,
    and 10 more in each of A and C drawn with a new seed (SEED2) from the long-silent packages of the stratum not drawn
    the first time, sorted by name; one random.Random(SEED2) drawn for A, then C. Frozen in SAMPLE2."""
    m90 = _load("m90", "90_evidence_states.py")
    P, thr = m90.population(con, "V2026")
    pres = P["present"]
    ls = pres & (P["state"] == "long_silent")
    A = ls & (P["reach"] >= thr["top1000"])
    C = ls & (P["reach"] >= thr["p90"]) & ~A & ~(P["reach"] >= thr["p99"])
    first = {}
    for l_ in SAMPLE.read_text(encoding="utf-8").splitlines()[1:]:
        p, g = l_.split(",")[:2]
        first.setdefault(g, set()).add(p)
    rng = random.Random(SEED2)
    reach = {str(p): int(r) for p, r in zip(P["package"], P["reach"])}
    rows = []
    for lab, m in (("A", A), ("C", C)):
        names = sorted(str(p) for p in P["package"][m] if str(p) not in first.get(lab, set()))
        pick = sorted(rng.sample(names, min(EXTRA, len(names))))
        print(f"stratum {lab}, second draw (seed {SEED2}): candidates {len(names):,} (first draw, seed {SEED}, left out: "
              f"{len(first.get(lab, set()))}); drawn {len(pick)}")
        rows += [(p, lab, reach[p]) for p in pick]
    text = "package,group,reach_2026,state_2026,draw,seed\n" + "".join(f"{p},{g},{r},long_silent,2,{SEED2}\n" for p, g, r in rows)
    if SAMPLE2.exists():
        same = SAMPLE2.read_text(encoding="utf-8") == text
        print(f"CHECK second draw redrawn equals the frozen file: {'yes' if same else 'NO'} [{'ok' if same else 'FAIL'}]")
        return 0 if same else 2
    if check:
        return 0
    SAMPLE2.write_text(text, encoding="utf-8")
    print(f"written {SAMPLE2.relative_to(RESULTS.parent).as_posix()}: {len(rows)} rows; seeds: first draw {SEED}, second {SEED2}")
    return 0


def step_robots(con):
    import requests
    out = RAW / "robots"
    out.mkdir(parents=True, exist_ok=True)
    status = {}
    for h in sorted(HOSTS):
        r = requests.get(f"https://{h}/robots.txt", headers={"User-Agent": UA}, timeout=60)
        (out / f"{h}.robots.txt").write_bytes(r.content)
        status[h] = r.status_code
        with FETCH_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"url": f"https://{h}/robots.txt", "method": "GET", "status": r.status_code, "bytes": len(r.content),
                                "sha256": hashlib.sha256(r.content).hexdigest(), "file": f"robots/{h}.robots.txt",
                                "fetched_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}) + "\n")
        print(f"robots.txt {h}: HTTP {r.status_code}, {len(r.content):,} B ({'no restriction' if r.status_code == 404 else 'rules read'})")
    (out / "status.json").write_text(json.dumps(status, indent=1), encoding="utf-8")
    for url in ("https://pypi.org/pypi/six/json", "https://pypi.org/project/six/", "https://github.com/benjaminp/six/security",
                "https://github.com/benjaminp/six/security/advisories", "https://github.com/benjaminp/six/releases",
                "https://api.github.com/advisories", "https://api.osv.dev/v1/query",
                "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=six"):
        print(f"robots.txt verdict for {url}: {'allowed' if allowed(url) else 'disallowed'}")
    # the bot check of pypi.org's project pages (allowed by robots.txt), read once and recorded
    code, body, _ = fetch("https://pypi.org/project/six/", "pypi", "six.project.html", gap=1.0)
    challenge = b"Client Challenge" in body
    print(f"pypi.org project page: HTTP {code}, {len(body):,} B; client challenge (bot check): {challenge}")
    if challenge:
        print("BLOCKED: pypi.org answers its project pages with a client challenge and disallows /pypi/*/json; the PyPI "
              "changelog link and the repository of packages outside code_sample_population are not read in this run")
    return 0


def step_osv(con):
    pk = sample_rows()
    n = 0
    for p in sorted(pk):
        f = RAW / "osv" / f"{safe(p)}.json"
        if f.exists():
            continue
        code, body, _ = fetch("https://api.osv.dev/v1/query", "osv", f.name, "POST", {"package": {"name": p, "ecosystem": "PyPI"}}, gap=0.3)
        n += 1
        v = json.loads(body or b"{}").get("vulns", []) if code == 200 else None
        print(f"  osv {p}: HTTP {code}; records {len(v) if v is not None else '-'}")
        if code == 200 and json.loads(body).get("next_page_token"):
            print(f"    {p}: OSV returned a next_page_token; more pages exist (not expected for a package query)")
    print(f"osv: requests {n}")
    return 0


def step_github_global(con):
    """Unreviewed advisories for the packages not yet covered (covered.json lists the names of each query set; the
    first query, unreviewed_page*.json, covered the first draw and the added list)."""
    cov_f = RAW / "github_global" / "covered.json"
    cov = json.loads(cov_f.read_text(encoding="utf-8")) if cov_f.exists() else {}
    if not cov and (RAW / "github_global" / "unreviewed_page1.json").exists():
        cov["set0"] = sorted({l_.split(",")[0] for l_ in SAMPLE.read_text(encoding="utf-8").splitlines()[1:]})
    done = {p for v in cov.values() for p in v}
    pk = sorted(set(sample_rows()) - done)
    if not pk:
        print("github_global: every package covered")
        cov_f.write_text(json.dumps(cov, indent=1), encoding="utf-8")
        return 0
    sid = f"set{len(cov)}"
    pages, url = 0, ("https://api.github.com/advisories?type=unreviewed&ecosystem=pip&per_page=100&affects="
                     + urllib.parse.quote(",".join(pk), safe=","))
    while url:
        pages += 1
        name = f"unreviewed_page{pages}.json" if sid == "set0" else f"unreviewed_{sid}_page{pages}.json"
        code, body, hdr = fetch(url, "github_global", name, gap=2.0, accept="application/vnd.github+json")
        if code != 200:
            print(f"github_global: HTTP {code}: {body[:300]!r}")
            return 2
        print(f"github_global page {pages}: {len(json.loads(body))} advisories; rate remaining {hdr.get('X-RateLimit-Remaining')}")
        m = re.search(r'<([^>]+)>;\s*rel="next"', hdr.get("Link", ""))
        url = m.group(1) if m else None
    cov[sid] = pk
    cov_f.write_text(json.dumps(cov, indent=1), encoding="utf-8")
    return 0


def step_brotli(con):
    """What each source held about the PyPI package brotli before 31 December 2023. GitHub's
    global advisories of each type naming brotli (published dates and the ecosystem of each named package); OSV and
    the NVD are read from their files of the osv and nvd steps."""
    for typ in ("reviewed", "unreviewed", "malware"):
        f = RAW / "brotli" / f"github_{typ}.json"
        if f.exists():
            continue
        code, body, hdr = fetch(f"https://api.github.com/advisories?type={typ}&affects=brotli&per_page=100", "brotli", f.name,
                                gap=2.0, accept="application/vnd.github+json")
        print(f"brotli github {typ}: HTTP {code}; advisories {len(json.loads(body)) if code == 200 else '-'}")
        if code != 200:
            return 2
    return 0


def repos(con) -> dict:
    """package -> repository URL for every package of the samples: code_sample_population.repo_url, else the first
    github.com link of its PyPI project page (pypi/pages.json of the step pypi); None when neither holds one."""
    PP = read_table("code_sample_population")
    known = {r[0]: r[1] for r in con.execute(f"select package, repo_url from {PP} where repo_url is not null").fetchall()}
    f = RAW / "pypi" / "pages.json"
    pg = json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}
    return {p: known.get(p) or (pg.get(p) or {}).get("repo") for p in sample_rows()}


def page_links(t: str) -> list:
    """(href, label) of the project links on a PyPI project page, in page order."""
    i = t.find("Project links")
    if i < 0:
        return []
    j = t.find("<h3", i + 20)
    seg = t[i:j if j > 0 else i + 20000]
    out = []
    for href, lab in re.findall(r'<a [^>]*href="([^"]+)"[^>]*>(.*?)</a>', seg, re.S):
        out.append((html.unescape(href), re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", lab)).strip()))
    return out


def first_github(links) -> str | None:
    for href, _ in links:
        m = re.match(r"https?://(?:www\.)?github\.com/([^/#?]+)/([^/#?]+)", href)
        if m and m.group(1).lower() not in GH_FIRST:
            return f"https://github.com/{m.group(1)}/{re.sub(r'[.]git$', '', m.group(2))}"
    return None


def step_pypi(con):
    """PyPI project pages (robots.txt allows /project/<name>/; /pypi/*/json is disallowed): project links, the first
    github.com repository, changelog or release-note links; a page answered with a client challenge is not read."""
    pk = sorted(sample_rows())
    out = {}
    for p in pk:
        f = RAW / "pypi" / f"{safe(p)}.project.html"
        if not f.exists():
            code, body, _ = fetch(f"https://pypi.org/project/{p}/", "pypi", f.name, gap=GH_GAP)
        t = f.read_text(encoding="utf-8", errors="replace") if f.exists() else ""
        if "Client Challenge" in t or not t:
            out[p] = {"status": "client challenge (bot check); not read" if t else "not fetched", "links": [], "repo": None,
                      "changelog": []}
            print(f"  pypi {p}: {out[p]['status']}")
            continue
        links = page_links(t)
        ch = [h for h, lab in links if CHANGELOG_RE.search(lab) or CHANGELOG_RE.search(h.split("github.com")[-1] if "github.com" in h else lab)]
        out[p] = {"status": "read", "links": links, "repo": first_github(links), "changelog": ch}
        print(f"  pypi {p}: links {len(links)}; repository {out[p]['repo']}; changelog links {ch}")
    (RAW / "pypi" / "pages.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    # changelog pages on github.com (the only allowed host they use); other hosts are recorded, not fetched
    for p in pk:
        for k, h in enumerate(out[p]["changelog"]):
            host = urllib.parse.urlsplit(h).hostname
            if host not in ("github.com", "www.github.com"):
                print(f"  changelog {p}: {h} is on {host}, outside the study's hosts; not fetched")
                continue
            g = RAW / "pypi" / f"{safe(p)}.changelog{k}.html"
            if not g.exists():
                code, body, _ = fetch(h.replace("://www.github.com", "://github.com"), "pypi", g.name, gap=GH_GAP)
                print(f"  changelog {p}: {h}: HTTP {code}, {len(body):,} B")
    print(f"pypi pages read {sum(1 for v in out.values() if v['status'] == 'read')} of {len(out)}; with a github repository "
          f"{sum(1 for v in out.values() if v['repo'])}; with a changelog link {sum(1 for v in out.values() if v['changelog'])}")
    return 0


def step_github_repo(con):
    rp = repos(con)
    print(f"packages with a known repository (code_sample_population): {sum(1 for v in rp.values() if v)} of {len(rp)}")
    for p in sorted(rp):
        u = rp[p]
        if not u:
            continue
        m = re.match(r"https://github\.com/([^/]+)/([^/#?]+)", u)
        if not m:
            print(f"  {p}: repository URL not of the form github.com/<owner>/<repo>: {u}")
            continue
        base = f"https://github.com/{m.group(1)}/{m.group(2)}"
        for suffix, tag in (("/security", "security"), ("/security/advisories", "advisories"), ("/releases", "releases")):
            f = RAW / "github_repo" / f"{safe(p)}.{tag}.html"
            if f.exists():
                continue
            code, body, _ = fetch(base + suffix, "github_repo", f.name, gap=GH_GAP)
            print(f"  {p} {tag}: HTTP {code}, {len(body):,} B")
    return 0


def step_nvd(con):
    pk = sorted(sample_rows())
    for p in pk:
        f = RAW / "nvd" / f"{safe(p)}.kw.p0.json"
        if not f.exists():
            start, page = 0, 0
            while True:
                url = (f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={urllib.parse.quote(p)}"
                       f"&resultsPerPage=2000&startIndex={start}")
                code, body, _ = fetch(url, "nvd", f"{safe(p)}.kw.p{page}.json", gap=NVD_GAP)
                if code != 200:
                    print(f"  nvd {p} keyword: HTTP {code}")
                    break
                j = json.loads(body)
                tot = j.get("totalResults", 0)
                print(f"  nvd {p} keyword page {page}: total {tot}, this page {len(j.get('vulnerabilities', []))}")
                start += j.get("resultsPerPage", 0) or 2000
                page += 1
                if start >= tot:
                    break
        g = RAW / "nvd" / f"{safe(p)}.cpe.json"
        if not g.exists():
            code, body, _ = fetch(f"https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch={urllib.parse.quote(p)}"
                                  f"&resultsPerPage=1000", "nvd", g.name, gap=NVD_GAP)
            if code != 200:
                print(f"  nvd {p} cpe: HTTP {code}")
                continue
        j = json.loads(g.read_bytes() or b"{}")
        prods = sorted({(c["cpe"]["cpeName"].split(":")[3], c["cpe"]["cpeName"].split(":")[4]) for c in j.get("products", [])
                        if c["cpe"]["cpeName"].split(":")[2] == "a" and normalise_pypi(c["cpe"]["cpeName"].split(":")[4]) == normalise_pypi(p)})
        for vendor, prod in prods:
            h = RAW / "nvd" / f"{safe(p)}.cpematch.{safe(vendor)}.{safe(prod)}.json"
            if h.exists():
                continue
            code, body, _ = fetch(f"https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString="
                                  f"{urllib.parse.quote(f'cpe:2.3:a:{vendor}:{prod}')}&resultsPerPage=2000", "nvd", h.name, gap=NVD_GAP)
            print(f"  nvd {p} cpe {vendor}:{prod}: HTTP {code}; CVEs {json.loads(body).get('totalResults') if code == 200 else '-'}")
    return 0


# ---------------------------------------------------------------- hits

def ts(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    t = dt.datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def excerpt(text: str, name: str, n: int = 420) -> str:
    text = re.sub(r"\s+", " ", text or "")
    i = text.lower().find(name.lower().replace("-", " ")) if name.lower() not in text.lower() else text.lower().find(name.lower())
    if i < 0 or len(text) <= n:
        return text[:n]
    a = max(0, i - n // 3)
    return ("..." if a else "") + text[a:a + n]


def file_text(t: str) -> str | None:
    """The text of the file a github.com /blob/ page shows: the page's embedded "richText" (rendered Markdown or reST),
    else its "rawLines"; None when the page holds neither (the navigation and the footer are left out either way)."""
    m = re.search(r'"richText":("(?:[^"\\]|\\.)*")', t)
    if m:
        return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", json.loads(m.group(1)))))
    m = re.search(r'"rawLines":(\[(?:"(?:[^"\\]|\\.)*",?)*\])', t)
    if m:
        return re.sub(r"\s+", " ", " ".join(json.loads(m.group(1))))
    return None


def step_hits(con):
    pk = sample_rows()
    rp = repos(con)
    hits = []
    for p in sorted(pk):
        f = RAW / "osv" / f"{safe(p)}.json"
        if f.exists():
            for v in json.loads(f.read_bytes() or b"{}").get("vulns", []):
                aff = sorted({a.get("package", {}).get("name", "") for a in v.get("affected", [])})
                hits.append({"package": p, "source": "osv", "item": v["id"], "aliases": v.get("aliases", []),
                             "published": v.get("published"), "withdrawn": v.get("withdrawn"), "affected": aff,
                             "text": excerpt((v.get("summary") or "") + " " + (v.get("details") or ""), p)})
    for f in sorted((RAW / "github_global").glob("unreviewed_*page*.json")):
        for a in json.loads(f.read_bytes()):
            names = {normalise_pypi(v.get("package", {}).get("name") or "") for v in a.get("vulnerabilities") or []
                     if (v.get("package") or {}).get("ecosystem") == "pip"}
            for p in sorted(names & set(pk)):
                hits.append({"package": p, "source": "github_unreviewed", "item": a["ghsa_id"], "aliases": [a.get("cve_id")] if a.get("cve_id") else [],
                             "published": a.get("published_at"), "withdrawn": a.get("withdrawn_at"), "affected": sorted(names),
                             "text": excerpt((a.get("summary") or "") + " " + (a.get("description") or ""), p)})
    for p in sorted(pk):
        seen = set()
        for f in sorted((RAW / "nvd").glob(f"{safe(p)}.kw.p*.json")) + sorted((RAW / "nvd").glob(f"{safe(p)}.cpematch.*.json")):
            kind = "nvd_cpe" if ".cpematch." in f.name else "nvd_keyword"
            for v in json.loads(f.read_bytes() or b"{}").get("vulnerabilities", []):
                c = v["cve"]
                if (kind, c["id"]) in seen:
                    continue
                seen.add((kind, c["id"]))
                desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
                cpes = sorted({m.get("criteria", "").split(":")[3] + ":" + m.get("criteria", "").split(":")[4]
                               for cf in c.get("configurations", []) for nd in cf.get("nodes", []) for m in nd.get("cpeMatch", [])
                               if m.get("criteria", "").count(":") >= 4})
                hits.append({"package": p, "source": kind, "item": c["id"], "aliases": [], "published": c.get("published"),
                             "withdrawn": c.get("vulnStatus") if c.get("vulnStatus") == "Rejected" else None,
                             "affected": cpes[:12], "text": excerpt(desc, p)})
    for p in sorted(pk):
        if not rp.get(p):
            continue
        fa = RAW / "github_repo" / f"{safe(p)}.advisories.html"
        if fa.exists():
            t = fa.read_text(encoding="utf-8", errors="replace")
            for gid in sorted(set(re.findall(r"/security/advisories/(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})", t))):
                i = t.find(gid)
                seg = t[i:i + 3000]
                title = re.search(r'>([^<>]{8,200})</a>', seg)
                date = re.search(r'datetime="([^"]+)"', seg)
                hits.append({"package": p, "source": "github_repo_advisory", "item": gid, "aliases": [],
                             "published": date.group(1) if date else None, "withdrawn": None, "affected": [rp[p]],
                             "text": html.unescape(title.group(1)).strip() if title else ""})
        fs = RAW / "github_repo" / f"{safe(p)}.security.html"
        if fs.exists():
            t = fs.read_text(encoding="utf-8", errors="replace")
            pol = bool(re.search(r"security policy", t, re.I)) and not bool(re.search(r"No security policy detected", t, re.I))
            print(f"  {p}: security page read; policy text present: {pol}")
        fr = RAW / "github_repo" / f"{safe(p)}.releases.html"
        if fr.exists():
            t = fr.read_text(encoding="utf-8", errors="replace")
            k = t.find('<footer')     # the page footer (its links include "Security") is not release text
            blocks = re.split(r'(?=<section id="release-)', t[:k] if k > 0 else t)
            for b in blocks[1:]:
                tag = re.search(r'/releases/tag/([^"]+)"', b)
                date = re.search(r'datetime="([^"]+)"', b)
                body = re.sub(r"<[^>]+>", " ", b)
                body = html.unescape(re.sub(r"\s+", " ", body))
                for mm in WORDS.finditer(body):
                    a, z = max(0, mm.start() - 160), mm.end() + 220
                    hits.append({"package": p, "source": "github_release_notes", "item": urllib.parse.unquote(tag.group(1)) if tag else "?",
                                 "aliases": [], "published": date.group(1) if date else None, "withdrawn": None,
                                 "affected": [rp[p]], "text": body[a:z]})
    pg = json.loads((RAW / "pypi" / "pages.json").read_text(encoding="utf-8")) if (RAW / "pypi" / "pages.json").exists() else {}
    for p in sorted(pk):
        f = RAW / "pypi" / f"{safe(p)}.project.html"
        if (pg.get(p) or {}).get("status") == "read" and f.exists():
            t = f.read_text(encoding="utf-8", errors="replace")
            i = t.find('class="project-description"')   # the description ends where the files panel or the history begins
            j = min([x for x in (t.find('id="files"', i), t.find('id="history"', i)) if x > i] or [len(t)])
            body = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t[i:j if j > i else len(t)]))) if i >= 0 else ""
            for mm in WORDS.finditer(body):
                a, z = max(0, mm.start() - 160), mm.end() + 220
                hits.append({"package": p, "source": "pypi_description", "item": "description", "aliases": [], "published": None,
                             "withdrawn": None, "affected": [], "text": body[a:z]})
        for k in range(len((pg.get(p) or {}).get("changelog", []))):
            g = RAW / "pypi" / f"{safe(p)}.changelog{k}.html"
            if not g.exists():
                continue
            t = g.read_text(encoding="utf-8", errors="replace")
            body = file_text(t)
            if body is None:
                print(f"  changelog {p} {k}: no file text found in the page (a releases page or other layout); page text read "
                      f"between the first release section and the footer")
                kk = t.find("<footer")
                seg = t[:kk] if kk > 0 else t
                i0 = seg.find('<section id="release-')
                body = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", seg[i0:] if i0 >= 0 else "")))
            for mm in WORDS.finditer(body):
                a, z = max(0, mm.start() - 160), mm.end() + 220
                hits.append({"package": p, "source": "changelog", "item": pg[p]["changelog"][k], "aliases": [], "published": None,
                             "withdrawn": None, "affected": [], "text": body[a:z]})
    # one row per (package, source, item, excerpt)
    seen, out = set(), []
    for h in hits:
        k = (h["package"], h["source"], h["item"], h["text"][:80])
        if k in seen:
            continue
        seen.add(k)
        h["hit_id"] = f"{h['source']}|{h['package']}|{h['item']}|{len([x for x in out if (x['package'], x['source'], x['item']) == (h['package'], h['source'], h['item'])]) + 1}"
        out.append(h)
    (RAW / "hits.jsonl").write_text("".join(json.dumps(h, default=str) + "\n" for h in out), encoding="utf-8")
    from collections import Counter
    print(f"hits: {len(out)}; by source {dict(Counter(h['source'] for h in out))}")
    print(f"packages with at least one hit: {len({h['package'] for h in out})} of {len(pk)}")
    return 0


def manifest():
    files = sorted(p for p in RAW.rglob("*") if p.is_file() and p.name not in ("SHA256SUMS", "fetch_log.jsonl", "hits.jsonl"))
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(RAW).as_posix()}" for p in files]
    (RAW / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    b = sum(p.stat().st_size for p in files)
    print(f"manifest {RAW / 'SHA256SUMS'}: {len(lines)} files, {b:,} B")
    return b


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="from_", default=None)
    ap.add_argument("--only", default=None)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    others = other_study_processes()
    print(f"other study scripts running: {len(others)} {others}")
    if others:
        stop("another study script is running; not started (one job at a time)")
    log = current_build_log()
    miss = sorted(set(INPUTS) - set(log))
    if miss:
        missing_input(miss[0])
    con = duck()
    if a.check:
        rc = step_sample(con, check=True) or step_sample_draw2(con, check=True)
        sums = (RAW / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if (RAW / "SHA256SUMS").exists() else []
        bad = [l_ for l_ in sums if hashlib.sha256((RAW / l_.split("  ", 1)[1]).read_bytes()).hexdigest() != l_.split("  ", 1)[0]]
        print(f"CHECK raw files differing from the manifest: {len(bad)} of {len(sums)} [{'ok' if not bad else 'FAIL'}]")
        sys.exit(2 if rc or bad else 0)
    heavy_job_guard(SCRIPT, "more than 100 requests", streaming=True)
    if LOCK.exists():
        stop(f"lock {LOCK.name} exists: another run of this script holds it, or a run stopped; read it and remove it by hand")
    LOCK.write_text(json.dumps({"pid": os.getpid(), "start": dt.datetime.now(UTC).isoformat(timespec="seconds")}) + "\n")
    RAW.mkdir(parents=True, exist_ok=True)
    steps = [a.only] if a.only else STEPS[STEPS.index(a.from_):] if a.from_ else STEPS
    fn = {"sample": step_sample, "sample_draw2": step_sample_draw2, "brotli": step_brotli, "robots": step_robots, "pypi": step_pypi, "osv": step_osv, "github_global": step_github_global,
          "github_repo": step_github_repo, "nvd": step_nvd, "hits": step_hits}
    done = []
    try:
        for s in steps:
            t0 = dt.datetime.now(UTC)
            print(f"\n== step {s} ({t0:%H:%M:%S} UTC)")
            rc = fn[s](con)
            t1 = dt.datetime.now(UTC)
            with CHAIN.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"step": s, "start": t0.isoformat(timespec="seconds"), "end": t1.isoformat(timespec="seconds"),
                                    "exit": rc}) + "\n")
            if rc:
                stop(f"step {s} exited {rc}; done and not to be rerun: {done}; resume with --from {s}")
            done.append(s)
    finally:
        LOCK.unlink(missing_ok=True)
    b = manifest()
    disk_report(b)


if __name__ == "__main__":
    main()
