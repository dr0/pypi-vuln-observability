r"""Full coverage of the other public sources, and stratum A widened to 60.
Retrieval only; no registry key. 

Run:     python -B scripts\98_coverage.py                (every step in order)
Resume:  ... --from <step>       (steps: sample_draw3 robots pypi_json pypi_pages osv github_global nvd github_repo
                                  other_hosts pypi_versions other_hosts_v hits)
Only:    ... --only <step>       (that step alone)
Check:   ... --check   (the third draw redrawn in memory against the frozen file; the manifest against the raw files)

Packages. The sample: the packages of scripts/95's two draws and the packages added outside them
(silent_screen_1_sample.csv and silent_screen_1_sample_added.csv). The
third draw: 30 long-silent packages at the 2026 cut-off among the 1,000 largest (the state of script 90),
drawn with random.Random(SEED3) from those of stratum A not drawn before (seeds 42 and 74), sorted by name; frozen once
written.

Steps and hosts (any other host stops the run before the request; robots.txt read first for every host,
RFC 9309: a 4xx answer means no restriction, a 5xx or no answer means the host is not fetched):
  pypi_json    PyPI's JSON API, https://pypi.org/pypi/<name>/<version>/json, for the release current at the
               2026 cut-off. Not requested: pypi.org's robots.txt disallows the path (the step stops if it ever allows
               it), and every package goes to sql/other_sources_pypi_metadata.sql, a query of
               bigquery-public-data.pypi.distribution_metadata that the step writes, to run in the BigQuery console.
  pypi_pages   PyPI project pages, as scripts/95 reads them (robots.txt allows /project/<name>/), for the third draw and for the packages
               of the sample whose page answered with a client challenge in scripts/95's run; a page that answers with a client
               challenge again is not read (the bot check is respected) and goes to the list of pages behind a bot check. 5 s apart.
  osv, github_global, nvd   scripts/95's sources for the third draw (its steps, unchanged).
  github_repo  scripts/95's github.com pages (security, security/advisories, releases) for the third draw and for the packages of the sample whose
               github.com repository becomes known from a page read here; 2 s apart.
  other_hosts  hosts other than github.com named in the package's own project links (repository hosts such as
               gitlab.com, foss.heptapod.net, codeberg.org, bitbucket.org, sourceforge.net; documentation sites). Allowed
               per package: only the hosts of that package's own links. One fetch per page, 2 s apart per host. Pages:
               each project link (homepage, documentation, repository, changelog, security), at most MAX_LINKS per
               package; then, from a page that is not itself a changelog or security page, the links on the same host
               whose text or address names a changelog, release notes, history, news, what's new, security or advisories
               (at most MAX_FOLLOW per package, one level); on a GitLab repository, its root file list
               (api/v4/projects/<path>/repository/tree) and the changelog and security files it names. A page that answers
               with a bot check (HTTP 403 or 429 with a challenge, or a challenge page) is not read and goes to the list of pages behind a bot check.
               Links to licence, funding, chat and social hosts (SKIP_HOSTS) are not project pages and are not fetched.
  pypi_versions  PyPI's release page https://pypi.org/project/<name>/<version>/ of the release current at the 2026
               cut-off (from the release history of the project page read before), 2 s apart; its description and
               project links are read.
  other_hosts_v  the step other_hosts for the links found only on those release pages.
  hits         One row per item, as the hits step of scripts/95 (unchanged) over this folder, plus the other-host pages:
               every match of security, vulnerab or CVE-<digit> in the text of a changelog, release-notes or security
               page (source other_host_changelog, other_host_security), of a homepage or documentation page
               (other_host_page), or of the release page's description (pypi_release_description), with 160
               characters before and 220 after.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import importlib.util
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
    DATA, OUTBOX, REPO, RESULTS, UTC, current_build_log, disk_report, duck, free_disk_bytes, heavy_job_guard,
    missing_input, other_study_processes, stop,
)


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SCRIPT = "scripts/98_coverage.py"
RAW_SCREEN = DATA / "raw" / "other_sources_screen"
RAW = DATA / "raw" / "other_sources"
SAMPLE_SCREEN = [RESULTS / "evidence" / "silent_screen_1_sample.csv", RESULTS / "evidence" / "silent_screen_1_sample_added.csv"]
SAMPLE3 = RESULTS / "evidence" / "silent_screen_2_sample_draw3.csv"
SQL = REPO / "sql" / "other_sources_pypi_metadata.sql"
CHAIN = OUTBOX / "logs" / "other_sources_coverage_chain.jsonl"
LOCK = OUTBOX / "logs" / "other_sources_coverage.lock"
BASE_HOSTS = {"api.osv.dev", "api.github.com", "services.nvd.nist.gov", "github.com", "pypi.org"}
STEPS = ["sample_draw3", "robots", "pypi_json", "pypi_pages", "osv", "github_global", "nvd", "github_repo", "other_hosts",
         "pypi_versions", "other_hosts_v", "hits"]   # pypi_versions and other_hosts_v: the release pages and their links
NETWORK_STEPS = {"pypi_pages", "osv", "github_global", "nvd", "github_repo", "other_hosts", "pypi_versions", "other_hosts_v"}   # robots: 5 requests
SEED3, N3 = 75, 30
MAX_LINKS, MAX_FOLLOW = 5, 4
WORDS = re.compile(r"security|vulnerab|CVE-\d", re.I)
CHANGE_RE = re.compile(r"change ?log|changes|release[ -]?notes|release history|history|news|what.?s.?new|releases", re.I)
SEC_RE = re.compile(r"security|advisor|vulnerab", re.I)
SKIP_HOSTS = re.compile(r"(^|\.)(spdx\.org|spdx\.github\.io|opensource\.org|tidelift\.com|opencollective\.com|patreon\.com|"
                        r"ko-fi\.com|liberapay\.com|buymeacoffee\.com|paypal\.com|twitter\.com|x\.com|fosstodon\.org|"
                        r"mastodon\.social|hachyderm\.io|discord\.gg|discord\.com|gitter\.im|matrix\.to|linkedin\.com|"
                        r"youtube\.com|stackoverflow\.com|reddit\.com|zulipchat\.com|slack\.com|codecov\.io|coveralls\.io|"
                        r"travis-ci\.(org|com)|circleci\.com|anaconda\.org|conda-forge\.org|python\.org|pypi\.org|"
                        r"img\.shields\.io|badge\.fury\.io|creativecommons\.org|gnu\.org|apache\.org/licenses|mozilla\.org/MPL|"
                        r"bsky\.app|readthedocs\.org)$", re.I)
GITLAB_HOSTS = {"gitlab.com", "foss.heptapod.net", "salsa.debian.org", "gitlab.gnome.org", "invent.kde.org",
                "framagit.org", "gitlab.freedesktop.org"}
GITLAB_FILES = re.compile(r"^(change|changes|changelog|history|news|release|releases|security)([._-].*)?$", re.I)
CHALLENGE = re.compile(rb"Client Challenge|Just a moment\.\.\.|cf-challenge|challenge-platform|captcha|Attention Required", re.I)
INPUTS = ["dependents", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve", "package_age",
          "code_sample_population"]

f95 = _load("f95", "95_other_sources.py")
f95.RAW = RAW
f95.FETCH_LOG = RAW / "fetch_log.jsonl"
f95.SAMPLE = SAMPLE3
f95.SAMPLE2 = RAW / "no_second_draw.csv"     # never written: sample_rows() reads the third draw only
f95.HOSTS = set(BASE_HOSTS)
f95.LOCK = LOCK
f95.CHAIN = CHAIN


def read_groups(files) -> dict:
    out = {}
    for f in files:
        if f.exists():
            for l_ in f.read_text(encoding="utf-8").splitlines()[1:]:
                p, g = l_.split(",")[:2]
                out.setdefault(p, []).append(g)
    return out


def p74() -> dict:
    return read_groups(SAMPLE_SCREEN)


def p3() -> dict:
    return read_groups([SAMPLE3])


def pages_screen() -> dict:
    return json.loads((RAW_SCREEN / "pypi" / "pages.json").read_text(encoding="utf-8"))


def pages_other() -> dict:
    f = RAW / "pypi" / "pages.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}


def retry_set() -> list:
    pg = pages_screen()
    return sorted(p for p in p74() if (pg.get(p) or {}).get("status") != "read")


def with_rows(names):
    """Run one of 95's steps over the given packages (95's steps read sample_rows())."""
    keep = f95.sample_rows
    f95.sample_rows = lambda: {p: ["075"] for p in names}
    return keep


# ---------------------------------------------------------------- robots for any host

def robots_for(host: str) -> int:
    """Read and record robots.txt of a host once (status.json in this folder); returns its HTTP status (-1: no answer)."""
    import requests
    out = RAW / "robots"
    out.mkdir(parents=True, exist_ok=True)
    sf = out / "status.json"
    st = json.loads(sf.read_text(encoding="utf-8")) if sf.exists() else {}
    if host in st:
        return st[host]
    try:
        r = requests.get(f"https://{host}/robots.txt", headers={"User-Agent": f95.UA}, timeout=60)
        code, body = r.status_code, r.content
    except requests.RequestException as e:
        code, body = -1, f"{type(e).__name__}".encode()
    (out / f"{host}.robots.txt").write_bytes(body)
    with f95.FETCH_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"url": f"https://{host}/robots.txt", "method": "GET", "status": code, "bytes": len(body),
                            "sha256": hashlib.sha256(body).hexdigest(), "file": f"robots/{host}.robots.txt",
                            "fetched_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}) + "\n")
    st[host] = code
    sf.write_text(json.dumps(st, indent=1, sort_keys=True), encoding="utf-8")
    print(f"  robots.txt {host}: HTTP {code}, {len(body):,} B")
    return code


def host_ok(host: str) -> bool:
    code = robots_for(host)
    return code == 200 or 400 <= code < 500


# ---------------------------------------------------------------- steps

def step_sample_draw3(con, check=False):
    m90 = f95._load("m90", "90_evidence_states.py")
    P, thr = m90.population(con, "V2026")
    pres = P["present"]
    A = pres & (P["state"] == "long_silent") & (P["reach"] >= thr["top1000"])
    drawn = {p for p, g in ((p, g) for p, gs in p74().items() for g in gs) if g == "A"}
    names = sorted(str(p) for p in P["package"][A] if str(p) not in drawn)
    pick = sorted(random.Random(SEED3).sample(names, min(N3, len(names))))
    reach = {str(p): int(r) for p, r in zip(P["package"], P["reach"])}
    print(f"stratum A, third draw (seed {SEED3}): long-silent packages among the 1,000 largest {int(A.sum()):,}; left out "
          f"(the sample's two draws, seeds 42 and 74): {len(drawn)}; candidates {len(names):,}; drawn {len(pick)}")
    text = "package,group,reach_2026,state_2026,draw,seed\n" + "".join(f"{p},A,{reach[p]},long_silent,3,{SEED3}\n" for p in pick)
    if SAMPLE3.exists():
        same = SAMPLE3.read_text(encoding="utf-8") == text
        print(f"CHECK third draw redrawn equals the frozen file: {'yes' if same else 'NO'} [{'ok' if same else 'FAIL'}]")
        return 0 if same else 2
    if check:
        return 0
    SAMPLE3.write_text(text, encoding="utf-8")
    print(f"written {SAMPLE3.relative_to(REPO).as_posix()}: {len(pick)} rows: {', '.join(pick)}")
    return 0


def step_robots(con):
    for h in sorted(BASE_HOSTS):
        robots_for(h)
    # 95's robots_rules reads this folder's status.json
    for url in ("https://pypi.org/pypi/six/1.17.0/json", "https://pypi.org/pypi/six/json", "https://pypi.org/project/six/"):
        print(f"robots.txt verdict for {url}: {'allowed' if f95.allowed(url) else 'disallowed'}")
    return 0


def step_pypi_json(con):
    names = sorted(set(p74()) | set(p3()))
    refused = []
    for p in names:
        url = f"https://pypi.org/pypi/{p}/<version>/json"
        if f95.allowed(url.replace("<version>", "0")):
            stop("pypi.org's robots.txt now allows the JSON API; this script was written for the refusal; stop and ask")
        refused.append(p)
    print(f"PyPI JSON API: refused by pypi.org's robots.txt (Disallow: /pypi/*/*/json) for {len(refused)} of {len(names)} "
          f"packages; none requested")
    lst = ",\n  ".join(f"'{p}'" for p in refused)
    SQL.write_text(f"""-- PyPI metadata of the release current at the 2026 cut-off.
-- Written by {SCRIPT}. PyPI's JSON API (https://pypi.org/pypi/<name>/<version>/json) is disallowed by pypi.org's
-- robots.txt (Disallow: /pypi/*/*/json), so it was not requested for any package; this query is the fallback.
-- Run in the BigQuery console. Read the dry-run estimate first: the description
-- column is large.
-- Export: Save results, CSV, to data\\raw\\bigquery\\other_sources_pypi_metadata.csv (one row per package; {len(refused)} names).
-- Release current at the cut-off: the version of the newest file uploaded at or before 2026-10-31 23:59:59 UTC (ties: the
-- greatest version string); names matched after PEP 503 normalisation.
WITH wanted AS (
  SELECT name AS package FROM UNNEST([
  {lst}
  ]) AS name
),
files AS (
  SELECT LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) AS package, name, version, upload_time
  FROM `bigquery-public-data.pypi.distribution_metadata`
  WHERE upload_time <= TIMESTAMP '2026-10-31 23:59:59 UTC'
    AND LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) IN (SELECT package FROM wanted)
),
current_release AS (
  SELECT package, ARRAY_AGG(STRUCT(version, upload_time) ORDER BY upload_time DESC, version DESC LIMIT 1)[OFFSET(0)] AS r
  FROM files GROUP BY package
)
SELECT c.package, c.r.version AS version, c.r.upload_time AS upload_time,
       ANY_VALUE(m.home_page) AS home_page,
       ARRAY_TO_STRING(ANY_VALUE(m.project_urls), ' | ') AS project_urls,
       ANY_VALUE(m.description_content_type) AS description_content_type,
       ANY_VALUE(m.description) AS description
FROM current_release c
JOIN `bigquery-public-data.pypi.distribution_metadata` m
  ON LOWER(REGEXP_REPLACE(m.name, r'[-_.]+', '-')) = c.package AND m.version = c.r.version
WHERE m.upload_time <= TIMESTAMP '2026-10-31 23:59:59 UTC'
GROUP BY c.package, c.r.version, c.r.upload_time
ORDER BY c.package
""", encoding="utf-8")
    (RAW / "pypi").mkdir(parents=True, exist_ok=True)
    (RAW / "pypi" / "json_api_refused.json").write_text(json.dumps(refused, indent=1), encoding="utf-8")
    print(f"written {SQL.relative_to(REPO).as_posix()} ({SQL.stat().st_size:,} B)")
    return 0


def releases(t: str) -> list:
    """(version, upload time, yanked, pre-release) of every release in a PyPI project page's release history."""
    i = t.find('id="history"')
    if i < 0:
        return []
    out = []
    for b in re.split(r'(?=<div class="release[ "])', t[i:])[1:]:
        cls = re.match(r'<div class="([^"]*)"', b).group(1)
        v = re.search(r'class="release__version">\s*<a href="/project/[^/]+/([^/"]+)/"', b)
        d = re.search(r'<time datetime="([^"]+)"', b)
        if v and d:
            out.append((html.unescape(v.group(1)), f95.ts(d.group(1).replace("+0000", "+00:00")), "release--yanked" in cls,
                        "release--pre-release" in cls))
    return out


def version_at_cutoff(rels: list):
    """The release current at the 2026 cut-off: the newest release uploaded at or before it that is neither yanked nor a
    pre-release; else the newest not yanked; else the newest."""
    from study_common import V2026
    c = [r for r in rels if r[1] and r[1] <= V2026]
    for ok in (lambda r: not r[2] and not r[3], lambda r: not r[2], lambda r: True):
        x = sorted((r for r in c if ok(r)), key=lambda r: r[1], reverse=True)
        if x:
            return x[0]
    return None


def step_pypi_versions(con):
    """PyPI's release page https://pypi.org/project/<name>/<version>/ (robots.txt allows it) for the
    release current at the 2026 cut-off, 2 s apart; description and project links read from it. """
    names = sorted(set(p74()) | set(p3()))
    a, b = pages_screen(), pages_other()
    out = {}
    for p in names:
        src = RAW / "pypi" / f"{f95.safe(p)}.project.html" if (b.get(p) or {}).get("status") == "read" else \
            RAW_SCREEN / "pypi" / f"{f95.safe(p)}.project.html" if (a.get(p) or {}).get("status") == "read" else None
        if src is None:
            out[p] = {"status": "no release history: project page behind a client challenge (in scripts/95's run and in this script's)", "version": None,
                      "url": f"https://pypi.org/project/{p}/"}
            print(f"  {p}: {out[p]['status']}")
            continue
        rel = version_at_cutoff(releases(src.read_text(encoding="utf-8", errors="replace")))
        if rel is None:
            out[p] = {"status": "no release at or before the cut-off in the release history", "version": None,
                      "url": f"https://pypi.org/project/{p}/"}
            print(f"  {p}: {out[p]['status']}")
            continue
        ver, when, yk, pre = rel
        url = f"https://pypi.org/project/{p}/{urllib.parse.quote(ver)}/"
        f = RAW / "pypi_version" / f"{f95.safe(p)}.{f95.safe(ver)}.html"
        if not f.exists():
            code, body, _ = f95.fetch(url, "pypi_version", f.name, gap=2.0)
        t = f.read_text(encoding="utf-8", errors="replace") if f.exists() else ""
        st = "client challenge (bot check); not read" if ("Client Challenge" in t or not t) else "read"
        links = f95.page_links(t) if st == "read" else []
        out[p] = {"status": st, "version": ver, "uploaded": when.isoformat() if when else None, "yanked": yk, "pre_release": pre,
                  "url": url, "file": f"pypi_version/{f.name}", "links": links, "repo": f95.first_github(links) if links else None}
        print(f"  {p}: release {ver} of {when:%Y-%m-%d}: {st}; links {len(links)}")
    (RAW / "pypi_version").mkdir(parents=True, exist_ok=True)
    (RAW / "pypi_version" / "versions.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"release pages read {sum(1 for v in out.values() if v['status'] == 'read')} of {len(out)}; behind a client challenge "
          f"{sum(1 for v in out.values() if v['status'].startswith('client challenge'))}; no release history {sum(1 for v in out.values() if v['version'] is None)}")
    return 0


def versions() -> dict:
    f = RAW / "pypi_version" / "versions.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}


def step_pypi_pages(con):
    names = sorted(set(retry_set()) | set(p3()))
    print(f"PyPI project pages: {len(names)} (pages challenged in scripts/95's run {len(retry_set())}, third draw {len(p3())})")
    keep = with_rows(names)
    gh = f95.GH_GAP
    f95.GH_GAP = 5.0
    try:
        rc = f95.step_pypi(con)
    finally:
        f95.GH_GAP = gh
        f95.sample_rows = keep
    return rc


def step_osv(con):
    keep = with_rows(sorted(p3()))
    try:
        return f95.step_osv(con)
    finally:
        f95.sample_rows = keep


def step_github_global(con):
    keep = with_rows(sorted(p3()))
    try:
        return f95.step_github_global(con)
    finally:
        f95.sample_rows = keep


def step_nvd(con):
    keep = with_rows(sorted(p3()))
    try:
        return f95.step_nvd(con)
    finally:
        f95.sample_rows = keep


def repos_all(con) -> dict:
    """Repository per package: as scripts/95 found it (code_sample_population, else its PyPI page), else a page read here."""
    from study_common import read_table
    PP = read_table("code_sample_population")
    known = {r[0]: r[1] for r in con.execute(f"select package, repo_url from {PP} where repo_url is not null").fetchall()}
    a, b = pages_screen(), pages_other()
    c = versions()
    return {p: known.get(p) or (a.get(p) or {}).get("repo") or (b.get(p) or {}).get("repo") or (c.get(p) or {}).get("repo")
            for p in set(p74()) | set(p3())}


def step_github_repo(con):
    rp = repos_all(con)
    todo = [p for p in sorted(rp) if rp[p] and not (RAW_SCREEN / "github_repo" / f"{f95.safe(p)}.advisories.html").exists()]
    print(f"github.com repositories to read here: {len(todo)} ({', '.join(todo)})")
    for p in todo:
        m = re.match(r"https://github\.com/([^/]+)/([^/#?]+)", rp[p])
        if not m:
            print(f"  {p}: repository URL not of the form github.com/<owner>/<repo>: {rp[p]}")
            continue
        base = f"https://github.com/{m.group(1)}/{m.group(2)}"
        for suffix, tag in (("/security", "security"), ("/security/advisories", "advisories"), ("/releases", "releases")):
            f = RAW / "github_repo" / f"{f95.safe(p)}.{tag}.html"
            if f.exists():
                continue
            code, body, _ = f95.fetch(base + suffix, "github_repo", f.name, gap=f95.GH_GAP)
            print(f"  {p} {tag}: HTTP {code}, {len(body):,} B")
    return 0


# ---------------------------------------------------------------- other hosts

def project_links(p: str) -> list:
    """(href, label) of the package's project links: the page read here when there is one, else the page scripts/95 read."""
    b, a = pages_other().get(p) or {}, pages_screen().get(p) or {}
    q = b if b.get("status") == "read" else a
    out, seen = [], set()
    for href, lab in q.get("links", []):
        u = urllib.parse.urlsplit(href)
        if u.scheme not in ("http", "https") or not u.hostname:
            continue
        h = u.hostname.lower()
        if h in ("github.com", "www.github.com") or h.endswith(".github.com") or SKIP_HOSTS.search(h):
            continue
        key = href.split("#")[0].rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        out.append((href.split("#")[0], lab))
    return out


def page_text(b: bytes) -> str:
    t = b.decode("utf-8", errors="replace")
    t = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", t)
    t = re.sub(r"(?is)<(nav|footer)[^>]*>.*?</\1>", " ", t)
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t))).strip()


def links_in(b: bytes, base: str) -> list:
    t = b.decode("utf-8", errors="replace")
    out = []
    for href, lab in re.findall(r'<a [^>]*href="([^"#][^"]*)"[^>]*>(.*?)</a>', t, re.S | re.I):
        lab = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", lab))).strip()
        out.append((urllib.parse.urljoin(base, html.unescape(href)), lab))
    return out


def kind_of(url: str, lab: str) -> str:
    s = f"{lab} {urllib.parse.urlsplit(url).path}"
    if SEC_RE.search(s):
        return "security"
    if CHANGE_RE.search(s):
        return "changelog"
    return "page"


def ofetch(p: str, url: str, allowed: set, name: str) -> tuple[int, bytes, str]:
    """One fetch of an other-host page for package p: the host must be one of p's own link hosts; robots.txt read
    first; a bot check is recorded and the page not read."""
    host = urllib.parse.urlsplit(url).hostname.lower()
    if host not in allowed:
        return -3, b"", "host not named in the package's metadata; not fetched"
    if not host_ok(host):
        return -4, b"", "robots.txt not readable (5xx or no answer); not fetched"
    f95.HOSTS.add(host)
    f95._ROBOTS.pop(host, None)
    if not f95.allowed(url):
        return -1, b"", "robots.txt disallows the path; not fetched"
    f = RAW / "other_hosts" / name
    if f.exists():
        rec = [json.loads(l_) for l_ in f95.FETCH_LOG.read_text(encoding="utf-8").splitlines() if f'"other_hosts/{name}"' in l_]
        code = rec[-1]["status"] if rec else 200
        body = f.read_bytes()
    else:
        code, body, _ = f95.fetch(url, "other_hosts", name, gap=2.0)
    if code in (403, 429, 503) and CHALLENGE.search(body[:20000]) or (code == 200 and CHALLENGE.search(body[:3000])):
        return code, body, "bot check; not read"
    if code != 200:
        return code, body, f"HTTP {code}"
    return code, body, "read"


def gitlab_repo(url: str):
    u = urllib.parse.urlsplit(url)
    if (u.hostname or "").lower() not in GITLAB_HOSTS:
        return None
    parts = [x for x in u.path.split("/") if x]
    if "-" in parts:
        parts = parts[:parts.index("-")]
    if len(parts) < 2:
        return None
    return f"{u.scheme}://{u.hostname}", "/".join(parts)


def visit_links(p: str, links: list, allowed: set, rec: dict, prefix: str = "") -> None:
    """Fetch the package's other-host links (at most MAX_LINKS), a GitLab repository's root file list and its changelog and
    security files, and on pages that are not themselves changelog or security pages the same-host links naming a
    changelog, release notes, history, news, what's new, security or advisories (at most MAX_FOLLOW). File names carry
    `prefix` ("" for the project pages' links, "v" for links found only on the release page of step pypi_versions)."""
    followed = 0
    gl_done = set()
    sp = f95.safe(p)
    for k, (href, lab) in enumerate(links[:MAX_LINKS]):
        kind = kind_of(href, lab)
        code, body, st = ofetch(p, href, allowed, f"{sp}.{prefix}link{k}.html")
        rec["pages"].append({"url": href, "kind": kind, "status": st, "http": code, "file": f"{sp}.{prefix}link{k}.html"})
        print(f"    link {prefix}{k} ({kind}) {href}: {st}")
        g = gitlab_repo(href)
        if g and g not in gl_done:
            gl_done.add(g)
            host, path = g
            api = f"{host}/api/v4/projects/{urllib.parse.quote(path, safe='')}/repository/tree?per_page=100"
            c2, b2, s2 = ofetch(p, api, allowed, f"{sp}.{prefix}gitlab_tree.json")
            rec["pages"].append({"url": api, "kind": "gitlab_tree", "status": s2, "http": c2, "file": f"{sp}.{prefix}gitlab_tree.json"})
            print(f"    GitLab file list {api}: {s2}")
            if s2 == "read":
                try:
                    tree = json.loads(b2)
                except ValueError:
                    tree = []
                for j, it in enumerate(x for x in tree if x.get("type") == "blob" and GITLAB_FILES.match(x.get("name", ""))):
                    raw = f"{host}/{path}/-/raw/HEAD/{urllib.parse.quote(it['name'])}"
                    kd = "security" if SEC_RE.search(it["name"]) else "changelog"
                    c3, b3, s3 = ofetch(p, raw, allowed, f"{sp}.{prefix}gitlab_file{j}.txt")
                    rec["pages"].append({"url": raw, "kind": kd, "status": s3, "http": c3, "file": f"{sp}.{prefix}gitlab_file{j}.txt"})
                    print(f"    GitLab file {it['name']}: {s3}")
        if st != "read" or kind != "page":
            continue
        for href2, lab2 in links_in(body, href):
            if followed >= MAX_FOLLOW:
                break
            h2 = (urllib.parse.urlsplit(href2).hostname or "").lower()
            k2 = kind_of(href2, lab2)
            if h2 != urllib.parse.urlsplit(href).hostname.lower() or k2 == "page":
                continue
            if not re.search(r"change ?log|changes|release|history|news|what.?s.?new|security|advisor", lab2, re.I):
                continue
            if any(x["url"] == href2 for x in rec["pages"]):
                continue
            followed += 1
            c4, b4, s4 = ofetch(p, href2, allowed, f"{sp}.{prefix}follow{followed}.html")
            rec["pages"].append({"url": href2, "kind": k2, "status": s4, "http": c4, "file": f"{sp}.{prefix}follow{followed}.html",
                                 "from": href, "label": lab2[:80]})
            print(f"    followed ({k2}) {href2} [{lab2[:40]}]: {s4}")


def step_other_hosts(con):
    names = sorted(set(p74()) | set(p3()))
    log = {}
    for p in names:
        links = project_links(p)
        allowed = {urllib.parse.urlsplit(h).hostname.lower() for h, _ in links}
        rec = {"links": [h for h, _ in links], "pages": []}
        if not links:
            log[p] = rec
            continue
        print(f"  {p}: other-host links {len(links)}: {', '.join(h for h, _ in links[:MAX_LINKS])}")
        visit_links(p, links, allowed, rec)
        log[p] = rec
    (RAW / "other_hosts").mkdir(parents=True, exist_ok=True)
    (RAW / "other_hosts" / "pages.json").write_text(json.dumps(log, indent=1), encoding="utf-8")
    n = sum(1 for v in log.values() if v["links"])
    nr = sum(1 for v in log.values() if any(x["status"] == "read" and x["kind"] in ("changelog", "security") for x in v["pages"]))
    print(f"other hosts: packages with other-host links {n} of {len(log)}; with a changelog or security page read {nr}")
    return 0


def release_links(p: str) -> list:
    """Other-host links of the package's release page (step pypi_versions) that its project pages did not name (filtered as
    project_links)."""
    seen = {h.split("#")[0].rstrip("/") for h, _ in project_links(p)}
    out = []
    for href, lab in (versions().get(p) or {}).get("links", []):
        u = urllib.parse.urlsplit(href)
        if u.scheme not in ("http", "https") or not u.hostname:
            continue
        h = u.hostname.lower()
        if h in ("github.com", "www.github.com") or h.endswith(".github.com") or SKIP_HOSTS.search(h):
            continue
        key = href.split("#")[0].rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        out.append((href.split("#")[0], lab))
    return out


def step_other_hosts_v(con):
    """Step other_hosts for the links found only on the release pages of step pypi_versions; recorded beside the first pass in
    other_hosts/pages.json (links and pages appended; the first pass's records unchanged)."""
    f = RAW / "other_hosts" / "pages.json"
    log = json.loads(f.read_text(encoding="utf-8"))
    n = 0
    for p in sorted(set(p74()) | set(p3())):
        links = release_links(p)
        if not links:
            continue
        n += 1
        rec = log.setdefault(p, {"links": [], "pages": []})
        allowed = {urllib.parse.urlsplit(h).hostname.lower() for h, _ in project_links(p) + links}
        print(f"  {p}: release-page links not on the project page {len(links)}: {', '.join(h for h, _ in links[:MAX_LINKS])}")
        rec["links"] += [h for h, _ in links]
        visit_links(p, links, allowed, rec, prefix="v")
    f.write_text(json.dumps(log, indent=1), encoding="utf-8")
    print(f"other hosts, release pages: packages with new links {n}")
    return 0


def release_description(p: str) -> str:
    """The description of the package's release page (step pypi_versions)."""
    v = versions().get(p) or {}
    f = RAW / (v.get("file") or "none")
    if v.get("status") != "read" or not f.exists():
        return ""
    t = f.read_text(encoding="utf-8", errors="replace")
    i = t.find('class="project-description"')
    if i < 0:
        return ""
    j = min([x for x in (t.find('id="files"', i), t.find('id="history"', i)) if x > i] or [len(t)])
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t[i:j])))


def release_description_hits() -> list:
    out = []
    for p, v in sorted(versions().items()):
        body = release_description(p)
        for mm in WORDS.finditer(body):
            a, z = max(0, mm.start() - 160), mm.end() + 220
            out.append({"package": p, "source": "pypi_release_description", "item": f"description {v['version']}", "aliases": [],
                        "published": v.get("uploaded"), "withdrawn": None, "affected": [], "text": body[a:z]})
    return out


def other_host_hits() -> list:
    f = RAW / "other_hosts" / "pages.json"
    if not f.exists():
        return []
    out = []
    for p, rec in sorted(json.loads(f.read_text(encoding="utf-8")).items()):
        for pg in rec["pages"]:
            if pg["status"] != "read" or pg["kind"] == "gitlab_tree":
                continue
            fp = RAW / "other_hosts" / pg["file"]
            if not fp.exists():
                continue
            b = fp.read_bytes()
            body = page_text(b) if not pg["file"].endswith(".txt") else re.sub(r"\s+", " ", b.decode("utf-8", errors="replace"))
            src = {"changelog": "other_host_changelog", "security": "other_host_security"}.get(pg["kind"], "other_host_page")
            for mm in WORDS.finditer(body):
                a, z = max(0, mm.start() - 160), mm.end() + 220
                out.append({"package": p, "source": src, "item": pg["url"], "aliases": [], "published": None, "withdrawn": None,
                            "affected": [], "text": body[a:z]})
    return out


def step_hits(con):
    names = sorted(set(p3()) | set(retry_set()))
    keep = with_rows(names)
    # 95's hits step reads this folder's github_repo pages through repos(); it must see the pages read here
    keep_repos = f95.repos
    f95.repos = lambda con_: {p: v for p, v in repos_all(con_).items() if p in names}
    try:
        rc = f95.step_hits(con)
    finally:
        f95.sample_rows = keep
        f95.repos = keep_repos
    hits = [json.loads(l_) for l_ in (RAW / "hits.jsonl").read_text(encoding="utf-8").splitlines() if l_.strip()]
    extra = other_host_hits() + release_description_hits()
    seen = {(h["package"], h["source"], h["item"], h["text"][:80]) for h in hits}
    for h in extra:
        k = (h["package"], h["source"], h["item"], h["text"][:80])
        if k in seen:
            continue
        seen.add(k)
        n = sum(1 for x in hits if (x["package"], x["source"], x["item"]) == (h["package"], h["source"], h["item"]))
        h["hit_id"] = f"{h['source']}|{h['package']}|{h['item']}|{n + 1}"
        hits.append(h)
    (RAW / "hits.jsonl").write_text("".join(json.dumps(h, default=str) + "\n" for h in hits), encoding="utf-8")
    from collections import Counter
    print(f"hits with the other-host pages: {len(hits)}; by source {dict(Counter(h['source'] for h in hits))}")
    return rc


def manifest():
    files = sorted(p for p in RAW.rglob("*") if p.is_file() and p.name not in ("SHA256SUMS", "fetch_log.jsonl", "hits.jsonl", "to_read.txt"))
    # to_read.txt is a reading list written after this manifest; derived, not raw
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(RAW).as_posix()}" for p in files]
    (RAW / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    b = sum(p.stat().st_size for p in files)
    print(f"manifest raw/other_sources/SHA256SUMS: {len(lines)} files, {b:,} B")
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
        rc = step_sample_draw3(con, check=True)
        sums = (RAW / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if (RAW / "SHA256SUMS").exists() else []
        bad = [l_ for l_ in sums if hashlib.sha256((RAW / l_.split("  ", 1)[1]).read_bytes()).hexdigest() != l_.split("  ", 1)[0]]
        print(f"CHECK raw files differing from the manifest: {len(bad)} of {len(sums)} [{'ok' if not bad else 'FAIL'}]")
        sys.exit(2 if rc or bad else 0)
    steps = [a.only] if a.only else STEPS[STEPS.index(a.from_):] if a.from_ else STEPS
    if set(steps) & NETWORK_STEPS:   # the guard for a run of more than 100 requests
        heavy_job_guard(SCRIPT, "more than 100 requests", streaming=True)
    if LOCK.exists():
        stop(f"lock {LOCK.name} exists: another run holds it, or a run stopped; read it and remove it by hand")
    RAW.mkdir(parents=True, exist_ok=True)
    LOCK.write_text(json.dumps({"pid": os.getpid(), "start": dt.datetime.now(UTC).isoformat(timespec="seconds")}) + "\n")
    print(f"free disk {free_disk_bytes() / 1e9:.1f} GB")
    fn ={s: globals()[f"step_{s}"] for s in STEPS}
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
