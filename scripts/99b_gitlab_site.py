r"""The GitLab Advisory Database through its public site, one of the other open databases.
Retrieval and parsing only; no registry key. Writes under <data>\raw\gitlab_pages\.

Run:     python -B scripts\99b_gitlab_site.py              (every step in order)
Resume:  ... --from <step>        (steps: robots sitemap scope pages parse manifest)
Check:   ... --check   (records re-parsed from the pages and compared; the manifest against the files)

gitlab.com's git paths stay out. https://advisories.gitlab.com allows all paths in robots.txt (read
first, and every URL tested against it). Its sitemap.xml (one fetch) lists every advisory URL; the PyPI ones have the form
/pypi/<package>/<id>/. Package names are matched after PEP 503 normalisation against the scope (every package at or
above the 90th percentile at the 2026 cut-off, Table 4's packages, and further packages of an earlier scope). Pages fetched: those of the
matched packages that are silent under the paper's rule at a cut-off date of their scope (the 2026 cut-off; the 2023
cut-off for Table 4's packages), since only a silent package can become newly examined; the examined packages' pages are
not needed and not fetched (counted from the sitemap only). One fetch per page, 2 s apart. Each record is dated by the
published date its page states; the site keeps no history, so the as-of state rests on that date alone. The site states
that it is the open subset of GitLab's database. As shipped, the step scope stops: the earlier scope's package list is
not in the release.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import importlib.util
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    DATA, OUTBOX, UTC, _manifest_key, append_build_log, disk_report, duck, heavy_job_guard, manifest_row, normalise_pypi,
    other_study_processes, read_table, stop,
)

SCRIPT = "scripts/99b_gitlab_site.py"
RAW = DATA / "raw" / "gitlab_pages"
HOST = "advisories.gitlab.com"
SITEMAP = f"https://{HOST}/sitemap.xml"
STEPS = ["robots", "sitemap", "scope", "pages", "parse", "manifest"]
CHAIN = OUTBOX / "logs" / "open_db_forms_gitlab_chain.jsonl"
LOCK = OUTBOX / "logs" / "open_db_forms_gitlab.lock"


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


f95 = _load("f95", "95_other_sources.py")
f95.RAW = RAW
f95.FETCH_LOG = RAW / "fetch_log.jsonl"
f95.HOSTS = {HOST}


def step_robots(con):
    import requests
    out = RAW / "robots"
    out.mkdir(parents=True, exist_ok=True)
    r = requests.get(f"https://{HOST}/robots.txt", headers={"User-Agent": f95.UA}, timeout=60)
    (out / f"{HOST}.robots.txt").write_bytes(r.content)
    (out / "status.json").write_text(json.dumps({HOST: r.status_code}), encoding="utf-8")
    with f95.FETCH_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"url": f"https://{HOST}/robots.txt", "method": "GET", "status": r.status_code, "bytes": len(r.content),
                            "sha256": hashlib.sha256(r.content).hexdigest(), "file": f"robots/{HOST}.robots.txt",
                            "fetched_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}) + "\n")
    print(f"robots.txt {HOST}: HTTP {r.status_code}; {r.text.strip()[:200]!r}")
    for u in (SITEMAP, f"https://{HOST}/pypi/six/CVE-2000-0000/"):
        print(f"robots.txt verdict for {u}: {'allowed' if f95.allowed(u) else 'disallowed'}")
    return 0 if r.status_code in (200, 404) else 2


def sitemap_urls() -> list:
    t = (RAW / "sitemap.xml").read_text(encoding="utf-8")
    return sorted(set(re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", t)))


def pypi_urls() -> dict:
    """normalised package -> [advisory URLs] from the sitemap's /pypi/<package>/<id>/ entries."""
    out = {}
    for u in sitemap_urls():
        m = re.match(rf"https://{re.escape(HOST)}/pypi/([^/]+)/([^/]+)/?$", u)
        if m:
            out.setdefault(normalise_pypi(urllib.parse.unquote(m.group(1))), []).append(u)
    return out


def step_sitemap(con):
    f = RAW / "sitemap.xml"
    if not f.exists():
        code, body, _ = f95.fetch(SITEMAP, ".", "sitemap.xml", gap=2.0)
        print(f"sitemap: HTTP {code}, {len(body):,} B")
        if code != 200:
            return 2
    us = sitemap_urls()
    pk = pypi_urls()
    print(f"sitemap URLs {len(us):,}; PyPI advisory URLs {sum(len(v) for v in pk.values()):,} in {len(pk):,} packages")
    return 0


def step_scope(con):
    """The scope, and the silent packages among it whose pages are fetched."""
    m90 = _load("m90", "90_evidence_states.py")
    P26, thr = m90.population(con, "V2026")
    P23, _ = m90.population(con, "V2023")
    # The earlier scope's package list is not in the release.
    raise SystemExit("99b: the scope step needs the earlier scope's package list, which the release does not hold")
    S = read_table("events_prior_state")
    t6 = {r[0] for r in con.execute(f"select distinct package from {S} where prior_vintage = 'V2023' "
                                    f"and case_v2023 <> 'absent from the V2023 snapshot'").fetchall()}
    p90 = {str(p) for p, pr, r in zip(P26["package"], P26["present"], P26["reach"]) if pr and r >= thr["p90"]}
    prod = {r["component"] for r in comps.values() if r["vintage"] == "V2026"}
    sil26 = {str(p) for p, s in zip(P26["package"], P26["silent"]) if s} | \
            {r["component"] for r in comps.values() if r["vintage"] == "V2026" and r["silent"]}
    sil23 = {str(p) for p, s in zip(P23["package"], P23["silent"]) if s}
    scope = p90 | prod | t6
    fetch = ((p90 | prod) & sil26) | (t6 & sil23)
    pk = pypi_urls()
    matched = sorted(set(pk) & scope)
    todo = sorted(set(pk) & fetch)
    (RAW / "scope.json").write_text(json.dumps({"scope": len(scope), "matched": matched, "fetch": todo,
                                                "pages": {p: pk[p] for p in todo}}, indent=1), encoding="utf-8")
    print(f"scope {len(scope):,} packages; with GitLab PyPI advisories {len(matched):,}; silent at their cut-off (pages fetched) "
          f"{len(todo):,} with {sum(len(pk[p]) for p in todo):,} pages")
    return 0


def safe(u: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", u.split(HOST, 1)[1].strip("/"))


def step_pages(con):
    sc = json.loads((RAW / "scope.json").read_text(encoding="utf-8"))
    n = 0
    for p in sc["fetch"]:
        for u in sc["pages"][p]:
            f = RAW / "pages" / f"{safe(u)}.html"
            if f.exists():
                continue
            code, body, _ = f95.fetch(u, "pages", f.name, gap=2.0)
            n += 1
            print(f"  {p}: {u}: HTTP {code}, {len(body):,} B")
    print(f"pages fetched {n}")
    return 0


def page_record(p: str, u: str, t: str) -> dict:
    """One record of an advisory page: its id, the published date the page states (datePublished, else the first
    <time>), the CVE, GHSA and GMS identifiers in its text, its title, and 600 characters from its description."""
    txt = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", t))))
    rid = u.rstrip("/").split("/")[-1]
    title = re.search(r"<h1[^>]*>(.*?)</h1>", t, re.S)
    pub = re.search(r'"datePublished"\s*:\s*"(\d{4}-\d{2}-\d{2})', t) or re.search(r"<time datetime=\"?(\d{4}-\d{2}-\d{2})", t)
    pd = dt.datetime.strptime(pub.group(1), "%Y-%m-%d").replace(tzinfo=UTC).isoformat() if pub else None
    ids = sorted(set(re.findall(r"\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|GMS-\d{4}-\d+)\b", txt)))
    i = txt.find("Description")
    return {"source": "gitlab", "id": rid, "prefix": rid.split("-")[0], "package": p, "url": u,
            "published": pd, "withdrawn": None, "aliases": [x for x in ids if x != rid],
            "cves": sorted({x for x in ids if x.startswith("CVE-")} | ({rid} if rid.startswith("CVE-") else set())),
            "summary": re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", title.group(1)))).strip()[:200] if title else "",
            "description": txt[i:i + 600] if i >= 0 else txt[:600]}


def parse_all() -> list:
    sc = json.loads((RAW / "scope.json").read_text(encoding="utf-8"))
    out = []
    for p in sc["fetch"]:
        for u in sc["pages"][p]:
            f = RAW / "pages" / f"{safe(u)}.html"
            if f.exists():
                out.append(page_record(p, u, f.read_text(encoding="utf-8", errors="replace")))
    return out


def step_parse(con):
    rs = parse_all()
    (RAW / "records_gitlab.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rs), encoding="utf-8")
    nd = sum(1 for r in rs if not r["published"])
    print(f"records {len(rs):,} in {len({r['package'] for r in rs}):,} packages; without a published date {nd}")
    for r in rs[:3]:
        print("  example:", json.dumps({k: r[k] for k in ("package", "id", "published", "cves", "summary")})[:300])
    return 0 if not nd else 2


def step_manifest(con):
    files = sorted(p for p in RAW.rglob("*") if p.is_file() and p.name not in ("SHA256SUMS", "fetch_log.jsonl"))
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(RAW).as_posix()}" for p in files]
    m = RAW / "SHA256SUMS"
    m.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    h = hashlib.sha256(m.read_bytes()).hexdigest()
    size = sum(p.stat().st_size for p in files)
    ts = [json.loads(l_)["fetched_at"] for l_ in f95.FETCH_LOG.read_text(encoding="utf-8").splitlines() if l_.strip()]
    append_build_log("raw_manifest", SCRIPT, len(lines), size, dt.datetime.now(UTC),
                     {"folder": _manifest_key(RAW), "source": "gitlab_site", "url": SITEMAP, "manifest": "SHA256SUMS",
                      "manifest_sha256": h, "rows": len(lines), "retrieved_from": min(ts), "retrieved_to": max(ts),
                      "licence": "not stated on the pages read (the site states it is the open subset of GitLab's database)"},
                     checksum_kind="note", checksum_content="none", checksum_full="none",
                     note=f"advisories.gitlab.com sitemap and the PyPI advisory pages of the silent "
                          f"packages; {len(lines):,} files, {size:,} B, retrieved {min(ts)} to {max(ts)} UTC")
    ok = json.loads(manifest_row(RAW)["input_checksums"])["manifest_sha256"] == h
    print(f"manifest {len(lines)} files, {size:,} B, SHA-256 {h}; build_log row found: {ok}")
    return 0 if ok else 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="from_", default=None)
    ap.add_argument("--only", default=None)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    others = other_study_processes()
    if others:
        stop(f"another study script is running: {others}")
    con = duck()
    if a.check:
        rs = parse_all()
        f = RAW / "records_gitlab.jsonl"
        same = f.exists() and f.read_text(encoding="utf-8") == "".join(json.dumps(r, sort_keys=True) + "\n" for r in rs)
        sums = (RAW / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        bad = [l_ for l_ in sums if hashlib.sha256((RAW / l_.split("  ", 1)[1]).read_bytes()).hexdigest() != l_.split("  ", 1)[0]]
        print(f"CHECK records equal to the re-parse: {same} [{'ok' if same else 'FAIL'}]; raw files differing from the manifest "
              f"{len(bad)} [{'ok' if not bad else 'FAIL'}]")
        sys.exit(0 if same and not bad else 2)
    steps = [a.only] if a.only else STEPS[STEPS.index(a.from_):] if a.from_ else STEPS
    if "pages" in steps:
        heavy_job_guard(SCRIPT, "more than 100 requests", streaming=True)
    if LOCK.exists():
        stop(f"lock {LOCK.name} exists")
    RAW.mkdir(parents=True, exist_ok=True)
    LOCK.write_text(json.dumps({"pid": os.getpid(), "start": dt.datetime.now(UTC).isoformat(timespec="seconds")}) + "\n")
    done = []
    try:
        for s in steps:
            t0 = dt.datetime.now(UTC)
            print(f"\n== step {s} ({t0:%H:%M:%S} UTC)")
            rc = globals()[f"step_{s}"](con)
            with CHAIN.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"step": s, "start": t0.isoformat(timespec="seconds"),
                                    "end": dt.datetime.now(UTC).isoformat(timespec="seconds"), "exit": rc}) + "\n")
            if rc:
                stop(f"step {s} exited {rc}; done: {done}; resume with --from {s}")
            done.append(s)
    finally:
        LOCK.unlink(missing_ok=True)
    disk_report(sum(p.stat().st_size for p in RAW.rglob("*") if p.is_file()))


if __name__ == "__main__":
    main()
