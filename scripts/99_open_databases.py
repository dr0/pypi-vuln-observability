r"""Every open advisory database, retrieval and parsing. Writes under <data>\raw\open_databases\ (outside the
repository; raw files are not republished): the downloads and clones, a request log, a SHA-256 manifest, the
parsed file records.jsonl (one line per record and PyPI package it names) with records_meta.json (the commits read
and the licences), and record_dates.json (the step dates); build_log rows: one per source, one per raw folder of
scripts/95 and scripts/98, and one for the manifest rewritten after the step dates.

Run:     python -B scripts\99_open_databases.py              (every step in order)
Resume:  ... --from <step>        (steps: robots osv ghad pypa gitlab safety parse buildlog dates remanifest)
Only:    ... --only <step>        (that step alone)
Check:   ... --check   (records.jsonl re-parsed in memory from the raw files and compared; the manifest against the files)

Sources (one download each; robots.txt read first and every URL tested against it, as scripts/95):
  osv     https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip, the full PyPI export of OSV. Each record is
          dated by its own published and withdrawn fields: at a cut-off date V it counts when published <= V and it was
          not withdrawn at or before V.
  ghad    GitHub Advisory Database, unreviewed advisories: the same source and snapshot the paper used for reviewed
          advisories, a clone of github.com/github/advisory-database whose .git holds the full history (no network). Its .git is
          extracted, and the folder advisories/unreviewed is read at the last commit on or before each cut-off date and
          at the clone's HEAD; files naming a package of ecosystem PyPI are kept.
  pypa    PyPA advisory database, git clone of https://github.com/pypa/advisory-database (folder vulns), read at the last
          commit on or before each cut-off date and at HEAD.
  gitlab  GitLab Advisory Database, open-source edition: partial clone (no blobs) of
          https://gitlab.com/gitlab-org/advisories-community.git, sparse checkout of the folder pypi at the last commit on
          or before each cut-off date and at HEAD. This clone does not feed the paper's counts, which take GitLab's
          database from its site (scripts/99b_gitlab_site.py).
  safety  Safety DB, free edition: partial clone of https://github.com/pyupio/safety-db; data/insecure_full.json at the
          last commit on or before each cut-off date and at HEAD; its repository page (github.com/pyupio/safety-db) read
          once for the archived notice. Used for the paper's check only.
Git sources at a cut-off date V: a record counts when its file is present at the last commit on or before V and, where
the record has a withdrawn field, it was not withdrawn at or before V. The records' own published dates are kept.
Names: PEP 503 normalised (study_common.normalise_pypi), ecosystem PyPI only (OSV and the OSV-format sources: affected
package ecosystem "PyPI"; GitLab: package_slug pypi/<name>; Safety DB: the keys of insecure_full.json, a PyPI database).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    ARCHIVE, DATA, OUTBOX, UTC, V2023, V2026, append_build_log, disk_report, free_disk_bytes, heavy_job_guard,
    normalise_pypi, other_study_processes, stop,
)
import importlib.util  # noqa: E402

SCRIPT = "scripts/99_open_databases.py"
RAW = DATA / "raw" / "open_databases"
CHAIN = OUTBOX / "logs" / "open_db_match_chain.jsonl"
LOCK = OUTBOX / "logs" / "open_db_match.lock"
STEPS = ["robots", "osv", "ghad", "pypa", "gitlab", "safety", "parse", "buildlog", "dates", "remanifest"]   # dates: first-commit dates of PYSEC records and Safety DB entries
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
GHAD_ZIP = ARCHIVE / __import__("os").environ.get("STUDY_GHAD_ZIP", "advisory-database.zip")
PYPA_URL = "https://github.com/pypa/advisory-database"
GITLAB_URL = "https://gitlab.com/gitlab-org/advisories-community.git"
SAFETY_URL = "https://github.com/pyupio/safety-db"
HOSTS = {"osv-vulnerabilities.storage.googleapis.com", "github.com", "gitlab.com"}
CUTS = {"V2023": V2023, "V2026": V2026}
UA = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


f95 = _load("f95", "95_other_sources.py")
f95.RAW = RAW
f95.FETCH_LOG = RAW / "fetch_log.jsonl"
f95.HOSTS = set(HOSTS)


def log_request(url, status, nbytes, sha, file, method="GET", note=None):
    with f95.FETCH_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"url": url, "method": method, "status": status, "bytes": nbytes, "sha256": sha, "file": file,
                            "note": note, "fetched_at": dt.datetime.now(UTC).isoformat(timespec="seconds")}) + "\n")


def git(args, cwd=None, check=True, inp=None) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, input=inp, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if check and r.returncode:
        stop(f"git {' '.join(args)}: exit {r.returncode}: {r.stderr.decode(errors='replace')[:500]}")
    return r.stdout.decode("utf-8", errors="replace")


def gitdir(path: Path) -> list:
    return ["--git-dir", str(path)]


def head_ref(gd: list) -> str:
    """HEAD where it resolves, else the remote's default branch (the archived clone's packed refs hold origin/*)."""
    for ref in ("HEAD", "refs/remotes/origin/HEAD", "refs/remotes/origin/main", "refs/remotes/origin/master"):
        if subprocess.run(["git", *gd, "rev-parse", "--verify", "--quiet", ref], capture_output=True).returncode == 0:
            return ref
    stop(f"no head ref resolves in {gd}")


def commit_at(gd: list, when: dt.datetime, ref: str | None = None) -> tuple[str, str]:
    """The last commit on or before `when` on the first-parent line of the head ref (committer date), and its date."""
    out = git([*gd, "rev-list", "-1", "--first-parent", f"--before={when.isoformat()}", ref or head_ref(gd)]).strip()
    if not out:
        return "", ""
    return out, git([*gd, "show", "-s", "--format=%cI", out]).strip()


def tree(gd: list, commit: str, folder: str) -> dict:
    """path -> blob id of every file under folder at commit."""
    out = {}
    for line in git([*gd, "ls-tree", "-r", commit, "--", folder]).splitlines():
        meta, path = line.split("\t", 1)
        mode, typ, oid = meta.split()
        if typ == "blob":
            out[path] = oid
    return out


def cat_blobs(gd: list, oids, keep=None) -> dict:
    """oid -> bytes for every blob (git cat-file --batch, streamed); keep(bytes) -> bool filters what is held."""
    oids = sorted(set(oids))
    p = subprocess.Popen(["git", *gd, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def feed():
        for o in oids:
            p.stdin.write((o + "\n").encode())
        p.stdin.close()
    t = threading.Thread(target=feed, daemon=True)
    t.start()
    out = {}
    for _ in oids:
        head = p.stdout.readline().decode().split()
        if len(head) < 3 or head[1] == "missing":
            continue
        n = int(head[2])
        body = p.stdout.read(n)
        p.stdout.read(1)
        if keep is None or keep(body):
            out[head[0]] = body
    t.join()
    p.wait()
    return out


# ---------------------------------------------------------------- steps

def step_robots():
    for h in sorted(HOSTS):
        import requests
        out = RAW / "robots"
        out.mkdir(parents=True, exist_ok=True)
        try:
            r = requests.get(f"https://{h}/robots.txt", headers={"User-Agent": UA}, timeout=60)
            code, body = r.status_code, r.content
        except requests.RequestException as e:
            code, body = -1, type(e).__name__.encode()
        (out / f"{h}.robots.txt").write_bytes(body)
        st_f = out / "status.json"
        st = json.loads(st_f.read_text(encoding="utf-8")) if st_f.exists() else {}
        st[h] = code
        st_f.write_text(json.dumps(st, indent=1, sort_keys=True), encoding="utf-8")
        log_request(f"https://{h}/robots.txt", code, len(body), hashlib.sha256(body).hexdigest(), f"robots/{h}.robots.txt")
        print(f"robots.txt {h}: HTTP {code}, {len(body):,} B")
        if code >= 500 or code < 0:
            stop(f"robots.txt of {h} not readable (HTTP {code}); the host is not fetched (RFC 9309)")
    urls = [OSV_URL, f"{PYPA_URL}.git/info/refs?service=git-upload-pack", f"{PYPA_URL}.git/git-upload-pack",
            f"{SAFETY_URL}.git/info/refs?service=git-upload-pack", f"{SAFETY_URL}.git/git-upload-pack", SAFETY_URL,
            GITLAB_URL + "/info/refs?service=git-upload-pack", GITLAB_URL + "/git-upload-pack"]
    bad = []
    for u in urls:
        ok = f95.allowed(u)
        print(f"robots.txt verdict for {u}: {'allowed' if ok else 'disallowed'}")
        if not ok:
            bad.append(u)
    (RAW / "robots" / "verdicts.json").write_text(json.dumps({u: u not in bad for u in urls}, indent=1), encoding="utf-8")
    if bad:
        print(f"BLOCKED: robots.txt disallows {len(bad)} URL(s); their sources are skipped and named in the report")
    return 0


def blocked(url: str) -> bool:
    v = json.loads((RAW / "robots" / "verdicts.json").read_text(encoding="utf-8"))
    return not v.get(url, False)


def step_osv():
    import requests
    f = RAW / "osv" / "PyPI_all.zip"
    if f.exists():
        print(f"osv: {f.name} exists ({f.stat().st_size:,} B); not fetched again")
        return 0
    if blocked(OSV_URL):
        print("osv: disallowed by robots.txt; skipped")
        return 0
    f.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    with requests.get(OSV_URL, headers={"User-Agent": UA}, stream=True, timeout=300) as r:
        code = r.status_code
        if code != 200:
            log_request(OSV_URL, code, 0, "", "osv/PyPI_all.zip")
            print(f"osv: HTTP {code}")
            return 2
        hdr = {k: r.headers.get(k) for k in ("Last-Modified", "ETag", "x-goog-generation", "Content-Length")}
        with open(f.with_suffix(".tmp"), "wb") as fh:
            for chunk in r.iter_content(1 << 20):
                fh.write(chunk)
                h.update(chunk)
    os.replace(f.with_suffix(".tmp"), f)
    (RAW / "osv" / "headers.json").write_text(json.dumps(hdr, indent=1), encoding="utf-8")
    log_request(OSV_URL, code, f.stat().st_size, h.hexdigest(), "osv/PyPI_all.zip", note=json.dumps(hdr))
    print(f"osv: {f.stat().st_size:,} B, SHA-256 {h.hexdigest()}; headers {hdr}")
    return 0


def step_ghad():
    gd = RAW / "ghad" / "advisory-database.git"
    if (gd / "HEAD").exists():
        print("ghad: .git already extracted")
        return 0
    with zipfile.ZipFile(GHAD_ZIP) as z:
        mem = [i for i in z.infolist() if i.filename.startswith("advisory-database/.git/") and not i.is_dir()]
        need = sum(i.file_size for i in mem)
        free = free_disk_bytes()
        print(f"ghad: extracting the .git of {GHAD_ZIP.name}: {len(mem)} files, {need:,} B; free disk {free:,} B")
        if free < need + 10 * 10**9:
            stop("free disk under the copy's size plus 10 GB; not extracted")
        for i in mem:
            dst = gd / i.filename[len("advisory-database/.git/"):]
            dst.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, open(dst, "wb") as fh:
                shutil.copyfileobj(src, fh, 1 << 22)
    head = git([*gitdir(gd), "rev-parse", head_ref(gitdir(gd))]).strip()
    print(f"ghad: extracted; HEAD {head} ({git([*gitdir(gd), 'show', '-s', '--format=%cI', head]).strip()})")
    log_request(f"file:{GHAD_ZIP.name}", 0, need, "", "ghad/advisory-database.git", note="extracted from the archive; no network")
    return 0


def clone(url: str, dst: Path, partial: bool, sparse: bool = False) -> int:
    if (dst / "HEAD").exists() or (dst / ".git" / "HEAD").exists():
        print(f"{dst.name}: clone exists")
        return 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    args = (["clone", "--quiet", "--no-checkout", "--sparse"] if sparse else ["clone", "--bare", "--quiet"]) \
        + (["--filter=blob:none"] if partial else []) + [url, str(dst)]
    t0 = time.time()
    r = subprocess.run(["git", *args], capture_output=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    size = sum(p.stat().st_size for p in dst.rglob("*") if p.is_file()) if dst.exists() else 0
    log_request(url, r.returncode, size, "", str(dst.relative_to(RAW)).replace("\\", "/"), method="git clone",
                note=f"{'partial (blob:none), ' if partial else ''}{time.time() - t0:.0f} s; {r.stderr.decode(errors='replace')[:300]}")
    print(f"clone {url}: exit {r.returncode}, {size:,} B, {time.time() - t0:.0f} s {r.stderr.decode(errors='replace')[:300]}")
    return r.returncode


def step_pypa():
    if blocked(f"{PYPA_URL}.git/git-upload-pack"):
        print("pypa: disallowed by robots.txt; skipped")
        return 0
    return clone(PYPA_URL, RAW / "pypa" / "advisory-database.git", partial=False)


def step_gitlab():
    if blocked(GITLAB_URL + "/git-upload-pack"):
        print("gitlab: disallowed by robots.txt; skipped")
        return 0
    wt = RAW / "gitlab" / "advisories-community"
    rc = clone(GITLAB_URL, wt, partial=True, sparse=True)
    if rc:
        return rc
    git(["-C", str(wt), "sparse-checkout", "set", "pypi"])
    gd = gitdir(wt / ".git")
    for lab, when in list(CUTS.items()) + [("HEAD", None)]:
        c = commit_at(gd, when)[0] if when else git([*gd, "rev-parse", head_ref(gd)]).strip()
        t0 = time.time()
        git(["-C", str(wt), "checkout", "--quiet", "--detach", c])
        t = tree(gd, c, "pypi")
        got = cat_blobs(gd, t.values())
        print(f"gitlab {lab}: commit {c}; files under pypi {len(t):,}; blobs present {len(got):,}; {time.time() - t0:.0f} s")
        log_request(GITLAB_URL, 0, 0, "", "gitlab/advisories-community", method="git checkout (sparse, pypi)",
                    note=f"{lab} commit {c}: {len(t):,} files; blob fetch by the promisor remote")
    return 0


def step_safety():
    gd = RAW / "safety" / "safety-db.git"
    if blocked(f"{SAFETY_URL}.git/git-upload-pack"):
        print("safety: disallowed by robots.txt; skipped")
        return 0
    rc = clone(SAFETY_URL, gd, partial=True)
    if rc:
        return rc
    f = RAW / "safety" / "repository_page.html"
    if not f.exists() and not blocked(SAFETY_URL):
        code, body, _ = f95.fetch(SAFETY_URL, "safety", f.name, gap=2.0)
        print(f"safety repository page: HTTP {code}, {len(body):,} B")
    return 0


# ---------------------------------------------------------------- parse

def iso(s):
    if not s:
        return None
    s = str(s).strip().strip('"').strip("'")
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        try:
            t = dt.datetime.strptime(s[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


def osv_names(rec: dict) -> list:
    return sorted({normalise_pypi(a.get("package", {}).get("name") or "") for a in rec.get("affected") or []
                   if (a.get("package") or {}).get("ecosystem") == "PyPI" and (a.get("package") or {}).get("name")})


def cves_of(ids) -> list:
    return sorted({x for x in ids if x and re.match(r"^CVE-\d{4}-\d+$", x)})


def osv_row(source, rec, extra):
    ids = [rec.get("id")] + list(rec.get("aliases") or [])
    return [{"source": source, "id": rec.get("id"), "prefix": (rec.get("id") or "").split("-")[0], "package": n,
             "published": iso(rec.get("published")), "withdrawn": iso(rec.get("withdrawn")), "modified": iso(rec.get("modified")),
             "aliases": sorted(set(rec.get("aliases") or [])), "cves": cves_of(ids),
             "summary": re.sub(r"\s+", " ", (rec.get("summary") or rec.get("details") or ""))[:400], **extra}
            for n in osv_names(rec)]


def yaml_osv(text: str) -> dict:
    """The fields this run needs from a PyPA OSV-format YAML file, read by pattern (no YAML library): id, published,
    modified, withdrawn, aliases, summary or details (first line), and the affected packages of ecosystem PyPI."""
    def one(k):
        m = re.search(rf"^{k}:\s*(.+)$", text, re.M)
        return m.group(1).strip().strip("'\"") if m else None
    al = []
    m = re.search(r"^aliases:\s*\n((?:\s*-\s*.+\n)+)", text, re.M)
    if m:
        al = [x.strip().lstrip("-").strip().strip("'\"") for x in m.group(1).splitlines() if x.strip()]
    else:
        m = re.search(r"^aliases:\s*\[(.*)\]", text, re.M)
        if m:
            al = [x.strip().strip("'\"") for x in m.group(1).split(",") if x.strip()]
    aff = []
    for blk in re.finditer(r"package:\s*\n((?:\s+\w+:.*\n)+)", text):
        nm = re.search(r"name:\s*(.+)", blk.group(1))
        ec = re.search(r"ecosystem:\s*(.+)", blk.group(1))
        if nm and ec:
            aff.append({"package": {"name": nm.group(1).strip().strip("'\""), "ecosystem": ec.group(1).strip().strip("'\"")}})
    summ = one("summary") or one("details")
    return {"id": one("id"), "published": one("published"), "modified": one("modified"), "withdrawn": one("withdrawn"),
            "aliases": al, "summary": summ, "affected": aff}


def gitlab_rec(text: str) -> dict:
    def one(k):
        m = re.search(rf"^{k}:\s*(.+)$", text, re.M)
        return m.group(1).strip().strip("'\"") if m else None
    ids = []
    m = re.search(r"^identifiers:\s*\n((?:\s*-\s*.+\n)+)", text, re.M)
    if m:
        ids = [x.strip().lstrip("-").strip().strip("'\"") for x in m.group(1).splitlines() if x.strip()]
    return {"identifier": one("identifier"), "identifiers": ids, "package_slug": one("package_slug"), "title": one("title"),
            "pubdate": one("pubdate"), "date": one("date")}


def git_states(gd: Path, folder: str):
    """{label: (commit, date, {path: oid})} for V2023, V2026 and HEAD."""
    out = {}
    for lab, when in list(CUTS.items()) + [("HEAD", None)]:
        if when:
            c, d = commit_at(gitdir(gd), when)
        else:
            c = git([*gitdir(gd), "rev-parse", head_ref(gitdir(gd))]).strip()
            d = git([*gitdir(gd), "show", "-s", "--format=%cI", c]).strip()
        out[lab] = (c, d, tree(gitdir(gd), c, folder) if c else {})
    return out


def parse_all() -> tuple[list, dict]:
    rows, meta = [], {}
    # OSV
    f = RAW / "osv" / "PyPI_all.zip"
    if f.exists():
        n = 0
        with zipfile.ZipFile(f) as z:
            for nm in sorted(z.namelist()):
                if not nm.endswith(".json"):
                    continue
                rec = json.loads(z.read(nm))
                n += 1
                rows += osv_row("osv", rec, {"state": {}})
        meta["osv"] = {"records": n, "file_sha256": hashlib.sha256(f.read_bytes()).hexdigest(), "bytes": f.stat().st_size}
    # git, OSV format
    for src, gd, folder in (("ghad_unreviewed", RAW / "ghad" / "advisory-database.git", "advisories/unreviewed"),
                            ("pypa", RAW / "pypa" / "advisory-database.git", "vulns")):
        if not (gd / "HEAD").exists():
            continue
        st = git_states(gd, folder)
        allo = {o for _, _, t in st.values() for o in t.values()}
        blobs = cat_blobs(gitdir(gd), allo, keep=(lambda b: b'"PyPI"' in b) if src == "ghad_unreviewed" else None)
        by = {}
        for lab, (c, d, t) in st.items():
            for path, o in t.items():
                if o not in blobs:
                    continue
                rec = json.loads(blobs[o]) if path.endswith(".json") else yaml_osv(blobs[o].decode("utf-8", errors="replace"))
                for r in osv_row(src, rec, {}):
                    k = (r["id"], r["package"])
                    cur = by.setdefault(k, {**r, "state": {}})
                    cur["state"][lab] = {"published": r["published"], "withdrawn": r["withdrawn"]}
                    if lab == "HEAD" or not cur.get("summary"):
                        cur.update({x: r[x] for x in ("published", "withdrawn", "modified", "aliases", "cves", "summary")})
        rows += list(by.values())
        meta[src] = {lab: {"commit": c, "date": d, "files": len(t)} for lab, (c, d, t) in st.items()}
        meta[src]["blobs_kept"] = len(blobs)
    # GitLab
    gd = RAW / "gitlab" / "advisories-community" / ".git"
    if (gd / "HEAD").exists():
        st = git_states(gd, "pypi")
        allo = {o for _, _, t in st.values() for o in t.values()}
        blobs = cat_blobs(gitdir(gd), allo)
        by = {}
        for lab, (c, d, t) in st.items():
            for path, o in t.items():
                if o not in blobs or not path.endswith((".yml", ".yaml")):
                    continue
                g = gitlab_rec(blobs[o].decode("utf-8", errors="replace"))
                slug = g.get("package_slug") or ""
                if not slug.lower().startswith("pypi/"):
                    continue
                pk = normalise_pypi(slug.split("/", 1)[1])
                rid = g.get("identifier") or Path(path).stem
                k = (rid, pk)
                ids = [rid] + g.get("identifiers", [])
                cur = by.setdefault(k, {"source": "gitlab", "id": rid, "prefix": rid.split("-")[0], "package": pk,
                                        "published": iso(g.get("pubdate")), "withdrawn": None, "modified": iso(g.get("date")),
                                        "aliases": sorted(set(g.get("identifiers", [])) - {rid}), "cves": cves_of(ids),
                                        "summary": (g.get("title") or "")[:400], "state": {}})
                cur["state"][lab] = {"published": iso(g.get("pubdate")), "withdrawn": None}
        rows += list(by.values())
        meta["gitlab"] = {lab: {"commit": c, "date": d, "files": len(t)} for lab, (c, d, t) in st.items()}
        meta["gitlab"]["blobs_read"] = len(blobs)
    # Safety DB
    gd = RAW / "safety" / "safety-db.git"
    if (gd / "HEAD").exists():
        by = {}
        sm = {}
        for lab, when in list(CUTS.items()) + [("HEAD", None)]:
            if when:
                c, d = commit_at(gitdir(gd), when)
            else:
                c = git([*gitdir(gd), "rev-parse", head_ref(gitdir(gd))]).strip()
                d = git([*gitdir(gd), "show", "-s", "--format=%cI", c]).strip()
            sm[lab] = {"commit": c, "date": d}
            if not c:
                continue
            body = git([*gitdir(gd), "show", f"{c}:data/insecure_full.json"])
            db = json.loads(body)
            sm[lab]["packages"] = sum(1 for k in db if not k.startswith("$"))
            for name, ents in db.items():
                if name.startswith("$"):
                    continue
                pk = normalise_pypi(name)
                for e in ents:
                    rid = e.get("id") or ""
                    cv = e.get("cve") or ""
                    k = (rid, pk)
                    cur = by.setdefault(k, {"source": "safety", "id": rid, "prefix": rid.split("-")[0] if rid else "",
                                            "package": pk, "published": None, "withdrawn": None, "modified": None,
                                            "aliases": [cv] if cv else [], "cves": cves_of([x.strip() for x in cv.split(",")]),
                                            "summary": re.sub(r"\s+", " ", e.get("advisory") or "")[:400], "state": {}})
                    cur["state"][lab] = {"published": None, "withdrawn": None}
        rows += list(by.values())
        meta["safety"] = sm
        lic = git([*gitdir(gd), "show", f"{head_ref(gitdir(gd))}:LICENSE.txt"], check=False) or git([*gitdir(gd), "show", f"{head_ref(gitdir(gd))}:LICENSE"], check=False)
        meta["safety"]["licence_first_line"] = (lic.strip().splitlines() or [""])[0][:200]
    for r in rows:
        r.setdefault("state", {})
    rows.sort(key=lambda r: (r["source"], r["package"], r["id"] or ""))
    return rows, meta


def licences() -> dict:
    out = {"osv": "not stated in the download (all.zip holds the records only)"}
    for src, gd, files in (("ghad_unreviewed", RAW / "ghad" / "advisory-database.git", ["LICENSE.md"]),
                           ("pypa", RAW / "pypa" / "advisory-database.git", ["LICENSE", "LICENSE.md", "LICENSE.txt"]),
                           ("gitlab", RAW / "gitlab" / "advisories-community" / ".git", ["LICENSE", "LICENSE.md", "LICENSE.txt"]),
                           ("safety", RAW / "safety" / "safety-db.git", ["LICENSE.txt", "LICENSE", "LICENSE.md"])):
        if not (gd / "HEAD").exists():
            out[src] = "source not retrieved"
            continue
        txt = ""
        for f in files:
            txt = git([*gitdir(gd), "show", f"{head_ref(gitdir(gd))}:{f}"], check=False)
            if txt.strip():
                out[src] = f"{f}: " + " ".join(txt.split()[:14])
                break
        else:
            out[src] = "no licence file at HEAD"
    return out


def step_parse():
    t0 = time.time()
    rows, meta = parse_all()
    meta["licences"] = licences()
    f = RAW / "records.jsonl"
    f.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")
    (RAW / "records_meta.json").write_text(json.dumps(meta, indent=1, sort_keys=True), encoding="utf-8")
    from collections import Counter
    print(f"records.jsonl: {len(rows):,} rows (record x PyPI package), {f.stat().st_size:,} B, SHA-256 "
          f"{hashlib.sha256(f.read_bytes()).hexdigest()}; {time.time() - t0:.0f} s")
    print(f"rows by source: {dict(Counter(r['source'] for r in rows))}")
    print(f"rows by source and id prefix: {dict(Counter((r['source'], r['prefix']) for r in rows))}")
    print(json.dumps(meta, indent=1, sort_keys=True)[:3000])
    return 0


def step_dates():
    """First-commit dates.
    Each PYSEC record is dated by the first commit of pypa/advisory-database that adds a file named <id>.yaml (renames
    read as an add, --no-renames: the repository first adds advisories under placeholder names and renames them; any
    folder; committer date). Each Safety DB entry is dated by the first commit at which data/insecure_full.json holds
    its id (commits that change the file, oldest first, along the first-parent line); the partial clone's blobs of that file
    are fetched first with git backfill (one batched request to github.com)."""
    out = {"pysec_first_commit": {}, "safety_first_commit": {}}
    gd = gitdir(RAW / "pypa" / "advisory-database.git")
    cur = None
    for line in git([*gd, "log", "--reverse", "--first-parent", "-m", "--format=C %cI", "--name-only", "--no-renames", "--diff-filter=A",
                     head_ref(gd), "--", "vulns"]).splitlines():
        if line.startswith("C "):
            cur = line[2:].strip()
        elif line.strip().endswith((".yaml", ".yml", ".json")):
            rid = Path(line.strip()).stem
            out["pysec_first_commit"].setdefault(rid, cur)
    print(f"PyPA: first-commit dates for {len(out['pysec_first_commit']):,} record ids")
    sd = RAW / "safety" / "safety-db.git"
    gs = gitdir(sd)
    t0 = time.time()
    r = subprocess.run(["git", *gs, "backfill"], capture_output=True)
    log_request(SAFETY_URL, r.returncode, 0, "", "safety/safety-db.git", method="git backfill",
                note=f"{time.time() - t0:.0f} s; {r.stderr.decode(errors='replace')[:300]}")
    print(f"safety: git backfill exit {r.returncode} in {time.time() - t0:.0f} s {r.stderr.decode(errors='replace')[:200]}")
    commits = [l_.split(" ", 1) for l_ in git([*gs, "log", "--reverse", "--first-parent", "--format=%H %cI", head_ref(gs), "--",
                                               "data/insecure_full.json"]).splitlines() if l_.strip()]
    seen = out["safety_first_commit"]
    for c, when in commits:
        body = git([*gs, "show", f"{c}:data/insecure_full.json"], check=False)
        try:
            db = json.loads(body)
        except ValueError:
            continue
        for name, ents in db.items():
            if name.startswith("$"):
                continue
            for e in ents:
                rid = e.get("id")
                if rid:
                    seen.setdefault(rid, when)
    print(f"safety: commits changing insecure_full.json {len(commits):,}; first-commit dates for {len(seen):,} entry ids; "
          f"{time.time() - t0:.0f} s")
    (RAW / "record_dates.json").write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
    return 0


def step_remanifest():
    """The folder's manifest rewritten after the dates step (record_dates.json added), with one build_log
    note row for the folder (the newest row of a folder is the current one)."""
    from study_common import _manifest_key, manifest_row
    hm, n, b = manifest()
    append_build_log("raw_manifest", SCRIPT, n, b, dt.datetime.now(UTC),
                     {"folder": _manifest_key(RAW), "source": "all (after the dates step)", "manifest": "SHA256SUMS",
                      "manifest_sha256": hm, "rows": n},
                     checksum_kind="note", checksum_content="none", checksum_full="none",
                     note=f"manifest of data\\raw\\open_databases rewritten after the dates step; {n} files")
    ok = json.loads(manifest_row(RAW)["input_checksums"])["manifest_sha256"] == hm
    print(f"build_log row for the folder found: {ok}")
    return 0 if ok else 2


def manifest() -> tuple[str, int, int]:
    """Writes the folder's manifest SHA256SUMS over every file under data/raw/open_databases except the manifest, the
    request log, the git object stores and the GitLab clone; returns (its SHA-256, files, bytes)."""
    files = sorted(p for p in RAW.rglob("*") if p.is_file() and p.name not in ("SHA256SUMS", "fetch_log.jsonl")
                   and not any(x.endswith(".git") for x in p.relative_to(RAW).parts[:-1])
                   and p.relative_to(RAW).parts[0] != "gitlab")
    lines = []
    for p in files:
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 22), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {p.relative_to(RAW).as_posix()}")
    (RAW / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    b = sum(p.stat().st_size for p in files)
    hm = hashlib.sha256((RAW / "SHA256SUMS").read_bytes()).hexdigest()
    print(f"manifest raw/open_databases/SHA256SUMS: {len(lines)} files, {b:,} B, SHA-256 {hm}")
    return hm, len(lines), b


def window(log: Path, prefix: str = "") -> tuple[str, str]:
    ts = [json.loads(l_)["fetched_at"] for l_ in log.read_text(encoding="utf-8").splitlines()
          if l_.strip() and json.loads(l_).get("file", "").startswith(prefix)]
    return (min(ts), max(ts)) if ts else ("", "")


def step_buildlog():
    """A build_log note row (table raw_manifest) per source of this script, and per raw folder of scripts/95 and scripts/98."""
    meta = json.loads((RAW / "records_meta.json").read_text(encoding="utf-8"))
    hm, n, b = manifest()
    now = dt.datetime.now(UTC)
    lic = meta.get("licences", {})
    src_info = {
        "osv": (OSV_URL, "osv/", {"records": meta.get("osv", {}).get("records"), "file_sha256": meta.get("osv", {}).get("file_sha256")}),
        "ghad_unreviewed": (f"file:{GHAD_ZIP.name} (clone of https://github.com/github/advisory-database at the commit the documentation names)", "ghad/",
                            {k: meta.get("ghad_unreviewed", {}).get(k) for k in ("V2023", "V2026", "HEAD")}),
        "pypa": (PYPA_URL, "pypa/", {k: meta.get("pypa", {}).get(k) for k in ("V2023", "V2026", "HEAD")}),
        "gitlab": (GITLAB_URL, "gitlab/", {k: meta.get("gitlab", {}).get(k) for k in ("V2023", "V2026", "HEAD")}),
        "safety": (SAFETY_URL, "safety/", {k: meta.get("safety", {}).get(k) for k in ("V2023", "V2026", "HEAD")}),
    }
    for src, (url, pref, extra) in src_info.items():
        a, z = window(RAW / "fetch_log.jsonl", pref)
        if not a:
            print(f"build_log: {src} not retrieved; no row")
            continue
        size = sum(p.stat().st_size for p in (RAW / pref.rstrip("/")).rglob("*") if p.is_file())
        append_build_log("raw_manifest", SCRIPT, n, size, now,
                         {"folder": "data\\raw\\open_databases", "source": src, "url": url, "manifest": "SHA256SUMS",
                          "manifest_sha256": hm, "rows": n, "retrieved_from": a, "retrieved_to": z, "licence": lic.get(src),
                          **{k: v for k, v in extra.items() if v is not None}},
                         checksum_kind="note", checksum_content="none", checksum_full="none",
                         note=f"source {src} retrieved {a[:10]} by {SCRIPT}; {size:,} B in the folder "
                              f"{pref}; manifest of data\\raw\\open_databases (git object stores summarised by commit ids); "
                              f"licence as the source states it: {lic.get(src)}")
        print(f"build_log row: {src}, {url}, retrieved {a} to {z}, {size:,} B, licence {lic.get(src)}")
    # the raw folders of scripts/95 and scripts/98
    for folder, scr, origin in ((DATA / "raw" / "other_sources_screen", "scripts/95_other_sources.py", "the screen of other sources"),
                              (DATA / "raw" / "other_sources", "scripts/98_coverage.py", "the coverage fetch")):
        m = folder / "SHA256SUMS"
        if not m.exists():
            print(f"build_log: {folder.name} has no manifest; no row")
            continue
        a, z = window(folder / "fetch_log.jsonl")
        lines = m.read_text(encoding="utf-8").splitlines()
        size = sum(p.stat().st_size for p in folder.rglob("*") if p.is_file())
        h = hashlib.sha256(m.read_bytes()).hexdigest()
        append_build_log("raw_manifest", SCRIPT, len(lines), size, now,
                         {"folder": f"data\\raw\\{folder.name}", "manifest": "SHA256SUMS", "manifest_sha256": h, "rows": len(lines),
                          "retrieved_from": a, "retrieved_to": z, "written_by": scr},
                         checksum_kind="note", checksum_content="none", checksum_full="none",
                         note=f"{origin}: raw retrieval of {scr}, {len(lines):,} files, {size:,} B, retrieved {a} to {z} UTC; "
                              f"row added by {SCRIPT}")
        print(f"build_log row: data\\raw\\{folder.name}: {len(lines):,} files, {size:,} B, manifest SHA-256 {h}, {a} to {z}")
    return 0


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
    if a.check:
        rows, _ = parse_all()
        f = RAW / "records.jsonl"
        same = f.exists() and f.read_text(encoding="utf-8") == "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
        print(f"CHECK records.jsonl equal to the re-parse of the raw files: {same} [{'ok' if same else 'FAIL'}]")
        sums = (RAW / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if (RAW / "SHA256SUMS").exists() else []
        bad = [l_ for l_ in sums if hashlib.sha256((RAW / l_.split("  ", 1)[1]).read_bytes()).hexdigest() != l_.split("  ", 1)[0]]
        print(f"CHECK raw files differing from the manifest: {len(bad)} of {len(sums)} [{'ok' if not bad else 'FAIL'}]")
        sys.exit(0 if same and not bad else 2)
    steps = [a.only] if a.only else STEPS[STEPS.index(a.from_):] if a.from_ else STEPS
    if set(steps) & {"osv", "ghad", "pypa", "gitlab", "safety", "parse", "dates"}:
        heavy_job_guard(SCRIPT, "reads more than 1 GB (the archive's .git) and downloads several sources", streaming=True)
    if LOCK.exists():
        stop(f"lock {LOCK.name} exists: another run holds it, or a run stopped; read it and remove it by hand")
    RAW.mkdir(parents=True, exist_ok=True)
    LOCK.write_text(json.dumps({"pid": os.getpid(), "start": dt.datetime.now(UTC).isoformat(timespec="seconds")}) + "\n")
    print(f"free disk {free_disk_bytes() / 1e9:.1f} GB")
    fn = {s: globals()[f"step_{s}"] for s in STEPS}
    done = []
    try:
        for s in steps:
            t0 = dt.datetime.now(UTC)
            print(f"\n== step {s} ({t0:%H:%M:%S} UTC)")
            rc = fn[s]()
            t1 = dt.datetime.now(UTC)
            with CHAIN.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"step": s, "start": t0.isoformat(timespec="seconds"), "end": t1.isoformat(timespec="seconds"),
                                    "exit": rc}) + "\n")
            if rc:
                stop(f"step {s} exited {rc}; done and not to be rerun: {done}; resume with --from {s}")
            done.append(s)
    finally:
        LOCK.unlink(missing_ok=True)
    b = sum(p.stat().st_size for p in RAW.rglob("*") if p.is_file())
    disk_report(b)


if __name__ == "__main__":
    main()
