r"""The steps index, candidates and sample: the paper's NVD copy as one index, the candidate (package, CVE) pairs of
the two routes for every silent material package, and the reading set of those pairs. No registry key.

Run:    python -B scripts\99e_nvd_index.py --step index        (stream the feeds; write the index and its manifest)
        python -B scripts\99e_nvd_index.py --step candidates   (routes 1 and 2; write the candidate list)
        python -B scripts\99e_nvd_index.py --step sample       (the reading set; --reading-file <path> writes its pairs)
Check:  ... --check   (recompute the candidates from the index; compare with the stored candidate list; write nothing)
Resume: ... --from candidates   (no --step: every step from the named one; neither: all three)

Inputs (no network):
  the NVD 2.0 yearly feeds of data\raw\nvd_feeds (the paper's copy, scripts/05b; each gzip file's SHA-256 against
  results/nvd_feeds.json, every item counted against the feed's total), and the per-CVE API records of data\raw\nvd
  (scripts/05; each file against the folder's manifest). One record per CVE: the per-CVE API record wins where
  both hold the CVE, since scripts/05 built the paper's nvd_cve table from it and took the feeds only for CVEs missing
  on disk; both-held CVEs are counted.
  The study's tables (scope and states, scripts/90), the repositories already held (below).
Index: data\raw\nvd_sample_1\nvd_index.jsonl.gz, one line per CVE: id, published, status, English description, the
  distinct CPE (part, vendor, product) of its configurations, its reference URLs, the copy it came from. Manifest
  SHA256SUMS and a build_log raw_manifest row.

Scope: every silent package (long and young) at or above the 90th percentile of reach at each
cut-off (V2023, V2026; scripts/90's states), further packages of an earlier scope that are silent at either cut-off, and Table 4's
packages that are silent at the 2023 cut-off. CVEs published on or before the cut-off (the latest cut-off of the
package's scopes here). Rejected CVEs (vulnStatus "Rejected") are left out and counted.
Examined packages are not read: only silent packages can change state; the candidate pairs of examined
packages of an earlier scope and of Table 4 are written with silent "no" and counted for the record.
As shipped, the step candidates stops in scope(): the earlier scope's package list is not in the release, and the
stored candidate list is the input of the step sample.

Repository of a package: code_sample_population.repo_url, else the PyPI page or release page read
(scripts/98's repos_all). No other repository is held (the deps.dev tables hold dependents only); the repository arms of
both routes apply where one is held, and the coverage is printed.

Both routes take the CVEs published on or before the package's cut-off and not rejected.
Route 1 (high precision). A CVE is a candidate for a package when
  (a) one of its reference URLs points to the package's repository (host/account/name, case-insensitive, any path below
      it; arm r1a_repo) or to its PyPI project page (pypi.org or pypi.python.org, /project/<name> or /pypi/<name>,
      the name PEP 503 normalised; arm r1a_pypi); or
  (b) one of its CPE products equals the normalised package name, and that CPE's vendor equals the repository's
      account or the package name, both normalised (the two arms r1b_vendor_*).
Route 2 (keyword). The NVD keyword search is emulated offline as a whole-word match of the package name in the
  English description (arm kw; its forms: the name as written and with each hyphen as an underscore, a dot or a
  space; no letter, digit, underscore, dot or hyphen before it, and no letter, digit, underscore or hyphen after it;
  case-insensitive). A match is kept when (i) a CPE product equals the package name (normalised; arm kw_i_product),
  or a CPE vendor and product equal the repository's account and name (arm kw_i_repo); or (ii) the description
  contains the repository as account/name (arm kw_ii); or (iii) the description holds python, pypi or pip as a word
  (arm kw_iii).
  Control: the emulation is compared with the NVD API's keyword hits for the packages both hold.
Candidates: the union of both routes, one row per (package, CVE), with the route arms that fired, written to
  data\raw\nvd_sample_1\candidates.csv with its line in the folder's manifest and a new build_log row.
Reading set (step sample): when more than 400 candidate pairs of silent packages remain, a seeded
  sample of 400 (random.Random(76) over the pairs sorted by package and CVE) is read for the shares, and every pair
  otherwise; the sample is frozen by its identifiers in results/evidence/nvd_sample_1_judged_sample400.csv, which the
  step reads when it exists. Read in full besides: every candidate of a package of an earlier scope or of Table 4 that
  is silent in that scope, and ply's pairs (the control). Shares and intervals use the sample alone.

"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import gzip
import hashlib
import importlib.util
import io
import json
import random
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    DATA, OUTBOX, RESULTS, UTC, V2023, V2026, ManifestReader, disk_report, duck, heavy_job_guard, load_manifest,
    normalise_pypi, read_table, sha256_file, stop, write_manifest,
)

SCRIPT = "scripts/99e_nvd_index.py"
FEEDS = DATA / "raw" / "nvd_feeds"
RAWNVD = DATA / "raw" / "nvd"
OUTRAW = DATA / "raw" / "nvd_sample_1"
INDEX = OUTRAW / "nvd_index.jsonl.gz"
OUT = RESULTS / "evidence"
CAND = OUTRAW / "candidates.csv"   # the candidate list, in the data folder beside the index
CUTS = {"V2023": V2023, "V2026": V2026}
STEPS = ["index", "candidates", "sample"]
SAMPLE = OUT / "nvd_sample_1_judged_sample400.csv"
SEED, NREAD = 76, 400
CHAIN = OUTBOX / "logs" / "nvd_sample_1_judged_chain.jsonl"


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ts(s):
    if not s:
        return None
    t = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def slim(c: dict, src: str) -> dict:
    cpes = sorted({":".join(m.get("criteria", "").split(":")[2:5]) for cf in c.get("configurations", []) for nd in cf.get("nodes", [])
                   for m in nd.get("cpeMatch", []) if len(m.get("criteria", "").split(":")) > 4})
    return {"id": c["id"], "published": c.get("published"), "status": c.get("vulnStatus"),
            "desc": next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), ""),
            "cpes": cpes, "refs": sorted({r.get("url", "") for r in c.get("references", []) if r.get("url")}), "src": src}


def stream_feed(path: Path):
    """The cve objects of a pretty-printed feed, block by block (a block opens at a line
    '    "cve" : {' and closes at the next line that is exactly '    }' or '    },')."""
    buf, inside = [], False
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if not inside and line.startswith('    "cve" : {'):
                inside, buf = True, ["{"]
                continue
            if inside:
                if line.rstrip("\r\n") in ("    }", "    },"):
                    inside = False
                    yield json.loads("".join(buf) + "}")
                    continue
                buf.append(line)


# ---------------------------------------------------------------- step index

def step_index() -> int:
    heavy_job_guard(SCRIPT, "streams the NVD yearly feeds, over 1 GB unpacked", streaming=True)
    t0 = time.time()
    man = json.loads((RESULTS / "nvd_feeds.json").read_text(encoding="utf-8"))["feeds"]
    recs, fails = {}, []
    for name in sorted(man):
        f = FEEDS / name
        h = sha256_file(f)
        ok = h == man[name]["gzip_sha256"]
        print(f"feed {name}: SHA-256 {h}; equal to results/nvd_feeds.json: {ok}")
        if not ok:
            stop(f"{name} differs from its recorded SHA-256")
        n = 0
        for c in stream_feed(f):
            recs[c["id"]] = slim(c, f"feed:{name}")
            n += 1
        okn = n == man[name]["total_results"]
        print(f"  items read {n:,}; feed total {man[name]['total_results']:,} [{'ok' if okn else 'FAIL'}] ({time.time() - t0:.0f} s)")
        if not okn:
            fails.append(name)
    nfeed = len(recs)
    mr = ManifestReader(RAWNVD)
    both = only_raw = 0
    for f in sorted(RAWNVD.glob("CVE-*.json")):
        if f.name.endswith(".history.json"):
            continue
        mr.verify(f)
        vs = json.loads(f.read_bytes()).get("vulnerabilities", [])
        if not vs:
            continue
        c = vs[0]["cve"]
        if c["id"] in recs:
            both += 1
        else:
            only_raw += 1
        recs[c["id"]] = slim(c, "api:data/raw/nvd")       # the per-CVE API record wins (scripts/05's own copy)
    print(f"per-CVE API records verified {mr.verified:,}; held in both {both:,} (the API record wins); only there {only_raw:,}")
    print(f"index: CVEs {len(recs):,} (feeds {nfeed:,}, added from data/raw/nvd {only_raw:,}); feed count failures {fails}")
    if fails:
        stop("a feed's item count differs from its total")
    OUTRAW.mkdir(exist_ok=True)
    tmp = INDEX.with_name(INDEX.name + ".tmp")
    with open(tmp, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        for k in sorted(recs):
            gz.write((json.dumps(recs[k], sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
    tmp.replace(INDEX)
    h = sha256_file(INDEX)
    mh, n = write_manifest(OUTRAW, {INDEX.name: h}, SCRIPT,
                           f"index of the paper's NVD copy (the feeds of results/nvd_feeds.json and data\\raw\\nvd), "
                           f"{len(recs):,} CVEs", {"cves": len(recs), "feeds": {k: man[k]["gzip_sha256"] for k in man},
                                                   "raw_nvd_manifest_sha256": sha256_file(RAWNVD / "SHA256SUMS")})
    print(f"written {INDEX.name} ({INDEX.stat().st_size:,} B, SHA-256 {h}); manifest SHA-256 {mh}; {time.time() - t0:.0f} s")
    disk_report(INDEX.stat().st_size)
    return 0


def load_index() -> dict:
    sums = load_manifest(OUTRAW)
    h = sha256_file(INDEX)
    print(f"index {INDEX.name}: SHA-256 {h}; manifest {sums.get(INDEX.name)} [{'ok' if sums.get(INDEX.name) == h else 'FAIL'}]")
    if sums.get(INDEX.name) != h:
        stop("the index differs from its manifest")
    out = {}
    with gzip.open(INDEX, "rt", encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            out[r["id"]] = r
    return out


# ---------------------------------------------------------------- scope and repositories

def scope(con):
    """(package -> {tag: state}, the module of scripts/90): tags p90.V2023, p90.V2026 (silent packages at or above the 90th
    percentile), product.V2023, product.V2026 (every package of an earlier scope, its state), table6 (Table 4's packages,
    state at V2023). As shipped it stops after the tags p90.*: the earlier scope's package list is not in the release."""
    m90 = _load("m90", "90_evidence_states.py")
    out = collections.defaultdict(dict)
    pops = {}
    for v in CUTS:
        P, thr = m90.population(con, v)
        pops[v] = (P, thr)
        msk = P["present"] & (P["reach"] >= thr["p90"])
        for p, s, st in zip(P["package"][msk], P["silent"][msk], P["state"][msk]):
            if s:
                out[str(p)][f"p90.{v}"] = str(st)
    # The earlier scope's package list is not in the release; the stored candidate list holds its tags.
    raise SystemExit("99e: the candidates step needs the earlier scope's package list, which the release does not hold; the stored candidate list is the input")
    P23 = pops["V2023"][0]
    idx = {str(p): i for i, p in enumerate(P23["package"])}
    S = read_table("events_prior_state")
    for (p,) in con.execute(f"select distinct package from {S} where prior_vintage = 'V2023' "
                            f"and case_v2023 <> 'absent from the V2023 snapshot'").fetchall():
        out[p]["table6"] = str(P23["state"][idx[p]]) if p in idx else "absent"
    return out, m90


def is_silent_tag(state: str) -> bool:
    return not str(state).startswith("examined")


def repos(con) -> dict:
    m98 = _load("m98", "98_coverage.py")
    PP = read_table("code_sample_population")
    known = {r[0]: r[1] for r in con.execute(f"select package, repo_url from {PP} where repo_url is not null").fetchall()}
    for p, u in m98.repos_all(con).items():
        if u and p not in known:
            known[p] = u
    out = {}
    for p, u in known.items():
        m = re.match(r"https?://(?:www\.)?([^/]+)/([^/#?]+)/([^/#?]+)", u.strip())
        if m:
            out[p] = (m.group(1).lower(), m.group(2).lower(), re.sub(r"\.git$", "", m.group(3).lower()))
    return out


# ---------------------------------------------------------------- routes

def forms(p: str) -> list[str]:
    base = {p, p.replace("-", "_"), p.replace("-", "."), p.replace("-", " ")}
    return sorted(base, key=len, reverse=True)


def word_re(p: str):
    return re.compile("|".join(rf"(?<![A-Za-z0-9_.-]){re.escape(f)}(?![A-Za-z0-9_-])" for f in forms(p)), re.I)


PYW = re.compile(r"\b(python|pypi|pip)\b", re.I)
PYPI_URL = re.compile(r"https?://(?:www\.)?pypi(?:\.python)?\.org/(?:project|pypi)/([^/#?\s]+)", re.I)


def routes(idx: dict, sc: dict, rp: dict, cut: dict):
    """((package, cve) -> {arm: True}, the description words' index): arms r1a_repo, r1a_pypi and the
    two r1b_vendor_* arms (route 1), kw (a keyword match), and kw_i_product, kw_i_repo, kw_ii and kw_iii (route 2's arms that
    keep a keyword match, set on keyword matches only)."""
    t0 = time.time()
    by_ref_repo, by_pypi, by_prod, tok = (collections.defaultdict(set) for _ in range(4))
    for c, r in idx.items():
        for u in r["refs"]:
            m = re.match(r"https?://(?:www\.)?([^/]+)/([^/#?]+)/([^/#?]+)", u)
            if m:
                by_ref_repo[(m.group(1).lower(), m.group(2).lower(), re.sub(r"\.git$", "", m.group(3).lower()))].add(c)
            m = PYPI_URL.match(u)
            if m:
                by_pypi[normalise_pypi(m.group(1))].add(c)
        for x in r["cpes"]:
            part, v, pr = x.split(":")
            by_prod[normalise_pypi(pr)].add(c)
        for w in set(re.findall(r"[a-z0-9]+", r["desc"].lower())):
            tok[w].add(c)
    print(f"index maps built: repositories {len(by_ref_repo):,}, PyPI pages {len(by_pypi):,}, CPE products {len(by_prod):,}, "
          f"words {len(tok):,} ({time.time() - t0:.0f} s)")
    out = collections.defaultdict(dict)
    for p in sorted(sc):
        V = cut[p]
        ok = lambda c: (ts(idx[c]["published"]) or V + dt.timedelta(1)) <= V and idx[c]["status"] != "Rejected"
        np_ = normalise_pypi(p)
        repo = rp.get(p)
        for c in by_pypi.get(np_, ()):
            if ok(c):
                out[(p, c)]["r1a_pypi"] = True
        if repo:
            for c in by_ref_repo.get(repo, ()):
                if ok(c):
                    out[(p, c)]["r1a_repo"] = True
        for c in by_prod.get(np_, ()):
            if not ok(c):
                continue
            for x in idx[c]["cpes"]:
                part, v, pr = x.split(":")
                if normalise_pypi(pr) != np_:
                    continue
                if normalise_pypi(v) == np_:
                    out[(p, c)]["r1b_vendor_name"] = True
                if repo and normalise_pypi(v) == normalise_pypi(repo[1]):
                    out[(p, c)]["r1b_vendor_owner"] = True
        # route 2: keyword emulation, then the arms that keep a match (kw_i_product, kw_i_repo, kw_ii, kw_iii)
        ws = re.findall(r"[a-z0-9]+", p.lower())
        cand = set.intersection(*(tok.get(w, set()) for w in ws)) if ws else set()
        rx = word_re(p)
        for c in cand:
            if not ok(c):
                continue
            d = idx[c]["desc"]
            if not rx.search(d):
                continue
            a = out[(p, c)]
            a["kw"] = True
            cp = [x.split(":") for x in idx[c]["cpes"]]
            if any(normalise_pypi(pr) == np_ for _, v, pr in cp):
                a["kw_i_product"] = True
            if repo and any((v.lower(), pr.lower()) == (repo[1], repo[2]) for _, v, pr in cp):
                a["kw_i_repo"] = True
            if repo and f"{repo[1]}/{repo[2]}" in d.lower():
                a["kw_ii"] = True
            if PYW.search(d):
                a["kw_iii"] = True
    print(f"routes: pairs with any arm {len(out):,} ({time.time() - t0:.0f} s)")
    return out, tok


ARMS = ["r1a_repo", "r1a_pypi", "r1b_vendor_owner", "r1b_vendor_name", "kw", "kw_i_product", "kw_i_repo", "kw_ii", "kw_iii"]


def is_candidate(a: dict) -> bool:
    r1 = any(a.get(x) for x in ("r1a_repo", "r1a_pypi", "r1b_vendor_owner", "r1b_vendor_name"))
    r2 = a.get("kw") and any(a.get(x) for x in ("kw_i_product", "kw_i_repo", "kw_ii", "kw_iii"))
    return bool(r1 or r2)


def keyword_control(idx: dict, tok: dict) -> list:
    """The emulation against the NVD API's keyword hits (source nvd_keyword in the hits.jsonl of data/raw/other_sources_screen
    and data/raw/other_sources): per package, the API's CVEs that the index holds, and the emulation's CVEs (not rejected) published before the API search
    ran (the hit file's newest published date bounds it)."""
    rows = []
    for folder in (DATA / "raw" / "other_sources_screen", DATA / "raw" / "other_sources"):
        api = collections.defaultdict(set)
        last = None
        for l_ in (folder / "hits.jsonl").read_text(encoding="utf-8").splitlines():
            if l_.strip():
                h = json.loads(l_)
                if h["source"] == "nvd_keyword":
                    api[h["package"]].add(h["item"])
                    last = max(last or "", str(h.get("published") or ""))
        lim = ts(last)
        for p in sorted(api):
            ws = re.findall(r"[a-z0-9]+", p.lower())
            cand = set.intersection(*(tok.get(w, set()) for w in ws)) if ws else set()
            rx = word_re(p)
            emu = {c for c in cand if idx[c]["status"] != "Rejected" and rx.search(idx[c]["desc"])
                   and (ts(idx[c]["published"]) or lim) <= lim}
            a_ = {c for c in api[p] if c in idx}
            rows.append((folder.name, p, len(api[p]), len(a_), len(emu), len(a_ & emu), sorted(a_ - emu), sorted(emu - a_)))
    return rows


# ---------------------------------------------------------------- step candidates

def step_candidates(check: bool, reading_file: str | None) -> int:
    t0 = time.time()
    idx = load_index()
    con = duck()
    sc, m90 = scope(con)
    rp = repos(con)
    silent = {p for p, t in sc.items() if any(is_silent_tag(s) for s in t.values())}
    cut = {p: max(CUTS[k.split(".")[-1]] if k != "table6" else V2023 for k in t) for p, t in sc.items()}
    rej = sum(1 for r in idx.values() if r["status"] == "Rejected")
    print(f"scope: packages {len(sc):,}; silent in at least one scope {len(silent):,}; repository held for "
          f"{sum(1 for p in silent if p in rp):,} of the silent ones; rejected CVEs in the index {rej:,}")
    for tag in ("p90.V2023", "p90.V2026", "product.V2023", "product.V2026", "table6"):
        ps = [p for p, t in sc.items() if tag in t]
        sil = [p for p in ps if is_silent_tag(sc[p][tag])]
        print(f"  {tag}: packages {len(ps):,}; silent {len(sil):,}; repository held {sum(1 for p in sil if p in rp):,}")
    pairs, tok = routes(idx, sc, rp, cut)
    kc = keyword_control(idx, tok)
    for fo in ("other_sources_screen", "other_sources"):
        k_ = [x for x in kc if x[0] == fo]
        print(f"CONTROL keyword emulation against the NVD API's keyword hits of {fo}: packages {len(k_)}; API CVEs {sum(x[2] for x in k_):,} "
              f"(in the index {sum(x[3] for x in k_):,}); emulated {sum(x[4] for x in k_):,}; both {sum(x[5] for x in k_):,}; API only "
              f"{sum(len(x[6]) for x in k_):,}; emulation only {sum(len(x[7]) for x in k_):,}")
        for x in k_:
            if x[6] or x[7]:
                print(f"    {x[1]}: API only {x[6][:6]}{' ...' if len(x[6]) > 6 else ''}; emulation only {x[7][:6]}{' ...' if len(x[7]) > 6 else ''}")
    rows = []
    for (p, c), a in sorted(pairs.items()):
        if not is_candidate(a):
            continue
        tags = ";".join(f"{k}={v}" for k, v in sorted(sc[p].items()))
        rows.append({"package": p, "cve": c, "published": (idx[c]["published"] or "")[:10], "silent": "yes" if p in silent else "no",
                     "scopes": tags, **{x: "1" if a.get(x) else "" for x in ARMS}})
    r1 = lambda r: any(r[x] for x in ("r1a_repo", "r1a_pypi", "r1b_vendor_owner", "r1b_vendor_name"))
    r2 = lambda r: r["kw"] and any(r[x] for x in ("kw_i_product", "kw_i_repo", "kw_ii", "kw_iii"))
    s_rows = [r for r in rows if r["silent"] == "yes"]
    print(f"candidates: pairs {len(rows):,}; of silent packages {len(s_rows):,} (route 1 {sum(1 for r in s_rows if r1(r)):,}, "
          f"route 2 {sum(1 for r in s_rows if r2(r)):,}, both {sum(1 for r in s_rows if r1(r) and r2(r)):,}); packages "
          f"{len({r['package'] for r in s_rows}):,}")
    kw_all = sum(1 for (p, c), a in pairs.items() if a.get("kw") and p in silent)
    print(f"route 2: keyword matches of silent packages {kw_all:,}; kept by the arms {sum(1 for r in s_rows if r2(r)):,}; "
          f"excluded by the arms {kw_all - sum(1 for r in s_rows if r2(r)):,}")
    for x in ARMS:
        print(f"  arm {x}: pairs of silent packages {sum(1 for r in s_rows if r[x]):,}")
    # ply control
    ply = [r for r in rows if r["package"] == "ply"]
    print(f"CONTROL ply: in scope {('ply' in sc)} {sc.get('ply')}; candidate rows {[(r['cve'], [x for x in ARMS if r[x]]) for r in ply]}")
    ok_ply = any(r["cve"] == "CVE-2025-56005" and r1(r) for r in ply) and any(r["cve"] == "CVE-2025-56005" and r2(r) for r in ply)
    print(f"CONTROL ply's CVE-2025-56005 through both routes: {ok_ply} [{'ok' if ok_ply else 'NOTE: see the arms'}]")
    o = io.StringIO()
    w = csv.DictWriter(o, fieldnames=list(rows[0]), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    txt = o.getvalue()
    if check:
        same = CAND.exists() and read_candidates() == txt
        print(f"CHECK candidates equal to the committed file: {same} [{'ok' if same else 'FAIL'}]")
        return 0 if same else 2
    with open(CAND, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(txt)
    print(f"written {CAND.name} ({CAND.stat().st_size:,} B, {len(rows):,} rows)")
    remanifest()
    if reading_file:
        with open(reading_file, "w", encoding="utf-8", newline="\n") as fh:
            for r in s_rows:
                x = idx[r["cve"]]
                fh.write(json.dumps({"package": r["package"], "cve": r["cve"], "published": r["published"], "scopes": r["scopes"],
                                     "repo": "/".join(rp[r["package"]]) if r["package"] in rp else None,
                                     "arms": [a for a in ARMS if r[a]], "desc": x["desc"], "cpes": x["cpes"],
                                     "refs": x["refs"][:12]}, ensure_ascii=False) + "\n")
        print(f"reading file written ({len(s_rows):,} pairs)")
    print(f"step candidates: {time.time() - t0:.0f} s")
    disk_report(CAND.stat().st_size)
    return 0


def remanifest() -> None:
    """The folder's manifest with the index and the candidate list, and a new build_log row (the newest row is current)."""
    ent = {INDEX.name: sha256_file(INDEX), CAND.name: sha256_file(CAND)}
    mh, n = write_manifest(OUTRAW, ent, SCRIPT, f"manifest of the folder nvd_sample_1 with the NVD index and the "
                           f"candidate list ({n_lines(CAND):,} rows)", {"files": sorted(ent)})
    print(f"manifest of {OUTRAW.name}: {n} files, SHA-256 {mh}")


def n_lines(p: Path) -> int:
    with open(p, encoding="utf-8") as fh:
        return sum(1 for _ in fh) - 1


def read_candidates() -> str:
    """The candidate list after its SHA-256 is compared with the folder's manifest (and the manifest's with build_log)."""
    sums = load_manifest(OUTRAW)
    h = sha256_file(CAND)
    if sums.get(CAND.name) != h:
        stop(f"{CAND} differs from its manifest line")
    print(f"{CAND.name}: SHA-256 {h}; manifest [ok]")
    return CAND.read_text(encoding="utf-8")


def step_sample(reading_file: str | None) -> int:
    rows = list(csv.DictReader(io.StringIO(read_candidates())))
    sil = sorted((r["package"], r["cve"]) for r in rows if r["silent"] == "yes")
    if SAMPLE.exists():
        pick = [(r["package"], r["cve"]) for r in csv.DictReader(io.StringIO(SAMPLE.read_text(encoding="utf-8")))]
        print(f"sample read from the frozen file {SAMPLE.name}: {len(pick)} pairs")
        miss = [x for x in pick if x not in set(sil)]
        if miss:
            stop(f"frozen sample pairs not among the candidates: {miss[:5]}")
    else:
        pick = sorted(random.Random(SEED).sample(sil, NREAD)) if len(sil) > NREAD else sil
        with open(SAMPLE, "w", encoding="utf-8", newline="\n") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(["package", "cve"])
            w.writerows(pick)
        print(f"sample drawn (random.Random({SEED}), {NREAD} of {len(sil):,}) and frozen in {SAMPLE.name}")
    full = set()
    for r in rows:
        tags = dict(x.split("=", 1) for x in r["scopes"].split(";"))
        if any(k.startswith(("product", "table6")) and not v.startswith("examined") for k, v in tags.items()) or r["package"] == "ply":
            full.add((r["package"], r["cve"]))
    sp = set(pick)
    print(f"reading set: sample {len(sp)}; read in full besides (product, Table 4, ply) {len(full - sp)}; total {len(sp | full)}")
    if reading_file:
        idx = load_index()
        con = duck()
        rp = repos(con)
        by = {(r["package"], r["cve"]): r for r in rows}
        with open(reading_file, "w", encoding="utf-8", newline="\n") as fh:
            for k in sorted(sp | full):
                r, x = by[k], idx[k[1]]
                fh.write(json.dumps({"package": k[0], "cve": k[1], "set": ("sample" if k in sp else "") + ("+full" if k in full else ""),
                                     "published": r["published"], "scopes": r["scopes"], "repo": "/".join(rp[k[0]]) if k[0] in rp else None,
                                     "arms": [a for a in ARMS if r[a]], "desc": x["desc"], "cpes": x["cpes"], "refs": x["refs"][:10]},
                                    ensure_ascii=False) + "\n")
        print(f"reading file written: {len(sp | full)} pairs")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--step", choices=STEPS)
    ap.add_argument("--from", dest="frm", choices=STEPS)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--reading-file")
    a = ap.parse_args()
    if a.check:
        sys.exit(step_candidates(True, None))
    steps = [a.step] if a.step else STEPS[STEPS.index(a.frm):] if a.frm else STEPS
    for s in steps:
        t = dt.datetime.now(UTC).isoformat()
        rc = step_index() if s == "index" else step_candidates(False, None) if s == "candidates" else step_sample(a.reading_file)
        with open(CHAIN, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"step": s, "start": t, "end": dt.datetime.now(UTC).isoformat(), "exit": rc}) + "\n")
        if rc:
            stop(f"step {s} failed; done before it: {steps[:steps.index(s)]}")


if __name__ == "__main__":
    main()
