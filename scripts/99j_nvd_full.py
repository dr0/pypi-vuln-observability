r"""The NVD copy completed with the feeds of 2002 to 2016, the repositories of the BigQuery file, the candidate pairs of
scripts/99e's two routes on the whole copy, and the seeded package sample.
No registry key; the counts and estimates are made by a step that is not in the release.

Run:    python -B scripts\99j_nvd_full.py --step index        (99e's index plus the feeds of 2002 to 2016; write the index)
        python -B scripts\99j_nvd_full.py --step repos        (the repositories of nvd_sample_2_repositories.csv; write the list)
        python -B scripts\99j_nvd_full.py --step candidates   (routes 1 and 2; write the candidate list)
        python -B scripts\99j_nvd_full.py --step sample       (the seeded sample of 250 packages; frozen)
Check:  ... --check   (recompute repositories, candidates and sample from the index; compare with the written files)
Resume: ... --from <step>

Index (one record per CVE): 99e's index (data\raw\nvd_sample_1\nvd_index.jsonl.gz, read by its manifest; the
  feeds that results/nvd_feeds.json lists and the per-CVE API records of data\raw\nvd, the API record winning) plus
  every CVE of the
  feeds of 2002 to 2016 (data\raw\nvd_sample_2_feeds, each file by its manifest line, read with scripts/05b's stream reader)
  that 99e's index does not hold; where both hold a CVE, 99e's record wins (it is the per-CVE API record the paper used, or
  one of those feeds), and both-held CVEs are counted. Record form: scripts/99e's slim(). Written to
  data\raw\nvd_sample_2\nvd_index.jsonl.gz with the folder's manifest and a build_log row.
Repositories: the BigQuery export data\raw\bigquery\nvd_sample_2_repositories.csv (the query
  sql/nvd_sample_2_repositories.sql; read by the SHA-256 of its build_log row, which this step adds on first sight). The
  repository is taken from project_urls by label, in the order Source, Repository, Code, Homepage (a label counts when it
  starts with that word, case-insensitive), then from home_page. A URL under a Source, Repository or Code label counts
  when it has the form host/account/name; a Homepage URL or home_page counts only on a code host (github.com, gitlab.com,
  bitbucket.org, codeberg.org, git.sr.ht, gitee.com, or a host whose first label is gitlab, git or github). Not a
  repository: a path starting pub/scm (git.kernel.org) or a name .github (an organisation's profile repository). The repository already held (scripts/99e's repos(): code_sample_population, then the PyPI pages) wins over the BigQuery one; disagreements are counted and listed. Output:
  data\raw\nvd_sample_2\repositories.csv (package, repository, source) and ten random examples per source.
Scope and routes: scripts/99e's scope() and routes() unchanged, on the completed index, with every repository
  above in every arm that uses one (route 1(a) and (b), route 2's arms kw_i_repo and kw_ii). Output:
  data\raw\nvd_sample_2\candidates.csv (every candidate pair, with its arms).
Reading of route 1: every candidate with a route-1(a) arm (a reference to the package's repository or its PyPI
  page) is read in full. A candidate found only through route 1(b) (CPE vendor equal to the repository's account or the package name) is
  treated like a keyword candidate.
Sample: the silent packages with at least one unread sample candidate (a pair without a route-1(a) arm, not among
  the pairs read before the sample in data\raw\nvd_sample_2\classes.csv), stratified by (a) among the 1,000 largest by
  reach at V2023 or V2026 or not (threshold top1000), and (b) long silent in one of its scopes or young silent only;
  250 packages, allocated to the strata in proportion to their sizes with at least 25 per stratum (largest
  remainders, ties by stratum order), drawn by random.Random(77) over each stratum's packages sorted by name; frozen by
  name in results/evidence/nvd_sample_2_judged_sample250.csv, which the step reads when it exists.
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
    DATA, OUTBOX, RESULTS, UTC, V2023, V2026, ManifestReader, append_build_log, disk_report, duck, heavy_job_guard,
    load_manifest, normalise_pypi, read_build_log, sha256_file, stop, write_manifest,
)

SCRIPT = "scripts/99j_nvd_full.py"
OLD = DATA / "raw" / "nvd_sample_2_feeds"
OUTRAW = DATA / "raw" / "nvd_sample_2"
INDEX = OUTRAW / "nvd_index.jsonl.gz"
REPOS = OUTRAW / "repositories.csv"
CAND = OUTRAW / "candidates.csv"
BQ = DATA / "raw" / "bigquery" / "nvd_sample_2_repositories.csv"
BQ_TABLE = "nvd_sample_2_bigquery_repositories"
OUT = RESULTS / "evidence"
CLASSES = OUTRAW / "classes.csv"   # the classes of the pairs read, written by a reading step that is not in the release
SAMPLE = OUT / "nvd_sample_2_judged_sample250.csv"
STEPS = ["index", "repos", "candidates", "sample"]
SEED, NPKG, MINS = 77, 250, 25
CHAIN = OUTBOX / "logs" / "nvd_sample_2_judged_chain.jsonl"
CODE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht", "gitee.com"}
LABELS = ["source", "repository", "code", "homepage"]


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m99e = _load("m99e", "99e_nvd_index.py")
m05b = m99e._load("m05b", "05b_nvd_feeds.py")


# ---------------------------------------------------------------- index

def step_index() -> int:
    heavy_job_guard(SCRIPT, "reads the NVD index of scripts/99e and the 2002 to 2016 feeds", streaming=True)
    t0 = time.time()
    recs = m99e.load_index()
    n_sample_1 = len(recs)
    mr = ManifestReader(OLD)
    both, added, by_year = 0, 0, collections.Counter()
    for y in range(2002, 2017):
        f = OLD / f"nvdcve-2.0-{y}.json.gz"
        mr.verify(f)
        mr.verify(OLD / f"nvdcve-2.0-{y}.meta")
        hdr, dig, n = {}, hashlib.sha256(), 0
        for item in m05b.stream_items(f, hdr, dig):
            c = item["cve"]
            n += 1
            if c["id"] in recs:
                both += 1
                continue
            recs[c["id"]] = m99e.slim(c, f"feed:nvd_sample_2_feeds/{f.name}")
            added += 1
            by_year[y] += 1
        ok = n == int(hdr.get("totalResults", -1))
        print(f"feed {f.name}: items {n:,} [{'ok' if ok else 'FAIL'}]; added so far {added:,} ({time.time() - t0:.0f} s)")
        if not ok:
            stop(f"{f.name}: items read differ from totalResults")
    rej = sum(1 for r in recs.values() if r["status"] == "Rejected")
    print(f"index: CVEs {len(recs):,} (99e's {n_sample_1:,}; added from the 2002 to 2016 feeds {added:,}; held in both {both:,}, "
          f"99e's record kept); rejected {rej:,}; added per feed year {dict(sorted(by_year.items()))}")
    OUTRAW.mkdir(exist_ok=True)
    tmp = INDEX.with_name(INDEX.name + ".tmp")
    with open(tmp, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        for k in sorted(recs):
            gz.write((json.dumps(recs[k], sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
    tmp.replace(INDEX)
    remanifest(f"NVD index completed with 2002 to 2016 ({len(recs):,} CVEs; 99e's {n_sample_1:,}, added {added:,})",
               {"cves": len(recs), "from_nvd_sample_1": n_sample_1, "added": added, "both": both,
                "index_nvd_sample_1_sha256": load_manifest(m99e.OUTRAW)[m99e.INDEX.name]})
    print(f"written {INDEX.name} ({INDEX.stat().st_size:,} B); {time.time() - t0:.0f} s")
    disk_report(INDEX.stat().st_size)
    return 0


def remanifest(note: str, extra: dict) -> None:
    ent = {p.name: sha256_file(p) for p in (INDEX, REPOS, CAND, CLASSES) if p.exists()}
    mh, n = write_manifest(OUTRAW, ent, SCRIPT, note, {"files": sorted(ent), **extra})
    print(f"manifest of {OUTRAW.name}: {n} files, SHA-256 {mh}")


def read_verified(p: Path) -> str:
    sums = load_manifest(OUTRAW)
    h = sha256_file(p)
    if sums.get(p.name) != h:
        stop(f"{p.name} differs from its manifest line")
    return p.read_text(encoding="utf-8")


def load_index() -> dict:
    sums = load_manifest(OUTRAW)
    h = sha256_file(INDEX)
    if sums.get(INDEX.name) != h:
        stop("the index differs from its manifest")
    out = {}
    with gzip.open(INDEX, "rt", encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            out[r["id"]] = r
    print(f"index {INDEX.name}: SHA-256 {h} [ok]; CVEs {len(out):,}")
    return out


# ---------------------------------------------------------------- repositories

RX = re.compile(r"https?://(?:www\.)?([^/\s]+)/([^/#?\s]+)/([^/#?\s]+)", re.I)


def parse_repo(u: str, code_host_only: bool):
    m = RX.match((u or "").strip())
    if not m:
        return None
    host = m.group(1).lower()
    if code_host_only and host not in CODE_HOSTS and host.split(".")[0] not in ("gitlab", "git", "github"):
        return None
    owner, name = m.group(2).lower(), re.sub(r"\.git$", "", m.group(3).lower())
    if (owner, name) == ("pub", "scm") or name == ".github":   # A git.kernel.org path; an organisation's profile repo
        return None
    return host, owner, name


def bq_file() -> tuple[list[dict], str]:
    if not BQ.exists():
        return [], ""
    h = sha256_file(BQ)
    rows = [r for r in read_build_log() if r["table"] == BQ_TABLE]
    if rows and json.loads(rows[-1]["input_checksums"]).get("sha256") != h:
        stop(f"{BQ.name}: SHA-256 {h} differs from its build_log row")
    with open(BQ, encoding="utf-8-sig", newline="") as fh:
        data = list(csv.DictReader(fh))
    if not rows:
        append_build_log(BQ_TABLE, SCRIPT, len(data), BQ.stat().st_size, dt.datetime.now(UTC),
                         {"file": f"data\\raw\\bigquery\\{BQ.name}", "sha256": h, "rows": len(data),
                          "query": "sql/nvd_sample_2_repositories.sql", "input_column": "string_field_0"}, checksum_kind="note", checksum_content="none",
                         checksum_full="none", note=f"the BigQuery export {BQ.name}, {len(data):,} rows, "
                                                    f"SHA-256 {h}; the query ran with the uploaded column named "
                                                    f"string_field_0 (BigQuery's auto-detected name) in place of package, "
                                                    f"output columns as sql/nvd_sample_2_repositories.sql gives them")
        print(f"build_log row added for {BQ.name}: {len(data):,} rows, SHA-256 {h}")
    return data, h


def repo_from_bq(r: dict):
    pu = r.get("project_urls") or ""
    items = []
    for part in pu.split(" | "):
        if "," in part:
            lab, url = part.split(",", 1)
            items.append((lab.strip().lower(), url.strip()))
    for want in LABELS:
        for lab, url in items:
            if lab.startswith(want):
                rp = parse_repo(url, code_host_only=(want == "homepage"))
                if rp:
                    return rp, f"project_urls:{want}"
    rp = parse_repo(r.get("home_page") or "", code_host_only=True)
    return (rp, "home_page") if rp else (None, None)


def build_repos(con, quiet=False) -> tuple[dict, dict]:
    held = m99e.repos(con)
    data, h = bq_file()
    if not data:
        return held, {"held": len(held), "bigquery_rows": 0}
    bq, src, nores = {}, collections.Counter(), 0
    for r in data:
        p = normalise_pypi(r["package"])
        rp, s = repo_from_bq(r)
        if rp:
            bq[p] = rp
            src[s] += 1
        else:
            nores += 1
    out = dict(held)
    disagree = []
    for p, rp in bq.items():
        if p in held:
            if held[p] != rp:
                disagree.append((p, "/".join(held[p]), "/".join(rp)))
        else:
            out[p] = rp
    st = {"held": len(held), "bigquery_rows": len(data), "bigquery_with_repo": len(bq), "bigquery_no_repo": nores,
          "by_source": dict(src), "disagree": len(disagree), "added": len(out) - len(held), "sha256": h}
    if not quiet:
        print(f"repositories: held {len(held):,}; BigQuery rows {len(data):,}, with a repository {len(bq):,} {dict(src)}, none "
              f"{nores:,}; held and BigQuery disagree {len(disagree):,} (held wins); added from BigQuery {st['added']:,}")
        for x in disagree[:30]:
            print(f"    disagree {x[0]}: held {x[1]}; BigQuery {x[2]}")
        rng = random.Random(SEED)
        for s in sorted(src):
            ps = sorted(p for p in bq if repo_from_bq(next(r for r in data if normalise_pypi(r["package"]) == p))[1] == s)[:2000]
            print(f"  ten random from {s}: " + "; ".join(f"{p} -> {'/'.join(bq[p])}" for p in rng.sample(ps, min(10, len(ps)))))
    return out, st


def repos_text(rp: dict, held: set) -> str:
    o = io.StringIO()
    w = csv.writer(o, lineterminator="\n")
    w.writerow(["package", "repository", "source"])
    for p in sorted(rp):
        w.writerow([p, "/".join(rp[p]), "held" if p in held else "bigquery"])
    return o.getvalue()


def load_repos() -> dict:
    out = {}
    for r in csv.DictReader(io.StringIO(read_verified(REPOS))):
        out[r["package"]] = tuple(r["repository"].split("/", 2))
    return out


def step_repos(check: bool) -> int:
    con = duck()
    if not BQ.exists():
        print(f"waiting for {BQ.name}: the step does not run without it")
        return 3
    rp, st = build_repos(con)
    sc, _ = m99e.scope(con)
    silent = {p for p, t in sc.items() if any(m99e.is_silent_tag(s) for s in t.values())}
    print(f"silent packages {len(silent):,}; with a repository {sum(1 for p in silent if p in rp):,} "
          f"(99e: {sum(1 for p in silent if p in m99e.repos(con)):,})")
    txt = repos_text(rp, set(m99e.repos(con)))
    if check:
        same = REPOS.exists() and read_verified(REPOS) == txt
        print(f"CHECK repositories equal to the written file: {same} [{'ok' if same else 'FAIL'}]")
        return 0 if same else 2
    with open(REPOS, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(txt)
    remanifest(f"repositories ({len(rp):,} packages; {st})", {"repositories": st})
    print(f"written {REPOS.name} ({REPOS.stat().st_size:,} B)")
    return 0


# ---------------------------------------------------------------- candidates

def step_candidates(check: bool) -> int:
    t0 = time.time()
    idx = load_index()
    con = duck()
    sc, _ = m99e.scope(con)
    rp = load_repos()
    silent = {p for p, t in sc.items() if any(m99e.is_silent_tag(s) for s in t.values())}
    cut = {p: max(m99e.CUTS[k.split(".")[-1]] if k != "table6" else V2023 for k in t) for p, t in sc.items()}
    print(f"scope: packages {len(sc):,}; silent {len(silent):,}; repository held for {sum(1 for p in silent if p in rp):,}")
    pairs, tok = m99e.routes(idx, sc, rp, cut)
    rows = []
    for (p, c), a in sorted(pairs.items()):
        if not m99e.is_candidate(a):
            continue
        tags = ";".join(f"{k}={v}" for k, v in sorted(sc[p].items()))
        rows.append({"package": p, "cve": c, "published": (idx[c]["published"] or "")[:10], "silent": "yes" if p in silent else "no",
                     "scopes": tags, "src": idx[c]["src"].split(":")[0], **{x: "1" if a.get(x) else "" for x in m99e.ARMS}})
    r1 = lambda r: any(r[x] for x in ("r1a_repo", "r1a_pypi", "r1b_vendor_owner", "r1b_vendor_name"))
    r2 = lambda r: r["kw"] and any(r[x] for x in ("kw_i_product", "kw_i_repo", "kw_ii", "kw_iii"))
    s_rows = [r for r in rows if r["silent"] == "yes"]
    old = [r for r in s_rows if r["cve"] in idx and "nvd_sample_2_feeds" in idx[r["cve"]]["src"]]
    print(f"candidates: pairs {len(rows):,}; of silent packages {len(s_rows):,} (route 1 {sum(1 for r in s_rows if r1(r)):,}, "
          f"route 2 {sum(1 for r in s_rows if r2(r)):,}, both {sum(1 for r in s_rows if r1(r) and r2(r)):,}); packages "
          f"{len({r['package'] for r in s_rows}):,}; pairs from the 2002 to 2016 feeds {len(old):,}")
    for x in m99e.ARMS:
        print(f"  arm {x}: pairs of silent packages {sum(1 for r in s_rows if r[x]):,}")
    ply = [(r["cve"], [x for x in m99e.ARMS if r[x]]) for r in rows if r["package"] == "ply"]
    print(f"CONTROL ply: repository {rp.get('ply')}; candidate rows {ply}")
    o = io.StringIO()
    w = csv.DictWriter(o, fieldnames=list(rows[0]), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    txt = o.getvalue()
    if check:
        same = CAND.exists() and read_verified(CAND) == txt
        print(f"CHECK candidates equal to the written file: {same} [{'ok' if same else 'FAIL'}]")
        return 0 if same else 2
    with open(CAND, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(txt)
    remanifest(f"candidate list ({len(rows):,} pairs)", {"candidates": len(rows)})
    print(f"written {CAND.name} ({CAND.stat().st_size:,} B, {len(rows):,} rows); {time.time() - t0:.0f} s")
    disk_report(CAND.stat().st_size)
    return 0


def read_candidates() -> list[dict]:
    return list(csv.DictReader(io.StringIO(read_verified(CAND))))


def is_r1a(r: dict) -> bool:
    return bool(r["r1a_repo"] or r["r1a_pypi"])


def is_sample_kind(r: dict) -> bool:
    """A candidate without a route-1(a) arm (route 2's kept keyword match, or route 1(b) alone) enters the package sample."""
    return not is_r1a(r)


def read_classes() -> dict:
    if not CLASSES.exists():
        return {}
    return {(r["package"], r["cve"]): r for r in csv.DictReader(io.StringIO(read_verified(CLASSES)))}


# ---------------------------------------------------------------- sample

def strata(con) -> dict:
    """package -> (among the 1,000 largest by reach at V2023 or V2026, long silent in one of its scopes), for every
    package silent in at least one of its scopes (p90 at V2023 or V2026, an earlier scope, Table 4)."""
    m90 = m99e._load("m90", "90_evidence_states.py")
    sc, _ = m99e.scope(con)
    top = set()
    for v in ("V2023", "V2026"):
        P, thr = m90.population(con, v)
        top |= {str(p) for p, pr, r in zip(P["package"], P["present"], P["reach"]) if pr and r >= thr["top1000"]}
    out = {}
    for p, t in sc.items():
        sil = {k: s for k, s in t.items() if m99e.is_silent_tag(s)}
        if sil:
            out[p] = (p in top, any(s == "long_silent" for s in sil.values()))
    return out


SLAB = {(True, True): "top1000_long", (True, False): "top1000_young", (False, True): "rest_long", (False, False): "rest_young"}


def allocate(sizes: dict) -> dict:
    keys = [k for k in SLAB.values() if sizes.get(k)]
    alloc = {k: min(MINS, sizes[k]) for k in keys}
    left = NPKG - sum(alloc.values())
    rest = {k: sizes[k] - alloc[k] for k in keys}
    tot = sum(rest.values())
    if tot and left > 0:
        raw = {k: left * rest[k] / tot for k in keys}
        add = {k: int(raw[k]) for k in keys}
        rem = left - sum(add.values())
        for k in sorted(keys, key=lambda k: (-(raw[k] - add[k]), keys.index(k)))[:rem]:
            add[k] += 1
        for k in keys:
            alloc[k] += min(add[k], rest[k])
    return alloc


def step_sample(check: bool) -> int:
    con = duck()
    rows = read_candidates()
    cls = {k: v for k, v in read_classes().items() if v["reading_set"] != "077:sample"}   # the population before the draw
    st = strata(con)
    unread = collections.defaultdict(int)
    for r in rows:
        if r["silent"] == "yes" and is_sample_kind(r) and (r["package"], r["cve"]) not in cls:
            unread[r["package"]] += 1
    pop = collections.defaultdict(list)
    for p in sorted(unread):
        pop[SLAB[st[p]]].append(p)
    sizes = {k: len(v) for k, v in pop.items()}
    if SAMPLE.exists():
        pick = list(csv.DictReader(io.StringIO(SAMPLE.read_text(encoding="utf-8"))))
        print(f"sample read from the frozen file {SAMPLE.name}: {len(pick)} packages")
        bad = [r["package"] for r in pick if r["package"] not in pop.get(r["stratum"], [])]
        print(f"CHECK frozen packages in their stratum's population: outside {len(bad)} {bad[:5]} [{'ok' if not bad else 'FAIL'}]")
        return 2 if bad else 0
    alloc = allocate(sizes)
    rng = random.Random(SEED)
    pick = []
    for k in SLAB.values():
        if k in alloc:
            for p in sorted(rng.sample(pop[k], alloc[k])):
                pick.append({"package": p, "stratum": k, "stratum_size": sizes[k], "drawn": alloc[k], "unread_pairs": unread[p]})
    print(f"strata (packages with an unread keyword candidate): {sizes}; allocation {alloc}; pairs to read "
          f"{sum(r['unread_pairs'] for r in pick):,}")
    if check:
        return 0
    with open(SAMPLE, "w", encoding="utf-8", newline="\n") as fh:
        w = csv.DictWriter(fh, fieldnames=list(pick[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(pick)
    print(f"sample drawn (random.Random({SEED})) and frozen in {SAMPLE.name}")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--step", choices=STEPS)
    ap.add_argument("--from", dest="frm", choices=STEPS)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.check:
        rc = max(step_repos(True), step_candidates(True), step_sample(True))
        sys.exit(rc)
    steps = [a.step] if a.step else STEPS[STEPS.index(a.frm):] if a.frm else STEPS
    for s in steps:
        t = dt.datetime.now(UTC).isoformat()
        rc = {"index": step_index, "repos": lambda: step_repos(False), "candidates": lambda: step_candidates(False),
              "sample": lambda: step_sample(False)}[s]()
        with open(CHAIN, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"step": s, "start": t, "end": dt.datetime.now(UTC).isoformat(), "exit": rc}) + "\n")
        if rc:
            stop(f"step {s} ended with {rc}; done before it: {steps[:steps.index(s)]}", code=rc)


if __name__ == "__main__":
    main()
