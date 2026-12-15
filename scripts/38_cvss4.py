# The rule of cvss4_score below is FIRST's CVSS v4.0 calculator (https://github.com/FIRSTdotorg/cvss-v4-calculator),
# rewritten in Python. The calculator's licence notice, copied character for character from its LICENSE file:
#
# Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
#    list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""CVSS 4.0 base score from the FIRST specification, table cvss4_tables.

Run:   python -B scripts\\38_cvss4.py
Check: ... --check   (validation and checks on the existing table; downloads nothing)
Force: ... --force   (download again and rebuild cvss4_tables.parquet)

Source. The CVSS v4.0 specification (https://www.first.org/cvss/v4.0/specification-document, section 8, "CVSS v4.0
Scoring") scores a vector from its macrovector (EQ1 to EQ6), a lookup table of the 270 macrovector scores and an
interpolation inside the macrovector by severity distances. The table and the interpolation are published by FIRST
in its reference calculator (github.com/FIRSTdotorg/cvss-v4-calculator, BSD-2-Clause): cvss_lookup.js (the 270
scores), max_composed.js (the highest-severity vectors of each EQ level), max_severity.js (the depth of each EQ
level), cvss_score.js (the rule). robots.txt of www.first.org, github.com and raw.githubusercontent.com is read
first and printed (a 404 means no restriction). The files go to data\\raw\\cvss4\\ with their SHA-256; the .js files
are parsed as data with regular expressions, never executed. The rule of cvss_score.js is written out in Python
below (cvss4_score); the specification page is kept for the record.

cvss4_tables: one row per (table, key): table lookup (key a macrovector, value its score),
max_composed (key eq<n>.<level>[.<eq6>], value the list of vectors), max_severity (key eq<n>.<level>[.<eq6>], value
the depth); source file and its SHA-256; built_at.

Use: other scripts import cvss4_score(vector) from this file (importlib, as 33 imports 29); it reads the table.

Checks that must be 0: lookup rows other than 270; NVD v4 base scores differing from the computed score; vectors
that do not parse among the NVD and advisory v4 vectors (reported, listed); in a build, the rows of the frozen
validation sample that differ from today's data.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import math
import random
import re
import os
import sys
import urllib.robotparser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import (  # noqa: E402
    PARQUET, RAW, RESULTS, UTC, V2026, append_build_log, current_build_log, disk_report, duck, register_view, stop,
    table_fingerprint,
)

SCRIPT = "scripts/38_cvss4.py"
TABLE = "cvss4_tables"
OUT = PARQUET / f"{TABLE}.parquet"
RAWDIR = RAW / "cvss4"
UA = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"   # set STUDY_USER_AGENT to your own contact
SPEC_URL = "https://www.first.org/cvss/v4.0/specification-document"
CALC = "https://raw.githubusercontent.com/FIRSTdotorg/cvss-v4-calculator/main/"
FILES = ["cvss_lookup.js", "max_composed.js", "max_severity.js", "cvss_score.js"]
SAMPLE_MD = RESULTS / "cvss4_validation_sample.md"

# ---------------------------------------------------------------- download and parse


def robots(host: str, path: str) -> dict:
    import requests
    r = requests.get(host + "/robots.txt", headers={"User-Agent": UA}, timeout=60)
    if r.status_code == 404:
        ok = True
    elif r.status_code == 200:
        rp = urllib.robotparser.RobotFileParser()
        rp.parse(r.text.splitlines())
        ok = rp.can_fetch(UA, host + path)
    else:
        ok = False
    print(f"robots.txt {host}: HTTP {r.status_code}; {path} allowed for our user agent: {ok}")
    return {"host": host, "status": r.status_code, "path": path, "allowed": ok}


def download() -> dict:
    import requests
    rec = {"robots": [robots("https://www.first.org", "/cvss/v4.0/specification-document"),
                      robots("https://github.com", "/FIRSTdotorg/cvss-v4-calculator"),
                      robots("https://raw.githubusercontent.com", "/FIRSTdotorg/cvss-v4-calculator/main/cvss_lookup.js")]}
    if not all(x["allowed"] for x in rec["robots"]):
        stop("BLOCKED: robots.txt disallows a path; nothing downloaded")
    RAWDIR.mkdir(parents=True, exist_ok=True)
    rec["files"] = {}
    for name, url in [("specification-document.html", SPEC_URL)] + [(f, CALC + f) for f in FILES]:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=120)
        if r.status_code != 200:
            stop(f"BLOCKED: {url} answered HTTP {r.status_code}")
        (RAWDIR / name).write_bytes(r.content)
        rec["files"][name] = {"url": url, "bytes": len(r.content), "sha256": hashlib.sha256(r.content).hexdigest()}
        print(f"downloaded {name}: {len(r.content):,} B, sha256 {rec['files'][name]['sha256']}")
    # the part of the page the run reads, every CVSS:4.0 vector printed on it, is stored
    # beside the page with the page's sha256, so that a later page can be compared on all of them
    rec["vectors"] = write_spec_vectors()
    (RAWDIR / "manifest.json").write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8")
    return rec


SPEC_VECTORS = "specification_vectors.json"


def spec_vectors(page: Path) -> list[str]:
    """The distinct CVSS:4.0 vectors printed on the specification page, sorted (the rule validate() prints)."""
    return sorted(set(re.findall(r"(CVSS:4\.0/[A-Z:/]+)", page.read_text(encoding="utf-8", errors="replace"))))


def write_spec_vectors() -> dict:
    page = RAWDIR / "specification-document.html"
    vec = spec_vectors(page)
    body = {"page": page.name, "page_sha256": hashlib.sha256(page.read_bytes()).hexdigest(), "count": len(vec), "vectors": vec}
    (RAWDIR / SPEC_VECTORS).write_text(json.dumps(body, indent=1) + "\n", encoding="utf-8", newline="\n")
    h = hashlib.sha256((RAWDIR / SPEC_VECTORS).read_bytes()).hexdigest()
    print(f"written {SPEC_VECTORS}: {len(vec)} vectors of the page (sha256 {body['page_sha256']}); file sha256 {h}")
    return {"file": SPEC_VECTORS, "sha256": h, "count": len(vec), "page_sha256": body["page_sha256"]}


def parse_js() -> list[dict]:
    """Rows (table, key, value, source_file) from the three data files, read as text."""
    rows = []
    lk = (RAWDIR / "cvss_lookup.js").read_text(encoding="utf-8")
    for k, v in re.findall(r'"(\d{6})"\s*:\s*([\d.]+)', lk):
        rows.append({"table": "lookup", "key": k, "value": v, "source_file": "cvss_lookup.js"})
    mc = (RAWDIR / "max_composed.js").read_text(encoding="utf-8")
    body = re.sub(r"//[^\n]*", "", mc)
    for eq in ("eq1", "eq2", "eq4", "eq5"):
        blk = re.search(r'"' + eq + r'"\s*:\s*\{(.*?)\n\s*\}', body, re.S).group(1)
        for lvl, lst in re.findall(r'(\d)\s*:\s*\[([^\]]*)\]', blk):
            rows.append({"table": "max_composed", "key": f"{eq}.{lvl}", "value": json.dumps(re.findall(r'"([^"]+)"', lst)),
                         "source_file": "max_composed.js"})
    blk = re.search(r'"eq3"\s*:\s*\{(.*?)\n\s*\},?\s*\n\s*//\s*EQ4|"eq3"\s*:\s*\{(.*?)\n\t\},', mc, re.S)
    blk = re.search(r'"eq3"\s*:\s*\{(.*)"eq4"', re.sub(r"//[^\n]*", "", mc), re.S).group(1)
    for lvl, inner in re.findall(r'(\d)\s*:\s*\{([^}]*)\}', blk):
        for e6, lst in re.findall(r'"(\d)"\s*:\s*\[([^\]]*)\]', inner):
            rows.append({"table": "max_composed", "key": f"eq3.{lvl}.{e6}", "value": json.dumps(re.findall(r'"([^"]+)"', lst)),
                         "source_file": "max_composed.js"})
    ms = re.sub(r"//[^\n]*", "", (RAWDIR / "max_severity.js").read_text(encoding="utf-8"))
    for eq in ("eq1", "eq2", "eq4", "eq5"):
        blk = re.search(r'"' + eq + r'"\s*:\s*\{([^}]*)\}', ms).group(1)
        for lvl, d in re.findall(r'(\d)\s*:\s*(\d+)', blk):
            rows.append({"table": "max_severity", "key": f"{eq}.{lvl}", "value": d, "source_file": "max_severity.js"})
    blk = re.search(r'"eq3eq6"\s*:\s*\{(.*?)\},\s*\n\s*"eq4"', ms, re.S).group(1)
    for lvl, inner in re.findall(r'(\d)\s*:\s*\{([^}]*)\}', blk):
        for e6, d in re.findall(r'(\d)\s*:\s*(\d+)', inner):
            rows.append({"table": "max_severity", "key": f"eq3eq6.{lvl}.{e6}", "value": d, "source_file": "max_severity.js"})
    return rows


# ---------------------------------------------------------------- the rule of cvss_score.js, in Python

_T = None


def tables():
    global _T
    if _T is None:
        con = duck()
        rows = con.execute(f"select \"table\", key, value from read_parquet('{OUT.as_posix()}')").fetchall()
        con.close()
        lk = {k: float(v) for t, k, v in rows if t == "lookup"}
        mc = {k: json.loads(v) for t, k, v in rows if t == "max_composed"}
        ms = {k: int(v) for t, k, v in rows if t == "max_severity"}
        _T = (lk, mc, ms)
    return _T


LEVELS = {"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}, "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
          "UI": {"N": 0.0, "P": 0.1, "A": 0.2}, "AC": {"L": 0.0, "H": 0.1}, "AT": {"N": 0.0, "P": 0.1},
          "VC": {"H": 0.0, "L": 0.1, "N": 0.2}, "VI": {"H": 0.0, "L": 0.1, "N": 0.2}, "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
          "SC": {"H": 0.1, "L": 0.2, "N": 0.3}, "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
          "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3}, "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
          "IR": {"H": 0.0, "M": 0.1, "L": 0.2}, "AR": {"H": 0.0, "M": 0.1, "L": 0.2}}
BASE = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]


def parse_vector(vec: str) -> dict | None:
    if not vec or not vec.startswith("CVSS:4.0/"):
        return None
    try:
        d = dict(p.split(":", 1) for p in vec[len("CVSS:4.0/"):].split("/") if p)
    except ValueError:
        return None
    if any(k not in d for k in BASE):
        return None
    if any(m(d, k) not in LEVELS[k] for k in LEVELS) or m(d, "E") not in ("A", "P", "U"):
        return None                                        # a value outside the metric's set
    return d


def m(sel: dict, metric: str) -> str:
    s = sel.get(metric, "X")
    if metric == "E" and s == "X":
        return "A"
    if metric in ("CR", "IR", "AR") and s == "X":
        return "H"
    mod = sel.get("M" + metric)
    if mod is not None and mod != "X":
        return mod
    return s


def macro_vector(sel: dict) -> str:
    av, pr, ui = m(sel, "AV"), m(sel, "PR"), m(sel, "UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if m(sel, "AC") == "L" and m(sel, "AT") == "N" else 1
    vc, vi, va = m(sel, "VC"), m(sel, "VI"), m(sel, "VA")
    eq3 = 0 if vc == "H" and vi == "H" else 1 if (vc == "H" or vi == "H" or va == "H") else 2
    if m(sel, "MSI") == "S" or m(sel, "MSA") == "S":
        eq4 = 0
    elif m(sel, "SC") == "H" or m(sel, "SI") == "H" or m(sel, "SA") == "H":
        eq4 = 1
    else:
        eq4 = 2
    e = m(sel, "E")
    eq5 = {"A": 0, "P": 1, "U": 2}[e]
    eq6 = 0 if ((m(sel, "CR") == "H" and vc == "H") or (m(sel, "IR") == "H" and vi == "H")
                or (m(sel, "AR") == "H" and va == "H")) else 1
    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _val(metric: str, maxvec: str) -> str:
    x = maxvec[maxvec.index(metric + ":") + len(metric) + 1:]
    return x.split("/")[0]


def cvss4_score(vec: str):
    """CVSS 4.0 score of a vector by the rule of FIRST's cvss_score.js; None when the vector does not parse."""
    sel = parse_vector(vec)
    if sel is None:
        return None
    lk, mc, ms = tables()
    if all(m(sel, x) == "N" for x in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    mv = macro_vector(sel)
    value = lk[mv]
    e1, e2, e3, e4, e5, e6 = (int(c) for c in mv)
    get = lambda s: lk.get(s, math.nan)  # noqa: E731
    s1 = get(f"{e1 + 1}{e2}{e3}{e4}{e5}{e6}")
    s2 = get(f"{e1}{e2 + 1}{e3}{e4}{e5}{e6}")
    if e3 == 1 and e6 == 1:
        s36 = get(f"{e1}{e2}{e3 + 1}{e4}{e5}{e6}")
    elif e3 == 0 and e6 == 1:
        s36 = get(f"{e1}{e2}{e3 + 1}{e4}{e5}{e6}")
    elif e3 == 1 and e6 == 0:
        s36 = get(f"{e1}{e2}{e3}{e4}{e5}{e6 + 1}")
    elif e3 == 0 and e6 == 0:
        left, right = get(f"{e1}{e2}{e3}{e4}{e5}{e6 + 1}"), get(f"{e1}{e2}{e3 + 1}{e4}{e5}{e6}")
        s36 = left if left > right else right            # JS: NaN > x is false, so the right one
    else:
        s36 = get(f"{e1}{e2}{e3 + 1}{e4}{e5}{e6 + 1}")
    s4 = get(f"{e1}{e2}{e3}{e4 + 1}{e5}{e6}")
    s5 = get(f"{e1}{e2}{e3}{e4}{e5 + 1}{e6}")
    maxes = [a + b + c + d + f for a in mc[f"eq1.{e1}"] for b in mc[f"eq2.{e2}"] for c in mc[f"eq3.{e3}.{e6}"]
             for d in mc[f"eq4.{e4}"] for f in mc[f"eq5.{e5}"]]
    dist = {}
    for mx in maxes:
        dist = {k: LEVELS[k][m(sel, k)] - LEVELS[k][_val(k, mx)] for k in LEVELS}
        if not any(v < 0 for v in dist.values()):
            break                                          # JS: the last vector's distances when none qualifies
    d1 = dist["AV"] + dist["PR"] + dist["UI"]
    d2 = dist["AC"] + dist["AT"]
    d36 = dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
    d4 = dist["SC"] + dist["SI"] + dist["SA"]
    step = 0.1
    m1, m2 = ms[f"eq1.{e1}"] * step, ms[f"eq2.{e2}"] * step
    m36, m4 = ms[f"eq3eq6.{e3}.{e6}"] * step, ms[f"eq4.{e4}"] * step
    n, tot = 0, 0.0
    for avail, cur, mx in ((value - s1, d1, m1), (value - s2, d2, m2), (value - s36, d36, m36), (value - s4, d4, m4)):
        if not math.isnan(avail):
            n += 1
            tot += avail * (cur / mx)
    if not math.isnan(value - s5):
        n += 1                                             # eq5: percent 0
    value -= (tot / n) if n else 0.0
    value = min(10.0, max(0.0, value))
    return math.floor(value * 10 + 0.5) / 10               # JS Math.round(value * 10) / 10


from study_stats import cvss_category as category  # noqa: E402  (one copy of each helper)


# ---------------------------------------------------------------- validation and checks

VALID = {}   # the counts of the validation, for --register-agreement


def frozen_sample(text: str) -> list[tuple]:
    """The rows of a hand-read sample file, (GHSA, vector, computed score, category), in file order."""
    rows = []
    for ln in text.splitlines():
        m = re.match(r"\|\s*(GHSA-[\w-]+)\s*\|\s*`([^`]+)`\s*\|\s*([\d.]+)\s*\|\s*(\w+)\s*\|", ln)
        if m and ln.count("|") >= 7:
            rows.append((m.group(1), m.group(2), f"{float(m.group(3)):.1f}", m.group(4)))
    return rows


def sample_differs(current: dict, text: str) -> tuple[int, int]:
    """The sample is frozen by its identifiers in the hand-read file. Each frozen row is held to
    the data of today: the advisory is still a v4-only reviewed advisory (current: GHSA -> (vector, score)), with the same
    vector, computed score and category. Returns (frozen rows, rows differing)."""
    rows = frozen_sample(text)
    bad = 0
    for g, v, s, c in rows:
        now = current.get(g)
        if now is None or now[0] != v or now[1] is None or f"{now[1]:.1f}" != s or category(now[1]) != c:
            print(f"    frozen sample row differs: {g} file ({v}, {s}, {c}) now {now}")
            bad += 1
    return len(rows), bad


def validate(write_sample: bool) -> int:
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    con = duck()
    n_lk = con.execute(f"select count(*) from read_parquet('{OUT.as_posix()}') where \"table\" = 'lookup'").fetchone()[0]
    check("lookup rows other than 270", n_lk - 270)
    # (1) NVD v4 base scores in the raw records
    pairs, unparsed = [], []
    for f in sorted((RAW / "nvd").glob("CVE-*.json")):
        if f.name.endswith(".history.json"):
            continue
        v = (json.loads(f.read_text(encoding="utf-8")).get("vulnerabilities") or [{}])[0].get("cve", {})
        for mm in (v.get("metrics") or {}).get("cvssMetricV40") or []:
            cd = mm.get("cvssData") or {}
            vec, bs = cd.get("vectorString"), cd.get("baseScore")
            if vec is None or bs is None:
                continue
            sc = cvss4_score(vec)
            if sc is None:
                unparsed.append((f.stem, vec))
            else:
                pairs.append((f.stem, mm.get("source"), vec, float(bs), sc))
    diff = [p for p in pairs if abs(p[3] - p[4]) > 1e-9]
    VALID.update(scored=len(pairs), differ=len(diff), agree=len(pairs) - len(diff))
    print(f"NVD CVSS v4 metrics in the raw records: {len(pairs):,} scored ({len({p[0] for p in pairs}):,} CVEs, "
          f"{len({p[2] for p in pairs}):,} distinct vectors); differing from NVD's baseScore: {len(diff)}")
    for p in diff[:20]:
        print(f"    {p}")
    check("NVD v4 base scores differing from the computed score", len(diff))
    by_cat = collections.Counter(category(p[4]) for p in pairs)
    print(f"  categories of the NVD v4 scores: {dict(sorted(by_cat.items()))}")
    # (2) examples on the specification page (vector and score pairs, if the page carries them)
    spec = (RAWDIR / "specification-document.html").read_text(encoding="utf-8", errors="replace") if (RAWDIR / "specification-document.html").exists() else ""
    ex = re.findall(r"(CVSS:4\.0/[A-Z:/]+)", spec)
    print(f"  vectors printed on the specification page: {len(set(ex))} {sorted(set(ex))[:6]}; scores computed for them: "
          f"{[(e, cvss4_score(e)) for e in sorted(set(ex))[:6]]}")
    # (3) advisory v4 vectors: GitHub-reviewed advisories, latest revision at or before V2026, v4 and no v3
    rows = con.execute(f"select ghsa_id, severity_json from read_parquet('{(PARQUET / 'advisory_revisions.parquet').as_posix()}') "
                       f"where commit_time <= timestamptz '{V2026.isoformat()}' qualify row_number() over "
                       f"(partition by ghsa_id order by commit_time desc, commit_sha desc) = 1").fetchall()
    rev = dict(con.execute(f"select ghsa_id, reviewed from read_parquet('{(PARQUET / 'advisory_revisions.parquet').as_posix()}') "
                           f"where commit_time <= timestamptz '{V2026.isoformat()}' qualify row_number() over "
                           f"(partition by ghsa_id order by commit_time desc, commit_sha desc) = 1").fetchall())
    v4only, adv_unparsed = [], []
    for g, sj in rows:
        sv = json.loads(sj or "[]")
        types = {x.get("type") for x in sv}
        if "CVSS_V4" in types and "CVSS_V3" not in types and rev.get(g):
            vec = next(x.get("score") for x in sv if x.get("type") == "CVSS_V4")
            sc = cvss4_score(vec)
            (adv_unparsed if sc is None else v4only).append((g, vec, sc))
    print(f"GitHub-reviewed advisories with a v4 vector and no v3 vector at their latest revision: {len(v4only) + len(adv_unparsed):,}; "
          f"vectors that do not parse: {len(adv_unparsed)} {adv_unparsed[:5]}")
    check("vectors that do not parse (NVD and advisory v4 vectors)", len(unparsed) + len(adv_unparsed))
    con.close()
    sample = sorted(random.Random(42).sample(v4only, min(10, len(v4only))))
    lit = [x for x in v4only if x[0] == "GHSA-r75f-5x8p-qvmc"]
    if write_sample and SAMPLE_MD.exists():
        # the hand-read sample file is kept: its rows (frozen by their GHSA ids) are held to today's data, and any difference
        # stops; the seed's draw depends on the engine's row order, so it is not redrawn
        n_rows, n_diff = sample_differs({g: (v, s) for g, v, s in v4only}, SAMPLE_MD.read_text(encoding="utf-8"))
        print(f"sample file kept (read by hand): {SAMPLE_MD.name}; frozen rows {n_rows}; differing from today's data: {n_diff}")
        check("frozen validation sample rows differing from today's data (or not ten)", n_diff + abs(n_rows - 10))
        sample = [(g, v, float(s)) for g, v, s, c in frozen_sample(SAMPLE_MD.read_text(encoding="utf-8"))]
        write_sample = False
    if write_sample:
        lines = ["# CVSS 4.0 validation sample", "",
                 f"Written by {SCRIPT}. Ten GitHub-reviewed advisories whose latest revision at or before V2026 carries a CVSS "
                 "v4 vector and no v3 vector (seed `42`), with the score computed by `scripts/38_cvss4.py` (the rule and the "
                 "lookup table of FIRST's CVSS v4.0 reference calculator). To check: read GitHub's displayed "
                 "CVSS v4 score on each advisory page (github.com/advisories/<GHSA>) and compare. The calculator was also "
                 f"compared with every CVSS v4 base score in the raw NVD records: {len(pairs):,} metrics, {len(diff)} differing.", "",
                 "| GHSA | vector (as in the advisory) | computed score | category | GitHub's displayed score (review) | agrees |",
                 "| --- | --- | --- | --- | --- | --- |"]
        lines += [f"| {g} | `{v}` | {s:.1f} | {category(s)} |  |  |" for g, v, s in sample]
        if lit:
            lines += ["", "Also the advisory that the code names (GHSA-r75f-5x8p-qvmc), the advisory of a KEV row:", "",
                      "| GHSA | vector | computed score | category |", "| --- | --- | --- | --- |",
                      f"| {lit[0][0]} | `{lit[0][1]}` | {lit[0][2]:.1f} | {category(lit[0][2])} |"]
        SAMPLE_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"written {SAMPLE_MD} ({SAMPLE_MD.stat().st_size:,} B)")
    for g, v, s in sample:
        print(f"    sample {g}: {v} -> {s} ({category(s)})")
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--register-agreement", action="store_true",
                    help="run the validation and register check.cvss4.nvd_scores_agree")
    a = ap.parse_args()
    __import__("study_common").require_inputs(*(["cvss4_tables"] if a.check or a.register_agreement else []),
                                              "advisory_revisions")
    if a.register_agreement:
        fails = validate(write_sample=False)
        if fails:
            stop(f"{fails} check(s) failed; nothing registered")
        from study_common import register_cells
        k = "check.cvss4.nvd_scores_agree"
        src = ("scripts/38_cvss4.py validate(): the NVD CVSS 4.0 base scores in the raw NVD records "
               f"(data/raw/nvd), {VALID['scored']:,} scored, each against the score computed from its vector by "
               f"cvss4_score (FIRST's reference tables, cvss4_tables); {VALID['differ']} differ")
        out, new, ver = register_cells([(k, VALID["agree"], "count", f"{VALID['agree']:,}")], TABLE, SCRIPT,
                                       dt.datetime.now(UTC).isoformat(), inputs=["cvss4_tables", "nvd_cve"],
                                       rules={k: ("source", src)})
        print(f"registered {out[0][0]} = {out[0][3]} (appended {new}, versioned {ver}); source: {src}")
        disk_report(0)
        sys.exit(0)
    if a.check:
        if not OUT.exists():
            stop(f"{OUT} missing")
        fails = validate(write_sample=False)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    man = download()
    built_at = dt.datetime.now(UTC)
    rows = parse_js()
    cnt = collections.Counter(r["table"] for r in rows)
    print(f"parsed rows: {dict(cnt)}")
    import pyarrow as pa
    import pyarrow.parquet as pq
    for r in rows:
        r["source_sha256"] = man["files"][r["source_file"]]["sha256"]
        r["built_at"] = built_at
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(rows), tmp, compression="zstd")
    tmp.replace(OUT)
    fails = validate(write_sample=True)
    n, cs = table_fingerprint(OUT)
    print(f"output {OUT}: {n:,} rows, {OUT.stat().st_size:,} B, content checksum {cs}")
    if fails:
        disk_report(OUT.stat().st_size)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    append_build_log(TABLE, SCRIPT, n, OUT.stat().st_size, built_at,
                     {"source": "FIRST CVSS v4.0 reference calculator and specification page", "spec_url": SPEC_URL,
                      "files": man["files"], "robots": man["robots"], "rows_by_table": dict(cnt)})
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(OUT.stat().st_size + sum(f["bytes"] for f in man["files"].values()))


if __name__ == "__main__":
    main()
