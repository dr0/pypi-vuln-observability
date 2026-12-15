"""The inspection's draw: silent and examined packages drawn from the top 1,000 by reach at V2026, 150 per group,
the paper's draw; a first run draws 40 per group, and --extend 150 continues it to 150.

Run:   python -B scripts\\39_code_sample.py
Check: ... --check   (checks on the existing table; requests nothing)
Force: ... --force   (rebuild code_sample.parquet; sdists already on disk with the right SHA-256 are not fetched again)
Extend: ... --extend N  (continue the draw, same seed and order, to N per stratum; the earlier rows
                         kept and checked unchanged; also builds code_sample_population for variant (b))

Definitions (code_sample):
  population   the 1,000 packages of highest n_dependents_transitive at the V2026 snapshot (the top-1,000 set of
               never_examined, recomputed from dependents; ties at the 1,000th included)
  stratum S    silent: no advisory names the package at any revision at or before V2026 (advisory_revisions)
  stratum E    examined: the package is named at the latest revision of an advisory of advisories_latest that is
               not withdrawn and was reviewed by V2026 (t_map at or before V2026). Skip reasons, in the order tested: no V2026 release; no sdist at the V2026 release;
               sdist above 100 MB; no GitHub URL; repository gone (git ls-remote fails); repository archived
               (the repository page says so); no Python file in the material (Python files whose path segments
               include none of test, tests, testing, docs, examples, benchmarks)
The sdists of the qualifying candidates are downloaded here (streaming, to data\\raw\\code_sample\\sdist\\, SHA-256 checked
against PyPI's digest), because the last skip reason needs the file; scripts/40_code_sample_bandit.py verifies and does not fetch again.
robots.txt of files.pythonhosted.org and github.com is read first and stored in build_log. The requests to pypi.org call
PyPI's documented JSON API (https://docs.pypi.org/api/json/); pypi.org's robots.txt disallows /pypi/*/json for crawlers.
The paper's draw of 150 per group is --extend 150 (a first run with --extend draws the same packages in the same order).

code_sample: one row per candidate examined, selected or skipped: package, stratum, reach, draw_order, status
(selected, skipped), skip_reason, release, sdist_file, sdist_url, sdist_bytes, sdist_sha256, repo_url,
n_material_py, built_at.

Checks that must be 0: selected rows other than the draw's size per stratum (40 for a first run, 150 after --extend 150); packages in both strata; S packages named in
advisories_latest; E packages without a reviewed, not withdrawn advisory in advisories_latest; selected sdists
above 100 MB; selected sdists of this run missing on disk or with a SHA-256 other than PyPI's; packages with more
than one row; with --extend, the earlier rows changed and code_sample_population rows other than the population.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import io
import random
import re
import subprocess
import os
import sys
import tarfile
import time
import urllib.robotparser
import zipfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import (  # noqa: E402
    PARQUET, RAW, UTC, V2026, append_build_log, current_build_log, disk_report, duck, heavy_job_guard, normalise_pypi,
    parse_ts, register_view, stop, table_fingerprint,
)

SCRIPT = "scripts/39_code_sample.py"
TABLE = "code_sample"
OUT = PARQUET / f"{TABLE}.parquet"
PROBE = RAW / "code_sample"
SDIST = PROBE / "sdist"
UA = os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)"   # set STUDY_USER_AGENT to your own contact
N_PER, SEED, MAX_BYTES = 40, 42, 100 * 10**6
EXCL = {"test", "tests", "testing", "docs", "examples", "benchmarks"}
GH_RE = re.compile(r"github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)", re.I)
GH_RESERVED = {"sponsors", "orgs", "apps", "marketplace", "features", "topics", "settings", "login", "about", "site"}
SLEEP = 0.5


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def robots(s) -> list:
    out = []
    for host, path in (("https://files.pythonhosted.org", "/packages/x/y/z.tar.gz"), ("https://github.com", "/psf/requests")):
        r = s.get(host + "/robots.txt", timeout=60)
        if r.status_code == 404:
            ok = True
        elif r.status_code == 200:
            rp = urllib.robotparser.RobotFileParser()
            rp.parse(r.text.splitlines())
            ok = rp.can_fetch(UA, host + path)
        else:
            ok = False
        print(f"robots.txt {host}: HTTP {r.status_code}; {path} allowed: {ok}")
        out.append({"host": host, "status": r.status_code, "path": path, "allowed": ok,
                    "sha256": hashlib.sha256(r.content).hexdigest()})
    if not all(x["allowed"] for x in out):
        stop("BLOCKED: robots.txt disallows a path; nothing downloaded")
    return out


def material(names) -> list:
    """Python files of an sdist member list whose path segments include none of the excluded names."""
    keep = []
    for n in names:
        p = PurePosixPath(n.replace("\\", "/"))
        if p.suffix != ".py" or ".." in p.parts:
            continue
        if any(seg.lower() in EXCL for seg in p.parts[:-1]):
            continue
        keep.append(n)
    return keep


def members(path: Path) -> list:
    if path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            return [i.filename for i in z.infolist() if not i.is_dir()]
    with tarfile.open(path) as t:
        return [m.name for m in t.getmembers() if m.isfile()]


def v2026_release(js):
    from packaging.version import InvalidVersion, Version
    best = None
    for ver, files in (js.get("releases") or {}).items():
        try:
            v = Version(ver)
        except InvalidVersion:
            continue
        if v.is_prerelease or v.is_devrelease:
            continue
        ok = [f for f in files if not f.get("yanked") and parse_ts(f.get("upload_time_iso_8601")) is not None
              and parse_ts(f["upload_time_iso_8601"]) <= V2026]
        if ok and (best is None or v > best[0]):
            best = (v, ver)
    return best[1] if best else None


def repo_url(info) -> str | None:
    cands = list((info.get("project_urls") or {}).values()) + [info.get("home_page") or ""]
    for u in cands:
        for o, r in GH_RE.findall(u or ""):
            if o.lower() in GH_RESERVED:
                continue
            r = re.sub(r"\.git$", "", r)
            if r:
                return f"https://github.com/{o}/{r}"
    return None


def archived(s, url) -> bool | None:
    r = s.get(url, timeout=60)
    if r.status_code == 404:
        return None
    return "This repository was archived by the owner" in r.text


def ls_remote(url) -> bool:
    try:
        p = subprocess.run(["git", "ls-remote", url, "HEAD"], capture_output=True, text=True, timeout=120,
                           env={**__import__("os").environ, "GIT_TERMINAL_PROMPT": "0"})
        return p.returncode == 0 and bool(p.stdout.strip())
    except subprocess.TimeoutExpired:
        return False


def download(s, url, path: Path, sha: str) -> int:
    if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == sha:
        return 0
    tmp = path.with_suffix(path.suffix + ".tmp")
    n = 0
    h = hashlib.sha256()
    with s.get(url, timeout=300, stream=True) as r:
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}")
        with open(tmp, "wb") as fh:
            for ch in r.iter_content(1 << 16):
                fh.write(ch)
                h.update(ch)
                n += len(ch)
    if h.hexdigest() != sha:
        tmp.unlink()
        raise RuntimeError("SHA-256 differs from PyPI's digest")
    tmp.replace(path)
    return n


def strata(con):
    dep = con.execute(f"select package, n_dependents_transitive from {P('dependents')} where snapshot_role = 'V2026' "
                      f"order by n_dependents_transitive desc, package").fetchall()
    thr = dep[999][1]
    top = [(p, n) for p, n in dep if n >= thr]
    named_any = {r[0] for r in con.execute(f"select distinct unnest(affected_packages) from {P('advisory_revisions')} "
                                           f"where commit_time <= timestamptz '{V2026.isoformat()}'").fetchall()}
    examined = {r[0] for r in con.execute(f"select distinct unnest(affected_packages) from {P('advisories_latest')} "
                                          f"where not withdrawn and t_map is not null and t_map <= timestamptz "
                                          f"'{V2026.isoformat()}'").fetchall()}
    S = sorted(p for p, n in top if p not in named_any)
    E = sorted(p for p, n in top if p in examined)
    neither = sorted(p for p, n in top if p in named_any and p not in examined)
    return dict(top), S, E, neither, thr


def run_checks(con, target: int = N_PER, new_only: set | None = None, e_exhausted: bool = False) -> int:
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    t = P(TABLE)
    for st in ("S", "E"):
        n = con.execute(f"select count(*) from {t} where stratum = '{st}' and status = 'selected'").fetchone()[0]
        if st == "E" and e_exhausted:
            left = con.execute(f"select count(*) from {t} where stratum = 'E'").fetchone()[0]
            print(f"stratum E: every candidate examined ({left}); selected {n}, fewer than {target}")
            n_e = len(strata(con)[2])
            check(f"E candidates not examined although fewer than {target} qualified", n_e - left)
        else:
            check(f"selected rows in stratum {st} minus {target}", n - target)
    check("packages in both strata", con.execute(f"select count(*) from (select package from {t} group by 1 "
                                                  f"having count(distinct stratum) > 1)").fetchone()[0])
    check("S packages named in advisories_latest (any advisory, latest revision)", con.execute(
        f"select count(*) from {t} where stratum = 'S' and package in (select distinct unnest(affected_packages) "
        f"from {P('advisories_latest')})").fetchone()[0])
    check("E packages without a reviewed, not withdrawn advisory in advisories_latest", con.execute(
        f"select count(*) from {t} where stratum = 'E' and package not in (select distinct unnest(affected_packages) "
        f"from {P('advisories_latest')} where not withdrawn and t_map <= timestamptz '{V2026.isoformat()}')").fetchone()[0])
    check("selected sdists above 100 MB", con.execute(
        f"select count(*) from {t} where status = 'selected' and sdist_bytes > {MAX_BYTES}").fetchone()[0])
    bad = 0
    if not SDIST.exists() or not any(SDIST.iterdir()):
        print("sdist folder empty or absent (the sdists may have been deleted after their checks); the sdist check is not run")
        new_only = set()
    for pkg, f, sha in con.execute(f"select package, sdist_file, sdist_sha256 from {t} where status = 'selected'").fetchall():
        if new_only is not None and pkg not in new_only:
            continue                     # rows of an earlier run: their sdists may have been deleted after their checks
        p = SDIST / f
        bad += 0 if p.exists() and hashlib.sha256(p.read_bytes()).hexdigest() == sha else 1
    check("selected sdists of this run missing on disk or with a SHA-256 other than PyPI's", bad)
    check("packages with more than one row", con.execute(
        f"select count(*) - count(distinct package) from {t}").fetchone()[0])
    print(f"checks failed: {fails}")
    return fails


def qualify(s, pkg, st, i, reach, built_at, cnt):
    """One candidate: its row (selected or skipped with the reason). cnt counts requests and bytes."""
    row = {"package": pkg, "stratum": st, "reach": int(reach[pkg]), "draw_order": i, "status": "skipped",
           "skip_reason": None, "release": None, "sdist_file": None, "sdist_url": None, "sdist_bytes": None,
           "sdist_sha256": None, "repo_url": None, "n_material_py": None, "built_at": built_at}
    try:
        r = s.get(f"https://pypi.org/pypi/{pkg}/json", timeout=60)
        cnt["req"] += 1
        time.sleep(SLEEP)
        if r.status_code != 200:
            row["skip_reason"] = f"no V2026 release (PyPI JSON HTTP {r.status_code})"
            return row
        ver = v2026_release(r.json())
        if ver is None:
            row["skip_reason"] = "no V2026 release"
            return row
        row["release"] = ver
        vj = s.get(f"https://pypi.org/pypi/{pkg}/{ver}/json", timeout=60).json()
        cnt["req"] += 1
        time.sleep(SLEEP)
        sd = [f for f in vj.get("urls") or [] if f.get("packagetype") == "sdist" and not f.get("yanked")
              and parse_ts(f.get("upload_time_iso_8601")) <= V2026]
        if not sd:
            row["skip_reason"] = "no sdist at the V2026 release"
            row["repo_url"] = repo_url(vj.get("info") or {})
            return row
        f0 = sorted(sd, key=lambda f: f["upload_time_iso_8601"])[0]
        row.update(sdist_file=f0["filename"], sdist_url=f0["url"], sdist_bytes=int(f0["size"]),
                   sdist_sha256=f0["digests"]["sha256"])
        url = repo_url(vj.get("info") or {})
        if f0["size"] > MAX_BYTES:
            row["skip_reason"] = "sdist above 100 MB"
            row["repo_url"] = url
            return row
        row["repo_url"] = url
        if url is None:
            row["skip_reason"] = "no GitHub URL"
            return row
        if not ls_remote(url):
            row["skip_reason"] = "repository gone (git ls-remote fails)"
            return row
        arc = archived(s, url)
        cnt["req"] += 1
        time.sleep(SLEEP)
        if arc is None:
            row["skip_reason"] = "repository gone (page HTTP 404)"
            return row
        if arc:
            row["skip_reason"] = "repository archived"
            return row
        path = SDIST / f0["filename"]
        cnt["bytes"] += download(s, f0["url"], path, f0["digests"]["sha256"])
        cnt["req"] += 1
        mat = material(members(path))
        row["n_material_py"] = len(mat)
        if not mat:
            row["skip_reason"] = "no Python file in the material"
            path.unlink()                      # a download of this run, inside data\raw\code_sample
            return row
        row["status"] = "selected"
        return row
    except Exception as e:                      # noqa: BLE001  a request that fails is a skip with its reason
        row["skip_reason"] = f"request failed: {type(e).__name__}"
        return row


def old_fingerprint(con, pkgs) -> str:
    """Content checksum of the rows of earlier runs (every column but built_at)."""
    return str(con.execute(f"select (coalesce(sum(hash(t)::hugeint), 0) % 18446744073709551616)::ubigint from "
                           f"(select * exclude (built_at) from {P(TABLE)} where package in (select unnest(?))) t",
                           [sorted(pkgs)]).fetchone()[0])


def population_repos(s, con, reach, S, E, rows, built_at, cnt):
    """code_sample_population (variant (b)): the repository of every population package, by the rule of
    code_sample; the rows already examined are reused, the others read from PyPI."""
    known = {r["package"]: r for r in rows if r["release"] is not None or r["skip_reason"] is not None}
    out = []
    Sset, Eset = set(S), set(E)
    for pkg in sorted(reach):
        st = "S" if pkg in Sset else "E" if pkg in Eset else "neither"
        k = known.get(pkg)
        if k is not None and (k["repo_url"] is not None or k["skip_reason"] in ("no V2026 release", "no GitHub URL")
                              or (k["skip_reason"] or "").startswith("no V2026 release")):
            out.append({"package": pkg, "reach": int(reach[pkg]), "stratum": st, "release": k["release"],
                        "repo_url": k["repo_url"], "source": "code_sample"})
            continue
        rel, url = None, None
        try:
            r = s.get(f"https://pypi.org/pypi/{pkg}/json", timeout=60)
            cnt["req"] += 1
            time.sleep(SLEEP)
            if r.status_code == 200:
                rel = v2026_release(r.json())
                if rel is not None:
                    vj = s.get(f"https://pypi.org/pypi/{pkg}/{rel}/json", timeout=60).json()
                    cnt["req"] += 1
                    time.sleep(SLEEP)
                    url = repo_url(vj.get("info") or {})
        except Exception:                       # noqa: BLE001  no repository known
            pass
        out.append({"package": pkg, "reach": int(reach[pkg]), "stratum": st, "release": rel, "repo_url": url, "source": "pypi"})
    by = collections.Counter((x["repo_url"] or "").lower() for x in out if x["repo_url"])
    for x in out:
        x["shared_repo"] = bool(x["repo_url"]) and by[x["repo_url"].lower()] > 1
        x["built_at"] = built_at
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--extend", type=int, default=None, help="continue the draw to N per stratum")
    a = ap.parse_args()
    con = duck()
    if a.check:
        bl = current_build_log().get(TABLE)
        import json as _j
        meta = _j.loads(bl["input_checksums"]) if bl else {}
        sys.exit(2 if run_checks(con, meta.get("target", N_PER), set(meta.get("new_packages", [])) or None,
                                 meta.get("e_exhausted", False)) else 0)
    if OUT.exists() and not (a.force or a.extend):
        stop(f"{OUT} exists; use --check, --extend N, or --force to rebuild")
    heavy_job_guard(SCRIPT, "over 100 PyPI and GitHub requests and the sdist downloads", streaming=True)
    import requests
    import pyarrow as pa
    import pyarrow.parquet as pq
    s = requests.Session()
    s.headers["User-Agent"] = UA
    rob = robots(s)
    reach, S, E, neither, thr = strata(con)
    print(f"population: {len(reach):,} packages (reach at or above {thr:,}); S {len(S):,}, E {len(E):,}, neither "
          f"{len(neither):,} (named only at earlier revisions, only by withdrawn or only by unreviewed advisories)")
    SDIST.mkdir(parents=True, exist_ok=True)
    built_at = dt.datetime.now(UTC)
    target = a.extend or N_PER
    old = pq.read_table(OUT).to_pylist() if (a.extend and OUT.exists()) else []
    old_pk = {r["package"] for r in old}
    fp_before = old_fingerprint(con, old_pk) if old else None
    rows, cnt, new_pk, e_exhausted = list(old), {"req": 0, "bytes": 0}, set(), False
    for st, pool in (("S", S), ("E", E)):
        order = list(pool)
        random.Random(SEED).shuffle(order)
        sel = sum(1 for r in old if r["stratum"] == st and r["status"] == "selected")
        start = max([r["draw_order"] for r in old if r["stratum"] == st], default=-1) + 1
        for i in range(start, len(order)):
            if sel >= target:
                break
            pkg = order[i]
            row = qualify(s, pkg, st, i, reach, built_at, cnt)
            rows.append(row)
            new_pk.add(pkg)
            if row["status"] == "selected":
                sel += 1
                print(f"    {st} {sel:3d} {pkg} {row['release']} {row['repo_url']} {row['sdist_bytes']:,} B, "
                      f"{row['n_material_py']} material files", flush=True)
        if sel < target:
            e_exhausted = e_exhausted or st == "E"
            print(f"stratum {st}: every candidate examined; {sel} qualified, fewer than {target}")
        print(f"stratum {st}: {sel} selected from {len([r for r in rows if r['stratum'] == st])} candidates", flush=True)
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(rows), tmp, compression="zstd")
    tmp.replace(OUT)
    print("skips by stratum and reason: " + str(dict(sorted(collections.Counter(
        (r["stratum"], r["skip_reason"]) for r in rows if r["status"] == "skipped").items()))))
    fails = run_checks(con, target, new_pk if old else None, e_exhausted)
    if old:
        fp_after = old_fingerprint(con, old_pk)
        same = fp_before == fp_after
        print(f"CHECK rows of the earlier run changed ({len(old_pk)} packages; content checksum {fp_before} before, "
              f"{fp_after} after): {0 if same else 1} [{'ok' if same else 'FAIL'}]")
        fails += 0 if same else 1
    popf = None
    if a.extend:
        pop = population_repos(s, con, reach, S, E, rows, built_at, cnt)
        popf = PARQUET / "code_sample_population.parquet"
        tmp = popf.with_suffix(".tmp")
        pq.write_table(pa.Table.from_pylist(pop), tmp, compression="zstd")
        tmp.replace(popf)
        shared = sorted(x["package"] for x in pop if x["shared_repo"])
        print(f"code_sample_population: {len(pop):,} packages; with a GitHub repository {sum(1 for x in pop if x['repo_url']):,}; "
              f"sharing a repository with another population package {len(shared):,}: {shared}")
        bad_pop = len(pop) - len(reach) + (len(pop) - len({x['package'] for x in pop}))
        print(f"CHECK code_sample_population rows other than the population, or packages twice: {bad_pop} [{'ok' if not bad_pop else 'FAIL'}]")
        fails += 1 if bad_pop else 0
    n, cs = table_fingerprint(OUT)
    print(f"output {OUT}: {n:,} rows, {OUT.stat().st_size:,} B, content checksum {cs}; requests {cnt['req']}")
    if fails:
        disk_report(cnt["bytes"])
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    append_build_log(TABLE, SCRIPT, n, OUT.stat().st_size, built_at,
                     {"robots": rob, "population": len(reach), "threshold": thr, "S": len(S), "E": len(E),
                      "neither": len(neither), "seed": SEED, "target": target, "new_packages": sorted(new_pk) if old else [],
                      "e_exhausted": e_exhausted, "earlier_rows_checksum": fp_before,
                      "dependents": table_fingerprint(PARQUET / "dependents.parquet")[1],
                      "advisory_revisions": table_fingerprint(PARQUET / "advisory_revisions.parquet")[1],
                      "advisories_latest": table_fingerprint(PARQUET / "advisories_latest.parquet")[1]})
    register_view(TABLE)
    if popf is not None:
        append_build_log("code_sample_population", SCRIPT, table_fingerprint(popf)[0], popf.stat().st_size, built_at,
                         {"code_sample": cs, "dependents": table_fingerprint(PARQUET / "dependents.parquet")[1]})
        register_view("code_sample_population")
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(cnt["bytes"])


if __name__ == "__main__":
    main()
