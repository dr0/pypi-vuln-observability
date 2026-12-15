"""Security-related commits of the repositories of the selected packages, table code_sample_commits.

Run:   python -B scripts\\41_code_sample_commits.py
Check: ... --check   (checks on the existing table; clones nothing)
Force: ... --force   (rebuild code_sample_commits.parquet; clones already on disk are reused)
Extend: ... --extend  (every repository again, the author fields added; the earlier packages' rows checked unchanged
                       over the first run's columns)

For each selected row of code_sample: git clone --bare --filter=blob:none <repo_url> data\\raw\\code_sample\\git\\<package>.git
(github.com robots.txt read by scripts/39_code_sample.py; only the commit log is read, never the tree), then
git log HEAD --format=<hash, author time, author date, author name, author e-mail, subject, body> of the default
branch (HEAD of the bare clone). Commits with an author date (from the author time) from 2023-01-01 00:00:00 to 2026-10-31 23:59:59 UTC are kept (git's --since filters on the committer
date, so the filter is applied here on the author date).
Keywords (case-insensitive, subject or body): security, vulnerab, CVE-, GHSA-, exploit, injection, XSS, traversal,
overflow, sanitiz, unsafe, denial of service, ReDoS, CWE-, hardening.

code_sample_commits: one row per (package, commit in the period): package, stratum, repo_url, commit_hash,
author_date, subject, body, matched (bool), keywords (the keywords found), author_name, author_email, built_at.

Checks that must be 0: selected repositories without a log; commits dated outside the period; keyword matches not
reproduced by a second pass (lower-cased substring search, not the regular expression); packages with a commit twice;
in a build, clones that failed, and with --extend the earlier packages' rows changed over the first run's columns.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import (  # noqa: E402
    PARQUET, RAW, UTC, append_build_log, current_build_log, disk_report, duck, heavy_job_guard, parse_ts, register_view,
    stop, table_fingerprint,
)

SCRIPT = "scripts/41_code_sample_commits.py"
TABLE = "code_sample_commits"
OUT = PARQUET / f"{TABLE}.parquet"
GIT = RAW / "code_sample" / "git"
START = Ru.STUDY_START
END = Ru.V2026
KEYWORDS = ["security", "vulnerab", "CVE-", "GHSA-", "exploit", "injection", "XSS", "traversal", "overflow", "sanitiz",
            "unsafe", "denial of service", "ReDoS", "CWE-", "hardening"]
KW_RE = re.compile("|".join(re.escape(k) for k in KEYWORDS), re.I)
ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def keywords_re(text: str) -> list:
    found = {m.group(0).lower() for m in KW_RE.finditer(text)}
    return sorted(k for k in KEYWORDS if k.lower() in found)


def keywords_sub(text: str) -> list:
    """The second pass: plain lower-cased substring search per keyword."""
    low = text.lower()
    return sorted(k for k in KEYWORDS if k.lower() in low)


def clone(url: str, dest: Path) -> tuple[bool, str]:
    if dest.exists():
        p = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, env=ENV)
        if p.returncode == 0:
            return True, "reused"
        import shutil
        import stat as _st
        shutil.rmtree(dest, onerror=lambda f, x, e: (os.chmod(x, _st.S_IWRITE), f(x)))   # a partial clone of this script
    p = subprocess.run(["git", "clone", "--bare", "--filter=blob:none", "--quiet", url, str(dest)], capture_output=True,
                       text=True, env=ENV, timeout=3600)
    return p.returncode == 0, (p.stderr or "")[-300:]


def log(dest: Path) -> list:
    # the author time as epoch seconds (%at), exact whatever offset the commit carries; a few commits carry a
    # malformed offset in %aI (for example +518:00), counted in BAD_ISO
    fmt = "%H%x1f%at%x1f%aI%x1f%an%x1f%ae%x1f%s%x1f%b%x1e"
    p = subprocess.run(["git", "-C", str(dest), "log", "HEAD", f"--format={fmt}", "--no-color"], capture_output=True,
                       env=ENV)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode("utf-8", "replace")[-300:])
    out = []
    for rec in p.stdout.decode("utf-8", "replace").split("\x1e"):
        rec = rec.strip("\n")
        if not rec:
            continue
        h, at, ai, an, ae, subj, body = (rec.split("\x1f") + [""] * 7)[:7]
        try:
            parse_ts(ai.strip())
        except ValueError:
            BAD_ISO.append((dest.name, h.strip(), ai.strip()))
        ad = dt.datetime.fromtimestamp(int(at.strip()), UTC) if at.strip().lstrip("-").isdigit() else None
        out.append((h.strip(), ad, subj, body, an, ae))
    return out


BAD_ISO: list = []


BOT_RE = re.compile(r"dependabot|renovate|pre-commit-ci|github-actions", re.I)


def bot(r) -> bool:
    """Variant (a): author name or e-mail naming dependabot, renovate, pre-commit-ci or github-actions, or a
    subject starting with "bump" (any case) or "[pre-commit.ci]"."""
    subj = (r.get("subject") or "").lstrip()
    return bool(BOT_RE.search(r.get("author_name") or "") or BOT_RE.search(r.get("author_email") or "")
                or subj.lower().startswith("bump") or subj.startswith("[pre-commit.ci]"))


def run_checks(con) -> int:
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    t = P(TABLE)
    sel = {r[0] for r in con.execute(f"select package from {P('code_sample')} where status = 'selected'").fetchall()}
    logged = {r[0] for r in con.execute(f"select distinct package from {t}").fetchall()} | set(LOGGED_EMPTY)
    check(f"repositories without a log (of {len(sel)})", len(sel - logged))
    check("commits dated outside the period", con.execute(
        f"select count(*) from {t} where author_date < timestamptz '{START.isoformat()}' or author_date > "
        f"timestamptz '{END.isoformat()}'").fetchone()[0])
    bad = sum(1 for subj, body, kw in con.execute(f"select subject, body, keywords from {t}").fetchall()
              if keywords_sub((subj or "") + "\n" + (body or "")) != sorted(kw or []))
    check("keyword matches not reproduced by the second pass", bad)
    check("(package, commit) rows twice", con.execute(
        f"select count(*) - count(distinct (package, commit_hash)) from {t}").fetchone()[0])
    print(f"checks failed: {fails}")
    return fails


LOGGED_EMPTY: set = set()


def main():
    global LOGGED_EMPTY
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--extend", action="store_true", help="every repository again, author fields added; "
                    "the earlier packages' rows checked unchanged over the first run's columns")
    a = ap.parse_args()
    con = duck()
    if "code_sample" not in current_build_log():
        stop("code_sample has no build_log row")
    if a.check:
        bl = current_build_log().get(TABLE)
        import json as _j
        LOGGED_EMPTY = set(_j.loads(bl["input_checksums"]).get("repositories_with_no_commit_in_period", [])) if bl else set()
        sys.exit(2 if run_checks(con) else 0)
    if OUT.exists() and not (a.force or a.extend):
        stop(f"{OUT} exists; use --check, --extend, or --force to rebuild")
    cols_first_run = "package, stratum, repo_url, commit_hash, author_date, subject, body, matched, keywords"
    old_pk = ({r[0] for r in con.execute(f"select distinct package from {P(TABLE)}").fetchall()}
              if (a.extend and OUT.exists()) else set())
    fp_before = (str(con.execute(f"select (coalesce(sum(hash(t)::hugeint), 0) % 18446744073709551616)::ubigint from "
                                 f"(select {cols_first_run} from {P(TABLE)}) t").fetchone()[0]) if old_pk else None)
    heavy_job_guard(SCRIPT, "a bare clone per selected repository, read as a stream of commits", streaming=True)
    GIT.mkdir(parents=True, exist_ok=True)
    sel = con.execute(f"select package, stratum, repo_url from {P('code_sample')} where status = 'selected' "
                      f"order by stratum, draw_order").fetchall()
    built_at = dt.datetime.now(UTC)
    rows, failed, all_commits = [], [], {}
    for pkg, st, url in sel:
        dest = GIT / f"{pkg}.git"
        ok, msg = clone(url, dest)
        if not ok:
            failed.append((pkg, url, msg))
            print(f"    {st} {pkg}: clone failed {msg}")
            continue
        commits = log(dest)
        all_commits[pkg] = len(commits)
        n_in = n_m = 0
        for h, ad, subj, body, an, ae in commits:
            if ad is None or ad < START or ad > END:
                continue
            kw = keywords_re((subj or "") + "\n" + (body or ""))
            rows.append({"package": pkg, "stratum": st, "repo_url": url, "commit_hash": h, "author_date": ad,
                         "subject": subj, "body": body, "matched": bool(kw), "keywords": kw, "author_name": an,
                         "author_email": ae, "built_at": built_at})
            n_in += 1
            n_m += bool(kw)
        if n_in == 0:
            LOGGED_EMPTY.add(pkg)
        print(f"    {st} {pkg}: {len(commits):,} commits on HEAD, {n_in:,} in the period, {n_m:,} matching ({msg})")
    import pyarrow as pa
    import pyarrow.parquet as pq
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(rows), tmp, compression="zstd")
    tmp.replace(OUT)
    fails = run_checks(con)
    if old_pk:
        fp_after = str(con.execute(f"select (coalesce(sum(hash(t)::hugeint), 0) % 18446744073709551616)::ubigint from "
                                   f"(select {cols_first_run} from {P(TABLE)} where package in (select unnest(?))) t",
                                   [sorted(old_pk)]).fetchone()[0])
        same = fp_after == fp_before
        print(f"CHECK rows of the earlier run changed over the columns ({len(old_pk)} packages; content "
              f"checksum {fp_before} before, {fp_after} after): {0 if same else 1} [{'ok' if same else 'FAIL'}]")
        fails += 0 if same else 1
    print(f"REPORTED commits whose ISO author date does not parse (author time taken from %at): {len(BAD_ISO)} {BAD_ISO[:10]}")
    print(f"matching commits made by bots under variant (a): {sum(1 for r in rows if r['matched'] and bot(r))} of "
          f"{sum(1 for r in rows if r['matched'])}")
    if failed:
        print(f"CHECK clones failed: {len(failed)} [FAIL] {failed}")
        fails += 1
    kwc = collections.Counter(k for r in rows for k in r["keywords"])
    print(f"keywords found (commits): {dict(kwc.most_common())}")
    n, cs = table_fingerprint(OUT)
    gb = sum(f.stat().st_size for f in GIT.rglob("*") if f.is_file())
    print(f"output {OUT}: {n:,} rows, {OUT.stat().st_size:,} B, content checksum {cs}; clones on disk {gb:,} B")
    if fails:
        disk_report(OUT.stat().st_size + gb)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    head = {}
    for pkg, st, url in sel:
        p = subprocess.run(["git", "-C", str(GIT / f"{pkg}.git"), "rev-parse", "HEAD"], capture_output=True, text=True, env=ENV)
        head[pkg] = p.stdout.strip()
    append_build_log(TABLE, SCRIPT, n, OUT.stat().st_size, built_at,
                     {"code_sample": table_fingerprint(PARQUET / "code_sample.parquet")[1], "keywords": KEYWORDS,
                      "period": [START.isoformat(), END.isoformat()], "head_commits": head,
                      "commits_on_head": all_commits, "repositories_with_no_commit_in_period": sorted(LOGGED_EMPTY),
                      "clone_bytes": gb})
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(OUT.stat().st_size + gb)


if __name__ == "__main__":
    main()
