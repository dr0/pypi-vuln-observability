"""Build advisory_revisions from the advisory repository history.

Run:   python -B scripts\\02_parse_advisory_history.py
Check: ... --check   (checks on the existing table; the HEAD checks need the clone
                      and print SKIPPED without it, since the clone is archived;
                      the table compared with the first build; with the clone it writes results/stage_a_counts.json and adds the reference key to results/cutoff_dates.json when absent; it writes results/001_published_after_modified.md when that file is absent and rows have published later than modified)
Force: ... --force   (rebuild and overwrite advisory_revisions.parquet only)

Population (advisory_revisions): one row per (advisory, commit)
for advisories that name a PyPI package at any revision, plus every advisory
whose CVE alias appears in such an advisory at any revision.

Method. `git log --raw --no-renames` over `advisories/` lists, for every
non-merge commit, each file it added or modified with the new blob sha. Each
blob is read with `git cat-file --batch` (same bytes as `git show sha:path`,
one long-running process instead of one per file). Streamed: one commit at a
time, nothing raw held in memory.
  Pass 1 parses every revision and keeps, per GHSA id, whether any revision
  names PyPI and the union of its CVE aliases.
  Pass 2 re-walks the log and writes a row for every revision of an advisory
  in the population.
Deletions (status D) have no file content and give no row; they are counted.

Checks that must be 0:
  - GHSA ids in the population with zero revisions, and ids in the table outside it (in a build)
  - rows with published or modified null; duplicate (ghsa_id, commit_sha) rows; invalid GHSA ids; JSON parse
    failures in the population (in a build); a list file that differs from the table
  - with the clone: advisories at HEAD naming PyPI absent from the table, and a reviewed count outside 2% of
    the site's reference count; with --check: the table against the first build (rows and content checksum)
  - rows of advisories with t_pub in 2023-01-01 to V2026 with published later
    than modified (t_pub here is the GHSA-only rule of script 03, the
    earliest published or nvd_published_at over revisions at or before V2026).
    Rows of other advisories are reported as a count with the list file.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import (
    heavy_job_guard,  # noqa: E402
    CLONE, PARQUET, RESULTS, UTC, append_build_log, assert_unchanged, disk_report,
    normalise_pypi, other_tables_snapshot, parse_ts, register_view, stop, table_fingerprint,
)

TABLE = "advisory_revisions"
OUT = PARQUET / f"{TABLE}.parquet"
SCRIPT = "scripts/02_parse_advisory_history.py"
REVIEWED = "advisories/github-reviewed/"
UNREVIEWED = "advisories/unreviewed/"
PYPI = "PyPI"
CVSS_TYPES = {"CVSS_V2", "CVSS_V3", "CVSS_V4"}
GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
PROGRESS_EVERY = 5000
ZERO = "0" * 40
# Live sidebar of github.com/advisories, read after the 2026 cut-off
REFERENCE_KEY = "reference_counts_site"
REFERENCE_COUNTS = {"read": "after the 2026 cut-off", "source": "github.com/advisories sidebar, accessed by the authors",
                    "github_reviewed": 37749, "pip_reviewed": 6846, "unreviewed": 367181}
FIRST_BUILD_FINGERPRINT = (29509, "c75c3cdbba518d82")
LIST_FILE = RESULTS / "001_published_after_modified.md"


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(CLONE), *args], capture_output=True,
                          text=True, check=True).stdout


# ---------------------------------------------------------------- streaming

def log_stream():
    """Yield (commit_sha, author_time, path, blob_sha, status) per changed file."""
    fmt = "%x01%H%x02%aI"
    cmd = ["git", "-C", str(CLONE), "-c", "core.quotepath=off", "log", "--full-history",
           "--no-renames", "--raw", "--no-abbrev", f"--format={fmt}", "--", "advisories/"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1 << 20)
    sha = atime = None
    for line in p.stdout:
        line = line.rstrip("\n")
        if not line:
            continue
        if line.startswith("\x01"):
            sha, atime = line[1:].split("\x02")
            yield ("COMMIT", sha, atime, None, None)
        elif line.startswith(":"):
            meta, path = line.split("\t", 1)
            parts = meta.split()
            yield ("FILE", sha, atime, path, (parts[3], parts[4]))
    p.stdout.close()
    if p.wait() != 0:
        stop(f"git log exited {p.returncode}")


class BlobReader:
    """Pipelined `git cat-file --batch`: a producer thread walks the log and
    requests blobs; the consumer reads the answers in the same order."""

    def __init__(self, want):
        self.want = want  # function(path, status) -> bool : read this blob?
        self.cat = subprocess.Popen(["git", "-C", str(CLONE), "cat-file", "--batch"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=1 << 20)
        self.q: queue.Queue = queue.Queue(maxsize=20000)
        self.err = None
        self.t = threading.Thread(target=self._produce, daemon=True)
        self.t.start()

    def _produce(self):
        try:
            for kind, sha, atime, path, extra in log_stream():
                if kind == "COMMIT":
                    self.q.put(("COMMIT", sha, atime, None, None, None))
                    continue
                blob, status = extra
                if self.want(path, status) and blob != ZERO:
                    self.cat.stdin.write(blob.encode() + b"\n")
                    self.cat.stdin.flush()
                    self.q.put(("BLOB", sha, atime, path, blob, status))
                else:
                    self.q.put(("SKIP", sha, atime, path, blob, status))
        except Exception as e:  # noqa: BLE001
            self.err = e
        finally:
            self.q.put(None)
            try:
                self.cat.stdin.close()
            except Exception:  # noqa: BLE001
                pass

    def _read_blob(self, blob):
        header = self.cat.stdout.readline().decode()
        parts = header.split()
        if len(parts) < 2 or parts[1] == "missing" or parts[0] != blob:
            stop(f"cat-file answer out of step for {blob}: {header!r}")
        size = int(parts[2])
        data = self.cat.stdout.read(size)
        self.cat.stdout.read(1)  # trailing LF
        return data

    def __iter__(self):
        while True:
            item = self.q.get()
            if item is None:
                break
            kind, sha, atime, path, blob, status = item
            data = self._read_blob(blob) if kind == "BLOB" else None
            yield kind, sha, atime, path, status, data
        if self.err:
            stop(f"log producer failed: {self.err!r}")
        self.cat.wait()


def is_advisory_file(path: str) -> bool:
    return path.endswith(".json") and (path.startswith(REVIEWED) or path.startswith(UNREVIEWED))


# ---------------------------------------------------------------- parsing

def pypi_entries(doc):
    return [a for a in (doc.get("affected") or [])
            if isinstance(a, dict) and (a.get("package") or {}).get("ecosystem") == PYPI]


def cve_aliases(doc):
    return [x for x in (doc.get("aliases") or []) if isinstance(x, str) and x.startswith("CVE-")]


def canonical_ranges(entries) -> str:
    """Canonical form of the PyPI affected ranges and versions.
    Per entry: normalised package name, ranges (type and events, events sorted),
    explicit versions (sorted), and GitHub's last_known_affected_version_range
    (GitHub's encoding of an open upper bound). Entries sorted. Order-only and
    whitespace differences therefore give the same signature."""
    canon = []
    for a in entries:
        name = normalise_pypi((a.get("package") or {}).get("name") or "")
        ranges = []
        for r in a.get("ranges") or []:
            ev = sorted(json.dumps(e, sort_keys=True, separators=(",", ":")) for e in (r.get("events") or []))
            ranges.append({"type": r.get("type"), "events": ev})
        ranges.sort(key=lambda x: json.dumps(x, sort_keys=True))
        versions = sorted(str(v) for v in (a.get("versions") or []))
        lkav = (a.get("database_specific") or {}).get("last_known_affected_version_range")
        canon.append({"package": name, "ranges": ranges, "versions": versions, "lkav": lkav})
    canon.sort(key=lambda x: json.dumps(x, sort_keys=True))
    return json.dumps(canon, sort_keys=True, separators=(",", ":"))


def compact(x) -> str:
    return json.dumps(x, separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------- pass 1

def pass1():
    print("pass 1: parse every advisory revision to find the population")
    t0 = time.time()
    pypi_any: set[str] = set()
    cves_of: dict[str, set[str]] = collections.defaultdict(set)
    ids_of_stem: dict[str, set[str]] = collections.defaultdict(set)
    eco = collections.Counter()
    n_commits = n_files = n_deleted = n_other = 0
    parse_fail: list[tuple[str, str, str]] = []
    pypi_like_variants = collections.Counter()

    def want(path, status):
        return is_advisory_file(path) and status != "D"

    for kind, sha, atime, path, status, data in BlobReader(want):
        if kind == "COMMIT":
            n_commits += 1
            if n_commits % PROGRESS_EVERY == 0:
                print(f"  pass 1: {n_commits:,} commits, {n_files:,} file revisions, "
                      f"{len(pypi_any):,} PyPI ids, {time.time() - t0:,.0f} s", flush=True)
            continue
        if kind == "SKIP":
            if status == "D":
                n_deleted += 1
            elif not is_advisory_file(path):
                n_other += 1
            continue
        n_files += 1
        try:
            doc = json.loads(data)
        except Exception as e:  # noqa: BLE001
            parse_fail.append((sha, path, repr(e)[:120]))
            continue
        gid = doc.get("id")
        stem = Path(path).stem
        ids_of_stem[stem].add(gid)
        for a in doc.get("affected") or []:
            e = (a.get("package") or {}).get("ecosystem")
            eco[e] += 1
            if isinstance(e, str) and e.lower() == "pypi" and e != PYPI:
                pypi_like_variants[e] += 1
        if pypi_entries(doc):
            pypi_any.add(gid)
        cves_of[gid].update(cve_aliases(doc))

    pypi_cves = set().union(*(cves_of[g] for g in pypi_any)) if pypi_any else set()
    linked = {g for g, cs in cves_of.items() if g not in pypi_any and cs & pypi_cves}
    population = pypi_any | linked
    stems = {s for s, ids in ids_of_stem.items() if ids & population}
    mism = sorted((s, sorted(map(str, ids))) for s, ids in ids_of_stem.items() if ids != {s})
    print(f"pass 1 done in {time.time() - t0:,.0f} s: {n_commits:,} commits touching advisories/, "
          f"{n_files:,} advisory file revisions read, {n_deleted:,} deletions (no content), "
          f"{n_other:,} other files under advisories/ skipped")
    print(f"  distinct GHSA ids seen: {len(cves_of):,}; naming PyPI at any revision: {len(pypi_any):,}; "
          f"linked by CVE alias only: {len(linked):,}; population: {len(population):,}")
    print(f"  CVE aliases of PyPI advisories (any revision): {len(pypi_cves):,}")
    print("  ecosystem strings in affected[] (file revisions x entries), top 25:")
    for e, c in eco.most_common(25):
        print(f"    {e!r}: {c:,}")
    print(f"  PyPI spelling variants (lower() == 'pypi' but not 'PyPI'): {dict(pypi_like_variants) or 'none'}")
    print(f"  file name stem differs from JSON id: {len(mism):,}")
    for s, ids in mism[:20]:
        print(f"    {s}: {ids}")
    print(f"  JSON parse failures (all revisions): {len(parse_fail):,}")
    for x in parse_fail[:20]:
        print(f"    {x}")
    return dict(population=population, stems=stems, n_commits=n_commits, n_files=n_files,
                n_deleted=n_deleted, parse_fail=parse_fail, pypi_any=pypi_any, linked=linked,
                mism=mism, variants=dict(pypi_like_variants))


# ---------------------------------------------------------------- pass 2

def schema():
    import pyarrow as pa
    ts = pa.timestamp("us", tz="UTC")
    return pa.schema([
        ("ghsa_id", pa.string()), ("commit_sha", pa.string()), ("commit_time", ts),
        ("file_path", pa.string()), ("reviewed", pa.bool_()),
        ("github_reviewed_at", ts), ("nvd_published_at", ts),
        ("published", ts), ("modified", ts), ("withdrawn", ts),
        ("cve_ids", pa.list_(pa.string())), ("affected_json", pa.string()),
        ("affected_packages", pa.list_(pa.string())), ("range_signature", pa.string()),
        ("severity_json", pa.string()), ("built_at", ts),
    ])


def pass2(p1, built_at, tmp: Path):
    import pyarrow as pa
    import pyarrow.parquet as pq

    print("pass 2: write rows for the population")
    t0 = time.time()
    stems, population = p1["stems"], p1["population"]
    sch = schema()
    writer = pq.ParquetWriter(tmp, sch, compression="zstd")
    buf = {k: [] for k in sch.names}
    n_rows = n_commits = 0
    parse_fail = []

    def flush():
        if buf["ghsa_id"]:
            writer.write_table(pa.Table.from_pydict(buf, schema=sch))
            for k in buf:
                buf[k].clear()

    def want(path, status):
        return is_advisory_file(path) and status != "D" and Path(path).stem in stems

    for kind, sha, atime, path, status, data in BlobReader(want):
        if kind == "COMMIT":
            n_commits += 1
            if n_commits % PROGRESS_EVERY == 0:
                print(f"  pass 2: {n_commits:,} commits, {n_rows:,} rows, {time.time() - t0:,.0f} s", flush=True)
            continue
        if kind != "BLOB":
            continue
        try:
            doc = json.loads(data)
        except Exception as e:  # noqa: BLE001
            parse_fail.append((sha, path, repr(e)[:120]))
            continue
        gid = doc.get("id")
        if gid not in population:
            continue
        ents = pypi_entries(doc)
        ds = doc.get("database_specific") or {}
        row = {
            "ghsa_id": gid, "commit_sha": sha, "commit_time": parse_ts(atime), "file_path": path,
            "reviewed": path.startswith(REVIEWED),
            "github_reviewed_at": parse_ts(ds.get("github_reviewed_at")),
            "nvd_published_at": parse_ts(ds.get("nvd_published_at")),
            "published": parse_ts(doc.get("published")), "modified": parse_ts(doc.get("modified")),
            "withdrawn": parse_ts(doc.get("withdrawn")),
            "cve_ids": cve_aliases(doc),
            "affected_json": compact(ents),
            "affected_packages": sorted({normalise_pypi((a.get("package") or {}).get("name") or "") for a in ents}),
            "range_signature": hashlib.sha256(canonical_ranges(ents).encode()).hexdigest(),
            "severity_json": compact(doc.get("severity") or []),
            "built_at": built_at,
        }
        for k, v in row.items():
            buf[k].append(v)
        n_rows += 1
        if len(buf["ghsa_id"]) >= 20000:
            flush()
    flush()
    writer.close()
    print(f"pass 2 done in {time.time() - t0:,.0f} s: {n_commits:,} commits, {n_rows:,} rows")
    return n_rows, parse_fail


# ---------------------------------------------------------------- checks

def readme_counts():
    """Look for advisory counts on the repository README at HEAD (no check calls it)."""
    try:
        text = git("show", "HEAD:README.md")
    except subprocess.CalledProcessError:
        return None, None, "README.md not found at HEAD"
    nums = {}
    for label, pat in [("reviewed", r"([\d,]+)\s+GitHub[- ]reviewed"), ("unreviewed", r"([\d,]+)\s+unreviewed")]:
        m = re.search(pat, text, flags=re.I)
        nums[label] = int(m.group(1).replace(",", "")) if m else None
    note = "counts found on README" if any(nums.values()) else "README at HEAD states no advisory counts"
    return nums.get("reviewed"), nums.get("unreviewed"), note


def head_pypi_ids():
    """Independent check: parse every advisory file at HEAD (reviewed and unreviewed)."""
    paths = [p for p in git("ls-tree", "-r", "--name-only", "HEAD", "--", "advisories/").splitlines()
             if is_advisory_file(p)]
    cat = subprocess.Popen(["git", "-C", str(CLONE), "cat-file", "--batch"],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    out = {"pypi": set(), "reviewed_ids": set(), "unreviewed_ids": set(), "n_files": len(paths)}

    def feed():
        for p in paths:
            cat.stdin.write(f"HEAD:{p}\n".encode())
        cat.stdin.close()

    th = threading.Thread(target=feed, daemon=True)
    th.start()
    for p in paths:
        hdr = cat.stdout.readline().split()
        data = cat.stdout.read(int(hdr[2]))
        cat.stdout.read(1)
        doc = json.loads(data)
        (out["reviewed_ids"] if p.startswith(REVIEWED) else out["unreviewed_ids"]).add(doc.get("id"))
        if pypi_entries(doc):
            out["pypi"].add(doc.get("id"))
    th.join()
    cat.wait()
    return out


def reference_counts() -> dict:
    """The site's reference counts (REFERENCE_COUNTS): written into results/cutoff_dates.json on first sight and
    compared with the file after (a difference stops); returns them."""
    p = RESULTS / "cutoff_dates.json"
    v = json.loads(p.read_text(encoding="utf-8"))
    if REFERENCE_KEY in v:
        if v[REFERENCE_KEY] != REFERENCE_COUNTS:
            stop(f"cutoff_dates.json {REFERENCE_KEY} differs from the counts in this script")
    else:
        v[REFERENCE_KEY] = REFERENCE_COUNTS
        p.write_text(json.dumps(v, indent=4) + "\n", encoding="utf-8")
        print(f"cutoff_dates.json: {REFERENCE_KEY} added")
    return v[REFERENCE_KEY]


def run_checks(p1=None, parse_fail2=None) -> int:
    import duckdb
    con = duckdb.connect()
    con.execute("set TimeZone='UTC'")
    t = f"read_parquet('{OUT.as_posix()}')"
    fails = 0

    def check(name, n, examples_sql=None):
        nonlocal fails
        status = "ok" if n == 0 else "FAIL"
        print(f"CHECK {name}: {n} [{status}]")
        if n and examples_sql:
            for r in con.execute(examples_sql).fetchall():
                print(f"    {r}")
        if n:
            fails += 1

    n_rows, n_ids = con.execute(f"select count(*), count(distinct ghsa_id) from {t}").fetchone()
    print(f"table {OUT}: {n_rows:,} rows, {n_ids:,} distinct GHSA ids")

    ids_in_table = {r[0] for r in con.execute(f"select distinct ghsa_id from {t}").fetchall()}
    if p1 is not None:
        missing = sorted(p1["population"] - ids_in_table)
        check("population GHSA ids with zero revisions", len(missing))
        for g in missing[:20]:
            print(f"    {g}")
        extra = ids_in_table - p1["population"]
        check("GHSA ids in table outside the population", len(extra))
    else:
        print("CHECK population GHSA ids with zero revisions: needs pass 1; covered by the HEAD check below in --check mode")

    tpub = (f"(select ghsa_id, least(min(published), min(nvd_published_at)) t_pub from {t} "
            f"where commit_time <= {Ru.V2026_SQL} group by ghsa_id)")
    win = (f"p.t_pub >= {Ru.STUDY_START_SQL} and p.t_pub <= {Ru.V2026_SQL}")
    n_win = con.execute(
        f"select count(*) from {t} r join {tpub} p using (ghsa_id) where r.published > r.modified and {win}").fetchone()[0]
    check("rows with published later than modified, advisories with t_pub in 2023-01-01 to V2026", n_win,
          f"select r.ghsa_id, r.commit_sha, r.published, r.modified, p.t_pub from {t} r join {tpub} p using (ghsa_id) "
          f"where r.published > r.modified and {win} limit 20")
    n_sup = con.execute(
        f"select count(*) from {t} r left join {tpub} p using (ghsa_id) where r.published > r.modified "
        f"and (p.t_pub is null or p.t_pub >= {Ru.STUDY_START_SQL})").fetchone()[0]
    print(f"  same rows, wider population (t_pub from 2023-01-01 with no upper bound, or no revision to V2026): {n_sup}")
    n_pm, n_pm_adv = con.execute(
        f"select count(*), count(distinct ghsa_id) from {t} where published > modified").fetchone()
    print(f"REPORTED rows with published later than modified, all advisories (property of the source): "
          f"{n_pm:,} rows in {n_pm_adv:,} advisories; list: results/{LIST_FILE.name}")
    if n_pm:
        lst = con.execute(
            f"with r as (select *, epoch(published - modified) / 86400.0 gap from {t}), "
            f"l as (select ghsa_id, published > modified at_latest from {t} "
            f"where commit_time <= {Ru.V2026_SQL} "
            f"qualify row_number() over (partition by ghsa_id order by commit_time desc, commit_sha desc) = 1) "
            f"select r.ghsa_id, count(*) n_rows, any_value(r.reviewed), min(r.published)::date, "
            f"round(max(r.gap), 2), min(r.commit_time)::date, max(r.commit_time)::date, "
            f"coalesce(any_value(l.at_latest), false) "
            f"from r left join l using (ghsa_id) where r.published > r.modified group by r.ghsa_id order by r.ghsa_id").fetchall()
        lines = ["| ghsa_id | rows | reviewed | published (first) | max days published after modified | first commit | last commit | still at latest revision to V2026 |",
                 "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        lines += ["| " + " | ".join(str(x) for x in r) + " |" for r in lst]
        text = ("# Revisions with published later than modified\n\n"
                f"Population: advisory_revisions, all {n_rows:,} rows. Rows failing: {n_pm:,}, in {len(lst):,} advisories "
                f"(one line each below). Written by {SCRIPT}.\n\n" + "\n".join(lines) + "\n")
        if not LIST_FILE.exists():
            LIST_FILE.write_text(text, encoding="utf-8")
            print(f"    list written: {LIST_FILE.name} ({len(lst):,} advisories)")
        else:
            same = LIST_FILE.read_text(encoding="utf-8") == text
            check(f"list file {LIST_FILE.name} differs from the table", int(not same))
            if same:
                print(f"    list file {LIST_FILE.name} unchanged ({len(lst):,} advisories)")
    check("rows with published null", con.execute(f"select count(*) from {t} where published is null").fetchone()[0])
    check("rows with modified null", con.execute(f"select count(*) from {t} where modified is null").fetchone()[0])
    check("duplicate (ghsa_id, commit_sha) rows",
          con.execute(f"select coalesce(sum(c - 1), 0) from (select count(*) c from {t} group by ghsa_id, commit_sha having c > 1)").fetchone()[0],
          f"select ghsa_id, commit_sha, list(file_path) from {t} group by ghsa_id, commit_sha having count(*) > 1 limit 20")
    check("rows with an invalid GHSA id",
          sum(1 for g in ids_in_table if not (isinstance(g, str) and GHSA_RE.match(g))))
    if parse_fail2 is not None:
        check("JSON parse failures in the population", len(parse_fail2))
        for x in parse_fail2[:20]:
            print(f"    {x}")

    readme_rev = readme_unrev = None
    if CLONE.exists():
        h = head_pypi_ids()
        miss = sorted(h["pypi"] - ids_in_table)
        check("advisories at HEAD naming PyPI absent from the table", len(miss))
        for g in miss[:20]:
            print(f"    {g}")
        n_rev, n_unrev = len(h["reviewed_ids"]), len(h["unreviewed_ids"])
        print(f"HEAD: {h['n_files']:,} advisory files; distinct GHSA ids reviewed {n_rev:,}, unreviewed {n_unrev:,}; "
              f"naming PyPI {len(h['pypi']):,}")
        ref = reference_counts()
        n_pypi_rev = len(h["pypi"] & h["reviewed_ids"])
        print(f"reference ({ref['source']}, read {ref['read']}) against the clone at HEAD:")
        counts = {"head_distinct_ghsa_reviewed": n_rev, "head_distinct_ghsa_unreviewed": n_unrev,
                  "head_ghsa_naming_pypi": len(h["pypi"]), "head_ghsa_naming_pypi_reviewed": n_pypi_rev,
                  "reference_key": REFERENCE_KEY}
        for label, mine, theirs, hard in [("github-reviewed", n_rev, ref["github_reviewed"], True),
                                          ("pip (clone: naming PyPI, both folders)", len(h["pypi"]), ref["pip_reviewed"], False),
                                          ("pip (clone: naming PyPI, reviewed folder)", n_pypi_rev, ref["pip_reviewed"], False),
                                          ("unreviewed", n_unrev, ref["unreviewed"], False)]:
            dev = abs(mine - theirs) / theirs
            print(f"  {label}: clone {mine:,}, site {theirs:,}, difference {mine - theirs:+,} ({dev:.2%})"
                  f"{' (limit 2%)' if hard else ' (reported)'}")
            counts[f"relative_difference {label}"] = dev
            if hard:
                check("reviewed count outside 2% of the site reference count", int(dev > 0.02))
        (RESULTS / "stage_a_counts.json").write_text(json.dumps(counts, indent=2) + "\n", encoding="utf-8")
    else:
        print("CHECK HEAD coverage and the site's reference count: SKIPPED (clone not present)")
    con.close()
    print(f"checks failed: {fails}")
    return fails


def print_samples():
    import duckdb
    con = duckdb.connect()
    con.execute("set TimeZone='UTC'")
    t = f"read_parquet('{OUT.as_posix()}')"
    print("ten random rows (reservoir sample, seed 42):")
    rows = con.execute(
        f"select ghsa_id, commit_sha, commit_time, file_path, reviewed, published, modified, withdrawn, "
        f"cve_ids, affected_packages, left(range_signature, 12), left(affected_json, 160), left(severity_json, 100) "
        f"from {t} using sample reservoir(10 rows) repeatable (42)").fetchall()
    cols = ["ghsa_id", "commit_sha", "commit_time", "file_path", "reviewed", "published", "modified",
            "withdrawn", "cve_ids", "affected_packages", "range_sig_12", "affected_json[:160]", "severity_json[:100]"]
    for r in rows:
        print("  ---")
        for c, v in zip(cols, r):
            print(f"  {c}: {v}")
    con.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    heavy_job_guard("scripts/02_parse_advisory_history.py", "reads the advisory repository's git history, over 1 GB", streaming=True)

    if a.check:
        if not OUT.exists():
            stop(f"{OUT} missing")
        fails = run_checks()
        fp = table_fingerprint(OUT)
        same = fp == FIRST_BUILD_FINGERPRINT
        print(f"CHECK table equals the first build ({FIRST_BUILD_FINGERPRINT[0]:,} rows, content checksum "
              f"{FIRST_BUILD_FINGERPRINT[1]}): now {fp[0]:,} rows, checksum {fp[1]} [{'ok' if same else 'FAIL'}]")
        fails += 0 if same else 1
        if fails:
            disk_report(0)
            stop(f"{fails} check(s) failed; build_log not updated")
        if not CLONE.exists():   # the clone is archived (data/archive); its HEAD checks print SKIPPED
            print("HEAD checks not run: the clone is archived; the table equals the first build")
        # --check writes no build_log row (it appended one here before); run_checks() above writes stage_a_counts.json and cutoff_dates.json's key with the clone, and the list file when absent
        disk_report(0)
        sys.exit(0)

    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    if not CLONE.exists():
        stop(f"clone missing: {CLONE}")
    merges = int(git("rev-list", "--merges", "--count", "HEAD").strip())
    print(f"merge commits in history: {merges:,} (git log --full-history lists every non-merge commit touching advisories/)")
    head = git("rev-parse", "HEAD").strip()
    print(f"clone HEAD: {head}")

    before = other_tables_snapshot({TABLE})
    built_at = dt.datetime.now(UTC)
    p1 = pass1()
    tmp = OUT.with_suffix(".tmp")
    n_rows, parse_fail2 = pass2(p1, built_at, tmp)
    tmp.replace(OUT)
    nbytes = OUT.stat().st_size

    fails = run_checks(p1, parse_fail2)
    print_samples()
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    rows, cs = table_fingerprint(OUT)
    print(f"output {OUT}: {rows:,} rows, {nbytes:,} B, checksum {cs}")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    append_build_log(TABLE, SCRIPT, rows, nbytes, built_at,
                     {"advisory_database_head": head, "rows_checksum": cs})
    register_view(TABLE)
    register_view("build_log")
    disk_report(nbytes)


if __name__ == "__main__":
    main()
