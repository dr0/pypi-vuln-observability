"""Shared paths and rules for the study scripts.

"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
try:   # the one rule for a key's versions lives in study_render, beside this file
    import study_render as _PR
except ImportError:   # loaded by path, with this folder not on sys.path
    import importlib.util as _ilu
    _sp = _ilu.spec_from_file_location("study_render", Path(__file__).resolve().with_name("study_render.py"))
    _PR = _ilu.module_from_spec(_sp)
    _sp.loader.exec_module(_PR)
    sys.modules["study_render"] = _PR
base_of, newest_key, next_key = _PR.base_of, _PR.newest_key, _PR.next_key

# ---------------------------------------------------------------- keys read
# The registry keys a script read before writing its keys. Every read of a key's newest version (study_render.newest_key,
# the one rule every reader goes through, and read_key below) is recorded here; write_registry writes, into the entry of
# each key the script wrote or recomputed in this process, the field input_keys: the reference "keys:N" of the sorted list
# of keys read, interned in the field "key_sets" of the entry registry.input_build_sets (rows [key], one key a
# row). A key the same process wrote or recomputed is not an input of its keys; a key
# with no entry is not recorded. The list is the reads up to the last registry write of the run (a superset of the reads
# before each key, the conservative side for the key-lineage check).
_KEYS_READ: dict = {}
_KEYS_WRITTEN: set = set()
KEY_SETS_FIELD = "key_sets"


RECORD_PINS_NAME = "RECORD_PINS.json"   # written by the release's build, at its root only


def release_pin(rel: str) -> str | None:
    """The value the release's RECORD_PINS.json pins for the file `rel`; in the repository there is no
    such file and the script's own pin applies (None)."""
    f = REPO / RECORD_PINS_NAME
    if not f.exists():
        return None
    pins = json.loads(f.read_text(encoding="utf-8"))
    e = pins.get(rel.replace("\\", "/"))
    return e["shipped"] if isinstance(e, dict) else None


def note_key_read(k: str) -> None:
    """Record a registry key the script read (as named: a base, or a pinned version)."""
    _KEYS_READ[k] = None


def read_key(reg: dict, k: str):
    """The shared read function: the entry of the newest version of k (None when absent), recorded
    as read (through study_render.newest_key's hook)."""
    return reg.get(newest_key(reg, k))


def mark_written(k: str) -> None:
    """A key this process wrote or recomputed (its base); write_registry stamps its input_keys."""
    _KEYS_WRITTEN.add(base_of(k))


def keys_read(reg: dict) -> list:
    """The keys this process read that have an entry in reg and that it did not itself write or recompute, sorted."""
    paused, _PR.READ_HOOK = _PR.READ_HOOK, None
    try:
        return sorted(k for k in _KEYS_READ if base_of(k) not in _KEYS_WRITTEN and newest_key(reg, k) in reg)
    finally:
        _PR.READ_HOOK = paused


def intern_keys(reg: dict, keys: list) -> str:
    """Store a sorted list of keys once, in the field key_sets of the entry SETS_KEY; return its reference "keys:N"."""
    e = reg.get(SETS_KEY)
    if e is None:
        intern_builds(reg, [])
        e = reg[SETS_KEY]
    ks = e.setdefault(KEY_SETS_FIELD, {})
    rows = [[k] for k in keys]
    for ref, v in ks.items():
        if v == rows:
            return ref
    ref = f"keys:{len(ks) + 1}"
    ks[ref] = rows
    return ref


def stamp_input_keys(reg: dict) -> int:
    """Write input_keys into the newest entry of every key this process wrote or recomputed.
    Returns the number of entries stamped."""
    if not _KEYS_WRITTEN:
        return 0
    paused, _PR.READ_HOOK = _PR.READ_HOOK, None
    try:
        ref = intern_keys(reg, keys_read(reg))
        n = 0
        for b in sorted(_KEYS_WRITTEN):
            nk = newest_key(reg, b)
            if nk in reg and isinstance(reg[nk], dict) and reg[nk].get("input_keys") != ref:
                reg[nk]["input_keys"] = ref
                n += 1
        return n
    finally:
        _PR.READ_HOOK = paused


def record_input_keys(path: Path | None = None) -> int:
    """For a run that recomputed its keys and wrote nothing else, stamp input_keys and write the
    registry (only when an entry changes). Returns the entries stamped."""
    p = path or (RESULTS / "registry.json")
    reg = json.loads(p.read_text(encoding="utf-8"))
    n = stamp_input_keys(reg)
    if n:
        write_registry(reg, p, stamp=False)
    return n


_PR.READ_HOOK = note_key_read

REPO = Path(__file__).resolve().parents[1]   # the repository, from this file's location
DATA = Path(os.environ.get("STUDY_DATA") or (REPO.parent / "data"))   # STUDY_DATA, default data/ beside it
RAW = DATA / "raw"
PARQUET = DATA / "parquet"
ARCHIVE = DATA / "archive"
DUCKDB_FILE = DATA / "study.duckdb"
RESULTS = REPO / "results"
OUTBOX = DATA
CLONE = RAW / "advisory-database"

UTC = dt.timezone.utc
V2023 = dt.datetime(2023, 12, 31, 23, 59, 59, tzinfo=UTC)
V2026 = dt.datetime(2026, 10, 31, 23, 59, 59, tzinfo=UTC)
# the horizon and every window that ends at a cut-off date end at
# 00:00 UTC of the next day. V2023 and V2026 stay the last second of the cut-off date for inclusion (a record time at or
# before V is the same set as a time before the end, the record times being whole seconds); every duration counted to a
# cut-off date (the horizon, a lag counted to the cut-off, a window's length or its last start) is counted to the end.
V2023_END = dt.datetime(2024, 1, 1, 0, 0, 0, tzinfo=UTC)
V2026_END = dt.datetime(2026, 11, 1, 0, 0, 0, tzinfo=UTC)
CUTOFF_END = {"V2023": V2023_END, "V2026": V2026_END}


def cutoff_end(vt: dt.datetime) -> dt.datetime:
    """00:00 UTC of the day after the cut-off date of the instant vt."""
    d = vt.astimezone(UTC).date() + dt.timedelta(days=1)
    return dt.datetime(d.year, d.month, d.day, tzinfo=UTC)


def p90_base_sql(dep: str, col: str = "n") -> str:
    """The 90th percentile and the percentile rank are taken over the
    packages with at least one dependent on that day; `dep` is a relation with the reach in column `col`."""
    return f"(select * from {dep} where {col} >= 1)"

# GitHub's score on its reviewed advisory, dated by the first revision of the advisory that
# carries a score: a CVSS vector (type CVSS_V2, CVSS_V3 or CVSS_V4 with a score string) in severity_json, on a revision that is
# reviewed (GitHub's score counts only on a reviewed advisory), committed at or before the 2026
# cut-off. The first score from any source is the earliest of this time and nvd_cve.first_cvss_time_any (the reporting
# organisation's and NIST's scores, from the NVD record and its history); one rule for 09, 25 and study_rules.
GITHUB_SCORE_TYPES = ("CVSS_V2", "CVSS_V3", "CVSS_V4")


def github_score_sql(revisions: str) -> str:
    """A subquery (ghsa_id, t_score_github) over the advisory_revisions read expression `revisions`."""
    types = ", ".join(f"'{t}'" for t in GITHUB_SCORE_TYPES)
    return (f"(select ghsa_id, min(commit_time) as t_score_github from {revisions} "
            f"where reviewed and commit_time <= timestamptz '{V2026.isoformat()}' "
            f"and len(list_filter(from_json(coalesce(severity_json, '[]'), '[{{\"type\":\"VARCHAR\",\"score\":\"VARCHAR\"}}]'), "
            f"x -> x.type in ({types}) and coalesce(x.score, '') <> '')) > 0 group by 1)")

DISK_STOP_BYTES = 25 * 10**9  # Stop if a step would exceed 25 GB
# the cap of results/registry.json; the registry stays append-only.
REGISTRY_CAP = 20_000_000

_NORM_RE = re.compile(r"[-_.]+")


def normalise_pypi(name: str) -> str:
    """PEP 503 normalisation."""
    return _NORM_RE.sub("-", name).lower()


def free_disk_bytes(path: Path = DATA) -> int:
    return shutil.disk_usage(str(path)).free


def disk_report(bytes_written: int) -> None:
    """Every step ends with bytes written and free disk."""
    print(f"bytes written: {bytes_written:,} B ({bytes_written / 1e9:.3f} GB)")
    print(f"free disk at {DATA}: {free_disk_bytes():,} B ({free_disk_bytes() / 1e9:.1f} GB)")


def stop(msg: str, code: int = 2) -> None:
    print(f"STOP: {msg}", file=sys.stderr)
    sys.exit(code)


LIFT_ENV = "STUDY_LIFT_STOP_RULES"
LIFTED: list[str] = []


def lifted_stop(msg: str, rule: str = "new keys only /") -> None:
    """The stop rules of the scripts that refuse changed values (the rule that no
    existing key may change, the rule "new keys only") are lifted for the controlled rerun: with the
    environment variable STUDY_LIFT_STOP_RULES=1 the stop is printed as lifted and the script goes on, writing new
    versions (register_cells' versioning; the before-copies and the number list keep the old values). Without it
    the script stops as before."""
    if os.environ.get(LIFT_ENV) == "1":
        LIFTED.append(msg)
        print(f"LIFTED (rule: {rule}): {msg}; the run goes on", flush=True)
        return
    stop(msg)


def sha256_lf(data: bytes) -> str:
    """SHA-256 of text with its line endings normalised to LF (CRLF read as LF), so that a
    checkout that writes CRLF hashes the same. Raw files keep their byte-for-byte hash (sha256_file)."""
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_ts(s):
    """Parse an RFC 3339 string into an aware UTC datetime; None stays None."""
    if s is None or s == "":
        return None
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    t = dt.datetime.fromisoformat(s)
    if t.tzinfo is None:
        t = t.replace(tzinfo=UTC)
    return t.astimezone(UTC)


def build_log_path() -> Path:
    return PARQUET / "build_log.parquet"


BUILD_LOG_DEFAULTS = {"restored": False, "restored_from": None, "checksum_content": None,
                      "checksum_full": None, "checksum_kind": None, "note": None}


def build_log_schema():
    import pyarrow as pa
    return pa.schema([
        ("table", pa.string()), ("script", pa.string()), ("rows", pa.int64()),
        ("bytes", pa.int64()), ("built_at", pa.timestamp("us", tz="UTC")),
        ("input_checksums", pa.string()),
        # columns added with the main fetch; rows written before it carry the defaults
        ("restored", pa.bool_()), ("restored_from", pa.string()),
        ("checksum_content", pa.string()), ("checksum_full", pa.string()),
        ("checksum_kind", pa.string()), ("note", pa.string()),
    ])


def read_build_log() -> list[dict]:
    """All build_log rows in file order, with the main-fetch columns filled by their defaults."""
    import pyarrow.parquet as pq
    p = build_log_path()
    if not p.exists():
        return []
    out = []
    for r in pq.read_table(p).to_pylist():
        for k, v in BUILD_LOG_DEFAULTS.items():
            r.setdefault(k, v)
        if r["restored"] is None:
            r["restored"] = False
        out.append(r)
    return out


MISSING_INPUT = "missing input table {}: download the inputs first (the README gives the steps)"


def missing_input(table: str) -> None:
    """One clear line and exit 2 when a table a script needs is not in the data folder."""
    print(MISSING_INPUT.format(table), file=sys.stderr)
    sys.exit(2)


def require_inputs(*tables: str) -> None:
    """Stop with missing_input on the first table whose Parquet file or current build_log row is absent."""
    log = current_build_log()
    for t in tables:
        if not (PARQUET / f"{t}.parquet").exists() or t not in log:
            missing_input(t)


class _BuildLog(dict):
    """Current_build_log()[table] for a table with no build (an empty data folder) stops with missing_input
    instead of a KeyError; .get() and `in` are unchanged."""
    def __missing__(self, key):
        missing_input(key)


def current_build_log() -> dict:
    """table -> its last build_log row that is not a restored row (the current build)."""
    return _BuildLog({r["table"]: r for r in read_build_log() if not r["restored"]})


def append_build_log(table: str, script: str, rows: int, nbytes: int,
                     built_at: dt.datetime, input_checksums: dict, *, path: Path | None = None,
                     checksum_kind: str = "build", note: str | None = None, restored: bool = False,
                     restored_from: str | None = None, checksum_content: str | None = None,
                     checksum_full: str | None = None) -> None:
    """Append one row to build_log (append-only).

    Earlier rows, including earlier rows of the same table, are kept unchanged and
    in order. Readers take the last row per table that is not restored as the
    current build (current_build_log()). A build row carries both the content
    checksum (every column but built_at) and the full checksum."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    if not restored and (checksum_content is None or checksum_full is None):
        p_t = path or (PARQUET / f"{table}.parquet")
        checksum_content = checksum_content or table_fingerprint(p_t)[1]
        checksum_full = checksum_full or table_fingerprint_full(p_t)[1]
    new = {"table": table, "script": script, "rows": rows, "bytes": nbytes,
           "built_at": built_at, "input_checksums": json.dumps(input_checksums, sort_keys=True),
           "restored": bool(restored), "restored_from": restored_from,
           "checksum_content": checksum_content, "checksum_full": checksum_full,
           "checksum_kind": checksum_kind, "note": note}
    schema = build_log_schema()
    p = build_log_path()
    rows_out = read_build_log()
    n_before = len(rows_out)
    rows_out.append(new)
    tmp = p.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(rows_out, schema=schema), tmp)
    os.replace(tmp, p)
    n_after = pq.read_metadata(p).num_rows
    if n_after != n_before + 1:
        raise SystemExit(f"STOP: build_log rows {n_before} before, {n_after} after an append; expected {n_before + 1}")


def _fingerprint(path: Path, exclude_built_at: bool) -> tuple[int, str]:
    import duckdb
    con = duckdb.connect()
    con.execute("set TimeZone='UTC'")
    src = f"read_parquet('{path.as_posix()}')"
    n = con.execute(f"select count(*) from {src}").fetchone()[0]
    cols = [r[0] for r in con.execute(f"describe select * from {src}").fetchall()]
    sel = f"(select * exclude (built_at) from {src})" if exclude_built_at and "built_at" in cols else src
    # order-independent checksum over every (kept) column of every row
    cs = con.execute(
        f"select (coalesce(sum(hash(t)::hugeint), 0) % 18446744073709551616)::ubigint from {sel} t"
    ).fetchone()[0]
    con.close()
    return int(n), f"{int(cs):x}"


def table_fingerprint(path: Path) -> tuple[int, str]:
    """Row count and the content checksum: every column except built_at.

    A rebuild with the same content gives the same checksum."""
    return _fingerprint(path, exclude_built_at=True)


def table_fingerprint_full(path: Path) -> tuple[int, str]:
    """Row count and the full checksum over every column, built_at included (the
    checksum written to build_log before the main fetch)."""
    return _fingerprint(path, exclude_built_at=False)


def other_tables_snapshot(exclude: set[str]) -> dict:
    out = {}
    if PARQUET.exists():
        for p in sorted(PARQUET.glob("*.parquet")):
            if p.stem in exclude or p.stem == "build_log":
                continue
            out[p.stem] = table_fingerprint(p)
    return out


def assert_unchanged(before: dict, after: dict) -> None:
    """Untouched tables must equal their previous values."""
    if before != after:
        for k in sorted(set(before) | set(after)):
            if before.get(k) != after.get(k):
                print(f"CHANGED untouched table {k}: {before.get(k)} -> {after.get(k)}")
        stop("an untouched table changed")
    print(f"untouched tables unchanged: {len(before)} ({', '.join(before) or 'none'})")


def duck():
    """In-memory DuckDB connection that prints times in UTC."""
    import duckdb
    con = duckdb.connect()
    con.execute("set TimeZone='UTC'")
    return con


_READ_OK: dict = {}


ID_COLS = ("cve_id", "ghsa_id", "link_ghsa_id", "shock_id")   # identifiers made canonical on read
LIST_ID_COLS = ("cve_ids",)


def canon_id_sql(x: str) -> str:
    """The canonical form of a CVE or GHSA identifier: a CVE id upper case and trimmed;
    a GHSA id trimmed with its prefix upper case and its body lower case (GHSA's own form, so not upper-cased whole);
    anything else trimmed."""
    return (f"(case when {x} is null then null when upper(trim({x})) like 'CVE-%' then upper(trim({x})) "
            f"when upper(trim({x})) like 'GHSA-%' then 'GHSA-' || lower(substr(trim({x}), 6)) else trim({x}) end)")


def canonical_select(path: Path) -> str:
    """The read expression of a Parquet file with every identifier column in canonical form, so that
    every join sees the canonical form whatever a future raw file holds; a file without such columns is read as is."""
    import pyarrow.parquet as _pq
    names = set(_pq.read_schema(path).names)
    rep = [f"{canon_id_sql(c)} as {c}" for c in ID_COLS if c in names]
    rep += [f"list_transform({c}, _x -> {canon_id_sql('_x')}) as {c}" for c in LIST_ID_COLS if c in names]
    src = f"read_parquet('{path.as_posix()}')"
    return f"(select * replace ({', '.join(rep)}) from {src})" if rep else src


def read_table(table: str) -> str:
    """The read_parquet expression of a table, after its content checksum
    (table_fingerprint) is compared with the checksum_content of its current build_log row. A mismatch, or a table with
    no build_log row, stops the process with both checksums. """
    p = PARQUET / f"{table}.parquet"
    if not p.exists():
        missing_input(table)   # one clear line, no path and no traceback
    st = p.stat()
    key = (table, st.st_size, st.st_mtime_ns)
    if key not in _READ_OK:
        row = current_build_log().get(table)
        if row is None:
            stop(f"read_table({table}): no build_log row for the table; its content cannot be checked")
        n, cs = table_fingerprint(p)
        if cs != row["checksum_content"]:
            stop(f"read_table({table}): content checksum {cs} ({n:,} rows) differs from build_log's current row "
                 f"{row['checksum_content']} ({row['rows']:,} rows, built {row['built_at']}); the table on disk is not "
                 f"the recorded build")
        _READ_OK[key] = cs
    return canonical_select(p)        # identifiers canonical on read


def verify_raw(path: Path, table: str, field: str) -> str:
    """A raw file is read only when its SHA-256 equals the one recorded in the current
    build_log row of `table`, in its input_checksums field `field` (a dotted path for nested fields). Stops on a
    mismatch or a missing record. Returns the SHA-256."""
    row = current_build_log().get(table)
    if row is None:
        stop(f"verify_raw({path.name}): table {table} has no build_log row")
    rec = json.loads(row["input_checksums"] or "{}")
    for part in field.split("."):
        rec = rec.get(part) if isinstance(rec, dict) else None
    if not rec:
        stop(f"verify_raw({path.name}): build_log row of {table} records no {field}")
    got = sha256_file(path)
    if got.lower() != str(rec).lower():
        stop(f"verify_raw({path.name}): SHA-256 {got} differs from the {field} recorded in {table}'s build_log row "
             f"{rec}")
    print(f"raw file {path.name}: SHA-256 equals {table}.{field} in build_log")
    return got


# ---------------------------------------------------------------- raw manifests

MANIFEST_NAME = "SHA256SUMS"
MANIFEST_EXCLUDE = {"nvd": {"_fetch_log.jsonl"}, "cvelist": set()}   # 05's request log is appended to; not a raw input


def _manifest_key(folder: Path) -> str:
    return "data\\raw\\" + folder.name


def manifest_files(folder: Path) -> list[str]:
    """The files a manifest of `folder` covers: every file in it (one level, the folders have no subfolders) except the
    manifest itself, temporary files and the listed exclusions; relative names, sorted."""
    ex = MANIFEST_EXCLUDE.get(folder.name, set()) | {MANIFEST_NAME}
    return sorted(p.name for p in folder.iterdir() if p.is_file() and p.name not in ex and not p.name.endswith(".tmp"))


def manifest_row(folder: Path) -> dict | None:
    """The newest build_log note row of table raw_manifest for the folder (file order)."""
    rows = [r for r in read_build_log() if r["table"] == "raw_manifest"
            and json.loads(r["input_checksums"] or "{}").get("folder") == _manifest_key(folder)]
    return rows[-1] if rows else None


def write_manifest(folder: Path, entries: dict, script: str, note: str, extra: dict) -> tuple[str, int]:
    """Write <folder>/SHA256SUMS (one line per file, `<sha256>  <relative name>`, sorted) and append a build_log note
    row (table raw_manifest) holding the manifest's own SHA-256 and its row count. Returns (sha256, rows)."""
    p = folder / MANIFEST_NAME
    tmp = p.with_name(MANIFEST_NAME + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        for name in sorted(entries):
            fh.write(f"{entries[name]}  {name}\n")
    os.replace(tmp, p)
    h = sha256_file(p)
    append_build_log("raw_manifest", script, len(entries), p.stat().st_size, dt.datetime.now(UTC),
                     {"folder": _manifest_key(folder), "manifest": MANIFEST_NAME, "manifest_sha256": h,
                      "rows": len(entries), "excluded": sorted(MANIFEST_EXCLUDE.get(folder.name, set())), **extra},
                     checksum_kind="note", note=note, checksum_content="none", checksum_full="none")
    return h, len(entries)


def load_manifest(folder: Path) -> dict:
    """name -> SHA-256 from <folder>/SHA256SUMS, after the manifest's own SHA-256 is compared with the newest
    raw_manifest row of build_log for the folder; stops on a mismatch or a missing row."""
    p = folder / MANIFEST_NAME
    row = manifest_row(folder)
    if row is None or not p.exists():
        stop(f"manifest of {folder}: {'no build_log row (table raw_manifest)' if row is None else 'no ' + MANIFEST_NAME}")
    rec = json.loads(row["input_checksums"])
    got = sha256_file(p)
    if got != rec["manifest_sha256"]:
        stop(f"manifest of {folder}: SHA-256 {got} differs from build_log's {rec['manifest_sha256']}")
    out = {}
    with open(p, encoding="utf-8") as fh:
        for line in fh:
            h, name = line.rstrip("\n").split("  ", 1)
            out[name] = h
    if len(out) != rec["rows"]:
        stop(f"manifest of {folder}: {len(out):,} lines against {rec['rows']:,} recorded in build_log")
    return out


class ManifestReader:
    """Every raw file read from a manifested folder is compared with its line in the manifest; a file
    absent from the manifest or with another SHA-256 stops the process."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.sums = load_manifest(folder)
        self.verified = 0

    def verify(self, path: Path) -> None:
        h = self.sums.get(path.name)
        if h is None:
            stop(f"{path.name} is not in the manifest of {self.folder}")
        got = sha256_file(path)
        if got != h:
            stop(f"{path.name}: SHA-256 {got} differs from the manifest of {self.folder} ({h})")
        self.verified += 1


def manifest_add(folder: Path, paths, script: str) -> None:
    """A fetch that wrote raw files into a manifested folder adds or replaces their lines and appends a
    new raw_manifest row. The added lines attest to the files as the fetch wrote them. Nothing happens when no file
    was written or the folder has no manifest yet (write_manifest writes the first)."""
    names = sorted({Path(p).name for p in paths if Path(p).parent.resolve() == folder.resolve()
                    and Path(p).name in set(manifest_files(folder))})
    if not names:
        return
    if manifest_row(folder) is None:
        print(f"manifest of {folder}: none yet; {len(names):,} files written without one")
        return
    sums = load_manifest(folder)
    added = sum(1 for n in names if n not in sums)
    for n in names:
        sums[n] = sha256_file(folder / n)
    when = dt.datetime.now(UTC).strftime("%Y-%m-%d")
    h, n = write_manifest(folder, sums, script,
                          f"manifest of {_manifest_key(folder)} updated by {script} on {when}: {added:,} lines added, "
                          f"{len(names) - added:,} replaced, for the files this run wrote; those lines attest to the files "
                          f"as written by the run", {"added": added, "replaced": len(names) - added})
    print(f"manifest of {folder}: {added:,} lines added, {len(names) - added:,} replaced; {n:,} lines, SHA-256 {h}")


# ---------------------------------------------------------------- locks

def pid_alive(pid: int) -> bool:
    """Windows: OpenProcess and GetExitCodeProcess (os.kill would end the process on Windows)."""
    import ctypes
    k = ctypes.windll.kernel32
    h = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    code = ctypes.c_ulong()
    ok = k.GetExitCodeProcess(h, ctypes.byref(code))
    k.CloseHandle(h)
    return bool(ok) and code.value == 259  # STILL_ACTIVE


def take_lock(lock: Path, what: str) -> None:
    """A lock file (pid, start): a lock held by a live pid refuses the start; a lock left by a pid that no longer runs
    is reported and replaced. The caller removes it at the end (in a finally)."""
    if lock.exists():
        held = json.loads(lock.read_text(encoding="utf-8"))
        if int(held["pid"]) != os.getpid() and pid_alive(int(held["pid"])):
            stop(f"{lock} is held by pid {held['pid']} (started {held['start']}), which is running; {what} does not start")
        print(f"lock {lock} left by pid {held['pid']} (started {held['start']}), which no longer runs; replaced")
    lock.write_text(json.dumps({"pid": os.getpid(), "start": dt.datetime.now(UTC).isoformat()}) + "\n", encoding="utf-8")
    print(f"lock {lock} taken (pid {os.getpid()})")


def register_view(table: str) -> None:
    import duckdb
    con = duckdb.connect(str(DUCKDB_FILE))
    con.execute(
        f"create or replace view {table} as select * from read_parquet('{(PARQUET / (table + '.parquet')).as_posix()}')"
    )
    con.close()


def write_registry(reg: dict, path: Path | None = None, stamp: bool = True) -> int:
    """Write results/registry.json, one entry per line with compact separators. Entries are never changed here;
    callers only add keys (append-only). Returns the bytes written.
    Before writing, the keys this process wrote or recomputed get their input_keys
    (stamp_input_keys), the one field this function adds to an entry."""
    p = path or (RESULTS / "registry.json")
    if stamp:
        stamp_input_keys(reg)
    body = ",\n".join(f"{json.dumps(k)}:{json.dumps(v, separators=(',', ':'), default=str)}" for k, v in reg.items())
    text = "{\n" + body + "\n}\n"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, p)
    return p.stat().st_size


YEAR_SEG_RE = re.compile(r"V?(20\d\d)(?:[_-].*)?")
SETS_KEY = "registry.input_build_sets"   # the one entry holding every distinct input_builds list


def intern_builds(reg: dict, ib) -> str:
    """Store a compact input_builds list once, in the entry SETS_KEY, and return its reference "set:N".
    The entry has the shape of every other entry (value = number of sets); its field "sets" holds the lists."""
    if isinstance(ib, str):
        return ib
    e = reg.get(SETS_KEY)
    if e is None:
        e = {"value": 0, "unit": "count", "display": "0", "table": "build_log", "script": "scripts/study_common.py",
             "built_at": dt.datetime.now(UTC).isoformat(), "provisional": False, "input_builds": [], "sets": {}}
        reg[SETS_KEY] = e
    sig = json.dumps(ib, sort_keys=True, default=str)
    for k, v in e["sets"].items():
        if json.dumps(v, sort_keys=True, default=str) == sig:
            return k
    k = f"set:{len(e['sets']) + 1}"
    e["sets"][k] = ib
    e["value"] = len(e["sets"])
    e["display"] = f"{e['value']:,}"
    return k


def resolve_builds(reg: dict, ib):
    """The list behind a reference "set:N" (or the list itself)."""
    if isinstance(ib, str) and ib.startswith("set:"):
        return reg.get(SETS_KEY, {}).get("sets", {}).get(ib)
    return ib


def key_years(key: str) -> list[int]:
    """Years a key names: a segment 2019 to 2026 (with an optional suffix such as 2026_before_15_Apr) or V2023/V2026."""
    out = []
    for seg in key.split("."):
        m = YEAR_SEG_RE.fullmatch(seg)
        if m and 2000 <= int(m.group(1)) <= 2030:
            out.append(int(m.group(1)))
    return sorted(set(out))


def compact_builds(ib, key: str):
    """The compact form of an input_builds list for `key`: per table [table, build_log row, content checksum], with the
    nvd_cve layers of the key's years where known. Undetermined parts are "unknown"."""
    if not isinstance(ib, list):
        return ib
    ys = key_years(key)
    out = []
    for e in ib:
        if isinstance(e, list):
            out.append(e)
            continue
        x = [e["table"], e["build_log_row"], e.get("checksum_content") or "unknown"]
        lay = e.get("nvd_layers")
        if lay is not None:
            if lay == "unknown":
                x.append("unknown")
            else:
                yrs = [str(y) for y in ys if str(y) in lay] if ys else sorted(k for k in lay if k.isdigit())
                if not yrs:
                    val = "+".join(lay.get("all", [])) or "none"
                    x.append(val)
                else:
                    vals = {y: ("+".join(lay[y]) or "none") for y in yrs}
                    x.append(next(iter(vals.values())) if len(set(vals.values())) == 1 else vals)
        out.append(x)
    return out


def _builds_sig(ib) -> list:
    return sorted((e[0], e[1]) if isinstance(e, list) else (e.get("table"), e.get("build_log_row"))
                  for e in ib) if isinstance(ib, list) else [str(ib)]


VALUE_RTOL = 1e-9   # Values within 1e-9 relative are the same value (the tolerance of the independent recomputation)


def same_value(a, b) -> bool:
    """Equal, or both numbers within VALUE_RTOL relative; booleans and strings compare exactly."""
    if isinstance(a, bool) or isinstance(b, bool) or not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        return a == b
    return abs(float(a) - float(b)) <= VALUE_RTOL * max(1.0, abs(float(a)))


RELEASE_ENV = "STUDY_RELEASE_RUN"


def release_run_id() -> str | None:
    return os.environ.get(RELEASE_ENV) or None


def intern_run(reg: dict, built_at, script: str, set_ref: str) -> str:
    """One entry per script run (built_at, script, input set) in the field "runs" of the
    entry SETS_KEY; returns its reference "run:N". also_computed_from then holds the reference, not a copy."""
    e = reg[SETS_KEY]
    runs = e.setdefault("runs", {})
    rec = {"built_at": built_at if isinstance(built_at, str) else built_at.isoformat(), "script": script,
           "input_builds": set_ref}
    if release_run_id():
        rec["release_run"] = release_run_id()       # the run entry names the release run
    sig = (rec["built_at"], rec["script"], rec["input_builds"], rec.get("release_run"))
    for k, v in runs.items():
        if (v["built_at"], v["script"], v["input_builds"], v.get("release_run")) == sig:
            return k
    k = f"run:{len(runs) + 1}"
    runs[k] = rec
    return k


def resolve_acf(reg: dict | None, c):
    """One element of also_computed_from as a dict (built_at, script, input_builds): the element itself (the earlier form) or the run behind a reference "run:N"."""
    if isinstance(c, str) and c.startswith("run:"):
        return (reg or {}).get(SETS_KEY, {}).get("runs", {}).get(c)
    return c


def note_release(reg: dict, entry: dict, ib_c, built_at, script: str) -> None:
    """In a release run, every key a generator registers or confirms gets a run entry naming the
    release run, also when its builds are unchanged (once per release run and script)."""
    rid = release_run_id()
    if not rid:
        return
    acf = entry.get("also_computed_from") or []
    last = resolve_acf(reg, acf[-1]) if acf else None
    if isinstance(last, dict) and last.get("release_run") == rid and last.get("script") == script:
        return
    entry.setdefault("also_computed_from", []).append(intern_run(reg, built_at, script, intern_builds(reg, ib_c)))


def note_recomputed_ref(reg: dict, entry: dict, ib_c, built_at, script: str) -> None:
    """A reused key records the run that recomputed it (an element "run:N" of also_computed_from). Also when its input builds equal those of its last computation; before, such a reuse left no
    record, so a rerun on unchanged inputs could not be told from no rerun. The same run is recorded once
    (a key written by a run and reused in it gains nothing)."""
    if release_run_id():
        note_release(reg, entry, ib_c, built_at, script)
        return
    bt = built_at if isinstance(built_at, str) else built_at.isoformat()
    acf = entry.get("also_computed_from") or []
    if not acf and entry.get("built_at") == bt and entry.get("script") == script:
        return
    ref = intern_run(reg, built_at, script, intern_builds(reg, ib_c))
    if acf and acf[-1] == ref:
        return
    entry.setdefault("also_computed_from", []).append(ref)


def note_recomputed(entry: dict, ib: list, built_at, script: str) -> None:
    """A key reused with the same value by a later computation from other builds keeps its fields and gains one
    more element of the append-only list also_computed_from: the label of a printed
    figure names the builds it was last computed from."""
    last = entry.get("also_computed_from", [])
    prev = last[-1]["input_builds"] if last else entry.get("input_builds")
    if prev is not None and _builds_sig(prev) == _builds_sig(ib):
        return
    entry.setdefault("also_computed_from", []).append(
        {"built_at": built_at if isinstance(built_at, str) else built_at.isoformat(), "script": script, "input_builds": ib})


def latest_input_builds(entry: dict, reg: dict | None = None):
    """The input_builds of the last computation of a key (also_computed_from, else input_builds), resolved."""
    acf = entry.get("also_computed_from")
    if acf:
        last = resolve_acf(reg, acf[-1])
        ib = last["input_builds"] if isinstance(last, dict) else acf[-1]
    else:
        ib = entry.get("input_builds")
    return resolve_builds(reg, ib) if reg is not None else ib


def with_rule(ib: list, key: str, rules: dict | None) -> list:
    """A variant key carries its rule in input_builds: an entry ["rule", <variant>, <rule text>]."""
    if not rules or key not in rules:
        return ib
    v, text = rules[key]
    return list(ib) + [["rule", v, text]]


# a one-line description of a key, written into the "description" field of the key's entry
# when the entry is created (never added to an existing entry: the registry is append-only). Scripts fill it before they
# register.
KEY_DESCRIPTIONS: dict = {}


def register_cells(cells: list, table: str, script: str, built_at: str, inputs: list[str] | None = None,
                   rules: dict | None = None) -> tuple[list, int, int]:
    """Append cells (key, value, unit, display) to results/registry.json (append-only).

    A key that exists with the same value is reused; a key that exists with another value is
    written as the next free <key>.rN with "supersedes". Returns (cells with the keys
    used, keys appended, keys versioned). Every new key carries input_builds: the
    builds of the script's input tables (SCRIPT_INPUTS, or `inputs`) current at built_at, as data."""
    p = RESULTS / "registry.json"
    reg = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    tabs = inputs if inputs is not None else SCRIPT_INPUTS.get(script)
    if tabs is None:
        stop(f"register_cells: no input tables known for {script} (SCRIPT_INPUTS)")
    lay = nvd_layers_by_year(tabs)
    ib = input_builds(tabs, None, {t: v for t, v in lay.items()})
    out, new, ver = [], 0, 0
    for k, v, u, d in cells:
        key = k
        mark_written(k)
        if k in reg:
            # the current value is always the newest version. Reuse the newest version when it holds the
            # value; otherwise write the next version, also when an older version held the same value (before,
            # an older version with the value was reused and the newest version then held a stale value)
            # the newest version by the one rule (study_render; .r1 is version 1)
            newest = newest_key(reg, k)
            # Within 1e-9 relative is the same value, provided the printed display is the same too (a value
            # of -1e-17 against 0.0 prints -0.000 against 0.000 and is a new version)
            # a changed display with the same value (a new unit, lines-of-code medians) is a new version
            # too, so that the registry holds what the files print; before, the key was reused with its old display
            if (reg[newest]["value"] == v or same_value(reg[newest]["value"], v)) and reg[newest].get("display") == d:
                key = newest
                v = reg[newest]["value"]
                note_recomputed_ref(reg, reg[newest], with_rule(compact_builds(ib, newest), k, rules), built_at, script)
            else:
                if _PR.version_name(k, 1) not in reg:   # the first version also kept as an explicit .r1 alias
                    reg[_PR.version_name(k, 1)] = {**reg[k], "alias_of": k}
                    new += 1
                key = next_key(reg, k)
                ver += 1
        if key not in reg:
            reg[key] = {"value": v, "unit": u, "display": d, "table": table, "script": script, "built_at": built_at,
                        "provisional": False, "input_builds": intern_builds(reg, with_rule(compact_builds(ib, key), k, rules))}
            if key != k:
                reg[key]["supersedes"] = k
            if k in KEY_DESCRIPTIONS:
                reg[key]["description"] = KEY_DESCRIPTIONS[k]
            note_release(reg, reg[key], with_rule(compact_builds(ib, key), k, rules), built_at, script)
            new += 1
        out.append((key, v, u, d))
    write_registry(reg, p)
    return out, new, ver


class KeyDoc:
    """A results file whose every printed number is a registry key.

    c(key, value, unit) returns the display string and records (key, value, unit, display);
    table() appends a Markdown table; write() registers the keys (append-only, register_cells)
    and writes the file and its sidecar CSV of keys."""
    FORMATS = {"share": lambda v: f"{100 * v:.2f}%", "dependent-days": lambda v: f"{v:,.0f}",
               "days": lambda v: f"{v:.2f}", "stat": lambda v: f"{v:,.3f}", "p": lambda v: f"{v:.4f}",
               "count": lambda v: f"{int(v):,}", "dependents": lambda v: f"{v:,.0f}",
               # a median of counts (lines of code): an integer, or one decimal when it ends in .5
               "count_median": lambda v: f"{v:,.0f}" if float(v).is_integer() else f"{v:,.1f}"}

    def __init__(self):
        self.cells, self.md, self.rules = [], [], {}

    @classmethod
    def fmt(cls, v, unit):
        if v is None:
            return "undefined"
        try:
            import math
            if isinstance(v, float) and math.isnan(v):
                return "undefined"
        except Exception:
            pass
        return cls.FORMATS[unit](v)

    def c(self, key, value, unit, rule: tuple | None = None):
        if value is not None:
            value = int(value) if unit == "count" else float(value)
            if isinstance(value, float) and value != value:
                value = None
        d = self.fmt(value, unit)
        if value is not None:
            base, n = key, 2
            while key in {x[0] for x in self.cells}:
                key = f"{base}@{n}"
                n += 1
            self.cells.append((key, value, unit, d))
            if rule is not None:
                self.rules[key] = rule
        return d

    def table(self, title, header, rows):
        self.md += ["", f"### {title}", "", "| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
        self.md += ["| " + " | ".join(r) + " |" for r in rows]

    def bad_displays(self) -> int:
        return sum(1 for k, v, u, d in self.cells if self.fmt(v, u) != d)

    def write(self, md_path: Path, csv_path: Path, table: str, script: str, built_at: str,
              inputs: list[str] | None = None) -> tuple[int, int]:
        cells, new, ver = register_cells(self.cells, table, script, built_at, inputs, self.rules)
        self.cells = cells
        md_path.write_text("\n".join(self.md) + "\n", encoding="utf-8")
        csv_path.write_text("key,value,unit,display\n" + "\n".join(f"{k},{v},{u},\"{d}\"" for k, v, u, d in cells) + "\n",
                            encoding="utf-8")
        return new, ver


def check_keydocs(docs: list, script: str) -> int:
    """A generator's --check. Every key the script would print (the cells of its KeyDocs, computed in
    memory) is compared with the newest version of that key in results/registry.json, with register_cells's own rule
    for the same value (equal, or within 1e-9 relative with the same display). Nothing is written. Returns the exit
    code: 2 when a key differs, is absent, or a display differs from its value; else 0."""
    reg = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
    n, diff, absent = 0, [], []
    for D in docs:
        for k, v, u, d in D.cells:
            n += 1
            if k not in reg:
                absent.append(k)
                continue
            newest = newest_key(reg, k)   # the one rule
            rv = reg[newest]["value"]
            if not (rv == v or (same_value(rv, v) and reg[newest].get("display") == d)):
                diff.append((newest, rv, v, d))
    bad = sum(D.bad_displays() for D in docs)
    print(f"{script} --check: keys computed in memory {n:,}; compared with the newest registry version")
    for x in diff[:20]:
        print(f"    differs: {x[0]} registry {x[1]!r}, computed {x[2]!r} ({x[3]})")
    for k in absent[:20]:
        print(f"    absent from the registry: {k}")
    print(f"CHECK printed keys whose computed value differs from the registry's newest version: {len(diff)} "
          f"[{'ok' if not diff else 'FAIL'}]")
    print(f"CHECK printed keys absent from the registry: {len(absent)} [{'ok' if not absent else 'FAIL'}]")
    print(f"CHECK display strings differing from their values: {bad} [{'ok' if not bad else 'FAIL'}]")
    disk_report(0)
    return 2 if (diff or absent or bad) else 0


# ---------------------------------------------------------------- running jobs

MIN_FREE_MEMORY_BYTES = 4 * 2**30   # 4 GB: scripts holding a table of more than 1 GB
STREAM_FREE_MEMORY_BYTES = int(1.5 * 2**30)   # 1.5 GB for streaming scripts
STUDY_SCRIPT_RE = re.compile(r"scripts[\\/]\d\d[a-z]?_\w+\.py", re.I)


def free_memory_bytes() -> int:
    """Available physical memory (Windows GlobalMemoryStatusEx)."""
    import ctypes

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MEMORYSTATUSEX()
    m.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
        raise OSError("GlobalMemoryStatusEx failed")
    return int(m.ullAvailPhys)


def other_study_processes() -> list[tuple[int, str]]:
    """Python processes other than this one (and its parents) whose command line names a study script,
    scripts/NN_<name>.py with either slash (a numbered script of this repository; the Scripts folder of a
    virtual environment is not one)."""
    import subprocess
    cmd = ("Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId)`t$($_.ParentProcessId)`t$($_.Name)`t"
           "$($_.CommandLine)\" }")
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True,
                         text=True, timeout=120).stdout
    procs = {}
    for line in out.splitlines():
        parts = line.split("\t", 3)
        if len(parts) == 4 and parts[0].isdigit():
            procs[int(parts[0])] = (int(parts[1]) if parts[1].isdigit() else 0, parts[2], parts[3])
    mine, p = set(), os.getpid()
    while p in procs and p not in mine:          # this process and its parents
        mine.add(p)
        p = procs[p][0]
    mine.add(os.getpid())
    hits = []
    for pid, (_, name, cl) in procs.items():
        if pid in mine or not name.lower().startswith("python"):
            continue
        if STUDY_SCRIPT_RE.search(cl):
            hits.append((pid, cl))
    return hits


def heavy_job_guard(script: str, reason: str, streaming: bool = False) -> None:
    """Before a script that reads more than 1 GB or makes more than 100 requests:
    refuse to start under the memory floor or while another study script runs. The floor is 4 GB for a script that
    holds a table of more than 1 GB in memory and 1.5 GB for a script that streams its input (the callers that pass
    streaming=True, such as 02, 05 and 05b). Free memory is printed at the start and at the end."""
    import atexit
    floor = STREAM_FREE_MEMORY_BYTES if streaming else MIN_FREE_MEMORY_BYTES
    mem = free_memory_bytes()
    others = other_study_processes()
    print(f"GUARD heavy job {script} ({reason}; {'streaming' if streaming else 'holds a large table'}): free memory "
          f"{mem:,} B ({mem / 2**30:.1f} GB, minimum {floor / 2**30:.1f} GB); other study scripts running: {len(others)}")
    for pid, cl in others:
        print(f"    pid {pid}: {cl}")
    if mem < floor:
        stop(f"free memory {mem / 2**30:.1f} GB is under {floor / 2**30:.1f} GB; not started")
    if others:
        stop("another study script is running; not started (one heavy job at a time)")
    atexit.register(lambda: print(f"GUARD heavy job {script} at the end: free memory {free_memory_bytes():,} B "
                                  f"({free_memory_bytes() / 2**30:.1f} GB)"))


def cleanup_guard(script: str) -> None:
    """Cleanup never touches a folder a running process uses: stop if a study script runs."""
    others = other_study_processes()
    print(f"GUARD cleanup {script}: other study scripts running: {len(others)}")
    for pid, cl in others:
        print(f"    pid {pid}: {cl}")
    if others:
        stop("a study script is running; cleanup not started")


# ---------------------------------------------------------------- input builds of registry keys

SCRIPT_INPUTS = {
    "scripts/10_record_tables.py": ["measures_record", "measures_advisory", "advisories_latest"],   # 2025-08 scoring
    "scripts/18_measures_tables.py": ["measures_advisory", "never_examined", "dependents", "advisories_latest"],
    "scripts/27_review_order_test.py": ["review_order_test", "case_v2023", "shocks", "measures_advisory"],
    "scripts/29_exposure_tails.py": ["exposure_shape", "measures_advisory", "advisory_revisions", "package_age",
                                     "releases_pypi_api", "cvss4_tables"],
    "scripts/34_events_prior_state_tables.py": ["events_prior_state", "case_v2023", "package_age", "dependents"],
    "scripts/37_record_fragility_to_load.py": ["measures_record"],
    "scripts/42_code_sample_tables.py": ["code_sample", "code_sample_findings", "code_sample_commits", "advisories_latest"],
}
# The instant of a recorded data fetch (provenance of the data, needed to repeat the rule): is_early_fetch_build marks a
# table's build at or before it, when a later build of the same table exists, as an early-fetch build (the field
# early_fetch of input_builds).
EARLY_FETCH_COMMIT = dt.datetime(2026, 11, 13, 1, 6, 15, tzinfo=UTC)


def build_log_rows_indexed() -> list[dict]:
    """Every build_log row in file order, with its index in the field build_log_row."""
    return [{**r, "build_log_row": i} for i, r in enumerate(read_build_log())]


def _built(r: dict) -> dt.datetime:
    """A build_log row's built_at; a row with none is a row of the release, built before any rebuild."""
    b = r.get("built_at")
    return b if b is not None else dt.datetime.min.replace(tzinfo=UTC)


def build_at(table: str, when: dt.datetime, rows: list[dict] | None = None) -> dict | None:
    """The table's last build_log row that is not restored and was built at or before `when`; None when none."""
    rows = rows if rows is not None else build_log_rows_indexed()
    cand = [r for r in rows if r["table"] == table and not r["restored"] and _built(r) <= when]
    return cand[-1] if cand else None


def is_early_fetch_build(r: dict, rows: list[dict]) -> bool:
    later = any(x["table"] == r["table"] and not x["restored"] and _built(x) > EARLY_FETCH_COMMIT for x in rows)
    return _built(r) <= EARLY_FETCH_COMMIT and later


def input_builds(tables: list[str], when: dt.datetime | None = None, nvd_layers: dict | None = None) -> list[dict]:
    """One entry per table: its build_log row current at `when` (default now; build_at), its built_at and content
    checksum, and whether it is an early-fetch build.
    nvd_layers: table -> the nvd_build values of the nvd_cve rows the figure's rows read (when known)."""
    rows = build_log_rows_indexed()
    when = when or dt.datetime.now(UTC)
    out = []
    for t in tables:
        r = build_at(t, when, rows)
        if r is None:
            out.append({"table": t, "build_log_row": "unknown", "built_at": None, "checksum_content": None,
                        "early_fetch": None})
            continue
        e = {"table": t, "build_log_row": r["build_log_row"],
             "built_at": r["built_at"].isoformat() if r.get("built_at") is not None else None,
             "checksum_content": r["checksum_content"] or "unknown", "early_fetch": is_early_fetch_build(r, rows)}
        if nvd_layers and t in nvd_layers:
            e["nvd_layers"] = nvd_layers[t]
        out.append(e)
    return out


# The nvd_cve builds (nvd_build) that the NVD-derived columns of a table's rows come from: the year column and the layer
# expression per table; a table with no entry here and no rule below has no layers.
_NVD_LAYER_SQL = {
    "measures_record": ("pub_year", "case when cve_class in ('nvd_record', 'nvd_early_fetch') then nvd_build end"),
    "measures_advisory": ("pub_year", "case when cve_class in ('nvd_record', 'nvd_early_fetch') then nvd_build end"),
    "shocks": ("year(t_pub)", "case when cve_class in ('nvd_record', 'nvd_early_fetch') then nvd_build end"),
}
READABLE_NVD = ("main_fetch", "refetch")   # nvd_cve rows built from the raw files, read alike everywhere
_NVD_LAYER_RULE = {"case_v2023": list(READABLE_NVD),
                   "sample_placement": ["main_fetch"]}


def nvd_layers_by_year(tables: list[str]) -> dict:
    """table -> {year (str) or "all": sorted list of layers}; computed from the rows, or from the rule."""
    out = {}
    con = None
    for t in tables:
        if t in _NVD_LAYER_RULE:
            out[t] = {"all": list(_NVD_LAYER_RULE[t]), "source": "rule: the table's SQL reads the nvd_build values main_fetch and refetch only (built from the raw files)"}
            continue
        if t == "exposure_shape":
            src = (f"(select e.pub_year, m.cve_class, n.nvd_build from read_parquet('{(PARQUET / 'exposure_shape.parquet').as_posix()}') e "
                   f"join read_parquet('{(PARQUET / 'measures_advisory.parquet').as_posix()}') m using (ghsa_id, package) "
                   f"left join read_parquet('{(PARQUET / 'advisories_latest.parquet').as_posix()}') l on l.ghsa_id = e.ghsa_id "
                   f"left join read_parquet('{(PARQUET / 'nvd_cve.parquet').as_posix()}') n on n.cve_id = l.cve_id)")
            ycol, expr = _NVD_LAYER_SQL["measures_advisory"]
        elif t == "events_prior_state":
            src = f"read_parquet('{(PARQUET / 'events_prior_state.parquet').as_posix()}')"
            ycol, expr = "year(event_day)", "nvd_layer"
        elif t in _NVD_LAYER_SQL:
            base = f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"
            nv = f"read_parquet('{(PARQUET / 'nvd_cve.parquet').as_posix()}')"
            lt = f"read_parquet('{(PARQUET / 'advisories_latest.parquet').as_posix()}')"
            if t == "shocks":
                src = f"(select s.*, n.nvd_build from {base} s left join {nv} n on n.cve_id = s.shock_id)"
            else:
                src = (f"(select m.*, n.nvd_build from {base} m left join {lt} l on l.ghsa_id = m.ghsa_id "
                       f"left join {nv} n on n.cve_id = l.cve_id)")
            ycol, expr = _NVD_LAYER_SQL[t]
        else:
            continue
        if not (PARQUET / f"{t}.parquet").exists():
            continue
        con = con or duck()
        if t == "events_prior_state":
            cols = [r[0] for r in con.execute(f"describe select * from {src}").fetchall()]
            if "nvd_layer" not in cols:
                out[t] = {"all": ["unknown"], "source": "rows (no nvd_layer column)"}
                continue
        d = {}
        for y, lay in con.execute(f"select {ycol}::varchar, list(distinct {expr}) filter (where {expr} is not null) "
                                  f"from {src} group by 1").fetchall():
            d[str(y)] = sorted(lay or [])
        d["all"] = sorted({x for v in d.values() for x in v})
        d["source"] = "rows"
        out[t] = d
    if con is not None:
        con.close()
    return out


# ---------------------------------------------------------------- KEV joined to the advisories

def kev_match_ctes(P) -> str:
    """CTEs (text after "with") joining KEV to the advisories.

    One rule, used by 06 (check), 26 (the shock's KEV flag) and 33 (the kev events). KEV is keyed by CVE. The join
    goes through every CVE alias any revision of an advisory ever carried (advisory_revisions.cve_ids, the dropped
    aliases included) and advisories_latest.cve_id, never through cve_id alone. A KEV CVE that matches a withdrawn
    advisory is carried to the surviving advisory of the pair (the advisories with the same cve_id that are not
    withdrawn); a withdrawn advisory gives no package itself. CTEs:
      kev_hit   (cve_id, date_added, ghsa_id, withdrawn, via)  every advisory a KEV CVE matches
      kev_adv   (cve_id, date_added, ghsa_id, via)             the surviving advisories that carry it
      kev_pkg   (cve_id, date_added, package, ghsa_ids, vias)  one row per (KEV CVE, package named at the latest
                                                               revision of a surviving advisory)
    via: cve_id (the advisory's cve_id, on its latest revision), dropped alias (the alias the latest revision no
    longer carries), other alias (an alias other than cve_id), withdrawn copy (carried from a withdrawn advisory)."""
    return f"""
kev_v as (select cve_id, date_added from {P('kev')} where in_vintage_v2026),
kev_alias as (
  select distinct ghsa_id, unnest(cve_ids) as cve from {P('advisory_revisions')}
  union select ghsa_id, cve_id from {P('advisories_latest')} where cve_id is not null),
kev_hit as (
  select k.cve_id, k.date_added, l.ghsa_id, l.withdrawn, l.cve_id as adv_cve,
         case when l.cve_id is distinct from k.cve_id then 'other alias'
              when l.cve_alias_dropped then 'dropped alias' else 'cve_id' end as via
  from kev_v k join kev_alias a on a.cve = k.cve_id join {P('advisories_latest')} l on l.ghsa_id = a.ghsa_id),
kev_adv as (
  select cve_id, date_added, ghsa_id, via from kev_hit where not withdrawn
  union
  select h.cve_id, h.date_added, s.ghsa_id, 'withdrawn copy' as via
  from kev_hit h join {P('advisories_latest')} s on s.cve_id = h.adv_cve and s.ghsa_id <> h.ghsa_id and not s.withdrawn
  where h.withdrawn),
kev_pkg as (
  select a.cve_id, a.date_added, p.package, list(distinct a.ghsa_id order by a.ghsa_id) as ghsa_ids,
         list(distinct a.via order by a.via) as vias
  from kev_adv a join (select ghsa_id, unnest(affected_packages) as package from {P('advisories_latest')}) p
       on p.ghsa_id = a.ghsa_id
  group by 1, 2, 3)"""


# ---------------------------------------------------------------- daily NVD publication check
DAILY_FACTOR, DAILY_WINDOW, DAILY_FLOOR = 5, 90, 5     # floor of 5 publications per day
DAILY_FROM, DAILY_TO = "2023-01-01", "2026-10-31"       # 1 January 2023 to V2026; earlier days not checked


REFRESH_DAYS = ["2026-06-17", "2026-08-26"]   # the refresh days named in the NVD's notices


def refresh_days() -> list[str]:
    """The refresh days named in the NVD's notices, the one list (REFRESH_DAYS)."""
    return list(REFRESH_DAYS)


def nvd_daily_flags(con) -> list[tuple]:
    """(day, CVEs with nvd_published that day, trailing median) for every day from DAILY_FROM to DAILY_TO whose count
    is above DAILY_FACTOR times max(the median of the DAILY_WINDOW calendar days before it, DAILY_FLOOR) (days without
    a publication count 0; UTC days of the nvd_cve rows). Second value: days in the window with a trailing
    median below the floor (the floor applies there)."""
    con.execute("set TimeZone = 'UTC'")
    src = f"read_parquet('{(PARQUET / 'nvd_cve.parquet').as_posix()}')"
    q = (f"with d as (select cast(nvd_published as date) dd, count(*) n from {src} group by 1), "
         f"cal as (select cast(x as date) dd from range(timestamp '2000-01-01', timestamp '2026-11-01', interval 1 day) t(x)), "
         f"f as (select cal.dd, coalesce(d.n, 0) n from cal left join d using (dd)), "
         f"w as (select dd, n, median(n) over (order by dd rows between {DAILY_WINDOW} preceding and 1 preceding) med from f) ")
    win = f"dd between date '{DAILY_FROM}' and date '{DAILY_TO}'"
    flags = con.execute(q + f"select dd, n, med from w where {win} and n > {DAILY_FACTOR} * greatest(med, {DAILY_FLOOR}) "
                        f"order by dd").fetchall()
    zero = con.execute(q + f"select count(*) from w where {win} and med < {DAILY_FLOOR}").fetchone()[0]
    return flags, zero


# ---------------------------------------------------------------- superseded keys and the newest run
# When a rerun of a script no longer writes a key that an earlier run of the same script wrote, because the
# key's name holds a value from the data (a month, a package, a state or case), the rerun marks the old key superseded in
# its provenance field, naming the run and the key that takes its place, if any. A key's name holds a value from the data
# when the run writes a sibling key that differs from it only in segments of one kind: months (YYYY-MM, or a run of months
# YYYY-MM_YYYY-MM), package names (the packages of dependents, case_v2023 and the two release tables), or
# moves between states or cases (<state>_to_<state>). The key that takes its place is the one sibling first written after
# the old key's last computation, else none; a script may name it by its own rule instead (tie_break(old, new, reg)
# returns (True, key or None) where its rule applies, (False, None) where it does not).
SUPERSEDED = "superseded"
MONTH_SEG_RE = re.compile(r"\d{4}-\d{2}(?:_\d{4}-\d{2})?")
SUPERSEDED_RULE = ("a rerun of the same script no longer writes this key; its name holds a value from the data (a month, a "
                   "package, or a move between states or cases) that the run writes under another name")


def is_superseded(entry) -> bool:
    """The entry's provenance marks it superseded (a rerun of its script no longer writes it)."""
    p = entry.get("provenance") if isinstance(entry, dict) else None
    return isinstance(p, dict) and (p.get("status") == SUPERSEDED or isinstance(p.get(SUPERSEDED), dict))


def base_key(k: str) -> str:
    return base_of(k)


def family_times(reg: dict, entries) -> tuple[str, str]:
    """(first written, last computed) of a key family: the built_at of its entries and of the runs of also_computed_from."""
    first, last = None, ""
    for e in entries:
        b = str(e.get("built_at") or "")
        first = b if first is None or b < first else first
        last = max(last, b)
        for c in e.get("also_computed_from") or []:
            x = resolve_acf(reg, c)
            if isinstance(x, dict):
                last = max(last, str(x.get("built_at") or ""))
    return first or "", last


def script_families(reg: dict, script: str) -> dict:
    """base key -> the entry names of the family, for the entries a script wrote (aliases and the sets entry left out)."""
    fam: dict = {}
    for k, e in reg.items():
        if k == SETS_KEY or not isinstance(e, dict) or e.get("script") != script:
            continue
        fam.setdefault(base_key(k), []).append(k)
    return fam


def _iso(t: str):
    try:
        x = dt.datetime.fromisoformat(str(t).replace("Z", "+00:00"))
        return x if x.tzinfo else x.replace(tzinfo=UTC)
    except ValueError:
        return None


def newest_run_bases(reg: dict, script: str, tol_seconds: float = 10.0) -> tuple[str, set]:
    """The time of a script's newest run (the latest computation of any key it wrote) and the
    base keys that run computed (written or recomputed then). One run can stamp its new keys and its run entry a few
    milliseconds apart, so a computation within tol_seconds of the newest counts as that run."""
    fam = script_families(reg, script)
    times = {b: family_times(reg, [reg[k] for k in ks])[1] for b, ks in fam.items()}
    t = max(times.values(), default="")
    tn = _iso(t)
    if tn is None:
        return t, {b for b, x in times.items() if x == t}
    return t, {b for b, x in times.items() if (_iso(x) is not None and abs((tn - _iso(x)).total_seconds()) <= tol_seconds)}


def data_value_names(con=None) -> dict:
    """The values from the data a key's name can hold: package names and the names of states and cases."""
    import study_rules as _Ru   # noqa: E402  (lazy: study_rules builds on this module)
    con = con or duck()
    pk: set = set()
    for t, col in (("dependents", "package"), ("case_v2023", "package"),
                   ("releases_bq", "package"), ("releases_pypi_api", "package")):
        pk |= {str(r[0]) for r in con.execute(f"select distinct {col} from {read_table(t)}").fetchall() if r[0] is not None}
    states = {s for s in list(_Ru.STATES) + list(_Ru.CASES) if " " not in s}
    return {"packages": pk, "states": states}


def data_segment_kind(seg: str, names: dict) -> str | None:
    if MONTH_SEG_RE.fullmatch(seg):
        return "month"
    if "_to_" in seg and all(x in names["states"] for x in seg.split("_to_")) and len(seg.split("_to_")) == 2:
        return "state"
    if seg in names["packages"]:
        return "package"
    return None


def data_siblings(old: str, run_bases, names: dict) -> list:
    """The keys of the run that differ from `old` only in segments of one kind of data value: (key, kind, old segments)."""
    so = old.split(".")
    out = []
    for nb in run_bases:
        sn = nb.split(".")
        if len(sn) != len(so) or sn[0] != so[0] or nb == old:
            continue
        diff = [i for i in range(len(so)) if so[i] != sn[i]]
        kinds = {data_segment_kind(so[i], names) for i in diff} | {data_segment_kind(sn[i], names) for i in diff}
        if diff and None not in kinds and len(kinds) == 1:
            out.append((nb, kinds.pop(), [so[i] for i in diff]))
    return out


def _run_of(reg: dict, script: str, built_at: str) -> str | None:
    runs = reg.get(SETS_KEY, {}).get("runs", {})
    for k, v in runs.items():
        if v.get("script") == script and str(v.get("built_at")) == built_at:
            return k
    for k, e in reg.items():   # a run that wrote new keys only has no run entry yet: one from its input set
        if isinstance(e, dict) and e.get("script") == script and str(e.get("built_at")) == built_at and \
                isinstance(e.get("input_builds"), str):
            return intern_run(reg, built_at, script, e["input_builds"])
    return None


STEP_COUNT_SQL = {
    # the counts of the population steps, rows in minus rows out of each step, and the KEV listings by the cut-off date; key -> (script, SQL over read_table names, input tables)
    "population.step.S1.dropped": ("scripts/03_build_advisories_latest.py",
                                   "select count(*) from (select distinct ghsa_id from {advisory_revisions}) r "
                                   "where ghsa_id not in (select ghsa_id from {advisories_latest})",
                                   ["advisory_revisions", "advisories_latest"]),
    "population.step.S2.dropped": ("scripts/09_record_measures.py",
                                   "select count(*) from {advisories_latest} where ghsa_id not in "
                                   "(select ghsa_id from {measures_record})", ["advisories_latest", "measures_record"]),
    "population.step.S3.dropped": ("scripts/15_measures_advisory.py",
                                   "select count(*) from (select distinct ghsa_id from {measures_record}) where ghsa_id "
                                   "not in (select ghsa_id from {measures_advisory})", ["measures_record", "measures_advisory"]),
    "events_prior.kev.entries_in_cutoff": ("scripts/33_events_prior_state.py",
                                       "select count(distinct cve_id) from {kev} where in_vintage_v2026", ["kev"]),
    # step S3's net count by reason, by the advisory's own publication date (pub_year): first the advisories
    # published before the study years, then the withdrawn ones among the rest; the reasons add up to the net count
    "population.step.S3.dropped.published_before_2023": (
        "scripts/15_measures_advisory.py",
        "select count(*) from (select ghsa_id, min(pub_year) py from {measures_record} group by 1) where py < {study_lo} "
        "and ghsa_id not in (select ghsa_id from {measures_advisory})", ["measures_record", "measures_advisory"]),
    "population.step.S3.dropped.withdrawn": (
        "scripts/15_measures_advisory.py",
        "select count(*) from (select ghsa_id, min(pub_year) py, bool_or(withdrawn) wd from {measures_record} group by 1) "
        "where py >= {study_lo} and wd and ghsa_id not in (select ghsa_id from {measures_advisory})",
        ["measures_record", "measures_advisory"]),
}
# a step count and the counts by reason that add up to it
STEP_PARTS = {"population.step.S3.dropped": ["population.step.S3.dropped.published_before_2023",
                                             "population.step.S3.dropped.withdrawn"]}


def register_step_counts(script: str, built_at=None) -> list:
    """Register the population step counts that `script` owns from the current tables, after the counts by
    reason are checked to add up to their net count. Returns the cells."""
    import datetime as _dt
    con = duck()
    cells = []
    import study_rules as _Ru   # the study years from the one rule (a late import: study_rules imports this module)
    for key, (sc, sql, tabs) in STEP_COUNT_SQL.items():
        if sc != script:
            continue
        n = con.execute(sql.format(study_lo=_Ru.STUDY_YEAR_LO, **{t: read_table(t) for t in tabs})).fetchone()[0]
        cells.append((key, int(n), "count", f"{int(n):,}", tabs))
    con.close()
    got_ = {k: v for k, v, *_ in cells}
    for tot, parts in STEP_PARTS.items():   # the reasons add up to the net count
        if tot in got_ and all(x in got_ for x in parts):
            sm = sum(got_[x] for x in parts)
            print(f"step parts: {tot} = {got_[tot]:,}; " + " + ".join(f"{x.rsplit('.', 1)[-1]} {got_[x]:,}" for x in parts)
                  + f" = {sm:,}: {'equal' if sm == got_[tot] else 'DIFFERENT'}")
            if sm != got_[tot]:
                stop(f"{tot}: the counts by reason add up to {sm:,}, not {got_[tot]:,}; nothing registered")
    bt = (built_at or _dt.datetime.now(_dt.timezone.utc)).isoformat()
    out = []
    for key, v, u, d, tabs in cells:
        got, new, ver = register_cells([(key, v, u, d)], "population_steps", script, bt, inputs=tabs)
        out += got
        print(f"step count {got[0][0]} = {d} (inputs {', '.join(tabs)}; keys appended {new}, versions {ver})")
    return out


RETIRED = "retired"
# A key family that no run of its script writes any more, whose name holds no value from the
# data, and that no sentence prints, is retired in its provenance; its entries stay in the append-only registry as
# history. The record is short (the registry is near its cap).
RETIRED_RULE = "study_common.retire_families"


def is_retired(entry) -> bool:
    """The entry is retired, by its provenance or by an earlier run's field "retired"."""
    if not isinstance(entry, dict):
        return False
    p = entry.get("provenance")
    return "retired" in entry or (isinstance(p, dict) and (p.get("status") == RETIRED or isinstance(p.get(RETIRED), dict)))


def retire_families(reg: dict, families: dict, step: str) -> list:
    """Mark every entry of each family {base key: record} retired in its provenance field
    (an entry that holds a provenance keeps it and gains the field "retired" inside it). A family with an entry already
    retired or superseded is left as it is. Returns the base keys marked; the caller writes the registry."""
    out = []
    for b, extra in sorted(families.items()):
        ks = [k for k in reg if k != SETS_KEY and isinstance(reg[k], dict) and base_key(k) == b] if extra.get("_keys") is None else extra["_keys"]
        ents = [reg[k] for k in ks]
        if not ents or any(is_retired(e) or is_superseded(e) for e in ents):
            continue
        rec = {"status": RETIRED, "rule": RETIRED_RULE, "marked_in": f"run {step}",
               **{k: v for k, v in extra.items() if k != "_keys"}}
        for k in ks:
            e = reg[k]
            if isinstance(e.get("provenance"), dict):
                e["provenance"][RETIRED] = rec
            else:
                e["provenance"] = dict(rec)
        out.append(b)
    return out


def mark_superseded(script: str, run_keys, built_at, names: dict, tie_break=None, write: bool = True,
                    reg: dict | None = None, step: str = "unnamed") -> list:
    """After a run of `script` that wrote (or reused) `run_keys`, mark superseded every key
    family the script wrote earlier and this run no longer writes, whose name holds a value from the data (data_siblings).
    Only the provenance field of the family's entries changes; an entry that already holds a provenance keeps it and gains
    the field "superseded" inside it. A family marked before, or retired (field "retired"), is left as it is. Returns
    [(base key, record)]; writes the registry when write is true and a family was marked."""
    p = RESULTS / "registry.json"
    reg = reg if reg is not None else json.loads(p.read_text(encoding="utf-8"))
    bt = built_at if isinstance(built_at, str) else built_at.isoformat()
    run_bases = {base_key(k) for k in run_keys}
    fam = script_families(reg, script)
    marks, runref = [], None
    for b in sorted(fam):
        if b in run_bases:
            continue
        ents = [reg[k] for k in fam[b]]
        if any(is_superseded(e) or is_retired(e) for e in ents):   # a family retired too
            continue
        sib = data_siblings(b, [x for x in run_bases if x in fam], names)
        if not sib:
            continue
        last = family_times(reg, ents)[1]
        new = [s[0] for s in sib if family_times(reg, [reg[k] for k in fam[s[0]]])[0] > last]
        applies, rep = tie_break(b, new, reg) if tie_break else (False, None)
        if not applies:
            rep = new[0] if len(new) == 1 else None
        if rep is not None:
            rep = newest_key(reg, rep)   # the one rule
        if runref is None:
            runref = _run_of(reg, script, bt)
        rec = {"status": SUPERSEDED, "rule": SUPERSEDED_RULE, "run": runref, "run_built_at": bt, "replaced_by": rep,
               "kind": sib[0][1], "old_segments": sib[0][2], "siblings_in_run": len(sib), "new_siblings": len(new),
               "marked_in": f"run {step}"}
        for k in fam[b]:
            e = reg[k]
            if isinstance(e.get("provenance"), dict):
                e["provenance"][SUPERSEDED] = rec
            else:
                e["provenance"] = dict(rec)
        marks.append((b, rec))
    if write and marks:
        write_registry(reg, p)
    for b, rec in marks:
        print(f"SUPERSEDED: {b}; kind {rec['kind']} {rec['old_segments']}; run {rec['run']}; replaced by "
              f"{rec['replaced_by']}; siblings in the run {rec['siblings_in_run']}, new {rec['new_siblings']}")
    print(f"superseded keys marked by this run: {len(marks)}")
    return marks
