"""Static findings (bandit) over the material of the selected packages, table code_sample_findings.

Run:   python -B scripts\\40_code_sample_bandit.py
Check: ... --check   (checks on the existing table and the kept bandit JSON files)
Force: ... --force   (unpack and run bandit again; rebuild code_sample_findings.parquet)
Extend: ... --extend  (only the selected packages without a result are scanned; the earlier rows kept and
                       checked unchanged by content checksum)

For each selected row of code_sample: the sdist in data\\raw\\code_sample\\sdist\\ (downloaded by scripts/39_code_sample.py; its SHA-256 is
checked against PyPI's digest; a missing or differing file is downloaded, streaming, under the 1.5 GB floor), the material
unpacked to data\\raw\\code_sample\\src\\<package>\\ (Python files whose path segments include none of test, tests, testing,
docs, examples, benchmarks; members with absolute paths, .. or links are not written), and bandit (version and
wheel SHA-256 in build_log) with its default profile: python -m bandit -r <dir> -f json -o
data\\raw\\code_sample\\bandit\\<package>.json -q.

code_sample_findings: one row of kind `package` per package (loc as bandit counts it, files scanned,
findings, bandit errors, JSON SHA-256) and one row of kind `finding` per finding (file relative to the package's
material, line, test id and name, severity, confidence, CWE id).

Checks that must be 0: selected packages without a bandit result; packages with loc 0; findings whose file lies outside
the package's own material; packages whose JSON result count differs from the table's finding rows; bandit runs that
exited with a code other than 0 or 1.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import os
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import missing_input, require_inputs  # noqa: E402  (one line for a missing input)
from study_common import (  # noqa: E402
    PARQUET, RAW, UTC, append_build_log, current_build_log, disk_report, duck, heavy_job_guard, register_view, stop,
    table_fingerprint,
)

SCRIPT = "scripts/40_code_sample_bandit.py"
TABLE = "code_sample_findings"
OUT = PARQUET / f"{TABLE}.parquet"
PROBE = RAW / "code_sample"
SDIST, SRC, BJSON = PROBE / "sdist", PROBE / "src", PROBE / "bandit"
EXCL = {"test", "tests", "testing", "docs", "examples", "benchmarks"}
PY = sys.executable
WHEEL_SHA256 = "f89ffa663767f5a0585ea075f01020207e966a9c0f2b9ef56a57c7963a3f6f8e"   # bandit-1.9.4-py3-none-any.whl


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def keep(name: str) -> bool:
    p = PurePosixPath(name.replace("\\", "/"))
    return (p.suffix == ".py" and not p.is_absolute() and ".." not in p.parts
            and not any(seg.lower() in EXCL for seg in p.parts[:-1]))


def unpack(sdist: Path, dest: Path) -> int:
    """Write the material of an sdist under dest; returns the files written."""
    if dest.exists():
        shutil.rmtree(dest)          # this script's own output inside data\raw\code_sample\src (rebuilt each run)
    dest.mkdir(parents=True)
    n = 0
    root = dest.resolve()
    if sdist.name.endswith(".zip"):
        with zipfile.ZipFile(sdist) as z:
            for i in z.infolist():
                if i.is_dir() or not keep(i.filename):
                    continue
                out = (dest / i.filename).resolve()
                if root not in out.parents:
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(z.read(i))
                n += 1
    else:
        with tarfile.open(sdist) as t:
            for m in t.getmembers():
                if not m.isfile() or not keep(m.name):
                    continue
                out = (dest / m.name).resolve()
                if root not in out.parents:
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(t.extractfile(m).read())
                n += 1
    return n


def bandit_version() -> str:
    p = subprocess.run([PY, "-m", "bandit", "--version"], capture_output=True, text=True)
    return (p.stdout or p.stderr).split()[1]


def table_rows(pkg, stratum, js, json_sha, dest: Path):
    tot = (js.get("metrics") or {}).get("_totals") or {}
    res = js.get("results") or []
    rows = [{"row_kind": "package", "package": pkg, "stratum": stratum, "loc": int(tot.get("loc", 0)),
             "files_scanned": len([k for k in (js.get("metrics") or {}) if k != "_totals"]), "n_findings": len(res),
             "n_errors": len(js.get("errors") or []), "json_sha256": json_sha, "file": None, "line": None, "test_id": None,
             "test_name": None, "severity": None, "confidence": None, "cwe": None}]
    for f in res:
        fp = Path(f["filename"]).resolve()
        rel = str(fp.relative_to(dest.resolve())).replace("\\", "/") if dest.resolve() in fp.parents else f"OUTSIDE:{f['filename']}"
        rows.append({"row_kind": "finding", "package": pkg, "stratum": stratum, "loc": None, "files_scanned": None,
                     "n_findings": None, "n_errors": None, "json_sha256": None, "file": rel, "line": int(f.get("line_number") or 0),
                     "test_id": f.get("test_id"), "test_name": f.get("test_name"), "severity": f.get("issue_severity"),
                     "confidence": f.get("issue_confidence"), "cwe": str((f.get("issue_cwe") or {}).get("id") or "")})
    return rows


def run_checks(con) -> int:
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    t = P(TABLE)
    sel = {r[0] for r in con.execute(f"select package from {P('code_sample')} where status = 'selected'").fetchall()}
    have = {r[0] for r in con.execute(f"select package from {t} where row_kind = 'package'").fetchall()}
    check(f"selected packages without a bandit result (of {len(sel)})", len(sel - have))
    check("packages with loc 0", con.execute(f"select count(*) from {t} where row_kind = 'package' and loc <= 0").fetchone()[0])
    check("findings whose file lies outside the package's material", con.execute(
        f"select count(*) from {t} where row_kind = 'finding' and file like 'OUTSIDE:%'").fetchone()[0])
    bad = 0
    for pkg, n in con.execute(f"select package, n_findings from {t} where row_kind = 'package'").fetchall():
        js = json.loads((BJSON / f"{pkg}.json").read_text(encoding="utf-8"))
        rows = con.execute(f"select count(*) from {t} where row_kind = 'finding' and package = ?", [pkg]).fetchone()[0]
        bad += 0 if len(js.get("results") or []) == rows == n else 1
    check("packages whose bandit JSON result count differs from the table's finding rows", bad)
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--extend", action="store_true")
    a = ap.parse_args()
    con = duck()
    if a.check:
        require_inputs("code_sample", TABLE)   # the checks read both
        sys.exit(2 if run_checks(con) else 0)
    if "code_sample" not in current_build_log():
        stop("code_sample has no build_log row")
    if OUT.exists() and not (a.force or a.extend):
        stop(f"{OUT} exists; use --check, --extend, or --force to rebuild")
    import pyarrow.parquet as _pq
    old = _pq.read_table(OUT).to_pylist() if (a.extend and OUT.exists()) else []
    done = {r["package"] for r in old if r["row_kind"] == "package"}
    fp_cols = "* exclude (built_at)"
    fp_before = str(con.execute(f"select (coalesce(sum(hash(t)::hugeint), 0) % 18446744073709551616)::ubigint from "
                                f"(select {fp_cols} from {P(TABLE)}) t").fetchone()[0]) if old else None
    heavy_job_guard(SCRIPT, "unpacks and scans the source archives of the selected packages", streaming=True)
    ver = bandit_version()
    print(f"bandit {ver}; wheel SHA-256 {WHEEL_SHA256}")
    sel = con.execute(f"select package, stratum, sdist_file, sdist_url, sdist_sha256 from {P('code_sample')} "
                      f"where status = 'selected' order by stratum, draw_order").fetchall()
    sel = [x for x in sel if x[0] not in done]
    print(f"packages to scan in this run: {len(sel)}; with a result from an earlier run (kept): {len(done)}")
    BJSON.mkdir(parents=True, exist_ok=True)
    SRC.mkdir(parents=True, exist_ok=True)
    built_at = dt.datetime.now(UTC)
    rows, bad_exit, fetched = [], [], 0
    old_rows = [{k: v for k, v in r.items()} for r in old]
    for pkg, st, f, url, sha in sel:
        sd = SDIST / f
        if not sd.exists() or hashlib.sha256(sd.read_bytes()).hexdigest() != sha:
            import requests
            with requests.get(url, headers={"User-Agent": (os.environ.get("STUDY_USER_AGENT") or "pypi-vuln-observability (research)")}, timeout=300,
                              stream=True) as r, open(sd, "wb") as fh:
                for ch in r.iter_content(1 << 16):
                    fh.write(ch)
            fetched += 1
            if hashlib.sha256(sd.read_bytes()).hexdigest() != sha:
                stop(f"{f}: SHA-256 differs from PyPI's digest")
        dest = SRC / pkg
        nfiles = unpack(sd, dest)
        out = BJSON / f"{pkg}.json"
        p = subprocess.run([PY, "-m", "bandit", "-r", str(dest), "-f", "json", "-o", str(out), "-q"],
                           capture_output=True, text=True)
        if p.returncode not in (0, 1):
            bad_exit.append((pkg, p.returncode, p.stderr[-300:]))
            continue
        raw = out.read_bytes()
        js = json.loads(raw)
        rr = table_rows(pkg, st, js, hashlib.sha256(raw).hexdigest(), dest)
        rows += rr
        print(f"    {st} {pkg}: {nfiles} material files, loc {rr[0]['loc']:,}, findings {rr[0]['n_findings']}, "
              f"errors {rr[0]['n_errors']}")
    for b in bad_exit:
        print(f"    bandit exit {b[1]} for {b[0]}: {b[2]}")
    import pyarrow as pa
    import pyarrow.parquet as pq
    for r in rows:
        r["built_at"] = built_at
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(old_rows + rows), tmp, compression="zstd")
    tmp.replace(OUT)
    fails = run_checks(con)
    if old:
        fp_after = str(con.execute(f"select (coalesce(sum(hash(t)::hugeint), 0) % 18446744073709551616)::ubigint from "
                                   f"(select {fp_cols} from {P(TABLE)} where package in (select unnest(?))) t",
                                   [sorted(done)]).fetchone()[0])
        same = fp_after == fp_before
        print(f"CHECK rows of the earlier run changed ({len(done)} packages; content checksum {fp_before} before, "
              f"{fp_after} after): {0 if same else 1} [{'ok' if same else 'FAIL'}]")
        fails += 0 if same else 1
    if bad_exit:
        print(f"CHECK bandit runs with an exit code other than 0 or 1: {len(bad_exit)} [FAIL]")
        fails += 1
    sev = collections.Counter((r["severity"], r["confidence"]) for r in old_rows + rows if r["row_kind"] == "finding")
    print(f"findings by (severity, confidence): {dict(sorted(sev.items()))}; sdists fetched again: {fetched}")
    n, cs = table_fingerprint(OUT)
    print(f"output {OUT}: {n:,} rows, {OUT.stat().st_size:,} B, content checksum {cs}")
    if fails:
        disk_report(OUT.stat().st_size)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    append_build_log(TABLE, SCRIPT, n, OUT.stat().st_size, built_at,
                     {"bandit_version": ver, "bandit_wheel_sha256": WHEEL_SHA256, "bandit_dependency_installed": "stevedore 5.10.0",
                      "profile": "default", "code_sample": table_fingerprint(PARQUET / "code_sample.parquet")[1],
                      "json_files": len(list(BJSON.glob("*.json")))})
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(OUT.stat().st_size + sum(p.stat().st_size for p in BJSON.glob("*.json")))


if __name__ == "__main__":
    main()
