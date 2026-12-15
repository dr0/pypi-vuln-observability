"""The judged rule of range widening, written into measures_advisory.

Run:   python -B scripts\\16_range_widened.py
Check: ... --check   (checks on the existing table)
Force: ... --force   (rewrite measures_advisory with the widening columns; required when
                      the table already carries them)

Rule (measures_advisory, the judged rule for range_widened): per
(advisory, package) of measures_advisory, the revisions of the advisory from the t_map
revision to V2026 are taken in commit order. At each revision the affected set of the
package is resolved against its releases in releases_pypi_api: OSV ECOSYSTEM and SEMVER ranges,
introduced (inclusive, "0" = every release) to the next fixed (exclusive) or
last_affected (inclusive), plus the entry's explicit versions. A revision widens the
range when its set holds a release outside the union of the sets of every earlier
revision from the t_map revision on. A revision whose ranges for the package hold a
bound that is not a PEP 440 version (for example "2024-07-03", "5.8.4-stable" or an
empty string) cannot be resolved: it is skipped, neither baseline nor candidate, and
counted (a rewrite of such a bound into a valid version is a
textual change). first_range_change is the commit time of the first
widening revision; versions_entered counts the releases it added; e3_upper =
D x max(0, min(first_range_change - t_map, H - max(0, t_map - t_pub)))
(widening capped at the end of the horizon).

Speed: only advisories whose range_signature changed after t_map (n_range_revisions > 0
in advisories_latest) can widen: a changed affected set changes the signature. Each
package's releases are parsed once and kept sorted; every range resolves by binary
search over that sorted list (no per-version comparison loop).

Checks that must be 0:
  - widened rows with first_range_change at or before t_map
  - widened rows with versions_entered below 1
  - rows with e3_upper above D x H, or below 0
  - rows of measures_advisory changed in any column other than the four filled here
Printed: ten random widened cases with old and new ranges and the releases that entered;
counts by year; the full list of widened rows in results/range_widened_list.md.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import datetime as dt
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import missing_input, require_inputs  # noqa: E402  (one line for a missing input)
from study_common import (  # noqa: E402
    PARQUET, RESULTS, UTC, V2026, append_build_log, assert_unchanged, current_build_log, disk_report, duck,
    normalise_pypi, other_tables_snapshot, register_view, stop, table_fingerprint,
)
from packaging.version import InvalidVersion, Version  # noqa: E402

TABLE = "measures_advisory"
OUT = PARQUET / f"{TABLE}.parquet"
SCRIPT = "scripts/16_range_widened.py"
LIST_MD = RESULTS / "range_widened_list.md"
FILLED = ["range_widened", "first_range_change", "versions_entered", "e3_upper", "built_at"]


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


class Releases:
    """Sorted PEP 440 versions of one package; strings that are not PEP 440 kept apart."""

    def __init__(self, versions):
        ok, bad = [], set()
        for v in versions:
            try:
                ok.append((Version(v), v))
            except InvalidVersion:
                bad.add(v)
        ok.sort()
        self.keys = [k for k, _ in ok]
        self.names = [n for _, n in ok]
        self.bad = bad
        self.by_key = collections.defaultdict(set)
        for k, n in ok:
            self.by_key[k].add(n)

    def interval(self, lo, lo_incl, hi, hi_incl) -> set:
        i = 0 if lo is None else (bisect.bisect_left(self.keys, lo) if lo_incl else bisect.bisect_right(self.keys, lo))
        j = len(self.keys) if hi is None else (bisect.bisect_right(self.keys, hi) if hi_incl else bisect.bisect_left(self.keys, hi))
        return set(self.names[i:j]) if j > i else set()

    def named(self, v: str) -> set:
        if v in self.bad:
            return {v}
        try:
            return set(self.by_key.get(Version(v), set()))
        except InvalidVersion:
            return set()


def pv(v):
    try:
        return Version(v)
    except InvalidVersion:
        return None


def affected_set(entries, rel: Releases) -> tuple[set, int]:
    """Union over the entries of one package; returns (set, number of bounds that are not PEP 440)."""
    out, unparsed = set(), 0
    for e in entries:
        for r in e.get("ranges") or []:
            if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            start, open_ = None, False
            for ev in r.get("events") or []:
                if "introduced" in ev:
                    v = str(ev["introduced"])
                    start, open_ = (None if v == "0" else pv(v)), True
                    if v != "0" and start is None:
                        unparsed += 1
                elif "fixed" in ev and open_:
                    hi = pv(str(ev["fixed"]))
                    if hi is None:
                        unparsed += 1
                    else:
                        out |= rel.interval(start, True, hi, False)
                    open_ = False
                elif "last_affected" in ev and open_:
                    hi = pv(str(ev["last_affected"]))
                    if hi is None:
                        unparsed += 1
                    else:
                        out |= rel.interval(start, True, hi, True)
                    open_ = False
            if open_:
                out |= rel.interval(start, True, None, True)
        for v in e.get("versions") or []:
            out |= rel.named(str(v))
    return out, unparsed


def entries_for(affected_json: str, package: str) -> list:
    return [e for e in json.loads(affected_json or "[]")
            if normalise_pypi((e.get("package") or {}).get("name") or "") == package]


def short(entries) -> str:
    parts = []
    for e in entries:
        for r in e.get("ranges") or []:
            parts.append(",".join(f"{k}:{v}" for ev in r.get("events") or [] for k, v in ev.items()))
        if e.get("versions"):
            parts.append(f"versions[{len(e['versions'])}]")
    return " | ".join(parts) or "(no entry)"


def judge(con):
    cand = con.execute(
        f"select m.ghsa_id, m.package, m.t_map from {P(TABLE)} m join {P('advisories_latest')} a using (ghsa_id) "
        f"where a.n_range_revisions > 0 and m.t_map is not null order by 1, 2").fetchall()
    gids = sorted({c[0] for c in cand})
    pk = sorted({c[1] for c in cand})
    revs = collections.defaultdict(list)
    for gid, ct, sha, aj in con.execute(
            f"select ghsa_id, commit_time, commit_sha, affected_json from {P('advisory_revisions')} "
            f"where ghsa_id in (select unnest(?)) and commit_time <= {Ru.V2026_SQL} "
            f"order by ghsa_id, commit_time, commit_sha", [gids]).fetchall():
        revs[gid].append((ct, sha, aj))
    relv = collections.defaultdict(list)
    for p, v in con.execute(f"select package, version from {P('releases_pypi_api')} where package in (select unnest(?))",
                            [pk]).fetchall():
        relv[p].append(v)
    rels = {p: Releases(vs) for p, vs in relv.items()}
    empty = Releases([])
    print(f"candidates (advisories with a range-signature change after t_map): {len(gids):,} advisories, "
          f"{len(cand):,} (advisory, package) rows; packages {len(pk):,}, with releases {len(rels):,}")
    res, cases = {}, []
    unresolved = []
    diag = collections.Counter()
    for gid, p, t_map in cand:
        rel = rels.get(p, empty)
        seq = [r for r in revs[gid] if r[0] >= t_map]
        if not seq:
            diag["no revision at or after t_map"] += 1
            continue
        union, prev_e = None, None
        skipped = 0
        for ct, sha, aj in seq:
            ents = entries_for(aj, p)
            s, unparsed = affected_set(ents, rel)
            if unparsed:
                skipped += 1
                diag["revisions skipped: a range bound is not PEP 440"] += 1
                unresolved.append((gid, p, ct, short(ents)))
                continue
            if union is None:
                union, prev_e = set(s), ents
                continue
            new = s - union
            if new and ct > t_map:
                res[(gid, p)] = (ct, len(new))
                cases.append((gid, p, t_map, ct, sha, short(prev_e), short(ents), sorted(new)[:12], len(new)))
                break
            union |= s
            prev_e = ents
    print("diagnostics: " + str(dict(diag)))
    print(f"revisions skipped because a bound is not PEP 440, listed in full: {len(unresolved)}")
    for u in unresolved:
        print(f"    {u[0]} {u[1]} {u[2]:%Y-%m-%d %H:%M}: {u[3]}")
    return res, cases


def rewrite(con, res, built_at):
    con.execute("create or replace temp table w (ghsa_id varchar, package varchar, frc timestamptz, n bigint)")
    con.executemany("insert into w values (?, ?, ?, ?)", [(g, p, ct, n) for (g, p), (ct, n) in res.items()])
    cols = [r[0] for r in con.execute(f"describe select * from {P(TABLE)}").fetchall()]
    keep = ", ".join(f"m.{c}" for c in cols if c not in FILLED)
    sel = (f"select {keep}, w.ghsa_id is not null as range_widened, w.frc as first_range_change, "
           f"coalesce(w.n, 0)::bigint as versions_entered, "
           f"case when w.ghsa_id is null then 0.0 else m.d_transitive * greatest(0.0, least(epoch(w.frc - m.t_map) / 86400.0, "
           f"m.horizon_days - greatest(0.0, epoch(m.t_map - m.t_pub) / 86400.0))) end as e3_upper, "
           f"timestamptz '{built_at.isoformat()}' as built_at "
           f"from {P(TABLE)} m left join w using (ghsa_id, package) order by m.ghsa_id, m.package")
    order = ", ".join(cols)
    tmp = OUT.with_suffix(".tmp")
    con.execute(f"copy (select {order} from ({sel})) to '{tmp.as_posix()}' (format parquet, compression zstd)")
    return tmp, cols


def run_checks(con, before_cols=None, tmp=None) -> int:
    t = f"read_parquet('{(tmp or OUT).as_posix()}')"
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    q = lambda s: con.execute(s).fetchone()[0]  # noqa: E731
    check("widened rows with first_range_change at or before t_map",
          q(f"select count(*) from {t} where range_widened and (first_range_change is null or first_range_change <= t_map)"))
    check("widened rows with versions_entered below 1", q(f"select count(*) from {t} where range_widened and versions_entered < 1"))
    check("rows with e3_upper above D x H or below 0",
          q(f"select count(*) from {t} where e3_upper > denom + 1e-6 or e3_upper < 0"))
    if before_cols is not None:
        other = [c for c in before_cols if c not in FILLED]
        sel = ", ".join(other)
        check("rows changed in a column other than the widening columns", q(
            f"select count(*) from ((select {sel} from {P(TABLE)} except all select {sel} from {t}) union all "
            f"(select {sel} from {t} except all select {sel} from {P(TABLE)}))"))
    print("widened rows by pub_year (rows, versions entered median, e3_upper sum): " + str(con.execute(
        f"select pub_year, count(*) filter (where range_widened), median(versions_entered) filter (where range_widened), "
        f"round(sum(e3_upper), 1) from {t} group by 1 order by 1").fetchall()))
    print(f"checks failed: {fails}")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    log = current_build_log()
    for t in (TABLE, "advisory_revisions", "releases_pypi_api", "advisories_latest"):
        if t not in log:
            missing_input(t)
    con = duck()
    if a.check:
        fails = run_checks(con)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if log[TABLE]["script"] == SCRIPT and not a.force:
        stop("measures_advisory already carries the widening columns; use --force to recompute")
    before = other_tables_snapshot({TABLE})
    built_at = dt.datetime.now(UTC)
    t0 = dt.datetime.now()
    res, cases = judge(con)
    print(f"judged in {(dt.datetime.now() - t0).total_seconds():.1f} s; widened (advisory, package) rows: {len(res):,}")
    tmp, cols = rewrite(con, res, built_at)
    fails = run_checks(con, cols, tmp)
    print("ten random widened cases (seed 42): ghsa_id, package, t_map, widening revision (time, sha), "
          "ranges before -> after, releases that entered:")
    for c in sorted(random.Random(42).sample(sorted(cases, key=str), min(10, len(cases)))):
        print(f"    {c[0]} {c[1]}: t_map {c[2]:%Y-%m-%d %H:%M}; {c[3]:%Y-%m-%d %H:%M} {c[4][:10]}; {c[5]} -> {c[6]}; "
              f"entered {c[8]}: {c[7]}")
    lines = [f"# Widened ranges in measures_advisory", "",
             f"Written by {SCRIPT}. Population: measures_advisory rows ({TABLE}); the judged rule is in the script's docstring. "
             f"Widened rows: {len(cases):,}, listed in full.", "",
             "| ghsa_id | package | t_map | first widening revision | commit | before | after | releases entered | first entered |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in sorted(cases):
        lines.append(f"| {c[0]} | {c[1]} | {c[2]:%Y-%m-%d %H:%M} | {c[3]:%Y-%m-%d %H:%M} | {c[4][:10]} | "
                     f"{c[5].replace('|', '/')[:120]} | {c[6].replace('|', '/')[:120]} | {c[8]} | {', '.join(c[7][:5])} |")
    LIST_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"full list: results/{LIST_MD.name} ({LIST_MD.stat().st_size:,} B)")
    con.close()
    if fails:
        disk_report(tmp.stat().st_size)
        stop(f"{fails} check(s) failed; the rewritten table stays in {tmp.name}; measures_advisory unchanged")
    tmp.replace(OUT)
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    nbytes = OUT.stat().st_size
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, content checksum {cs}")
    inputs = {"checksum_kind_of_inputs": "content (built_at excluded)", "widened_rows": len(res)}
    for t in ("advisory_revisions", "releases_pypi_api", "advisories_latest"):
        tn, tcs = table_fingerprint(PARQUET / f"{t}.parquet")
        inputs[f"{t}_rows"], inputs[f"{t}_checksum"] = tn, tcs
    inputs["measures_advisory_before"] = log[TABLE]["checksum_content"]
    append_build_log(TABLE, SCRIPT, n, nbytes, built_at, inputs)
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(nbytes + LIST_MD.stat().st_size)


if __name__ == "__main__":
    main()
