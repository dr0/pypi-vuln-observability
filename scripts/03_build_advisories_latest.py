"""Build advisories_latest from advisory_revisions.

Run:   python -B scripts\\03_build_advisories_latest.py
Check: ... --check   (checks on the existing table)
Force: ... --force   (rebuild and overwrite advisories_latest.parquet only)

Rules (advisories_latest), applied to revisions with
commit_time at or before V2026, ordered by commit_time (ties broken by
commit_sha, and counted):
  latest revision      the last such revision
  cve_id               the earliest CVE alias seen at any such revision: first
                       by commit time, then first in the alias list
  cve_alias_dropped    the latest revision has no CVE alias although an
                       earlier revision had one
  t_pub                earliest of published and nvd_published_at (over the
                       revisions at or before V2026) and nvd_cve.nvd_published
                       of cve_id when that table exists. Without nvd_cve, t_pub
                       uses the GHSA fields only; build_log records
                       "nvd_cve: absent".
  t_map                commit_time of the first revision whose affected_packages
                       is non-empty and whose file is in the reviewed folder
  mapped_by_v2023/2026 t_map at or before the vintage
  affected_packages    at the latest revision
  n_range_revisions    revisions after t_map whose range_signature differs from
                       the revision before
  first_range_change   commit_time of the first of those
  range_widened        null; set in measures_advisory by 16_range_widened.py
  withdrawn            withdrawn set at the latest revision
  severity_available_at_map  a CVSS vector in severity_json at the t_map
                       revision; null when t_map is null
  cve_shared           cve_id not null and held by more than one row
  t_map_cve            earliest t_map over all rows with the same cve_id, the
                       row itself included; null when the CVE is not shared or
                       no other row with that cve_id has a t_map. Kept for
                       the former reading (Appendix C); no measure reads it as the
                       link time
  package_links: per package named at the latest revision
                       (PEP 503 name), its link time t_link = commit_time of the
                       earliest reviewed revision at or before V2026 that names the
                       package, across every row with the same cve_id (withdrawn
                       rows included; the row's own revisions only when cve_id is
                       null); ties by ghsa_id, then commit_sha; with the revision
                       that sets it, and t_link_no_withdrawn_twin (the same without
                       the withdrawn rows other than the row itself)
  t_link               the earliest t_link over the row's package_links: the
                       advisory's link time (per-advisory tables, such as scripts/25's)

Checks that must be 0:
  - rows with t_map more than one day before t_pub (all listed)
  - rows with mapped_by_v2023 and not mapped_by_v2026
  - duplicate ghsa_id rows
  - rows with t_pub null
  - advisories with t_pub in 2023-01-01 to V2026 and any revision with
    published later than modified
  - advisory_revisions row count or content checksum different from the first build
    or from its content row in build_log (the full checksum,
    built_at included, stays recorded in build_log and is not compared)
  - on a rebuild: advisories whose t_pub moved later than in the previous build
  - rows with t_map_cve after t_map where both exist; rows with cve_shared and cve_id null, or t_map_cve without cve_shared
  - rows with t_link earlier than least(t_map, t_map_cve) (a link the
    former rule did not allow; the per-package rule can only move a link later)
  - packages of the latest revision without a package_links entry
  - cve_shared rows minus 2 x (CVEs held by exactly two rows) minus the rows of
    CVEs held by three or more (printed with the counts)
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import random
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import (  # noqa: E402
    PARQUET, RESULTS, UTC, V2023, V2026, append_build_log, assert_unchanged, current_build_log,
    disk_report, other_tables_snapshot, register_view, stop, table_fingerprint,
)

TABLE = "advisories_latest"
SRC = PARQUET / "advisory_revisions.parquet"
NVD = PARQUET / "nvd_cve.parquet"
OUT = PARQUET / f"{TABLE}.parquet"
SCRIPT = "scripts/03_build_advisories_latest.py"
ONE_DAY = dt.timedelta(days=1)
CVSS_TYPES = {"CVSS_V2", "CVSS_V3", "CVSS_V4"}
WINDOW_START = Ru.STUDY_START
REVISIONS_FIRST_BUILD = (29509, "c75c3cdbba518d82")


def schema():
    import pyarrow as pa
    ts = pa.timestamp("us", tz="UTC")
    return pa.schema([
        ("ghsa_id", pa.string()), ("cve_id", pa.string()), ("cve_alias_dropped", pa.bool_()),
        ("t_pub", ts), ("t_map", ts),
        ("mapped_by_v2023", pa.bool_()), ("mapped_by_v2026", pa.bool_()),
        ("affected_packages", pa.list_(pa.string())), ("n_range_revisions", pa.int64()),
        ("first_range_change", ts), ("range_widened", pa.bool_()), ("withdrawn", pa.bool_()),
        ("severity_available_at_map", pa.bool_()), ("cve_shared", pa.bool_()), ("t_map_cve", ts),
        ("package_links", pa.list_(pa.struct([("package", pa.string()), ("t_link", ts), ("link_ghsa_id", pa.string()),
                                              ("link_commit_sha", pa.string()), ("t_link_no_withdrawn_twin", ts)]))),
        ("t_link", ts),
        ("built_at", ts),
    ])


def pep503(name: str) -> str:
    """PEP 503 normalised name: study_common.normalise_pypi, the one rule."""
    from study_common import normalise_pypi
    return normalise_pypi(name)


def has_cvss(severity_json: str) -> bool:
    try:
        sev = json.loads(severity_json or "[]")
    except json.JSONDecodeError:
        return False
    return any(isinstance(s, dict) and s.get("type") in CVSS_TYPES and s.get("score") for s in sev)


def duck():
    import duckdb
    con = duckdb.connect()
    con.execute("set TimeZone='UTC'")
    return con


def load_nvd():
    """cve_id -> (nvd_published, vuln_status), or None when nvd_cve is absent."""
    if not NVD.exists():
        return None
    con = duck()
    d = {r[0]: (r[1], r[2]) for r in con.execute(
        f"select cve_id, nvd_published, vuln_status_v2026 from read_parquet('{NVD.as_posix()}')").fetchall()}
    con.close()
    return d


def load_previous():
    """ghsa_id -> (t_pub, cve_id) of the table about to be overwritten."""
    if not OUT.exists():
        return None
    con = duck()
    cols = [r[0] for r in con.execute(f"describe select * from read_parquet('{OUT.as_posix()}')").fetchall()]
    d = {r[0]: (r[1], r[2]) for r in con.execute(
        f"select ghsa_id, t_pub, {'cve_id' if 'cve_id' in cols else 'null'} "
        f"from read_parquet('{OUT.as_posix()}')").fetchall()}
    con.close()
    return d


def quant(xs):
    xs = sorted(xs)
    if not xs:
        return "n=0, distribution undefined"
    p90 = statistics.quantiles(xs, n=10)[-1] if len(xs) > 1 else xs[0]
    return (f"n={len(xs):,}, min {xs[0]:.3f}, median {statistics.median(xs):.3f}, "
            f"p90 {p90:.3f}, max {xs[-1]:.3f} days")


def build(built_at, previous):
    import pyarrow as pa
    import pyarrow.parquet as pq

    nvd = load_nvd()
    print(f"nvd_cve: {'present, ' + format(len(nvd), ',') + ' CVEs' if nvd is not None else 'absent (scripts/05_nvd.py not run); t_pub uses GHSA published and nvd_published_at only'}")
    con = duck()
    cur = con.execute(
        f"select ghsa_id, commit_sha, commit_time, reviewed, published, modified, nvd_published_at, withdrawn, "
        f"cve_ids, affected_packages, range_signature, severity_json, github_reviewed_at "
        f"from read_parquet('{SRC.as_posix()}') order by ghsa_id, commit_time, commit_sha")
    cols = [d[0] for d in cur.description]
    rows_out = []
    ties = []
    pub_changes = []
    after_only = []
    map_vs_reviewed_days = []
    dropped = []          # (gid, alias held, last sha with alias, time, first sha without, time)
    rule_change = []      # earliest alias differs from the latest revision's first alias
    nvd_shift = []        # (gid, ghsa t_pub, nvd t_pub, shift days, dropped, vuln_status)
    pm_in_window = []     # advisories with t_pub in window and a revision published > modified
    renamed = []          # package names that PEP 503 normalisation changes

    def finish(gid, revs_all):
        revs = [r for r in revs_all if r["commit_time"] <= V2026]
        if not revs:
            after_only.append(gid)
            return
        for a, b in zip(revs, revs[1:]):
            if a["commit_time"] == b["commit_time"]:
                ties.append((gid, a["commit_sha"], b["commit_sha"], a["range_signature"] != b["range_signature"]))
        latest = revs[-1]
        pubs = {r["published"] for r in revs if r["published"] is not None}
        if len(pubs) > 1:
            pub_changes.append((gid, min(pubs), max(pubs)))
        first_alias_rev = next((r for r in revs if r["cve_ids"]), None)
        cve_id = first_alias_rev["cve_ids"][0] if first_alias_rev else None
        alias_dropped = bool(first_alias_rev) and not latest["cve_ids"]
        if alias_dropped:
            i_last = max(i for i, r in enumerate(revs) if r["cve_ids"])
            la, nx = revs[i_last], revs[i_last + 1]
            dropped.append((gid, cve_id, list(la["cve_ids"]), la["commit_sha"], la["commit_time"],
                            nx["commit_sha"], nx["commit_time"]))
        if latest["cve_ids"] and latest["cve_ids"][0] != cve_id:
            rule_change.append((gid, cve_id, latest["cve_ids"][0]))
        cands = [r["published"] for r in revs if r["published"] is not None]
        cands += [r["nvd_published_at"] for r in revs if r["nvd_published_at"] is not None]
        t_pub_ghsa = min(cands) if cands else None
        t_pub = t_pub_ghsa
        if nvd is not None and cve_id in nvd and nvd[cve_id][0] is not None:
            np_ = nvd[cve_id][0]
            if t_pub is None or np_ < t_pub:
                nvd_shift.append((gid, t_pub_ghsa, np_, (t_pub_ghsa - np_).total_seconds() / 86400
                                  if t_pub_ghsa else None, alias_dropped, nvd[cve_id][1]))
                t_pub = np_
        if t_pub is not None and WINDOW_START <= t_pub <= V2026 and any(
                r["published"] is not None and r["modified"] is not None and r["published"] > r["modified"]
                for r in revs_all):
            pm_in_window.append(gid)
        maprev = next((r for r in revs if r["reviewed"] and r["affected_packages"]), None)
        # the first reviewed revision naming each package (PEP 503 name, normalised before any join)
        first_named = {}
        for r in revs:
            if r["reviewed"]:
                for pk in r["affected_packages"] or []:
                    if pep503(pk) != pk:
                        renamed.append((gid, pk))
                    first_named.setdefault(pep503(pk), (r["commit_time"], gid, r["commit_sha"]))
        t_map = maprev["commit_time"] if maprev else None
        n_rr, first_rc = 0, None
        if t_map is not None:
            for prev, cur_ in zip(revs, revs[1:]):
                if cur_["commit_time"] > t_map and cur_["range_signature"] != prev["range_signature"]:
                    n_rr += 1
                    first_rc = first_rc or cur_["commit_time"]
            if maprev["github_reviewed_at"] is not None:
                map_vs_reviewed_days.append((t_map - maprev["github_reviewed_at"]).total_seconds() / 86400)
        rows_out.append({
            "ghsa_id": gid, "cve_id": cve_id, "cve_alias_dropped": alias_dropped,
            "t_pub": t_pub, "t_map": t_map,
            "mapped_by_v2023": t_map is not None and t_map <= V2023,
            "mapped_by_v2026": t_map is not None and t_map <= V2026,
            "affected_packages": list(latest["affected_packages"]),
            "n_range_revisions": n_rr, "first_range_change": first_rc, "range_widened": None,
            "withdrawn": latest["withdrawn"] is not None,
            "severity_available_at_map": has_cvss(maprev["severity_json"]) if maprev else None,
            "built_at": built_at,
            "_pypi_any": any(r["affected_packages"] for r in revs),
            "_first_named": first_named,
            "_latest_norm": list(dict.fromkeys(pep503(x) for x in latest["affected_packages"] or [])),
        })

    gid, buf = None, []
    while True:
        batch = cur.fetchmany(50000)
        if not batch:
            break
        for t in batch:
            r = dict(zip(cols, t))
            if r["ghsa_id"] != gid:
                if gid is not None:
                    finish(gid, buf)
                gid, buf = r["ghsa_id"], []
            buf.append(r)
    if gid is not None:
        finish(gid, buf)
    con.close()

    # T_map_cve and cve_shared over the finished rows
    by_cve = collections.defaultdict(list)
    for r in rows_out:
        if r["cve_id"] is not None:
            by_cve[r["cve_id"]].append(r)
    for r in rows_out:
        grp = by_cve.get(r["cve_id"], []) if r["cve_id"] is not None else []
        r["cve_shared"] = len(grp) > 1
        others = [o["t_map"] for o in grp if o is not r and o["t_map"] is not None]
        r["t_map_cve"] = min(others + ([r["t_map"]] if r["t_map"] is not None else [])) if others else None
    # link time per package across the rows holding the CVE, withdrawn rows included
    for r in rows_out:
        members = by_cve[r["cve_id"]] if r["cve_id"] is not None else [r]
        links = []
        for pk in r["_latest_norm"]:
            c = [m["_first_named"][pk] for m in members if pk in m["_first_named"]]
            cl = [x for x, m in ((m["_first_named"][pk], m) for m in members if pk in m["_first_named"])
                  if m is r or not m["withdrawn"]]
            b, bl = (min(c) if c else None), (min(cl) if cl else None)
            links.append({"package": pk, "t_link": b[0] if b else None, "link_ghsa_id": b[1] if b else None,
                          "link_commit_sha": b[2] if b else None, "t_link_no_withdrawn_twin": bl[0] if bl else None})
        r["package_links"] = links
        r["t_link"] = min((x["t_link"] for x in links if x["t_link"] is not None), default=None)
    print(f"package names at reviewed revisions changed by PEP 503 normalisation: "
          f"{len(renamed):,}" + (f"; first: {renamed[:5]}" if renamed else ""))
    sizes = collections.Counter(len(g) for g in by_cve.values())
    print(f"CVEs by number of rows holding them: {dict(sorted(sizes.items()))}")
    sch = schema()
    clean = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows_out]
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(clean, schema=sch), tmp, compression="zstd")
    tmp.replace(OUT)

    print(f"advisories with no revision at or before V2026 (excluded): {len(after_only):,}")
    for g in after_only:
        print(f"    {g}")
    print(f"same-second revision pairs within an advisory (tie broken by commit_sha): {len(ties):,}; "
          f"of which range_signature differs: {sum(1 for t in ties if t[3]):,}")
    for t in ties[:10]:
        print(f"    {t}")
    print(f"advisories whose published value changed across revisions: {len(pub_changes):,} (t_pub takes the earliest)")
    for t in random.Random(42).sample(sorted(pub_changes, key=str), min(10, len(pub_changes))):
        print(f"    {t[0]}: earliest {t[1]}, latest {t[2]}")

    print(f"cve_alias_dropped (alias at an earlier revision, none at the latest to V2026): {len(dropped):,}")
    print("  ten random cases (seed 42): ghsa_id | cve_id kept | aliases at the last revision with one | "
          "that revision (sha, time) | revision that dropped it (sha, time)")
    for d in sorted(random.Random(42).sample(sorted(dropped, key=str), min(10, len(dropped)))):
        print(f"    {d[0]} | {d[1]} | {d[2]} | {d[3][:10]} {d[4].isoformat()} | {d[5][:10]} {d[6].isoformat()}")
    print(f"advisories whose earliest CVE alias differs from the first alias at the latest revision: {len(rule_change):,}")
    for t in rule_change[:20]:
        print(f"    {t[0]}: cve_id {t[1]}, first alias at latest {t[2]}")

    if nvd is not None:
        moved = [s for s in nvd_shift if s[3] is not None]
        print(f"t_pub moved earlier by the NVD published date (against the GHSA-only t_pub of this run): {len(moved):,}")
        print(f"  shift: {quant([s[3] for s in moved])}")
        print(f"  of which cve_alias_dropped: {sum(1 for s in moved if s[4]):,}; "
              f"vuln_status of the CVE: {dict(collections.Counter(s[5] for s in moved).most_common())}")
        print("  shift by bucket: " + str(dict(collections.Counter(
            '<1d' if s[3] < 1 else '1-7d' if s[3] < 7 else '7-30d' if s[3] < 30 else '30-365d' if s[3] < 365 else '>=365d'
            for s in moved))))
        print("  ten largest shifts:")
        for s in sorted(moved, key=lambda x: -x[3])[:10]:
            print(f"    {s[0]}: GHSA t_pub {s[1].isoformat()}, NVD {s[2].isoformat()}, {s[3]:.2f} days, "
                  f"dropped {s[4]}, status {s[5]}")
        print("  ten random shifts (seed 42):")
        for s in sorted(random.Random(42).sample(sorted(moved, key=str), min(10, len(moved)))):
            print(f"    {s[0]}: GHSA t_pub {s[1].isoformat()}, NVD {s[2].isoformat()}, {s[3]:.4f} days")
        (RESULTS / "tpub_nvd_shift.csv").write_text(
            "ghsa_id,t_pub_ghsa,t_pub_nvd,shift_days,cve_alias_dropped,vuln_status\n" + "".join(
                f"{s[0]},{s[1].isoformat()},{s[2].isoformat()},{s[3]:.6f},{s[4]},{s[5]}\n"
                for s in sorted(moved)), encoding="utf-8")
        print(f"  full list: results/tpub_nvd_shift.csv ({len(moved):,} rows)")

    if map_vs_reviewed_days:
        q = statistics.quantiles(map_vs_reviewed_days, n=10)
        print(f"t_map minus github_reviewed_at at the t_map revision, days (n={len(map_vs_reviewed_days):,}): "
              f"median {statistics.median(map_vs_reviewed_days):.2f}, p10 {q[0]:.2f}, p90 {q[-1]:.2f}, "
              f"share above 1 day {sum(d > 1 for d in map_vs_reviewed_days) / len(map_vs_reviewed_days):.1%}")
    return rows_out, nvd, pm_in_window


def not_fetched_yet() -> set:
    """CVEs listed in results/nvd_missing.csv as not fetched yet (interim nvd_cve)."""
    f = RESULTS / "nvd_missing.csv"
    if not f.exists():
        return set()
    return {l.split(",", 1)[0] for l in f.read_text(encoding="utf-8").splitlines()[1:]
            if "not fetched yet" in l}


def compare_previous(previous) -> int:
    """On a rebuild: t_pub may only move earlier; report cve_id changes.

    While nvd_cve is an interim build, advisories whose CVE is listed as
    "not fetched yet" lose the NVD date and their t_pub may move later. Those are
    reported with counts and left out of the check; every other advisory is checked."""
    if previous is None:
        print("previous table: none (first build)")
        return 0
    con = duck()
    now = {r[0]: (r[1], r[2]) for r in con.execute(
        f"select ghsa_id, t_pub, cve_id from read_parquet('{OUT.as_posix()}')").fetchall()}
    con.close()
    later_all = [(g, previous[g][0], now[g][0], now[g][1]) for g in now if g in previous and now[g][0] > previous[g][0]]
    nfy = not_fetched_yet()
    later = [x[:3] for x in later_all if x[3] not in nfy]
    interim = [x for x in later_all if x[3] in nfy]
    if nfy:
        print(f"INTERIM nvd_cve: {len(nfy):,} CVEs not fetched yet; advisories whose t_pub moved later "
              f"for that reason (left out of the check below): {len(interim):,}; of which the t_pub year changed: "
              f"{sum(1 for x in interim if x[1].year != x[2].year):,}; now in 2023 to 2026: "
              f"{sum(1 for x in interim if 2023 <= x[2].year <= 2026):,}")
        for x in interim[:10]:
            print(f"    {x[0]} {x[3]}: before {x[1]}, now {x[2]}")
    earlier = [(previous[g][0] - now[g][0]).total_seconds() / 86400
               for g in now if g in previous and now[g][0] < previous[g][0]]
    cve_changed = [(g, previous[g][1], now[g][1]) for g in now if g in previous and previous[g][1] != now[g][1]]
    print(f"against the previous table: rows before {len(previous):,}, now {len(now):,}; "
          f"ids only before {len(set(previous) - set(now))}, only now {len(set(now) - set(previous))}")
    print(f"  t_pub moved earlier: {len(earlier):,} ({quant(earlier)})")
    print(f"  cve_id changed: {len(cve_changed):,} (null to a value: {sum(1 for c in cve_changed if c[1] is None):,}; "
          f"value to another value: {sum(1 for c in cve_changed if c[1] is not None and c[2] is not None):,}; "
          f"value to null: {sum(1 for c in cve_changed if c[2] is None):,})")
    print(f"CHECK advisories whose t_pub moved later than in the previous build: {len(later)} "
          f"[{'ok' if not later else 'FAIL'}]")
    for x in later[:20]:
        print(f"    {x}")
    return 1 if later else 0


def run_checks(pm_in_window=None) -> int:
    con = duck()
    t = f"read_parquet('{OUT.as_posix()}')"
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0

    n = con.execute(f"select count(*) from {t}").fetchone()[0]
    print(f"table {OUT}: {n:,} rows")
    exc = con.execute(
        f"select ghsa_id, t_pub, t_map, round(epoch(t_pub - t_map) / 86400.0, 2) as days_before "
        f"from {t} where t_map is not null and t_map < t_pub - interval 1 day order by days_before desc").fetchall()
    check("rows with t_map more than one day before t_pub", len(exc))
    for r in exc:
        print(f"    {r}")
    if exc:
        lines = ["| ghsa_id | t_pub | t_map | days t_map before t_pub |", "| --- | --- | --- | --- |"]
        lines += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} |" for r in exc]
        (RESULTS / "tmap_before_tpub.md").write_text(
            "# t_map more than one day before t_pub\n\nPopulation: advisories_latest rows with t_map not null. "
            f"Rows listed: {len(exc)}. Written by {SCRIPT}.\n\n" + "\n".join(lines) + "\n", encoding="utf-8")
    check("rows with mapped_by_v2023 and not mapped_by_v2026",
          con.execute(f"select count(*) from {t} where mapped_by_v2023 and not mapped_by_v2026").fetchone()[0])
    check("duplicate ghsa_id rows",
          con.execute(f"select count(*) - count(distinct ghsa_id) from {t}").fetchone()[0])
    check("rows with t_pub null", con.execute(f"select count(*) from {t} where t_pub is null").fetchone()[0])
    if pm_in_window is None:
        pm = [r[0] for r in con.execute(
            f"select distinct l.ghsa_id from {t} l join read_parquet('{SRC.as_posix()}') r using (ghsa_id) "
            f"where l.t_pub >= {Ru.STUDY_START_SQL} and l.t_pub <= {Ru.V2026_SQL} "
            f"and r.published > r.modified").fetchall()]
    else:
        pm = pm_in_window
    check("advisories with t_pub in 2023-01-01 to V2026 and any revision with published later than modified", len(pm))
    for g in pm[:20]:
        print(f"    {g}")
    exc = con.execute(f"select ghsa_id, cve_id, t_map, t_map_cve from {t} "
                      f"where t_map is not null and t_map_cve is not null and t_map_cve > t_map order by 1").fetchall()
    check("rows with t_map_cve after t_map where both exist", len(exc))
    if "t_link" in [d[0] for d in con.execute(f"describe select * from {t}").fetchall()]:
        check("rows with t_link earlier than least(t_map, t_map_cve)", con.execute(
            f"select count(*) from {t} where t_link < least(coalesce(t_map_cve, t_map), coalesce(t_map, t_map_cve))").fetchone()[0])
        check("packages of the latest revision without a package_links entry", con.execute(
            f"select coalesce(sum(len(list_distinct(affected_packages)) - len(package_links)), 0) from {t}").fetchone()[0])
    for r in exc[:20]:
        print(f"    {r}")
    n_sh, n2, n3rows = con.execute(
        f"with g as (select cve_id, count(*) k from {t} where cve_id is not null group by 1) "
        f"select (select count(*) from {t} where cve_shared), count(*) filter (where k = 2), "
        f"coalesce(sum(k) filter (where k >= 3), 0) from g").fetchone()
    print(f"cve_shared rows: {n_sh:,}; CVEs held by exactly two rows: {n2:,} (2 x {n2:,} = {2 * n2:,}); rows of CVEs "
          f"held by three or more: {n3rows:,}.")
    check("cve_shared rows minus 2 x (CVEs held by two rows) minus rows of CVEs held by three or more",
          n_sh - 2 * n2 - n3rows)
    check("rows with cve_shared and cve_id null, or t_map_cve set while cve_shared is false", con.execute(
        f"select count(*) from {t} where (cve_shared and cve_id is null) or (t_map_cve is not null and not cve_shared)"
    ).fetchone()[0])
    con.close()
    src = table_fingerprint(SRC)
    print(f"advisory_revisions now: {src[0]:,} rows, content checksum {src[1]}: {REVISIONS_FIRST_BUILD[0]:,} rows, "
          f"content checksum {REVISIONS_FIRST_BUILD[1]}")
    check("advisory_revisions row count or content checksum changed since the first build", int(src != REVISIONS_FIRST_BUILD))
    cur = current_build_log().get("advisory_revisions")
    src_c = src
    logged = (cur or {}).get("checksum_content")
    print(f"advisory_revisions content checksum now {src_c[1]}; in build_log {logged}")
    check("advisory_revisions content checksum differs from its build_log content row", int(src_c[1] != logged))
    print(f"checks failed: {fails}")
    return fails


def print_counts(rows):
    con = duck()
    t = f"read_parquet('{OUT.as_posix()}')"
    q = lambda s: con.execute(s).fetchone()[0]  # noqa: E731
    total = q(f"select count(*) from {t}")
    counts = {
        "advisories in table": total,
        "with a PyPI package at the latest revision": q(f"select count(*) from {t} where len(affected_packages) > 0"),
        "with a PyPI package at any revision to V2026": sum(1 for r in rows if r["_pypi_any"]) if rows else None,
        "mapped by V2023": q(f"select count(*) from {t} where mapped_by_v2023"),
        "mapped by V2026": q(f"select count(*) from {t} where mapped_by_v2026"),
        "never mapped (t_map null), all rows": q(f"select count(*) from {t} where t_map is null"),
        "never mapped, PyPI package at any revision": sum(1 for r in rows if r["_pypi_any"] and r["t_map"] is None) if rows else None,
        "with a range revision (n_range_revisions > 0)": q(f"select count(*) from {t} where n_range_revisions > 0"),
        "withdrawn": q(f"select count(*) from {t} where withdrawn"),
        "with a CVE id": q(f"select count(*) from {t} where cve_id is not null"),
        "distinct CVE ids": q(f"select count(distinct cve_id) from {t}"),
        "cve_alias_dropped": q(f"select count(*) from {t} where cve_alias_dropped"),
        "severity available at map (of mapped)": q(f"select count(*) from {t} where severity_available_at_map"),
    }
    print("counts:")
    for k, v in counts.items():
        print(f"  {k}: {v if v is None else format(v, ',')}")
    print("by t_pub year (mapped rows = t_map not null):")
    for r in con.execute(
            f"select year(t_pub) y, count(*), count(*) filter (where len(affected_packages) > 0), "
            f"count(*) filter (where t_map is not null), count(*) filter (where n_range_revisions > 0), "
            f"count(*) filter (where withdrawn), count(*) filter (where cve_id is not null), "
            f"count(*) filter (where cve_alias_dropped) from {t} group by y order by y").fetchall():
        print(f"  {r[0]}: advisories {r[1]:,}, PyPI at latest {r[2]:,}, mapped {r[3]:,}, range revision {r[4]:,}, "
              f"withdrawn {r[5]:,}, with cve_id {r[6]:,}, cve_alias_dropped {r[7]:,}")
    con.close()
    if rows is None:   # --check prints the counts and writes no counts file (it wrote two counts as null before)
        print("--check: counts printed; results/advisories_latest_counts.json not written")
        return
    (RESULTS / "advisories_latest_counts.json").write_text(json.dumps(counts, indent=2) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--count-keys", action="store_true", help="register the population step counts this script owns (study_common.STEP_COUNT_SQL) from the current tables, and nothing else")
    a = ap.parse_args()
    if a.count_keys:
        import study_common as _pc
        _pc.register_step_counts(SCRIPT)
        _pc.disk_report(0)
        return
    if a.check:
        if not OUT.exists():
            stop(f"{OUT} missing")
        fails = run_checks()
        print_counts(None)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    if not SRC.exists():
        stop(f"{SRC} missing; run 02 first")
    log = current_build_log()
    logged = "advisory_revisions" in log
    if not logged:
        print("INPUT advisory_revisions has no build_log row (its checks did not pass). "
              "This run builds advisories_latest for inspection only and writes no build_log row.")
    if NVD.exists() and "nvd_cve" not in log:
        stop("nvd_cve exists without a build_log row; run 05 to completion first")

    before = other_tables_snapshot({TABLE})
    previous = load_previous()
    built_at = dt.datetime.now(UTC)
    rows, nvd, pm_in_window = build(built_at, previous)
    nbytes = OUT.stat().st_size
    fails = run_checks(pm_in_window)
    fails += compare_previous(previous)
    print_counts(rows)
    print("ten random rows (seed 42, UTC):")
    con = duck()
    rws = con.execute(f"select * exclude (built_at) from read_parquet('{OUT.as_posix()}') order by ghsa_id").fetchall()
    for r in sorted(random.Random(42).sample(rws, min(10, len(rws)))):  # named order
        print(f"  {r}")
    T = f"read_parquet('{OUT.as_posix()}')"
    print("shared CVEs: rows by withdrawn and by whether t_map_cve differs from the own t_map:")
    for r in con.execute(f"select withdrawn, t_map is null own_null, t_map_cve is null cve_null, "
                         f"coalesce(t_map_cve < t_map, false) earlier, count(*) from {T} where cve_shared "
                         f"group by all order by all").fetchall():
        print(f"    withdrawn {r[0]}, own t_map null {r[1]}, t_map_cve null {r[2]}, t_map_cve before t_map {r[3]}: {r[4]:,}")
    print("ten random shared CVEs (seed 42): cve_id | ghsa_id withdrawn t_pub t_map t_map_cve, per row")
    rc = con.execute(f"select cve_id, list((ghsa_id, withdrawn, t_pub::date, t_map, t_map_cve) order by ghsa_id) "
                     f"from {T} where cve_shared group by 1 order by 1").fetchall()
    for r in sorted(random.Random(42).sample(rc, min(10, len(rc)))):  # named order
        print(f"    {r[0]} | " + " || ".join(f"{x[0]} withdrawn {x[1]} t_pub {x[2]} t_map {x[3]} t_map_cve {x[4]}"
                                          for x in r[1]))
    con.close()
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    src_n, src_cs = table_fingerprint(SRC)
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, checksum {cs}")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    if not logged:
        disk_report(nbytes)
        stop("BLOCKED: input advisory_revisions failed its checks; table written for inspection, build_log not updated")
    inputs = {"advisory_revisions_rows": src_n, "advisory_revisions_checksum": src_cs,
              "checksum_kind_of_inputs": "content (built_at excluded)",
              "range_widened": "null in this table; scripts/16_range_widened.py measures the widened ranges"}
    if nvd is None:
        inputs["nvd_cve"] = "absent"
    else:
        nn, ncs = table_fingerprint(NVD)
        inputs.update({"nvd_cve": "present", "nvd_cve_rows": nn, "nvd_cve_checksum": ncs})
    append_build_log(TABLE, SCRIPT, n, nbytes, built_at, inputs)
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows, inputs {json.dumps(inputs, sort_keys=True)}")
    disk_report(nbytes)


if __name__ == "__main__":
    main()
