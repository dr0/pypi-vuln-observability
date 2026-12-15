"""Record-side time windows per advisory, table measures_record.

Run:   python -B scripts\\09_record_measures.py
Check: ... --check   (checks on the existing table)
Force: ... --force   (rebuild measures_record.parquet only)

Population: advisories in advisories_latest with at least one PyPI package at
the latest revision (len(affected_packages) > 0). One row each.
Withdrawn advisories stay in the table with the flag.
Days are fractional days.
  package, n_packages  first entry of the sorted affected_packages; its length
  t_map_eff            advisories_latest.t_link: the earliest per-package link over the advisory's packages
                       (before it least(t_map, t_map_cve))
  horizon_days         H = min(365, V2026_END - t_pub), to 00:00 UTC of
                       the day after the cut-off date (was to 23:59:59 of the cut-off date, one second short)
  w_map_days           max(0, t_map_eff - t_pub); H when t_map_eff is null
                       (unmapped_at_vintage); null when t_pub is before the
                       day advisories entered the repository's version history, 2022-02-15T07:07:48Z. No cap
  w_map_days_own       the same from the advisory's own t_map
  t_first_fix          earliest upload_time of a release in releases_pypi_api that
                       is not yanked, uploaded at or before V2026, and whose
                       version equals as a PEP 440 version (packaging.version) a
                       version named in a "fixed" event of the PyPI ranges at the
                       latest revision at or before V2026, over all packages of
                       the advisory. A string that is not valid PEP 440 is matched
                       exactly. Releases without files (upload_time null) never
                       match
  fix_lead_days        t_first_fix - t_pub (descriptive)
  fix_named            the ranges name at least one fixed version
  fix_version_not_found  fixed versions are named and none has a PEP 440 match among the releases with an upload time
  fix_partly_found     some named fixed versions have a match and others do not
  fix_yanked_skipped   a yanked matching release uploaded at or before V2026 and earlier than t_first_fix (or with
                       t_first_fix null) was passed over
  fix_after_vintage    matching releases exist that are not yanked, and all of them were uploaded after V2026
  cve_class            nvd_record | no_cve | no_nvd_record | nvd_early_fetch (the
                       CVE's nvd_cve row is the early-fetch build, the refetch deferred: scoring windows null, counted in the population notes)
  w_unscored_any_days  min(first score from any source - t_pub, H); H when null by V2026;
                       null unless cve_class = nvd_record. The first score from
                       any source is the earliest of nvd_cve.first_cvss_time_any (the reporting organisation's and NIST's
                       scores) and t_score_github, GitHub's score on its reviewed advisory dated by the first revision that
                       carries it (study_common.github_score_sql)
  t_score_github       that GitHub time (null when no reviewed revision carries a score by V2026); first_score_any_source
                       'github' when it is earlier than the NVD's (or the NVD has none), else 'nist' when the NVD's first
                       score is NIST's, else 'cna' (the reporting organisation or another NVD source); null when neither
  w_unscored_nist_days the same from first_cvss_time_nist
  censored_30d         not study_rules.has_30_days: true unless both the advisory's own publication date and t_pub
                       are 30 days or more before V2026 (by either date, published within 30 days of the cut-off)
  pub_year, pub_half_2026  the period of the pair: the year, and for 2026 before or from 15 April. Both the year and the half of 2026 take the advisory's own publication date (GitHub's
                       earliest published at or before V2026; study_rules.pub_period); t_pub is used for lags only.

Checks that must be 0:
  - rows with w_map_days or w_map_days_own below 0; rows with w_map_days below the lag of the former reading
  - rows with horizon_days outside (0, 365]
  - rows with w_unscored_any_days or w_unscored_nist_days outside [0, 365] (nulls excepted); NIST's below any source's
  - rows with t_first_fix after V2026; rows of pub_year 2023 to 2026 with cve_class nvd_early_fetch
  - rows whose w_unscored values are null exactly when cve_class is not nvd_record: violations
  - row count minus advisories with a PyPI package; duplicate ghsa_id
Reported: w_map_days above 365 (listed in full, the catch-up events); raw
distributions of w_map_days, fix_lead_days and w_unscored_any_days before any cap;
the fixed-version classes with ten random examples each and full
lists of the small ones; the rows with
fix_version_not_found and what they are now.
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import (  # noqa: E402
    PARQUET, RESULTS, UTC, V2026, V2026_END, append_build_log, assert_unchanged, current_build_log, disk_report,
    duck, github_score_sql, missing_input, normalise_pypi, other_tables_snapshot, register_view, stop, table_fingerprint,
)

try:
    from packaging.version import InvalidVersion, Version
except ImportError:  # Stop and report
    print("STOP: the module packaging is not installed in the environment", file=sys.stderr)
    sys.exit(2)

TABLE = "measures_record"
OUT = PARQUET / f"{TABLE}.parquet"
SCRIPT = "scripts/09_record_measures.py"
INPUTS = ["advisories_latest", "advisory_revisions", "nvd_cve", "releases_pypi_api", "registry_check"]
REPO_START = Ru.REPO_START_DT   # the one copy (study_rules.REPO_START_DT)
HALF = Ru.HALF_2026   # the one copy
DAY = 86400.0
EXPORTS = PARQUET.parent / "exports"   # large lists, in the data folder (see write_fix_md and run_checks)
EXC_FULL_MAX = 500                     # a list longer than this goes to EXPORTS in full
WMAP_MD = RESULTS / "link_lag_above_365.md"
FIX_MD = RESULTS / "fix_classes.md"


def p(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def days(a, b) -> float:
    return (a - b).total_seconds() / DAY


def pep440(v: str):
    try:
        return ("v", Version(v))
    except InvalidVersion:
        return ("s", v)


def least(*xs):
    xs = [x for x in xs if x is not None]
    return min(xs) if xs else None


def map_window(t_pub, t_m, H):
    if t_pub < REPO_START:
        return None
    if t_m is None:
        return H
    return max(0.0, days(t_m, t_pub))


def load_previous():
    if not OUT.exists():
        return None
    import pyarrow.parquet as pq
    return {r["ghsa_id"]: r for r in pq.read_table(OUT).to_pylist()}


def build(built_at, previous):
    import pyarrow as pa
    import pyarrow.parquet as pq
    con = duck()
    adv = con.execute(
        f"select ghsa_id, affected_packages, t_pub, t_map, t_map_cve, cve_shared, n_range_revisions, "
        f"cve_alias_dropped, withdrawn, cve_id, t_link "
        f"from {p('advisories_latest')} where len(affected_packages) > 0 "
        # an advisory with no reviewed revision by V2026 names no
        # package and is outside the population
        f"and ghsa_id in (select ghsa_id from {p('advisory_revisions')} where reviewed and commit_time <= {Ru.V2026_SQL}) "
        f"order by ghsa_id").fetchall()
    n_all = con.execute(f"select count(*) from {p('advisories_latest')}").fetchone()[0]
    aff = dict(con.execute(
        f"select ghsa_id, affected_json from {p('advisory_revisions')} "
        f"where commit_time <= {Ru.V2026_SQL} "
        f"qualify row_number() over (partition by ghsa_id order by commit_time desc, commit_sha desc) = 1").fetchall())
    rel = collections.defaultdict(list)   # package -> [(key, version, upload_time, yanked)]
    n_rel = n_nofiles = 0
    for pk, v, ut, y in con.execute(f"select package, version, upload_time, yanked from {p('releases_pypi_api')}").fetchall():
        n_rel += 1
        if ut is None:
            n_nofiles += 1
            rel[pk].append((pep440(v), v, None, y))
        else:
            rel[pk].append((pep440(v), v, ut, y))
    nvd = {r[0]: r[1:] for r in con.execute(
        f"select cve_id, first_cvss_time_any, first_cvss_time_nist, first_cvss_source_kind, vuln_status_v2026, nvd_build "
        f"from {p('nvd_cve')}").fetchall()}
    gh = dict(con.execute(f"select * from {github_score_sql(p('advisory_revisions'))}").fetchall())
    # the advisory's own publication date via study_rules.own_pub_sql
    own_pub = dict(con.execute(f"select ghsa_id, own_published from {Ru.own_pub_sql(p('advisory_revisions'))}").fetchall())
    con.close()
    print(f"advisories with GitHub's score on a reviewed revision by V2026: {len(gh):,}")
    print(f"advisories_latest: {n_all:,} rows; with a PyPI package at the latest revision: {len(adv):,}; "
          f"excluded (no PyPI package at the latest revision): {n_all - len(adv):,}")
    print(f"releases_pypi_api: {n_rel:,} releases, of which without files (never matched): {n_nofiles:,}; "
          f"release versions that are not valid PEP 440 (matched as exact strings): "
          f"{sum(1 for v in rel.values() for x in v if x[0][0] == 's'):,}")

    rows = []
    diag = collections.Counter()
    ex = collections.defaultdict(list)      # class -> examples
    for gid, pkgs, t_pub, t_map, t_map_cve, shared, nrr, dropped, withdrawn, cve, t_link in adv:
        H = min(365.0, days(V2026_END, t_pub))   # to the end of the cut-off date
        # the advisory's link time is the earliest per-package link over its packages (advisories_latest
        # .t_link), no longer least(t_map, t_map_cve)
        t_eff = t_link
        w_map = map_window(t_pub, t_eff, H)
        w_own = map_window(t_pub, t_map, H)
        if t_pub < REPO_START:
            diag["w_map null: t_pub before repository start"] += 1
        if t_eff is not None and (t_map is None or t_eff < t_map):
            diag["t_map_eff earlier than the own t_map (or own null) via t_map_cve"] += 1

        # fixed versions over all packages of the advisory
        fixed = []
        for e in json.loads(aff.get(gid) or "[]"):
            name = normalise_pypi((e.get("package") or {}).get("name") or "")
            for r in e.get("ranges") or []:
                for evn in r.get("events") or []:
                    if "fixed" in evn:
                        fixed.append((name, str(evn["fixed"])))
        fixed = sorted(set(fixed))
        found, not_found, nofile_only = [], [], []
        matches = []                       # (upload_time, yanked, package, version)
        for n, v in fixed:
            key = pep440(v)
            m_all = [x for x in rel.get(n, []) if x[0] == key]
            m = [x for x in m_all if x[2] is not None]
            if m:
                found.append((n, v))
                matches += [(x[2], x[3], n, x[1]) for x in m]
                if any(x[1] != v for x in m):
                    diag["named fixed versions matched only under PEP 440 (string differs)"] += 1
            else:
                not_found.append((n, v))
                if m_all:
                    nofile_only.append((n, v))
        elig = sorted(x for x in matches if not x[1] and x[0] <= V2026)
        t_fix = elig[0][0] if elig else None
        yanked_skip = any(x[1] and x[0] <= V2026 and (t_fix is None or x[0] < t_fix) for x in matches)
        nonyanked = [x for x in matches if not x[1]]
        after_v = bool(nonyanked) and all(x[0] > V2026 for x in nonyanked)
        fix_named = bool(fixed)
        nf = fix_named and not found
        partly = bool(found) and bool(not_found)
        if nofile_only:
            diag["named fixed versions matched only by a release without files"] += len(nofile_only)
        cls = ("no fixed version named" if not fix_named else "none found" if nf
               else "partly found" if partly else "all found")
        diag[f"fix class: {cls}"] += 1
        if yanked_skip:
            diag["fix_yanked_skipped"] += 1
            ex["yanked_skipped"].append((gid, fixed, [(x[2], x[3], str(x[0]), x[1]) for x in sorted(matches)][:4]))
        if after_v:
            diag["fix_after_vintage"] += 1
            ex["after_vintage"].append((gid, fixed, [(x[2], x[3], str(x[0])) for x in sorted(matches)][:4]))
        if fix_named and not elig and not nf:
            diag["fixed versions found but no eligible release (yanked or after V2026 only)"] += 1
        if nf:
            ex["none_found"].append((gid, fixed))
        if partly:
            ex["partly_found"].append((gid, found, not_found))
        old = (previous or {}).get(gid)
        if old is not None and old.get("fix_version_not_found"):
            ex["was_not_found_first_build"].append((gid, cls, fixed, not_found))

        # scoring windows
        if cve is None:
            cve_class, a_t = "no_cve", None
        elif cve not in nvd:
            cve_class, a_t = "no_nvd_record", None
        else:
            cve_class, a_t = "nvd_record", nvd[cve][:4]
            if nvd[cve][4] not in ("main_fetch", "refetch"):   # READABLE_NVD
                cve_class, a_t = "nvd_early_fetch", None
        t_gh = gh.get(gid)
        src_any = None
        if a_t is not None:
            f_any, f_nist, kind, vs = a_t
            # the first score from any source counts GitHub's score on its reviewed advisory
            if t_gh is not None and (f_any is None or t_gh < f_any):
                diag["first score from any source taken from GitHub's reviewed advisory"] += 1
            # the source of the first score: github, nist (the NVD's first score is NIST's),
            # or cna (the reporting organisation or another source of the NVD record; the NVD columns do not tell them apart)
            src_any = (None if (f_any is None and t_gh is None) else "github" if (f_any is None or (t_gh is not None and t_gh < f_any))
                       else "nist" if (f_nist is not None and f_nist == f_any) else "cna")
            f_any = least(f_any, t_gh)
            w_any = H if f_any is None else min(days(f_any, t_pub), H)
            w_nist = H if f_nist is None else min(days(f_nist, t_pub), H)
            u_any, u_nist = f_any is None, f_nist is None
            raw_any = None if f_any is None else days(f_any, t_pub)
        else:
            kind = vs = None
            w_any = w_nist = u_any = u_nist = raw_any = None
        diag[f"cve_class {cve_class}"] += 1
        rows.append({
            "ghsa_id": gid, "package": pkgs[0], "n_packages": len(pkgs), "t_pub": t_pub, "t_map": t_map,
            "t_map_cve": t_map_cve, "cve_shared": shared, "t_map_eff": t_eff, "horizon_days": H,
            "w_map_days": w_map, "w_map_days_own": w_own, "unmapped_at_vintage": t_eff is None,
            "t_first_fix": t_fix, "fix_lead_days": None if t_fix is None else days(t_fix, t_pub),
            "fix_named": fix_named, "fix_version_not_found": nf, "fix_partly_found": partly,
            "fix_yanked_skipped": yanked_skip, "fix_after_vintage": after_v,
            "cve_class": cve_class, "first_cvss_source_kind": kind, "t_score_github": t_gh, "first_score_any_source": src_any,
            "w_unscored_any_days": w_any, "w_unscored_nist_days": w_nist,
            "unscored_any_at_vintage": u_any, "unscored_nist_at_vintage": u_nist,
            # days before the cut-off date, by both dates
            "censored_30d": not Ru.has_30_days(own_pub.get(gid), t_pub, V2026),
            "vuln_status_v2026": vs,
            "n_range_revisions": nrr, "cve_alias_dropped": dropped, "withdrawn": withdrawn,
            "pub_year": Ru.pub_period(own_pub.get(gid), t_pub)[0],
            "pub_half_2026": Ru.pub_period(own_pub.get(gid), t_pub)[1],
            "built_at": built_at, "_raw_any": raw_any,
        })
        if len(pkgs) > 1:
            diag["advisories with more than one package (package = first, n_packages > 1)"] += 1
    ts = pa.timestamp("us", tz="UTC")
    f64, b, s = pa.float64(), pa.bool_(), pa.string()
    sch = pa.schema([
        ("ghsa_id", s), ("package", s), ("n_packages", pa.int32()), ("t_pub", ts), ("t_map", ts),
        ("t_map_cve", ts), ("cve_shared", b), ("t_map_eff", ts), ("horizon_days", f64),
        ("w_map_days", f64), ("w_map_days_own", f64), ("unmapped_at_vintage", b),
        ("t_first_fix", ts), ("fix_lead_days", f64), ("fix_named", b), ("fix_version_not_found", b),
        ("fix_partly_found", b), ("fix_yanked_skipped", b), ("fix_after_vintage", b),
        ("cve_class", s), ("first_cvss_source_kind", s), ("t_score_github", ts), ("first_score_any_source", s),
        ("w_unscored_any_days", f64), ("w_unscored_nist_days", f64),
        ("unscored_any_at_vintage", b), ("unscored_nist_at_vintage", b), ("censored_30d", b),
        ("vuln_status_v2026", s), ("n_range_revisions", pa.int64()), ("cve_alias_dropped", b), ("withdrawn", b),
        ("pub_year", pa.int32()), ("pub_half_2026", s), ("built_at", ts)])
    clean = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(clean, schema=sch), tmp, compression="zstd")
    tmp.replace(OUT)

    print("rule counts (all rows):")
    for k, v in sorted(diag.items()):
        print(f"    {k}: {v:,}")
    rnd = random.Random(42)
    for k in ("none_found", "partly_found", "yanked_skipped", "after_vintage"):
        xs = ex[k]
        print(f"ten random examples of class {k} (of {len(xs):,}; seed 42):")
        for x in sorted(rnd.sample(sorted(xs, key=str), min(10, len(xs)))):
            print(f"    {x}")
    # rows with fix_version_not_found: what they are now
    w = ex["was_not_found_first_build"]
    print(f"rows with fix_version_not_found: {len(w):,}; now by class: "
          f"{dict(collections.Counter(x[1] for x in w).most_common())}")
    res = [x for x in w if x[1] == "all found"]
    print(f"  resolved under PEP 440 (now all named versions found): {len(res):,}; ten random (seed 42):")
    for x in sorted(rnd.sample(sorted(res, key=str), min(10, len(res)))):
        print(f"    {x[0]}: named {x[2][:4]}")
    write_fix_md(ex, w, len(rows))
    raw = [r["_raw_any"] for r in rows if r["_raw_any"] is not None]
    return len(adv), raw


def write_fix_md(ex, was, n_rows):
    def tab(head, items):
        return ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"] + [
            "| " + " | ".join(str(c).replace("|", "/") for c in it) + " |" for it in items]
    cls = collections.Counter(x[1] for x in was)
    line_first_build = f"Rows: {len(was):,}. Now: " + "; ".join(f"{k} {v:,}" for k, v in cls.most_common()) + "."
    # the comparison line already on file (that of the first build) is kept
    if FIX_MD.exists():
        prev = FIX_MD.read_text(encoding="utf-8").splitlines()
        hd = "## rows with fix_version_not_found, now"
        if hd in prev and prev.index(hd) + 2 < len(prev) and prev[prev.index(hd) + 2].startswith("Rows: "):
            kept = prev[prev.index(hd) + 2]
            if kept != line_first_build:
                print(f"  comparison kept from results/{FIX_MD.name}: {kept!r} (this run against the run "
                      f"before it: {line_first_build!r})")
            line_first_build = kept
    out = [f"# Fixed-version classes in measures_record", "",
           f"Population: measures_record, {n_rows:,} rows. Written by {SCRIPT}. Matching under PEP 440"
           f"; yanked releases are no fix; releases uploaded after V2026 are no fix at the vintage"
           f". Values are not changed.", "",
           f"## rows with fix_version_not_found, now", "",
           line_first_build, ""]
    for k, title, head in [
            ("yanked_skipped", "fix_yanked_skipped", ["ghsa_id", "named fixed versions", "matches (package, version, upload, yanked)"]),
            ("after_vintage", "fix_after_vintage", ["ghsa_id", "named fixed versions", "matches (package, version, upload)"]),
            ("none_found", "fix_version_not_found (no named version matches)", ["ghsa_id", "named fixed versions"]),
            ("partly_found", "fix_partly_found", ["ghsa_id", "found", "not found"])]:
        xs = sorted(ex[k])
        out += [f"## {title}", "", f"Rows: {len(xs):,}. Listed in full.", ""]
        out += tab(head, xs) + [""]
    text = "\n".join(out) + "\n"
    if len(text.encode("utf-8")) > 190_000:
        EXPORTS.mkdir(parents=True, exist_ok=True)
        full = EXPORTS / "fix_classes_full.md"
        full.write_text(text, encoding="utf-8")
        text = "\n".join(out[:8]) + f"\nThe full lists exceed 190 KB and are in `{full}` ({full.stat().st_size:,} B).\n"
    FIX_MD.write_text(text, encoding="utf-8")
    print(f"  fixed-version class lists: results/{FIX_MD.name} ({FIX_MD.stat().st_size:,} B)")


def quant(con, expr, where):
    return con.execute(f"select count({expr}), min({expr}), quantile_cont({expr}, 0.1), median({expr}), "
                       f"quantile_cont({expr}, 0.9), max({expr}) from read_parquet('{OUT.as_posix()}') where {where}"
                       ).fetchone()


def distributions(con, raw_any):
    """Raw values before any cap or filter."""
    t = f"read_parquet('{OUT.as_posix()}')"
    fmt = lambda r: (f"n {r[0]:,}, min {r[1]:.3f}, p10 {r[2]:.3f}, median {r[3]:.3f}, p90 {r[4]:.3f}, max {r[5]:.3f}"  # noqa: E731
                     if r[0] else "n 0, distribution undefined")
    print("RAW DISTRIBUTIONS, days, by pub_year; withdrawn included:")
    print("  w_map_days (no cap exists): mapped rows, t_map_eff - t_pub before the floor at 0:")
    for y in range(2022, 2027):
        r = quant(con, "epoch(t_map_eff - t_pub) / 86400.0", f"pub_year = {y} and t_map_eff is not null "
                  f"and t_pub >= timestamptz '{Ru.REPO_START}'")
        n_neg = con.execute(f"select count(*) from {t} where pub_year = {y} and t_map_eff < t_pub "
                            f"and t_pub >= timestamptz '{Ru.REPO_START}'").fetchone()[0]
        print(f"    {y}: {fmt(r)}; below 0 before the floor {n_neg:,}")
    print("  fix_lead_days (t_first_fix - t_pub):")
    for y in range(2019, 2027):
        print(f"    {y}: {fmt(quant(con, 'fix_lead_days', f'pub_year = {y}'))}; negative "
              f"{con.execute(f'select count(*) from {t} where pub_year = {y} and fix_lead_days < 0').fetchone()[0]:,}")
    print(f"    all years: {fmt(quant(con, 'fix_lead_days', 'true'))}")
    print("  first_cvss_time_any - t_pub before the cap at H (rows with a score by V2026):")
    con.execute("create or replace temp table rawany (d double)")
    con.executemany("insert into rawany values (?)", [(x,) for x in raw_any])
    r = con.execute("select count(d), min(d), quantile_cont(d, 0.1), median(d), quantile_cont(d, 0.9), max(d), "
                    "count(*) filter (where d > 365) from rawany").fetchone()
    print(f"    all rows: {fmt(r[:6])}; above 365 {r[6]:,}")
    for y in range(2019, 2027):
        r2 = con.execute(f"select count(*), min(d), quantile_cont(d, 0.1), median(d), quantile_cont(d, 0.9), max(d) "
                         f"from (select epoch(n.first_cvss_time_any - m.t_pub) / 86400.0 d from {t} m "
                         f"join {p('advisories_latest')} a using (ghsa_id) join {p('nvd_cve')} n on n.cve_id = a.cve_id "
                         f"where m.pub_year = {y} and n.first_cvss_time_any is not null)").fetchone()
        print(f"    {y}: {fmt(r2)}")
    print("  counts per pub_year (all rows): " + ", ".join(f"{a} {b:,}" for a, b in con.execute(
        f"select pub_year, count(*) from {t} group by 1 order by 1").fetchall()))


def run_checks(expected: int | None, raw_any=None) -> int:
    con = duck()
    t = f"read_parquet('{OUT.as_posix()}')"
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0

    if expected is None:
        expected = con.execute(f"select count(*) from {p('advisories_latest')} where len(affected_packages) > 0").fetchone()[0]
    n = con.execute(f"select count(*) from {t}").fetchone()[0]
    q = lambda s: con.execute(s).fetchone()[0]  # noqa: E731
    print(f"table {OUT}: {n:,} rows")
    check("row count minus advisories with a PyPI package", n - expected)
    check("duplicate ghsa_id", q(f"select count(*) - count(distinct ghsa_id) from {t}"))
    check("rows with w_map_days below 0", q(f"select count(*) from {t} where w_map_days < 0"))
    check("rows with w_map_days_own below 0", q(f"select count(*) from {t} where w_map_days_own < 0"))
    check("rows with horizon_days outside (0, 365]",
          q(f"select count(*) from {t} where horizon_days is null or horizon_days <= 0 or horizon_days > 365"))
    check("rows with w_unscored_any_days or w_unscored_nist_days outside [0, 365]", q(
        f"select count(*) from {t} where w_unscored_any_days not between 0 and 365 "
        f"or w_unscored_nist_days not between 0 and 365"))
    check("rows with t_first_fix after V2026", q(f"select count(*) from {t} where t_first_fix > {Ru.V2026_SQL}"))
    check("rows whose w_unscored nulls disagree with cve_class", q(
        f"select count(*) from {t} where (cve_class = 'nvd_record') <> (w_unscored_any_days is not null) "
        f"or (cve_class = 'nvd_record') <> (w_unscored_nist_days is not null)"))
    check("rows with pub_year 2023 to 2026 whose CVE has only an early fetch nvd_cve row", q(
        f"select count(*) from {t} where pub_year between 2023 and 2026 and cve_class = 'nvd_early_fetch'"))
    print("cve_class by period: " + str(con.execute(
        f"select case when pub_year >= 2023 then '2023-2026' else 'before 2023' end, cve_class, count(*) from {t} "
        f"group by all order by all").fetchall()))
    check("rows with w_unscored_nist_days below w_unscored_any_days", q(
        f"select count(*) from {t} where w_unscored_nist_days < w_unscored_any_days"))
    # the link is the earliest per-package link, which can lie after the advisory's own t_map (a first
    # revision naming a package the latest revision no longer names); the former check (w_map_days at most
    # w_map_days_own) held only under least(t_map, t_map_cve). The rule's own bound: the link never comes before the
    # former reading's, so the lag never falls below the former lag. Rows above w_map_days_own are listed, not failed.
    check("rows with w_map_days below the lag of the former reading, least(t_map, t_map_cve)", q(
        f"select count(*) from {t} where w_map_days < (case when least(coalesce(t_map_cve, t_map), coalesce(t_map, "
        f"t_map_cve)) is null then horizon_days else greatest(0, epoch(least(coalesce(t_map_cve, t_map), coalesce(t_map, "
        f"t_map_cve)) - t_pub) / 86400.0) end) - 1e-9"))
    above_own = con.execute(f"select ghsa_id, withdrawn, t_pub::date, t_map, t_map_eff, round(w_map_days_own, 2), "
                            f"round(w_map_days, 2) from {t} where w_map_days > w_map_days_own order by ghsa_id").fetchall()
    print(f"REPORTED rows with w_map_days above w_map_days_own (the link after the own t_map): {len(above_own)}")
    for r in above_own:
        print(f"    {r}")
    # Values above 365 are counted and listed
    above = con.execute(
        f"select ghsa_id, package, t_pub, t_map, t_map_eff, round(w_map_days, 3), round(w_map_days_own, 3), "
        f"withdrawn, pub_year from {t} where w_map_days > 365 order by w_map_days desc, ghsa_id").fetchall()
    by_year = collections.Counter(r[8] for r in above)
    print(f"REPORTED w_map_days above 365 (catch-up events): {len(above):,}; by pub_year {dict(sorted(by_year.items()))}")
    head = ("| ghsa_id | package | t_pub | t_map | t_map_eff | w_map_days | w_map_days_own | withdrawn | pub_year |\n"
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    lines = ["| " + " | ".join("" if x is None else str(x) for x in r) + " |" for r in above]
    body = head + "\n" + "\n".join(lines)
    if len(above) > EXC_FULL_MAX:
        EXPORTS.mkdir(parents=True, exist_ok=True)
        cp = EXPORTS / "link_lag_above_365.csv"
        with open(cp, "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows([["ghsa_id", "package", "t_pub", "t_map", "t_map_eff", "w_map_days",
                                       "w_map_days_own", "withdrawn", "pub_year"]] + above)
        body = f"Full list in `{cp}` ({len(above):,} rows). The 20 largest:\n\n" + head + "\n" + "\n".join(lines[:20])
    WMAP_MD.write_text(
        f"# measures_record rows with w_map_days above 365 days\n\nPopulation: measures_record, {n:,} rows. "
        f"Rows above 365 days: {len(above):,} (by pub_year {dict(sorted(by_year.items()))}). The column w_map_days has no cap"
        f"; these are the catch-up events. Written by {SCRIPT}; values are not changed.\n\n" + body + "\n",
        encoding="utf-8")
    print(f"  full list: results/{WMAP_MD.name}")
    print("fix flags: " + str(con.execute(
        f"select count(*) filter (where fix_named), count(t_first_fix), count(*) filter (where fix_version_not_found), "
        f"count(*) filter (where fix_partly_found), count(*) filter (where fix_yanked_skipped), "
        f"count(*) filter (where fix_after_vintage) from {t}").fetchone())
          + " (fix_named, with t_first_fix, fix_version_not_found, fix_partly_found, fix_yanked_skipped, fix_after_vintage)")
    print("cve_class: " + str(dict(con.execute(f"select cve_class, count(*) from {t} group by 1 order by 1").fetchall())))
    print("censored_30d: " + str(dict(con.execute(f"select censored_30d, count(*) from {t} group by 1 order by 1").fetchall())))
    if raw_any is not None:
        distributions(con, raw_any)
    print("ten random rows (seed 42, UTC):")
    rws = con.execute(f"select * exclude (built_at) from {t} order by ghsa_id").fetchall()
    for r in sorted(random.Random(42).sample(rws, min(10, len(rws)))):  # named order
        print(f"    {r}")
    con.close()
    print(f"checks failed: {fails}")
    return fails


def compare_previous(previous) -> None:
    """What changed against the table (measured, not a check)."""
    if previous is None:
        return
    import pyarrow.parquet as pq
    now = {r["ghsa_id"]: r for r in pq.read_table(OUT).to_pylist()}
    print(f"against the measures_record: rows before {len(previous):,}, now {len(now):,}; "
          f"ids only before {len(set(previous) - set(now))}, only now {len(set(now) - set(previous))}")
    for col in ("t_pub", "t_map", "w_map_days", "t_first_fix", "package"):
        diff = [g for g in now if g in previous and col in previous[g] and previous[g][col] != now[g][col]
                and not (isinstance(now[g][col], float) and previous[g][col] is not None
                         and abs(now[g][col] - previous[g][col]) < 1e-9)]
        print(f"  {col} differs: {len(diff):,}")
        for g in diff[:5]:
            print(f"      {g}: before {previous[g][col]}, now {now[g][col]}")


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
    log = current_build_log()
    missing = [t for t in INPUTS if t not in log or not (PARQUET / f"{t}.parquet").exists()]
    if missing:
        missing_input(missing[0])   # one clear line
    if a.check:
        if not OUT.exists():
            stop(f"{OUT} missing")
        fails = run_checks(None)
        disk_report(0)
        sys.exit(2 if fails else 0)
    if OUT.exists() and not a.force:
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    before = other_tables_snapshot({TABLE})
    previous = load_previous()
    built_at = dt.datetime.now(UTC)
    expected, raw_any = build(built_at, previous)
    fails = run_checks(expected, raw_any)
    compare_previous(previous)
    assert_unchanged(before, other_tables_snapshot({TABLE}))
    n, cs = table_fingerprint(OUT)
    nbytes = OUT.stat().st_size
    print(f"output {OUT}: {n:,} rows, {nbytes:,} B, content checksum {cs}")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    inputs = {"checksum_kind_of_inputs": "content (built_at excluded)"}
    for t in INPUTS:
        tn, tcs = table_fingerprint(PARQUET / f"{t}.parquet")
        inputs[f"{t}_rows"], inputs[f"{t}_checksum"] = tn, tcs
    append_build_log(TABLE, SCRIPT, n, nbytes, built_at, inputs)
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(nbytes)


if __name__ == "__main__":
    main()
