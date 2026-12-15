"""Surprises, each event read against the prior state of the record.

Run:   python -B scripts\\33_events_prior_state.py
Check: ... --check   (checks on the existing table)
Force: ... --force   (rebuild events_prior_state.parquet)

Events (events_prior_state), counted, never valued:
  class kev       a CVE in kev with in_vintage_v2026 joined to the advisories through every CVE alias any
                  revision carried, a withdrawn advisory's CVE carried to the surviving advisory of its pair
                  (study_common.kev_match_ctes); one row per package the surviving advisories
                  name at their latest revision; event day = date_added
  class severe_late  a CVE of measures_advisory (2023 to 2026, withdrawn excluded) whose first CVSS
                  score from any source (NVD history, NIST or CNA, each CVSS entry scored from its own
                  vector; or the advisory's first revision with a CVSS vector of any version; the earliest
                  wins) is 9.0 or more and whose package was mapped more than 30 days
                  after publication; event day = the day of mapping (t_map_eff)
One row per (event, package). The package-level condition is its own column,
first_advisory_for_package, counted against every kind.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import json
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from study_common import missing_input, require_inputs  # noqa: E402  (one line for a missing input)
from study_common import (  # noqa: E402
    PARQUET, RAW, UTC, V2023, V2026, append_build_log, current_build_log, disk_report, duck, kev_match_ctes, parse_ts,
    register_view, stop, table_fingerprint,
)

_s29 = importlib.util.spec_from_file_location("exposure_module", Path(__file__).resolve().parent / "29_exposure_tails.py")
exposure_module = importlib.util.module_from_spec(_s29)
_s29.loader.exec_module(exposure_module)

SCRIPT = "scripts/33_events_prior_state.py"
TABLE = "events_prior_state"
OUT = PARQUET / f"{TABLE}.parquet"
NVD_RAW = RAW / "nvd"
INPUTS = ["kev", "advisories_latest", "advisory_revisions", "measures_advisory", "nvd_cve", "case_v2023",
          "cvss4_tables"]
GH = "github_advisory"


def scored_label(srcs: set) -> str:
    order = [x for x in ("NIST", "CNA", GH) if x in srcs]
    if not order:
        return "neither"
    return order[0] if len(order) == 1 else (", ".join(order[:-1]) + " and " + order[-1])


def vector_score(x: dict):
    """Base score of one OSV severity entry: CVSS_V3 by the 3.1 formula, CVSS_V2 by the 2.0 formula, CVSS_V4 by the
    rule of FIRST's v4.0 calculator (scripts/38_cvss4.py)."""
    v = x.get("score") or ""
    if x.get("type") == "CVSS_V3":
        return exposure_module.cvss3_score(v)
    if x.get("type") == "CVSS_V2":
        return cvss2_score(v.split("/", 1)[1] if v.startswith("CVSS:2") else v)
    if x.get("type") == "CVSS_V4":
        return exposure_module.cvss4()(v)
    return None


def P(t: str) -> str:
    return f"read_parquet('{(PARQUET / (t + '.parquet')).as_posix()}')"


def cvss2_score(v: str):
    try:
        m = dict(p.split(":") for p in v.split("/"))
        av = {"L": 0.395, "A": 0.646, "N": 1.0}[m["AV"]]
        ac = {"H": 0.35, "M": 0.61, "L": 0.71}[m["AC"]]
        au = {"M": 0.45, "S": 0.56, "N": 0.704}[m["Au"]]
        ci = {"N": 0.0, "P": 0.275, "C": 0.660}
        imp = 10.41 * (1 - (1 - ci[m["C"]]) * (1 - ci[m["I"]]) * (1 - ci[m["A"]]))
        expl = 20 * av * ac * au
        f = 0 if imp == 0 else 1.176
        return round((0.6 * imp + 0.4 * expl - 1.5) * f, 1)
    except (KeyError, ValueError):
        return None


def entry_score(dtype: str, value, source: str, record: dict):
    """Score of one CVSS change-history entry, from the entry's own vector: v3 by the 3.1 formula, v2 by the 2.0
    formula, v4 by the rule of FIRST's v4.0 calculator (scripts/38_cvss4.py). The score that the same source gives
    in the record as fetched is not used, since a later entry may have replaced the first one."""
    v = str(value or "")
    if dtype.startswith("CVSS V3"):
        return exposure_module.cvss3_score(v if v.startswith("CVSS:") else "CVSS:3.1/" + v.split(" ")[-1])
    if dtype.startswith("CVSS V2") and "Metadata" not in dtype:
        return cvss2_score(v.split(" ")[-1])
    if dtype.startswith("CVSS V4"):
        t = v.split(" ")[-1]
        return exposure_module.cvss4()(t if t.startswith("CVSS:4.0/") else "CVSS:4.0/" + t)
    return None


def nvd_events(cve: str):
    """(record, sorted list of (created, source, [(type, newValue)])) or (None, None) without raw files."""
    h, r = NVD_RAW / f"{cve}.history.json", NVD_RAW / f"{cve}.json"
    if not h.exists() or not r.exists():
        return None, None
    rec = (json.loads(r.read_text(encoding="utf-8")).get("vulnerabilities") or [{}])[0].get("cve", {})
    ev = []
    for c in json.loads(h.read_text(encoding="utf-8")).get("cveChanges") or []:
        c = c["change"]
        ds = [(d.get("type") or "", d.get("newValue")) for d in c.get("details") or []
              if (d.get("type") or "").startswith("CVSS V") and d.get("action") in ("Added", "Changed")]
        if ds:
            ev.append((parse_ts(c.get("created")), c.get("sourceIdentifier") or "", ds))
    return rec, sorted(ev, key=lambda x: x[0])


def first_score(rec, ev, adv):
    """First CVSS score from any source: the earliest of the NVD history's first CVSS entry (NIST or CNA)
    and the first revision of the CVE's advisories carrying a CVSS vector of any version (v2, v3 or v4, each scored
    by vector_score). Same instant: the higher.
    Returns (score, source) or (None, reason)."""
    cands = []
    if ev:
        t, src, ds = ev[0]
        sc = [s for s in (entry_score(ty, v, src, rec) for ty, v in ds) if s is not None]
        if sc:
            cands.append((t, max(sc), "NVD " + ("NIST" if src == "nvd@nist.gov" else "CNA")))
    for t, sj in adv:
        sc = [s for s in (vector_score(x) for x in json.loads(sj or "[]") if str(x.get("type", "")).startswith("CVSS"))
              if s is not None]
        if sc:
            cands.append((t, max(sc), "advisory"))
            break
    if not cands:
        return None, "no readable CVSS in the NVD history or the advisory revisions"
    t0 = min(c[0] for c in cands)
    best = max((c for c in cands if c[0] == t0), key=lambda c: c[1])
    return best[1], best[2]


from study_stats import cvss_category as category  # noqa: E402  (one copy of each helper)


def build(con, built_at):
    kp = con.execute(f"with {kev_match_ctes(P)} select cve_id, date_added, package from kev_pkg order by 1, 3").fetchall()
    kev = sorted({(c, d) for c, d, p in kp})
    events = []           # (class, cve, event_day (date), package)
    for cve, d, p in kp:
        events.append(("kev", cve, d, p))
    # class severe_late: first score from any source >= 9.0 and mapping more than 30 days after publication
    cand = con.execute(f"select distinct l.cve_id, m.package, m.t_map_eff from {P('measures_advisory')} m join "
                       f"{P('advisories_latest')} l using (ghsa_id) where l.cve_id is not null and m.w_map_eff_days > 30 "
                       f"and m.t_map_eff is not null").fetchall()
    severe_checked = 0
    first_cache, unreadable, first_src = {}, [], collections.Counter()
    for cve, pkg, tm in cand:
        if cve not in first_cache:
            rec, ev = nvd_events(cve)
            adv = con.execute(f"select commit_time, severity_json from {P('advisory_revisions')} where ghsa_id in (select ghsa_id "
                              f"from {P('advisories_latest')} where cve_id = ?) or list_contains(cve_ids, ?) order by commit_time",
                              [cve, cve]).fetchall()
            first_cache[cve] = first_score(rec or {}, ev, adv)
            severe_checked += 1
            if first_cache[cve][0] is None:
                unreadable.append(cve)
        sc, src = first_cache[cve]
        if sc is not None and sc >= 9.0:
            events.append(("severe_late", cve, tm.date(), pkg))
            first_src[src] += 1
    first_src_of = {c: v[1] for c, v in first_cache.items() if v[0] is not None}
    print(f"class kev: {sum(1 for e in events if e[0] == 'kev')} (event, package) rows from {len(kev)} CVEs; class "
          f"severe_late: {sum(1 for e in events if e[0] == 'severe_late')} rows; mapped late (over 30 days) CVEs checked "
          f"{severe_checked}, first score not readable {len(unreadable)} {sorted(unreadable)}; source of the first score among "
          f"severe_late rows {dict(first_src)}")
    cv = {r[0]: r[1:] for r in con.execute(f"select package, material_exposure, knowledge_class, \"case\" from {P('case_v2023')} "
                                           f"where unit_set = 'all'").fetchall()}
    # never examined at V2023 is the clause at every reach, read from case_v2023 (unit set all); before
    # the table never_examined at V2023, threshold p90
    ne = {r[0] for r in con.execute(f"select package from {P('case_v2023')} where unit_set = 'all' and never_examined").fetchall()}
    rows = []
    for cls, cve, day, pkg in events:
        cut = dt.datetime(day.year, day.month, day.day, tzinfo=UTC)
        revs = con.execute(f"select r.ghsa_id, r.commit_time, r.reviewed, r.affected_packages, r.withdrawn, r.severity_json "
                           f"from {P('advisory_revisions')} r "
                           f"where r.ghsa_id in (select ghsa_id from {P('advisories_latest')} where cve_id = ?) "
                           f"or list_contains(r.cve_ids, ?) order by r.commit_time", [cve, cve]).fetchall()
        own_ids = {r[0] for r in revs}
        before = [r for r in revs if r[1] < cut]
        mapped = ("yes" if any(r[2] and pkg in r[3] for r in before) else
                  "only unreviewed" if any((not r[2]) and pkg in r[3] for r in before) else "no")
        rec, ev = nvd_events(cve)
        nvd_pub = parse_ts(rec.get("published")) if rec else None
        layer = "raw" if rec else "none"
        if nvd_pub is None and not before:
            # held_before falls back to nvd_published of nvd_cve only when no revision decides it
            row = con.execute(f"select nvd_published, nvd_build from {P('nvd_cve')} where cve_id = ?", [cve]).fetchone()
            nvd_pub = row[0] if row else None
            layer = row[1] if row else "none"
        held = bool(before) or (nvd_pub is not None and nvd_pub < cut)
        # GitHub-reviewed revisions with a CVSS vector before the day: source github_advisory
        gh = []
        for r in before:
            if r[2]:
                vecs = [x for x in json.loads(r[5] or "[]") if str(x.get("type", "")).startswith("CVSS")]
                if vecs:
                    scs = [v for v in (vector_score(x) for x in vecs) if v is not None]
                    gh.append((r[1], max(scs) if scs else None, GH))
        if ev is None:
            scored, cat, cat_src = "not readable (no raw NVD history; the refetch deferred)", "not readable", None
            s_nist = s_cna = None
            latest_used = gh[-1][0] if gh else None
        else:
            prior = [e for e in ev if e[0] < cut]
            s_nist = any(e[1] == "nvd@nist.gov" for e in prior)
            s_cna = any(e[1] != "nvd@nist.gov" for e in prior)
            srcs = {x for x, b in (("NIST", s_nist), ("CNA", s_cna), (GH, bool(gh))) if b}
            scored = scored_label(srcs)
            cands = []
            for t_, src, ds in prior:
                sc = [x for x in (entry_score(ty, v, src, rec) for ty, v in ds) if x is not None]
                cands.append((t_, max(sc) if sc else None, "NIST" if src == "nvd@nist.gov" else "CNA"))
            cands += gh
            rated = [c for c in cands if c[1] is not None]
            if rated:
                tl = max(c[0] for c in rated)
                best = max((c for c in rated if c[0] == tl), key=lambda c: c[1])
                cat, cat_src = category(best[1]), best[2]
            else:
                cat, cat_src = ("unclassified" if cands else "no score"), None
            latest_used = max([c[0] for c in cands], default=None)
        own_first = min((r[1] for r in revs if pkg in r[3]), default=None)
        lim = min([x for x in (own_first, cut) if x is not None])
        other_before = con.execute(
            f"select count(*) from {P('advisory_revisions')} where list_contains(affected_packages, ?) and commit_time < ? "
            f"and ghsa_id not in (select unnest(?))", [pkg, lim, list(own_ids) or [""]]).fetchone()[0] > 0
        first_any = min((r[1] for r in revs), default=None)
        vint = "V2023" if day > V2023.date() else "none"
        c = cv.get(pkg) if vint == "V2023" else None
        if mapped == "yes" and scored != "neither" and not scored.startswith("not readable") and cat in ("high", "critical"):
            kind = "known"
        elif mapped == "yes" and scored != "neither" and not scored.startswith("not readable") and cat in ("low", "medium"):
            kind = "judged negligible"
        elif held and (mapped != "yes" or scored == "neither"):
            kind = "unknown known"
        elif not held and not other_before:
            kind = "unknown unknown"
        else:
            kind = "unclassified"
        rows.append({"event_class": cls, "cve_id": cve, "event_day": day, "package": pkg, "mapped_before": mapped,
                     "held_before": held, "scored_before": scored, "score_category_before": cat,
                     "score_category_source": cat_src, "scored_nist_before": s_nist, "scored_cna_before": s_cna,
                     "scored_github_before": bool(gh), "first_score_source": first_src_of.get(cve) if cls == "severe_late" else None,
                     "nvd_layer": layer,
                     "prior_vintage": vint, "never_examined_v2023": (pkg in ne) if vint == "V2023" else None,
                     "material_exposure_v2023": (c[0] if c else None), "knowledge_class_v2023": (c[1] if c else None),
                     "case_v2023": (c[2] if c else ("absent from the V2023 snapshot" if vint == "V2023" else None)),
                     "other_advisory_before": other_before, "first_advisory_for_package": (not other_before),
                     "kind": kind, "first_revision_time": first_any,
                     "days_held_before_event": None if first_any is None else (cut - first_any).total_seconds() / 86400,
                     "latest_prior_record_time": max([x for x in (max((r[1] for r in before), default=None), latest_used) if x is not None],
                                                     default=None),
                     "built_at": built_at})
    import pyarrow as pa
    import pyarrow.parquet as pq
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(pa.Table.from_pylist(rows), tmp, compression="zstd")
    tmp.replace(OUT)
    return rows, kev


def run_checks(con, rows, kev) -> int:
    fails = 0

    def check(name, n):
        nonlocal fails
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    check("prior-state fields dated on or after the event day", sum(
        1 for r in rows if r["latest_prior_record_time"] is not None
        and r["latest_prior_record_time"] >= dt.datetime(r["event_day"].year, r["event_day"].month, r["event_day"].day, tzinfo=UTC)))
    keys = [(r["event_class"], r["cve_id"], r["package"]) for r in rows]
    check("(event, package) counted twice", len(keys) - len(set(keys)))
    in_rows = {r["cve_id"] for r in rows if r["event_class"] == "kev"}
    check("KEV CVEs naming a PyPI package neither a row nor listed", len({k[0] for k in kev} - in_rows))
    kinds = collections.Counter(r["kind"] for r in rows)
    check("kinds that do not sum to the row count", sum(kinds.values()) - len(rows))
    check("rows of event years 2023 to 2026 whose prior state read a early_fetch row of nvd_cve",
          sum(1 for r in rows if r["nvd_layer"] == "early_fetch" and 2023 <= r["event_day"].year <= 2026))
    print("nvd_layer by event year: " + str(dict(sorted(collections.Counter((r["event_day"].year, r["nvd_layer"]) for r in rows).items()))))
    print(f"checks failed: {fails}")
    return fails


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
    miss = [t for t in INPUTS if t not in log]
    if miss:
        missing_input(miss[0])
    if OUT.exists() and not (a.force or a.check):
        stop(f"{OUT} exists; use --check, or --force to rebuild")
    con = duck()
    if a.check:     # --check reads the existing table and writes nothing (it rebuilt before)
        import pyarrow.parquet as pq
        rows = pq.read_table(OUT).to_pylist()
        kev = sorted({(c, d) for c, d, p in con.execute(f"with {kev_match_ctes(P)} select cve_id, date_added, package "
                                                         f"from kev_pkg").fetchall()})
        fails = run_checks(con, rows, kev)
        con.close()
        disk_report(0)
        sys.exit(2 if fails else 0)
    built_at = dt.datetime.now(UTC)
    t0 = dt.datetime.now()
    rows, kev = build(con, built_at)
    print(f"built in {(dt.datetime.now() - t0).total_seconds():.1f} s")
    fails = run_checks(con, rows, kev)
    by = collections.Counter((r["event_class"], r["kind"]) for r in rows)
    print("kinds by class: " + str(dict(sorted(by.items()))))
    print("first_advisory_for_package true among rows of another kind: " + str(dict(collections.Counter(
        r["kind"] for r in rows if r["first_advisory_for_package"] and r["kind"] != "unknown unknown"))))
    print("scored before by class: " + str(dict(sorted(collections.Counter((r["event_class"], r["scored_before"]) for r in rows).items()))))
    print("score category before and its source by class: " + str(dict(sorted(collections.Counter(
        (r["event_class"], r["score_category_before"], r["score_category_source"]) for r in rows).items(), key=str))))
    print("ten random events with the prior state read back from the raw revision and NVD files (seed 42):")
    for r in sorted(random.Random(42).sample(sorted(rows, key=str), min(10, len(rows))), key=lambda x: (x["event_class"], x["cve_id"])):
        cut = dt.datetime(r["event_day"].year, r["event_day"].month, r["event_day"].day, tzinfo=UTC)
        revs = con.execute(f"select ghsa_id, commit_time, reviewed, list_contains(affected_packages, ?) from {P('advisory_revisions')} "
                           f"where (ghsa_id in (select ghsa_id from {P('advisories_latest')} where cve_id = ?) or list_contains(cve_ids, ?)) "
                           f"and commit_time < ? order by commit_time", [r["package"], r["cve_id"], r["cve_id"], cut]).fetchall()
        rec, ev = nvd_events(r["cve_id"])
        pr = [] if ev is None else [(e[0].strftime("%Y-%m-%d"), "NIST" if e[1] == "nvd@nist.gov" else "CNA", [d[0] for d in e[2]])
                                    for e in ev if e[0] < cut]
        ghv = con.execute(f"select commit_time, severity_json from {P('advisory_revisions')} where reviewed and commit_time < ? "
                          f"and (ghsa_id in (select ghsa_id from {P('advisories_latest')} where cve_id = ?) or list_contains(cve_ids, ?)) "
                          f"order by commit_time", [cut, r["cve_id"], r["cve_id"]]).fetchall()
        ghv = [(t.strftime("%Y-%m-%d"), [x.get("type") for x in json.loads(j or "[]")]) for t, j in ghv if json.loads(j or "[]")]
        print(f"    {r['event_class']} {r['cve_id']} {r['package']} event day {r['event_day']}: kind {r['kind']}; mapped "
              f"{r['mapped_before']}, held {r['held_before']}, scored {r['scored_before']} ({r['score_category_before']} from "
              f"{r['score_category_source']}), nvd_layer {r['nvd_layer']}, case "
              f"{r['case_v2023']}")
        print(f"        revisions before the day (ghsa, time, reviewed folder, names the package): "
              f"{[(x[0], x[1].strftime('%Y-%m-%d'), x[2], x[3]) for x in revs][:6]}")
        print(f"        NVD CVSS entries before the day: {pr[:6] if ev is not None else 'no raw history (the refetch deferred)'}")
        print(f"        GitHub-reviewed revisions with a CVSS vector before the day: {ghv[-4:]} ({len(ghv)} in all)")
    con.close()
    n, cs = table_fingerprint(OUT)
    print(f"output {OUT}: {n:,} rows, {OUT.stat().st_size:,} B, content checksum {cs}")
    if fails:
        disk_report(OUT.stat().st_size)
        stop(f"{fails} check(s) failed; table written for inspection, build_log not updated")
    append_build_log(TABLE, SCRIPT, n, OUT.stat().st_size, built_at,
                     {t: table_fingerprint(PARQUET / f"{t}.parquet")[1] for t in INPUTS})
    register_view(TABLE)
    register_view("build_log")
    print(f"build_log row written: {TABLE}, {n:,} rows")
    disk_report(OUT.stat().st_size)


if __name__ == "__main__":
    main()
