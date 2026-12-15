r"""Version-aware reach. Keys under version_reach.* only.

Run:   python -B scripts\99zr_version_reach.py
Check: ... --check   (recompute, compare with the registry and the results file; writes nothing)

Input: the BigQuery export data\raw\bigquery\version_reach_2026.csv (sql/version_reach_report.sql: per affected package
and resolved version, its dependents at the deps.dev snapshot of the 2026 cut-off), read only when its SHA-256 equals
EXPORT_SHA. Tables: measures_advisory (the
pairs and their weights), dependents (the reach of record), advisory_revisions (the affected ranges).

C1  The export's package names are normalised again (PEP 503, study_common.normalise_pypi) before any join; the changes
    are counted. For each package of the export, the sum over its versions of n_dependents_transitive (and of
    n_dependents_direct) is compared with its reach of record, dependents at snapshot_role V2026.
C2  Version-aware reach of a pair (advisory, package) of measures_advisory published from 1 January 2024 to the 2026
    cut-off (pub_year 2024 to 2026): the sum of n_dependents_transitive over the package's resolved versions that lie in
    the advisory's affected ranges at its latest revision at or before V2026 (advisory_revisions, last by commit_time
    then commit_sha, as scripts/09_record_measures.py reads it). The range rule is the pipeline's own
    (scripts/16_range_widened.py, entries_for and affected_set, the judged rule of range widening): OSV ECOSYSTEM or
    SEMVER ranges, introduced (inclusive, "0" = every version) to the next fixed (exclusive) or last_affected
    (inclusive), plus the entry's explicit versions; versions compared as PEP 440 versions (packaging). Here the
    "releases" are the package's resolved versions in the export. Rules for what cannot be compared:
      - a resolved version that does not parse as PEP 440 is counted as affected, and counted;
      - a pair whose ranges for the package hold a bound that is not PEP 440 cannot be resolved: every resolved version
        is counted as affected, so its version-aware reach equals its reach of record (the conservative reading);
        such pairs are counted and listed in full;
      - a pair without an entry for its package at the latest revision is treated the same way, counted and listed.
    A package absent from the export has no dependent at the snapshot (its reach of record is 0 too; checked).
    Pairs published in 2023 use the 2023 snapshot, which the export does not cover: not computed, counted.
C3  The shares of Table 2 (scripts/18_measures_tables.py, measure_tables and share_intervals) with version-aware reach D_v
    in place of reach D: M1 = sum(D_v x min(w_map_eff, H)) / sum(D_v x H); M2_any and M2_nist = sum(D_v x w_unscored) /
    sum(D_v x H) over the pairs with cve_class nvd_record. First the replay
    must reproduce every record share and interval of Table 2 (keys measures.T1.*, newest versions) from the same
    arrays; a difference stops the script.
C4  Per period: the ratio sum(D_v) / sum(D) over the pairs, and Spearman's rho between D_v and D over the pairs (Pearson
    correlation of the average ranks; numpy and pandas only).
C5  The 20 pairs of 2024 to 2026 with the most dependent-days of record (D x H): rank by D x H descending, then ghsa_id,
    then package (the first-k rule); both reaches and both dependent-days side by side.
Checks that must be 0: export rows not at the snapshot; duplicate (package, version) after normalisation; a pair
package with reach of record above 0 absent from the export; a record share or interval not reproduced; D_v above D;
a 2026 sum differing from the sum of its halves; a display that differs from its value; a key written twice.
Printed before any filter: the export's distributions. Ten random pairs (seed 42, rows in identifier order)
with their ranges and the versions counted, for inspection.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import importlib.util
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import (RAW, RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, normalise_pypi, read_table,  # noqa: E402
                          same_value, stop)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99zr_version_reach.py"
INPUTS = ["measures_advisory", "dependents", "advisory_revisions"]
OUT = RESULTS / "version_reach"
STEM = "version_reach"
K = "version_reach"
EXPORT = RAW / "bigquery" / "version_reach_2026.csv"
EXPORT_SHA = "0d83d242a8291b80ca1e7a6f0482635e4271156722892acefb77779ac5c82d28"   # the export's SHA-256
SNAP = "2026-10-26 21:00:03.696994 UTC"
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


M16 = load("rw16", HERE / "16_range_widened.py")     # entries_for, affected_set, Releases: the range rule of record
M18 = load("mt18", HERE / "18_measures_tables.py")   # GROUPS, BOOT_N, BOOT_SEED: the shares of record and their draws
GROUPS, BOOT_N, BOOT_SEED = M18.GROUPS, M18.BOOT_N, M18.BOOT_SEED
PERIODS = [g for g, _ in GROUPS if g != "2023"]
LABEL = {"2026 before 15 Apr": "2026 to 15 April", "2026 from 15 Apr": "2026 from 15 April"}


def newest(key: str) -> str:
    return newest_key(REG, key)


def sh(n, d):
    return None if not d else n / d


def p_(g: str) -> str:
    return g.replace(" ", "_")


def spearman(x, y):
    import numpy as np
    import pandas as pd
    if len(x) < 2:
        return None
    rx, ry = pd.Series(x).rank(method="average").to_numpy(), pd.Series(y).rank(method="average").to_numpy()
    if rx.std() == 0 or ry.std() == 0:
        return None
    return float(np.corrcoef(rx, ry)[0, 1])


def main():
    import numpy as np
    from packaging.version import InvalidVersion, Version
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    __import__("study_common").require_inputs(*INPUTS)
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    fails = []
    # ---------------------------------------------------------------- the export, by its recorded SHA-256
    h = hashlib.sha256()
    with open(EXPORT, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    jobs = (RAW / "bigquery" / "JOBS.md").read_text(encoding="utf-8") if (RAW / "bigquery" / "JOBS.md").exists() else None
    print(f"export version_reach_2026.csv: {EXPORT.stat().st_size:,} B, sha256 {h.hexdigest()}; equal to the record "
          f"{h.hexdigest() == EXPORT_SHA}" + (f"; the record in JOBS.md {EXPORT_SHA in jobs}" if jobs is not None else ""))
    if h.hexdigest() != EXPORT_SHA:
        stop("the export is not the recorded file; nothing read")
    con = duck()
    MA, DEP, AR = read_table("measures_advisory"), read_table("dependents"), read_table("advisory_revisions")
    src = f"read_csv('{EXPORT.as_posix()}', header=true, all_varchar=true)"
    raw = con.execute(f"select package, resolved_version, n_dependents_direct, n_dependents_transitive, snapshot_at "
                      f"from {src} order by package, resolved_version").fetchall()
    n_rows = len(raw)
    off_snap = sum(1 for r in raw if r[4] != SNAP)
    renamed = sum(1 for r in raw if normalise_pypi(r[0]) != r[0])
    ver = collections.defaultdict(dict)    # package -> {version: (direct, transitive)}
    dup = 0
    for p, v, dd, dt_, _s in raw:
        p = normalise_pypi(p)
        if v in ver[p]:
            dup += 1
        ver[p][v] = (int(dd), int(dt_))
    tr = sorted(x[1] for vs in ver.values() for x in vs.values())
    nv = sorted(len(vs) for vs in ver.values())
    q = lambda s, f: s[min(len(s) - 1, int(f * len(s)))]  # noqa: E731
    print(f"RAW: rows {n_rows:,}; packages {len(ver):,}; rows not at the snapshot {off_snap}; names changed by "
          f"normalisation {renamed}; duplicate (package, version) {dup}")
    print(f"   versions per package: min {nv[0]}, median {q(nv, 0.5)}, p90 {q(nv, 0.9)}, max {nv[-1]}; dependents at any "
          f"depth per row: min {tr[0]}, median {q(tr, 0.5)}, p90 {q(tr, 0.9)}, p99 {q(tr, 0.99)}, max {tr[-1]:,}")
    if off_snap or dup:
        fails.append(f"export: rows off the snapshot {off_snap}, duplicates {dup}")
    unparsed_v = {(p, v) for p, vs in ver.items() for v in vs if M16.pv(v) is None}
    # ---------------------------------------------------------------- C1: sum over versions = reach of record
    rec = {r[0]: (r[1], r[2]) for r in con.execute(
        f"select package, n_dependents_direct, n_dependents_transitive from {DEP} where snapshot_role = 'V2026'").fetchall()}
    diff_t = sorted(p for p, vs in ver.items() if sum(x[1] for x in vs.values()) != rec.get(p, (0, 0))[1])
    diff_d = sorted(p for p, vs in ver.items() if sum(x[0] for x in vs.values()) != rec.get(p, (0, 0))[0])
    not_in_dep = sorted(p for p in ver if p not in rec)
    print(f"C1: packages checked {len(ver):,}; sum over versions differing from the reach of record (at any depth) "
          f"{len(diff_t)}; (direct) {len(diff_d)}; export packages absent from dependents V2026 {len(not_in_dep)}")
    for p in diff_t[:20]:
        print(f"   differs: {p}: versions {sum(x[1] for x in ver[p].values()):,}, record {rec.get(p, (0, 0))[1]:,}")
    # ---------------------------------------------------------------- C2: pairs and their ranges
    aff = dict(con.execute(
        f"select ghsa_id, affected_json from {AR} where commit_time <= {Ru.V2026_SQL} "
        f"qualify row_number() over (partition by ghsa_id order by commit_time desc, commit_sha desc) = 1").fetchall())
    cols = ("ghsa_id", "package", "pub_year", "pub_half_2026", "t_pub", "d_transitive", "w_map_eff_days", "horizon_days",
            "w_unscored_any_days", "w_unscored_nist_days", "cve_class", "e1", "e2_any", "e2_nist", "e3_upper", "denom")
    pairs = [dict(zip(cols, r)) for r in con.execute(
        f"select {', '.join(cols)} from {MA} order by ghsa_id, package").fetchall()]
    rels = {p: M16.Releases(list(vs)) for p, vs in ver.items()}
    empty = M16.Releases([])
    cnt = collections.Counter()
    unresolved, noentry, zero_v, examples = [], [], [], []
    for r in pairs:
        if r["pub_year"] == 2023:
            r["dv"] = None
            continue
        p, D = r["package"], r["d_transitive"]
        if D > 0 and p not in ver:
            fails.append(f"{r['ghsa_id']} {p}: reach of record {D} and no row in the export")
        rel = rels.get(p, empty)
        ents = M16.entries_for(aff.get(r["ghsa_id"]), p)
        allv = set(ver.get(p, {}))
        if not ents:
            sel, why = allv, "no entry"
            noentry.append(r)
        else:
            s, unparsed = M16.affected_set(ents, rel)
            if unparsed:
                sel, why = allv, "unparsed bound"
                unresolved.append((r, M16.short(ents)))
            else:
                sel, why = s | rel.bad, "resolved"      # A resolved version that does not parse counts as affected
        r["dv"] = sum(ver.get(p, {}).get(v, (0, 0))[1] for v in sel)
        r["why"] = why
        r["n_unparsed_v"] = len([v for v in sel if (p, v) in unparsed_v])
        r["d_unparsed_v"] = sum(ver[p][v][1] for v in sel if (p, v) in unparsed_v)
        cnt[(r["pub_year"], why)] += 1
        if r["dv"] > D:
            fails.append(f"{r['ghsa_id']} {p}: version-aware reach {r['dv']} above reach {D}")
        if D > 0 and r["dv"] == 0:
            zero_v.append(r)
        examples.append((r, ents, sel))
    print(f"C2: pairs by year and rule: {dict(sorted(cnt.items()))}; pairs of 2023 not computed "
          f"{sum(1 for r in pairs if r['pub_year'] == 2023):,}")
    print(f"   pairs with a bound that is not PEP 440 {len(unresolved)}; without an entry for the package {len(noentry)}; "
          f"with reach above 0 and version-aware reach 0 {len(zero_v)}")
    print(f"   resolved versions that do not parse (export) {len(unparsed_v)}; in the affected set of a computed pair "
          f"{sum(1 for r in pairs if r.get('n_unparsed_v'))} pairs")
    rnd = random.Random(42)
    print("ten random computed pairs (seed 42, identifier order) with their ranges and the versions counted:")
    for r, ents, sel in rnd.sample(examples, min(10, len(examples))):
        vs = ver.get(r["package"], {})
        out_ = sorted(set(vs) - sel, key=lambda v: (M16.pv(v) is None, M16.pv(v) or v))
        in_ = sorted(sel, key=lambda v: (M16.pv(v) is None, M16.pv(v) or v))
        print(f"   {r['ghsa_id']} {r['package']} ({r['why']}): ranges {M16.short(ents)}; versions in the export {len(vs)}, "
              f"counted {len(sel)}; D {r['d_transitive']:,}, D_v {r['dv']:,}; counted e.g. {in_[:4]}...{in_[-3:]}; "
              f"not counted e.g. {out_[:4]}...{out_[-3:]}")
    # ---------------------------------------------------------------- C3: record replay, then version-aware shares
    Dk = KeyDoc()
    rng = np.random.default_rng(BOOT_SEED)
    by_g = {}
    rep_fail = 0
    t3, t4 = [], []
    for g, w in GROUPS:
        sel_ = [r for r in pairs if (r["pub_year"] == int(g[:4]) if len(g) == 4 else
                                     r["pub_half_2026"] == ("before_2026-04-15" if "before" in g else "from_2026-04-15"))]
        # the pairs in 18's order (ghsa_id, package), its arrays for the record, and the version-aware ones
        f = lambda c: np.asarray([np.nan if r[c] is None else r[c] for r in sel_], dtype=float)  # noqa: E731
        e1, e2a, e2n, e3, den = f("e1"), f("e2_any"), f("e2_nist"), f("e3_upper"), f("denom")
        nvd = np.asarray([r["cve_class"] == "nvd_record" for r in sel_], dtype=bool)
        m1 = ~np.isnan(e1)
        n = len(den)
        idx = rng.integers(0, n, size=(BOOT_N, n))
        for m, num, d in (("M1", np.where(m1, np.nan_to_num(e1), 0.0), np.where(m1, den, 0.0)),
                          ("M2_any", np.where(nvd, np.nan_to_num(e2a), 0.0), np.where(nvd, den, 0.0)),
                          ("M2_nist", np.where(nvd, np.nan_to_num(e2n), 0.0), np.where(nvd, den, 0.0)),
                          ("M3", np.nan_to_num(e3), den)):
            stat = "share_upper" if m == "M3" else "share"
            key = f"measures.T1.{m}.{p_(g)}.{stat}"
            boot = num[idx].sum(axis=1) / d[idx].sum(axis=1)
            for kk, val in ((key, sh(num.sum(), d.sum())), (f"{key}.low", float(np.percentile(boot, 2.5))),
                            (f"{key}.high", float(np.percentile(boot, 97.5)))):
                nk = newest(kk)
                if nk not in REG or not same_value(REG[nk]["value"], val):
                    rep_fail += 1
                    print(f"   NOT REPRODUCED {nk}: registry {REG.get(nk, {}).get('value')!r}, replay {val!r}")
        if g == "2023":
            continue
        Dv = np.asarray([r["dv"] for r in sel_], dtype=float)
        Dd = np.asarray([r["d_transitive"] for r in sel_], dtype=float)
        H = f("horizon_days")
        wm, wa, wn = f("w_map_eff_days"), f("w_unscored_any_days"), f("w_unscored_nist_days")
        # the record's own formulas (scripts/15_measures_advisory.py) with D_v: E1 = D x min(w_map_eff, H), D x H, D x w
        e1v, denv = np.where(m1, Dv * np.minimum(np.nan_to_num(wm), H), 0.0), Dv * H
        denv_m1 = np.where(m1, denv, 0.0)
        e2av, e2nv = Dv * np.nan_to_num(wa), Dv * np.nan_to_num(wn)
        # the record's formulas give the record's columns back with D (a separate path to the same values)
        for nm, mine, theirs in (("e1", np.where(m1, Dd * np.minimum(np.nan_to_num(wm), H), 0.0), np.where(m1, np.nan_to_num(e1), 0.0)),
                                 ("denom", Dd * H, den),
                                 ("e2_any", np.where(nvd, Dd * np.nan_to_num(wa), 0.0), np.where(nvd, np.nan_to_num(e2a), 0.0)),
                                 ("e2_nist", np.where(nvd, Dd * np.nan_to_num(wn), 0.0), np.where(nvd, np.nan_to_num(e2n), 0.0))):
            if not np.allclose(mine, theirs, rtol=1e-12, atol=1e-6):
                fails.append(f"{g}: the formula for {nm} with D does not give the column of record")
        row = [LABEL.get(g, g)]
        for m, num, d in (("M1", e1v, denv_m1), ("M2_any", np.where(nvd, e2av, 0.0), np.where(nvd, denv, 0.0)),
                          ("M2_nist", np.where(nvd, e2nv, 0.0), np.where(nvd, denv, 0.0))):
            boot = num[idx].sum(axis=1) / d[idx].sum(axis=1)
            key = f"{K}.{m}.{p_(g)}.share"
            rk = newest(f"measures.T1.{m}.{p_(g)}.share")
            row.append(f"{Dk.c(key, sh(num.sum(), d.sum()), 'share')} [{Dk.c(key + '.low', float(np.percentile(boot, 2.5)), 'share')} "
                       f"to {Dk.c(key + '.high', float(np.percentile(boot, 97.5)), 'share')}] (record {REG[rk]['display']}, `{rk}`)")
        t3.append(row)
        by_g[g] = dict(n=n, sD=float(Dd.sum()), sDv=float(Dv.sum()), npos=int((Dd > 0).sum()),
                       nless=int((Dv < Dd).sum()), nzero=int(((Dd > 0) & (Dv == 0)).sum()))
        rho = spearman(Dv, Dd)
        t4.append([LABEL.get(g, g), Dk.c(f"{K}.{p_(g)}.pairs", n, "count"),
                   Dk.c(f"{K}.{p_(g)}.pairs_reach_above_0", by_g[g]["npos"], "count"),
                   Dk.c(f"{K}.{p_(g)}.reach_sum", by_g[g]["sD"], "dependents"),
                   Dk.c(f"{K}.{p_(g)}.version_reach_sum", by_g[g]["sDv"], "dependents"),
                   Dk.c(f"{K}.{p_(g)}.reach_ratio", sh(by_g[g]["sDv"], by_g[g]["sD"]), "stat"),
                   Dk.c(f"{K}.{p_(g)}.spearman", rho, "stat"),
                   Dk.c(f"{K}.{p_(g)}.pairs_version_reach_below", by_g[g]["nless"], "count"),
                   Dk.c(f"{K}.{p_(g)}.pairs_version_reach_0", by_g[g]["nzero"], "count")])
    print(f"C3 replay of the Table 2 shares and intervals of 18 (6 groups x 4 measures x 3 values): not reproduced {rep_fail}")
    if rep_fail:
        fails.append(f"{rep_fail} record values not reproduced by the replay")
    y, h1, h2 = by_g["2026"], by_g["2026 before 15 Apr"], by_g["2026 from 15 Apr"]
    for f_ in ("n", "sD", "sDv", "npos", "nless", "nzero"):
        if abs(y[f_] - h1[f_] - h2[f_]) > 1e-6 * max(1, abs(y[f_])):
            fails.append(f"2026 {f_} {y[f_]} differs from the halves {h1[f_]} + {h2[f_]}")
    # ---------------------------------------------------------------- C5: the top 20 by dependent-days of record
    comp = sorted([r for r in pairs if r["pub_year"] != 2023], key=lambda r: (-r["denom"], r["ghsa_id"], r["package"]))
    t5 = []
    for i, r in enumerate(comp[:20], 1):
        kb = f"{K}.top20.{i}"
        t5.append([str(i), f"`{r['ghsa_id']}`", f"`{r['package']}`", r["t_pub"].strftime("%Y-%m-%d"),
                   Dk.c(f"{kb}.reach", r["d_transitive"], "dependents"), Dk.c(f"{kb}.version_reach", r["dv"], "dependents"),
                   Dk.c(f"{kb}.ratio", sh(r["dv"], r["d_transitive"]), "stat"),
                   Dk.c(f"{kb}.dependent_days", r["denom"], "dependent-days"),
                   Dk.c(f"{kb}.version_dependent_days", r["dv"] * r["horizon_days"], "dependent-days"), r["why"]])
    # ---------------------------------------------------------------- C1, C2 tables and the populations listed in full
    t1 = [[Dk.c(f"{K}.export.rows", n_rows, "count"), Dk.c(f"{K}.export.packages", len(ver), "count"),
           Dk.c(f"{K}.export.names_changed_by_normalisation", renamed, "count"),
           Dk.c(f"{K}.check.packages_checked", len(ver), "count"),
           Dk.c(f"{K}.check.packages_differing", len(diff_t), "count"),
           Dk.c(f"{K}.check.packages_differing_direct", len(diff_d), "count"),
           Dk.c(f"{K}.check.packages_absent_from_dependents", len(not_in_dep), "count")]]
    t2 = []
    for yr in (2024, 2025, 2026):
        t2.append([str(yr), Dk.c(f"{K}.pairs.{yr}.resolved", cnt[(yr, 'resolved')], "count"),
                   Dk.c(f"{K}.pairs.{yr}.unparsed_bound", cnt[(yr, 'unparsed bound')], "count"),
                   Dk.c(f"{K}.pairs.{yr}.no_entry", cnt[(yr, 'no entry')], "count")])
    n23 = [r for r in pairs if r["pub_year"] == 2023]
    t2.append(["2023 (2023 snapshot; not computed)", Dk.c(f"{K}.pairs.2023.not_computed", len(n23), "count"), "", ""])
    n_uv_pairs = sum(1 for r in pairs if r.get("n_unparsed_v"))
    t2b = [[Dk.c(f"{K}.versions_unparsed.export", len(unparsed_v), "count"),
            Dk.c(f"{K}.versions_unparsed.dependents", sum(ver[p][v][1] for p, v in unparsed_v), "dependents"),
            Dk.c(f"{K}.versions_unparsed.pairs", n_uv_pairs, "count")]]
    lst_u = [[f"`{r['ghsa_id']}`", f"`{r['package']}`", str(r["pub_year"]), s.replace("|", "/"),
              Dk.c(f"{K}.unresolved.{r['ghsa_id']}.{r['package']}.reach", r["d_transitive"], "dependents")]
             for r, s in unresolved]
    lst_n = [[f"`{r['ghsa_id']}`", f"`{r['package']}`", str(r["pub_year"]),
              Dk.c(f"{K}.no_entry.{r['ghsa_id']}.{r['package']}.reach", r["d_transitive"], "dependents")] for r in noentry]
    # the pairs with reach above 0 and version-aware reach 0 (over a thousand: counted by key in C4, listed in the log
    # only, asks for full lists of populations under a few hundred)
    print(f"pairs with reach above 0 and version-aware reach 0, listed in full ({len(zero_v)}): advisory, package, year, "
          f"reach, versions in the export, ranges")
    for r in zero_v:
        print(f"   {r['ghsa_id']} {r['package']} {r['pub_year']} {r['d_transitive']} {len(ver.get(r['package'], {}))} "
              f"{M16.short(M16.entries_for(aff.get(r['ghsa_id']), r['package']))}")
    for r, s in unresolved:
        print(f"pair with a bound that is not PEP 440: {r['ghsa_id']} {r['package']} {r['pub_year']} reach "
              f"{r['d_transitive']}; ranges {s}")
    Dk.md += ["# Version-aware reach", "",
              f"Written by `{SCRIPT}` from the BigQuery export `version_reach_2026.csv` (`sql/version_reach_report.sql`, "
              f"sha256 `{EXPORT_SHA}`, deps.dev snapshot {SNAP}), measures_advisory, dependents and advisory_revisions. "
              "Version-aware reach of a pair (advisory, package): the dependents at any depth whose resolved version of "
              "the package lies in the advisory's affected ranges at its latest revision at or before the 2026 cut-off "
              "(the range rule of scripts/16_range_widened.py; versions compared as PEP 440 versions). A resolved version "
              "that does not parse counts as affected. A pair whose ranges hold a bound that is not PEP 440, or with no "
              "entry for its package, keeps its reach of record. Pairs published in 2023 keep the 2023 snapshot and are "
              "not computed. Shares with a zero denominator are undefined."]
    Dk.table("C1. Export against the reach of record (sum over versions against dependents at the 2026 snapshot)",
             ["export rows", "export packages", "names changed by normalisation", "packages checked",
              "packages whose sum over versions differs (any depth)", "packages whose sum differs (direct)",
              "export packages absent from dependents"], t1)
    Dk.table("C2. Pairs by the rule applied", ["year of publication", "pairs resolved against their ranges",
                                               "pairs with a bound that is not PEP 440 (reach of record kept)",
                                               "pairs without an entry for the package (reach of record kept)"], t2)
    Dk.table("C2. Resolved versions that do not parse (counted as affected)",
             ["versions in the export", "their dependents at any depth", "computed pairs whose affected set holds one"], t2b)
    Dk.table("C3. Table 2 shares with version-aware reach (in brackets the 95% percentile interval, 1,000 resamples of the "
             "pairs within the period with the draws of the shares of record; the record share beside)",
             ["year of publication", "not yet linked (share of dependent-days)", "unscored by any source (share of "
              "dependent-days)", "unscored by NIST (share of dependent-days)"], t3)
    Dk.table("C4. Version-aware reach against the reach of record, over the pairs", [
        "year of publication", "pairs", "pairs with reach above 0", "reach summed (dependents)",
        "version-aware reach summed (dependents)", "ratio of the sums", "Spearman's rho",
        "pairs with version-aware reach below reach", "pairs with reach above 0 and version-aware reach 0"], t4)
    Dk.table("C5. The 20 pairs of 2024 to 2026 with the most dependent-days of record (D x H; ties by advisory, package)",
             ["rank", "advisory", "package", "published", "reach (dependents)", "version-aware reach (dependents)",
              "ratio", "dependent-days of record", "version-aware dependent-days", "rule"], t5)
    Dk.table("Pairs with a range bound that is not PEP 440 (listed in full; reach of record kept)",
             ["advisory", "package", "year", "ranges", "reach (dependents)"], lst_u)
    Dk.table("Pairs without an entry for their package at the latest revision (listed in full; reach of record kept)",
             ["advisory", "package", "year", "reach (dependents)"], lst_n)
    Dk.md += ["", "Population: the pairs of measures_advisory published 2024 to the 2026 cut-off (one row per advisory "
                  "and package, withdrawn advisories out), by publication year and the 2026 halves; the scoring shares over "
                  "the pairs with cve_class nvd_record, as in Table 2. Not measured: the 2023 pairs (2023 snapshot)."]
    keys_ = [x[0] for x in Dk.cells]
    bad = Dk.bad_displays() + len(keys_) - len(set(keys_))
    for r_ in t3:
        print("   C3 " + " | ".join(r_))
    for r_ in t4:
        print("   C4 " + " | ".join(r_))
    for r_ in t5:
        print("   C5 " + " | ".join(r_))
    print(f"keys {len(keys_)}; display failures {Dk.bad_displays()}; duplicate keys {len(keys_) - len(set(keys_))}; "
          f"control failures {len(fails)}")
    for f_ in fails:
        print("   FAIL", f_)
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [Dk] for c in _d.cells], SCRIPT, a.table_out))
    if a.check:
        rc = check_keydocs([Dk], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(Dk.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or fails else 0)
    if bad or fails:
        stop("checks failed; nothing written")
    if md.exists() and not a.force:
        stop(f"{md.name} exists; rerun with --force")
    OUT.mkdir(exist_ok=True)
    new, verd = Dk.write(md, csvp, "version_reach", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B); keys appended {new}, versioned {verd}")
    disk_report(md.stat().st_size + csvp.stat().st_size)
    if verd:
        lifted_stop("a key was versioned (new keys only)", "new keys only")


if __name__ == "__main__":
    main()
