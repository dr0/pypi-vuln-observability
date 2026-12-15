"""Results/MEASURES.md, the four headline tables.

Run:   python -B scripts\\18_measures_tables.py
Check: ... --check   (recompute and compare with results/measures.csv; writes nothing)
Force: ... --force   (overwrite results/MEASURES.md and results/measures.csv)

Tables (with the horizon H of measures_advisory):
  1  measures 1, 2 (any source), 2 (NIST only) and 3 (upper bound) by pub_year 2023 to
     2026 and the 2026 halves: share, numerator and denominator in dependent-days,
     counts of advisories and packages; measure 1 also with D_direct; measure 2 with
     the reach-weighted share unscored at 30 days (censored_30d rows left out)
  2  the same for rows with reach_p90 (packages at or above the 90th percentile of
     reach at their snapshot)
  3  the w_map distribution by pub_year from the main fetch (Table A of results/RECORD_TABLES.md;
     the registry keys record.A.* are reused, same values)
  4  never examined by vintage
Every per-year table carries the two regime marker rows. Population notes are
tables generated from the data and build_log. No prose number: every number
printed is a table cell with a key in results/registry.json (append-only); the key of
every cell is in results/measures.csv. A share with a zero denominator is "undefined".

Registry versioning: registry.json is append-only. When a key exists
with another value (a corrected rebuild), the cell is written under the next free key
<key>.r2, <key>.r3, ... whose entry names the key it supersedes; the old entry stays
unchanged. results/measures.csv carries the key each printed cell uses.

Checks that must be 0:
  - population-note counts that do not add up to the table's rows
  - display strings that differ from their values
  - table 3 cells whose value differs from the record.A key they reuse
  - duplicate keys
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import p90_base_sql, mark_written, note_recomputed_ref, note_release, write_registry, PARQUET, RESULTS, SCRIPT_INPUTS, current_build_log, disk_report, duck, compact_builds, input_builds, intern_builds, nvd_layers_by_year, read_build_log, stop  # noqa: E402

SCRIPT = "scripts/18_measures_tables.py"
MD = RESULTS / "MEASURES.md"
CSV = RESULTS / "measures.csv"
REGISTRY = RESULTS / "registry.json"
NE_JSON = RESULTS / "never_examined_lists.json"
GROUPS = [("2023", "pub_year = 2023"), ("2024", "pub_year = 2024"), ("2025", "pub_year = 2025"),
          ("2026", "pub_year = 2026"), ("2026 before 15 Apr", "pub_half_2026 = 'before_2026-04-15'"),
          ("2026 from 15 Apr", "pub_half_2026 = 'from_2026-04-15'")]
MARKERS = [("marker: NVD enrichment policy", "2026-04-15"), ("marker: GitHub review volume record", "2026-05")]


from study_common import read_table  # noqa: E402
from study_render import newest_key, next_key  # noqa: E402  (one rule)


def P(t: str) -> str:
    """The table's read_parquet expression after its content checksum is compared with build_log."""
    return read_table(t)


def fmt(v, unit):
    if v is None:
        return "undefined"
    if unit == "share":
        return f"{100 * v:.2f}%"
    if unit == "dependent-days":
        return f"{v:,.0f}"
    if unit == "days":
        return f"{v:.2f}"
    if unit == "threshold":
        return f"{v:g}"
    if unit == "million dependents":     # a table that prints the sums in millions
        return f"{v:.2f}"
    return f"{int(v):,}"


class Doc:
    def __init__(self):
        self.cells = []     # (key, value, unit, display)
        self.md = []
        self.pop_fail = 0

    def cell(self, key, value, unit, reuse=None):
        d = fmt(value, unit)
        self.cells.append((key, value, unit, d, reuse))
        return d

    def table(self, title, header, rows, markers=True):
        self.md += ["", f"### {title}", "", "| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
        self.md += ["| " + " | ".join(r) + " |" for r in rows]
        if markers:
            self.md += ["| " + " | ".join([m, d] + [""] * (len(header) - 2)) + " |" for m, d in MARKERS]


def share(n, d):
    # a numerator summed over no row (SQL sum of nothing is NULL) is 0; a zero denominator stays undefined
    return None if not d else (n or 0) / d


def coverage(names):
    rows = [r for r in read_build_log() if not r["restored"]]
    cur = {r["table"]: r for r in rows}
    bld = {r["table"]: r for r in rows if r["checksum_kind"] != "content"}
    out = []
    for t in names:
        b, c = bld.get(t), cur.get(t)
        if b is None:
            out.append(f"{t}: no build_log row")
            continue
        out.append(f"{t} built {b['built_at']:%Y-%m-%d %H:%M} UTC by {b['script']}, content checksum {c.get('checksum_content')}")
    return "; ".join(out)


def measure_tables(con, D: Doc, tag: str, where: str, title: str):
    M = P("measures_advisory")
    base = f"from {M} where {where}"
    q = lambda s, w: con.execute(f"select {s} {base} and {w}").fetchone()  # noqa: E731
    k = lambda *p: ".".join(["measures", tag] + [x.replace(" ", "_") for x in p])  # noqa: E731
    # 1a measure 1: rows with w_map_eff_days null, t_pub before REPO_START, have no
    # measured link lag and are excluded from both numerator and denominator, as Table A excludes w_map_days null
    rows = []
    for g, w in GROUPS:
        e1, den, e1d, dend, na, npk = q("sum(e1), sum(denom), sum(e1_direct), sum(denom_direct), count(distinct ghsa_id), "
                                        "count(distinct package)", f"{w} and w_map_eff_days is not null")
        rows.append([g, D.cell(k("M1", g, "share"), share(e1, den), "share"), D.cell(k("M1", g, "numerator"), e1, "dependent-days"),
                     D.cell(k("M1", g, "denominator"), den, "dependent-days"),
                     D.cell(k("M1", g, "share_direct"), share(e1d, dend), "share"),
                     D.cell(k("M1", g, "numerator_direct"), e1d, "dependent-days"),
                     D.cell(k("M1", g, "denominator_direct"), dend, "dependent-days"),
                     D.cell(k("M1", g, "advisories"), na, "count"), D.cell(k("M1", g, "packages"), npk, "count")])
    D.table(f"{title}, measure 1: exposure behind unmapped advisories, E1 = D x min(w_map_eff, H)",
            ["pub_year", "share", "numerator (dependent-days)", "denominator D x H (dependent-days)", "share, D_direct",
             "numerator, D_direct", "denominator, D_direct", "advisories", "packages"], rows)
    # 1b, 1c measure 2
    for src, col, u30 in (("any", "e2_any", "unscored_30d_any"), ("nist", "e2_nist", "unscored_30d_nist")):
        rows = []
        for g, w in GROUPS:
            e2, den, na, npk, d30, dall, cens = q(
                f"sum({col}), sum(denom), count(distinct ghsa_id), count(distinct package), "
                f"sum(d_transitive) filter (where {u30}), sum(d_transitive) filter (where {u30} is not null), "
                f"count(*) filter (where censored_30d)", f"{w} and cve_class = 'nvd_record'")
            rows.append([g, D.cell(k(f"M2_{src}", g, "share"), share(e2, den), "share"),
                         D.cell(k(f"M2_{src}", g, "numerator"), e2, "dependent-days"),
                         D.cell(k(f"M2_{src}", g, "denominator"), den, "dependent-days"),
                         D.cell(k(f"M2_{src}", g, "share_reach_unscored_30d"), share(d30, dall), "share"),
                         D.cell(k(f"M2_{src}", g, "rows_censored_30d"), cens, "count"),
                         D.cell(k(f"M2_{src}", g, "advisories"), na, "count"), D.cell(k(f"M2_{src}", g, "packages"), npk, "count")])
        D.table(f"{title}, measure 2 ({'any source' if src == 'any' else 'NIST only'}): exposure behind unscored "
                f"advisories, E2 = D x w_unscored ({'any source' if src == 'any' else 'NIST only'}), capped at H",
                ["pub_year", "share", "numerator (dependent-days)", "denominator D x H (dependent-days)",
                 "reach-weighted share unscored at 30 days", "rows censored_30d (left out of the 30-day share)",
                 "advisories", "packages"], rows)
    # 1d measure 3
    rows = []
    for g, w in GROUPS:
        e3, den, nw, na, npk = q("sum(e3_upper), sum(denom), count(*) filter (where range_widened), count(distinct ghsa_id), "
                                 "count(distinct package)", w)
        rows.append([g, D.cell(k("M3", g, "share_upper"), share(e3, den), "share"),
                     D.cell(k("M3", g, "numerator_upper"), e3, "dependent-days"),
                     D.cell(k("M3", g, "denominator"), den, "dependent-days"),
                     D.cell(k("M3", g, "rows_widened"), nw, "count"),
                     D.cell(k("M3", g, "advisories"), na, "count"), D.cell(k("M3", g, "packages"), npk, "count")])
    D.table(f"{title}, measure 3 (upper bound): exposure behind widened ranges, E3 = D x min(t_first_widening - t_map, H)",
            ["pub_year", "share (upper bound)", "numerator (dependent-days, upper bound)", "denominator D x H (dependent-days)",
             "rows widened", "advisories", "packages"], rows)
    # population note as a table
    rows = []
    MR = P("measures_record")
    for g, w in GROUPS:
        n, na, npk, rm, nvd, nocve, nonvd, n_early = q(
            "count(*), count(distinct ghsa_id), count(distinct package), count(*) filter (where reach_missing), "
            "count(*) filter (where cve_class = 'nvd_record'), count(*) filter (where cve_class = 'no_cve'), "
            "count(*) filter (where cve_class = 'no_nvd_record'), count(*) filter (where cve_class = 'nvd_early_fetch')", w)
        # withdrawn advisories grouped by measures_record's pub_year / pub_half_2026 (own_published)
        nwd = con.execute(f"select count(*) from {MR} where withdrawn and {w}").fetchone()[0] \
            if tag == "T1" else None
        ok = nvd + nocve + nonvd + n_early == n
        D.pop_fail += 0 if ok else 1
        r = [g, D.cell(k("note", g, "rows"), n, "count"), D.cell(k("note", g, "advisories"), na, "count"),
             D.cell(k("note", g, "packages"), npk, "count"), D.cell(k("note", g, "rows_reach_missing"), rm, "count"),
             D.cell(k("note", g, "share_rows_reach_missing"), share(rm, n), "share"),
             D.cell(k("note", g, "rows_nvd_record"), nvd, "count"), D.cell(k("note", g, "rows_no_cve"), nocve, "count"),
             D.cell(k("note", g, "rows_no_nvd_record"), nonvd, "count"), D.cell(k("note", g, "rows_nvd_early_fetch"), n_early, "count")]
        r.append(D.cell(k("note", g, "withdrawn_advisories_excluded"), nwd, "count") if nwd is not None else "see table 1")
        rows.append(r + ([] if ok else ["DOES NOT ADD UP"]))
    D.table(f"{title}, population note", ["pub_year", "rows (advisory, package)", "advisories", "packages",
                                          "rows reach_missing (D = 0)", "share reach_missing", "rows in measure 2 (nvd_record)",
                                          "rows no_cve (out of measure 2)", "rows no_nvd_record (out of measure 2)",
                                          "rows nvd_early_fetch", "withdrawn advisories (out of every measure)"], rows, markers=False)


BOOT_N, BOOT_SEED = 1000, 20261114     # fixed before any figure


def newest_version(reg: dict, k: str) -> str:
    """The newest version of key k in reg (study_render's one rule; .r1 is version 1)."""
    return newest_key(reg, k)


def version_key(reg: dict, k: str, v) -> str:
    """The key a cell of value v is written under, compared with the newest version as scripts/10 does: k when new; the newest version when it holds v; otherwise the next version. Before, a value equal to an older version was written back to that version (the base key first), so the renderers,
    which print the newest version, printed a value the run no longer computed."""
    if k not in reg:
        return k
    nk = newest_version(reg, k)
    if reg[nk]["value"] == v:
        return nk
    return next_key(reg, k)   # the one rule


def floats(arr: dict, c: str):
    """A column of a DuckDB fetchnumpy() result as float64 with NULL as NaN. fetchnumpy() returns a column holding a
    NULL as a masked array whose masked places hold 0.0, and np.asarray drops the mask (without
    this the rows with e1 NULL, no measured link lag, stayed in the M1 resamples' denominators with e1 = 0)."""
    import numpy as np
    return np.ma.filled(np.ma.asarray(arr[c], dtype=float), np.nan)


def named_unreviewed(con, D: Doc) -> None:
    """The never-examined packages of the 2026 cut-off at the 90th percentile (never_examined,
    vintage V2026, threshold p90) that a GitHub advisory names at some revision at or before V2026 (PEP 503 names). A
    never-examined package has no reviewed, non-withdrawn advisory, so every such advisory is unreviewed or withdrawn."""
    n = con.execute(
        f"with nev as (select package from {read_table('never_examined')} where vintage = 'V2026' and threshold_kind = 'p90'), "
        f"named as (select distinct lower(regexp_replace(p, '[-_.]+', '-', 'g')) as package from {read_table('advisory_revisions')}, "
        f"unnest(affected_packages) t(p) where commit_time <= {Ru.V2026_SQL}) "
        f"select count(*) from nev where package in (select package from named)").fetchone()[0]
    D.md += ["", "Never-examined packages of the `2026` cut-off at the 90th percentile named by an unreviewed or withdrawn GitHub "
             "advisory at some revision: "
             + D.cell("measures.T4.V2026.never_examined.named_by_unreviewed_or_withdrawn", n, "count") + "."]


def h90_named(con, D: Doc) -> None:
    """Measures 1 and 2 (NIST) of Table 1 at a common horizon, Equation 1 with H = 90 days for
    every pair, over the pairs published at least 90 days before V2026 (t_pub at or before 2026-08-02 23:59:59 UTC), reach
    as in Table 1 (d_transitive). Measure 1: sum(D x min(w_map_eff_days, 90)) / sum(D x 90); measure 2 (NIST): the same
    with w_unscored_nist_days over the pairs with cve_class nvd_record (a pair unscored at the cut-off carries its horizon,
    at least 90 days). New keys; the shares of the table are untouched."""
    MA = P("measures_advisory")
    # published at least 90 calendar days before the cut-off date (the convention cases)
    cut = f"{Ru.V2026_SQL} - interval 90 day"
    rows = []
    for g, w in GROUPS:
        if g == "2026":
            continue
        r = con.execute(
            f"select sum(d_transitive * least(w_map_eff_days, 90)) filter (where w_map_eff_days is not null) / "
            f"nullif(sum(d_transitive * 90.0) filter (where w_map_eff_days is not null), 0), "
            f"sum(d_transitive * least(w_unscored_nist_days, 90)) filter (where cve_class = 'nvd_record') / "
            f"nullif(sum(d_transitive * 90.0) filter (where cve_class = 'nvd_record'), 0), count(*), "
            f"count(*) filter (where cve_class = 'nvd_record') from {MA} where {w} and t_pub <= {cut}").fetchone()
        g_ = g.replace(" ", "_")
        rows.append([g, D.cell(f"measures.T1.M1.{g_}.share_h90", r[0], "share"),
                     D.cell(f"measures.T1.M2_nist.{g_}.share_h90", r[1], "share")])
    D.table("Measures 1 and 2 (NIST) at a common horizon of 90 days: pairs published at least 90 days before "
            "V2026, H = 90 for every pair", ["pub_year", "measure 1, share at H = 90", "measure 2 NIST, share at H = 90"], rows)
    # the longest horizon of the pairs published from 15 April 2026, the
    # value printed beside the 365 days of the full years
    hmax = con.execute(f"select max(horizon_days) from {MA} where pub_half_2026 = 'from_2026-04-15'").fetchone()[0]
    D.md += ["", "Longest horizon of the pairs published from `15 April 2026`: "
             + D.cell("measures.T1.horizon.2026_from_15_Apr.max_days", hmax, "days") + " days."]


def link_alternatives(con, D: Doc) -> None:
    """Measure 1 under the two readings Appendix C keeps beside the per-package link: the former
    per-advisory link least(t_map, t_map_cve) (alt_per_advisory) and the per-package link without the withdrawn rows
    other than the advisory itself (alt_no_withdrawn_twin). New keys; the shares of the table are untouched."""
    MA, AL = P("measures_advisory"), P("advisories_latest")
    rows = []
    for g, w in GROUPS:
        r = con.execute(
            f"with pl as (select ghsa_id, x.package, x.t_link_no_withdrawn_twin as tl2 from (select ghsa_id, "
            f"unnest(package_links) as x from {AL})), r as (select ma.*, least(l.t_map, l.t_map_cve) as l1, pl.tl2 "
            f"from {MA} ma join {AL} l using (ghsa_id) left join pl using (ghsa_id, package) where {w} and ma.w_map_eff_days is not null) "
            f"select sum(d_transitive * least(case when l1 is null then horizon_days else greatest(0, epoch(l1 - t_pub) "
            f"/ 86400.0) end, horizon_days)) / sum(denom), sum(d_transitive * least(case when tl2 is null then horizon_days "
            f"else greatest(0, epoch(tl2 - t_pub) / 86400.0) end, horizon_days)) / sum(denom) from r").fetchone()
        k = f"measures.T1.M1.{g.replace(' ', '_')}.share"
        rows.append([g, D.cell(f"{k}.alt_per_advisory", r[0], "share"), D.cell(f"{k}.alt_no_withdrawn_twin", r[1], "share")])
    D.table("Measure 1 under the alternative readings of the link time (Appendix C): the former per-advisory "
            "link, least(t_map, t_map_cve), and the per-package link without withdrawn twins",
            ["pub_year", "per advisory (former reading)", "per package, withdrawn twins left out"], rows)


def share_intervals(con, D: Doc, ne: dict) -> None:
    """New keys <key>.low and <key>.high;
    no existing value changes. One generator, drawn in this order: Table 1 by measure and group, then Table 4."""
    import numpy as np
    rng = np.random.default_rng(BOOT_SEED)
    M = P("measures_advisory")
    rows = []
    for g, w in GROUPS:
        arr = con.execute(f"select e1, e2_any, e2_nist, e3_upper, denom, cve_class = 'nvd_record' from {M} where {w} "
                           f"order by ghsa_id, package").fetchnumpy()
        e1, e2a, e2n, e3, den = (floats(arr, c) for c in ("e1", "e2_any", "e2_nist", "e3_upper", "denom"))
        nvd = np.asarray(arr[list(arr.keys())[5]], dtype=bool)
        m1 = ~np.isnan(e1)
        n = len(den)
        idx = rng.integers(0, n, size=(BOOT_N, n))
        for m, num, d in (("M1", np.where(m1, np.nan_to_num(e1), 0.0), np.where(m1, den, 0.0)),
                          ("M2_any", np.where(nvd, np.nan_to_num(e2a), 0.0), np.where(nvd, den, 0.0)),
                          ("M2_nist", np.where(nvd, np.nan_to_num(e2n), 0.0), np.where(nvd, den, 0.0)), ("M3", np.nan_to_num(e3), den)):
            sh = num[idx].sum(axis=1) / d[idx].sum(axis=1)
            stat = "share_upper" if m == "M3" else "share"
            key = f"measures.T1.{m}.{g.replace(' ', '_')}.{stat}"
            rows.append([g, m, D.cell(f"{key}.low", float(np.percentile(sh, 2.5)), "share"),
                         D.cell(f"{key}.high", float(np.percentile(sh, 97.5)), "share")])
    D.md += ["", "## Intervals"]
    D.table("Table 1 intervals: 95% percentile interval of each share (1,000 resamples of the rows within the year or "
            "part of 2026, seed 20261114)", ["pub_year", "measure", "low", "high"], rows)
    rows = []
    dep = P("dependents")
    nex = P("never_examined")
    for v in ("V2023", "V2026"):
        for kind in ("p90", "p99", "top1000"):
            thr = ne[v]["by_kind"][kind]["threshold"]
            flags = np.array([r[0] for r in con.execute(
                f"select n.package is not null from {dep} d left join {nex} n on n.package = d.package and n.vintage = '{v}' "
                f"and n.threshold_kind = '{kind}' where d.snapshot_role = '{v}' and d.n_dependents_transitive >= {thr} "
                f"order by d.package").fetchall()], dtype=float)
            idx = rng.integers(0, len(flags), size=(BOOT_N, len(flags)))
            sh = flags[idx].mean(axis=1)
            k = f"measures.T4.{v}" if kind == "p90" else f"measures.T4.{v}.{kind}"
            rows.append([v, kind, D.cell(f"{k}.share_of_above_p90.low", float(np.percentile(sh, 2.5)), "share"),
                         D.cell(f"{k}.share_of_above_p90.high", float(np.percentile(sh, 97.5)), "share")])
    D.table("Table 4 intervals: 95% percentile interval of the share never examined (1,000 resamples of the packages at or "
            "above the threshold, seed 20261114)", ["vintage", "threshold kind", "low", "high"], rows)


def build(con) -> Doc:
    D = Doc()
    D.md += ["# MEASURES", "",
             f"Written by {SCRIPT} from measures_advisory, never_examined and the main fetch's record tables. Numbers only. "
             f"Shares with a zero denominator are printed as undefined. Exposures are in dependent-days, days are fractional "
             f"days. H is the horizon min(365, V2026 minus t_pub). D is n_dependents_transitive at the V2023 snapshot "
             f"for pub_year `2023` (the year of the own publication date, t_pub when it has none) and at the V2026 snapshot otherwise; a package absent from dependents has D = 0. Measure 2's denominator is D x H over the rows it counts "
             f"(those with an NVD record): the same formula as measure 1 over the population where measure 2 is defined"
             f". Corrected values carry a versioned key (.r2) and the table prints the newest. Every "
             f"number below is a key in results/registry.json; the key of every entry is in results/measures.csv."]
    thr = json.loads(current_build_log()["measures_advisory"]["input_checksums"]).get("reach_p90_threshold") \
        if "reach_p90_threshold" in current_build_log()["measures_advisory"]["input_checksums"] else None
    D.md += ["", "## Table 1. Measures 1, 2 and 3 by publication year"]
    measure_tables(con, D, "T1", "true", "Table 1")
    # register the count of advisories brought into 2023-2026 by own_published
    r1_add, r1_nl = con.execute(
        f"select count(distinct ghsa_id) filter (where t_pub < {Ru.STUDY_START_SQL}), "
        f"count(distinct ghsa_id) filter (where w_map_eff_days is null) from {P('measures_advisory')}").fetchone()
    D.md += ["", "Advisories brought into the 2023 to 2026 population by own publication date: "
             + D.cell("measures.T1.note.added_advisories", r1_add, "count")
             + " (of which without a measured link lag, published before repository start: "
             + D.cell("measures.T1.note.no_lag_advisories", r1_nl, "count") + ")."]
    D.md += ["", "## Table 2. The same for packages at or above the 90th percentile of reach"]
    if thr is None:
        # over the packages with at least one dependent on that day
        thr = dict(con.execute(Ru.p90_by_snapshot_sql(P('dependents'))).fetchall())
    D.table("Table 2, threshold: 90th percentile of n_dependents_transitive among packages present at the snapshot",
            ["snapshot", "threshold (dependents)"],
            [[r, D.cell(f"measures.T2.threshold.{r}", thr[r], "threshold")] for r in sorted(thr)], markers=False)
    measure_tables(con, D, "T2", "reach_p90", "Table 2")
    # Table 3 from the registry keys of Table A
    reg = json.loads(REGISTRY.read_text(encoding="utf-8"))
    D.md += ["", "## Table 3. Distribution of w_map by publication year (Table A of the record tables)"]
    rows = []
    for g, _ in GROUPS:
        r = [g]
        for stat, unit in (("count", "count"), ("median_w_map_days", "days"), ("p90_w_map_days", "days"),
                           ("share_w_map_above_30d", "share1"), ("share_w_map_above_180d", "share1")):
            key = f"record.A.{g.replace(' ', '_')}.{stat}"
            key = newest_key(reg, key)  # the newest version of the reused key: the one rule
            v = reg[key]["value"]
            disp = reg[key]["display"]
            D.cells.append((key, v, reg[key]["unit"], disp, key))
            r.append(disp)
        rows.append(r)
    D.table("Table 3, w_map_days from t_map_eff, withdrawn excluded", ["pub_year", "advisories", "median (days)", "p90 (days)",
                                                                      "share above 30 days", "share above 180 days"], rows)
    # Table 4: the three thresholds (p90, the measure; p99 and top1000 added)
    ne = json.loads(NE_JSON.read_text(encoding="utf-8"))
    rows = []
    for v in ("V2023", "V2026"):
        for kind in ("p90", "p99", "top1000"):
            x = ne[v]["by_kind"][kind]
            k = f"measures.T4.{v}" if kind == "p90" else f"measures.T4.{v}.{kind}"   # p90 keys unchanged
            rows.append([v, kind, D.cell(f"{k}.packages_present", x["packages_present"], "count"),
                         D.cell(f"{k}.threshold", x["threshold"], "threshold"),
                         D.cell(f"{k}.above_p90", x["above_p90"], "count"),
                         D.cell(f"{k}.above_with_advisory", x["above_with_advisory"], "count"),
                         D.cell(f"{k}.above_no_advisory_under_five_years", x["above_no_advisory_under_five_years_or_no_age"], "count"),
                         D.cell(f"{k}.never_examined", x["count"], "count"),
                         D.cell(f"{k}.share_of_above_p90", x["share_of_above_p90"], "share"),
                         D.cell(f"{k}.sum_dependents", x["sum_dependents"], "count"),
                         D.cell(f"{k}.sum_dependents_million", x["sum_dependents"] / 1e6, "million dependents")])
            D.pop_fail += 0 if x["above_with_advisory"] + x["above_no_advisory_under_five_years_or_no_age"] + x["count"] == x["above_p90"] else 1
    D.md += ["", "## Table 4. Never examined, by vintage and reach threshold"]
    D.table("Table 4, packages at or above the threshold not examined by the vintage (scripts/17's rule) and a first upload "
            "at least five years before it. p90: the 90th percentile of reach (the measure and its rule); "
            "p99: the 99th percentile; top1000: the reach of the 1,000th package, ties included (p99 and top1000 added)",
            ["vintage", "threshold kind", "packages in dependents", "threshold (dependents)",
             "at or above the threshold", "of which examined", "of which not examined, under five years old or no first upload",
             "never examined", "share of those above the threshold", "sum of their transitive dependents",
             "the same, million dependents"], rows, markers=False)
    D.md += ["", "Full lists: results/never_examined_lists_V2023.md, results/never_examined_lists_V2026.md (p90) and "
                 "results/never_examined_lists_by_threshold_<kind>_<vintage>.md (p99, top1000); a list over the row limit shows its top "
                 "`100`, with the full list in data/exports."]
    share_intervals(con, D, ne)
    link_alternatives(con, D)
    h90_named(con, D)
    named_unreviewed(con, D)
    rank_bands(con, D, ne)
    D.md += ["", "## Sources", "", "Generated from build_log: " + coverage(
        ["measures_advisory", "measures_record", "advisories_latest", "dependents", "never_examined", "package_age",
         "nvd_cve", "releases_pypi_api"]) + "."]
    return D


def rank_bands(con, D, ne):
    """The share of long-silent packages (table never_examined) in bands of reach rank at the 2026 cut-off, for Figure 3's
    lower panel. Rank: the packages of the 2026 dependency snapshot with reach above zero, by reach descending, ties by
    name (Figure 3's ranking). Bands: ranks 1 to 10, 11 to 100, 101 to 1,000, and 1,001 to the last package at or above
    the 90th percentile (never examined is defined for those packages only). Never examined: the 2026 cut-off at the 90th
    percentile (never_examined, vintage V2026, threshold p90). Share: never examined in the band over the packages in it."""
    dep = con.execute(f"select package from {read_table('dependents')} where snapshot_role = 'V2026' and "
                      f"n_dependents_transitive > 0 order by n_dependents_transitive desc, package").fetchall()
    rank = {p: i + 1 for i, (p,) in enumerate(dep)}
    nev = {p for (p,) in con.execute(f"select package from {read_table('never_examined')} where vintage = 'V2026' and "
                                     f"threshold_kind = 'p90'").fetchall()}
    top = ne["V2026"]["by_kind"]["p90"]["above_p90"]
    bands = [("r1_10", 1, 10, "first ten"), ("r11_100", 11, 100, "next 90"), ("r101_1000", 101, 1000, "next 900"),
             ("r1001_p90", 1001, top, "the rest of those at or above the 90th percentile")]
    rows, n_in = [], 0
    for b, lo, hi, lab in bands:
        pk = [p for p, r in rank.items() if lo <= r <= hi]
        k = sum(1 for p in pk if p in nev)
        n_in += k
        rows.append([lab, D.cell(f"measures.T4.V2026.band.{b}.packages", len(pk), "count"),
                     D.cell(f"measures.T4.V2026.band.{b}.never_examined", k, "count"),
                     D.cell(f"measures.T4.V2026.band.{b}.share", k / len(pk) if pk else None, "share")])
    D.pop_fail += 0 if n_in == len(nev) else 1   # every never-examined package of the 2026 cut-off lies in a band
    D.md += ["", "## Figure 3 bands. Never examined by band of reach rank, 2026 cut-off, 90th percentile"]
    D.table("Figure 3 bands: packages of the 2026 snapshot with reach above zero ranked by reach (ties by name); never "
            "examined at the 90th percentile of the 2026 cut-off; the bands cover every never-examined package (checked)",
            ["reach rank", "packages", "never examined", "share never examined"], rows)


def csv_lines(D):
    return ["key,value,unit,display,reused_key"] + [
        f"{k},{'' if v is None else v},{u},\"{d}\",{r or ''}" for k, v, u, d, r in D.cells]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    __import__("study_common").require_inputs("measures_advisory", "never_examined", "dependents", "advisories_latest")
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    log = current_build_log()
    for t in ("measures_advisory", "never_examined"):
        if t not in log:
            stop(f"{t} has no build_log row")
    con = duck()
    D = build(con)
    con.close()
    bad_disp = sum(1 for k, v, u, d, r in D.cells if r is None and fmt(v, u) != d)
    reg = json.loads(REGISTRY.read_text(encoding="utf-8"))
    bad_reuse = sum(1 for k, v, u, d, r in D.cells if r is not None and reg[r]["value"] != v)
    keys = [c[0] for c in D.cells if c[4] is None]
    dup = len(keys) - len(set(keys))
    fails = 0
    for name, n in (("population-note counts that do not add up", D.pop_fail),
                    ("display strings differing from their values", bad_disp),
                    ("table 3 cells differing from the record.A keys they reuse", bad_reuse),
                    ("duplicate keys", dup)):
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    print(f"cells: {len(D.cells):,} ({len(keys):,} new keys, {len(D.cells) - len(keys):,} reused record.A keys)")
    # resolve versioned keys before anything is written
    versioned = []
    for i, (k, v, u, d, r) in enumerate(D.cells):
        if r is not None or k not in reg:
            continue
        nk, vk = newest_version(reg, k), version_key(reg, k, v)
        if vk == k:
            continue
        D.cells[i] = (vk, v, u, d, None)    # the newest version when it holds v, else the next version
        if vk not in reg:
            versioned.append((k, vk, reg[nk]["value"], v))
    print(f"cells whose key exists with another value, written under a versioned key: {len(versioned)}")
    for x in versioned:
        print(f"    {x[0]} = {x[2]} -> {x[1]} = {x[3]}")
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells(D.cells, SCRIPT, a.table_out))
    if a.check:
        same = CSV.exists() and CSV.read_text(encoding="utf-8").splitlines() == csv_lines(D)
        print(f"CHECK written measures.csv equals a recomputation: {'ok' if same else 'FAIL'}")
        disk_report(0)
        sys.exit(2 if fails or not same else 0)
    if (MD.exists() or CSV.exists()) and not a.force:
        stop("output files exist; use --check, or --force to overwrite")
    if fails:
        stop(f"{fails} check(s) failed; nothing written")
    sup = {new: old for old, new, _, _ in versioned}
    MD.write_text("\n".join(D.md) + "\n", encoding="utf-8")
    CSV.write_text("\n".join(csv_lines(D)) + "\n", encoding="utf-8")
    built = dt.datetime.now(dt.timezone.utc).isoformat()   # a key is dated by its run (a check reads the date)
    ib = input_builds(SCRIPT_INPUTS[SCRIPT], None, nvd_layers_by_year(SCRIPT_INPUTS[SCRIPT]))
    new = conflicts = recomputed = 0
    run_at = dt.datetime.now(dt.timezone.utc).isoformat()   # one run, one time
    for k, v, u, d, r in D.cells:
        if r is not None:
            continue
        mark_written(k)   # its input_keys are written by write_registry
        if k in reg:
            if reg[k]["value"] != v:
                conflicts += 1
                print(f"    registry conflict {k}: {reg[k]['value']} vs {v}")
            else:
                # a key recomputed with the same value names the builds it was computed from
                note_recomputed_ref(reg, reg[k], compact_builds(ib, k), run_at, SCRIPT)
                recomputed += 1
            continue
        reg[k] = {"value": v, "unit": u, "display": d, "table": "measures_advisory or never_examined", "script": SCRIPT,
                  "built_at": built, "provisional": False, "input_builds": intern_builds(reg, compact_builds(ib, k))}
        if k in sup:
            reg[k]["supersedes"] = sup[k]
        note_release(reg, reg[k], compact_builds(ib, k), run_at, SCRIPT)
        new += 1
    if conflicts:
        stop(f"{conflicts} registry key(s) exist with another value; registry.json is append-only; registry not written")
    write_registry(reg, REGISTRY)
    print(f"registry.json: {new:,} keys appended; {recomputed:,} recomputed with the same value; {len(reg):,} keys in all")
    print(f"written: {MD} ({MD.stat().st_size:,} B), {CSV} ({CSV.stat().st_size:,} B)")
    disk_report(MD.stat().st_size + CSV.stat().st_size)


if __name__ == "__main__":
    main()
