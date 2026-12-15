"""Record-side tables A to F from measures_record.

Run:   python -B scripts\\10_record_tables.py
Check: ... --check   (recompute and compare with the written CSV; writes nothing)
Force: ... --force   (overwrite results/RECORD_TABLES.md and results/record_tables.csv)
Interim: ... --interim  (write results/RECORD_TABLES_interim.md and
                      results/record_tables_interim.csv from the interim nvd_cve, with
                      a banner; nothing goes to registry.json; overwrites those two files)

Writes results/RECORD_TABLES.md and results/record_tables.csv (one row per
(table, row, statistic)) and appends one key per cell to results/registry.json
(append-only: an existing key with another value stops the script). The record tables' Markdown and CSV files under results/ stay as the
record of that run. If measures_record has no current build_log row, the files
are written for inspection with a banner, nothing goes to registry.json, and the
script exits BLOCKED.

Rows: pub_year 2023, 2024, 2025, 2026, and 2026 split at 15 April.
Medians and percentiles are DuckDB quantile_cont (linear interpolation). A share
with a zero denominator is printed as "undefined".
  A  w_map_days; withdrawn rows and rows with w_map_days null excluded;
     also record.A.all.nvd_first_1d.<count|share|median_days|base> (nvd_first): among Table
     A's advisories of 2023 to 2026 with an NVD publication date, those whose CVE the NVD published more than one day
     before GitHub published the advisory (its own date), their share and their median w_map_days
  B  two blocks, any source and NIST only; rows counted have
     cve_class = nvd_record and are not withdrawn; no_cve and no_nvd_record
     excluded and counted; the "unscored at 30 days" share leaves out
     censored_30d rows and the count is printed
  C  fixes; withdrawn excluded; fix_lead_days median, p10, p90, share negative
     (descriptive); fix flags (fix_version_not_found, fix_partly_found, fix_yanked_skipped, fix_after_vintage)
  D  revisions, all rows; withdrawn by V2026 as a revision class
  E  regime markers and advisories per month of the own publication date (t_pub when it has none), all rows
  F  review lag and NIST scoring lag by month of the own publication date, rows with 30 days observable
The coverage line of each table is generated from build_log.

Checks that must be 0:
  - tables whose counted plus excluded rows differ from the population note
  - display strings that differ from their values
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import KEY_DESCRIPTIONS, mark_written, note_recomputed_ref, note_release, write_registry, PARQUET, RESULTS, SCRIPT_INPUTS, disk_report, duck, compact_builds, input_builds, intern_builds, nvd_layers_by_year, read_build_log, stop  # noqa: E402

SCRIPT = "scripts/10_record_tables.py"
GAP_INPUTS = ["nvd_cve", "advisories_latest", "advisory_revisions"]   # the keys record.note_tpub_gap.*
OWN_INPUTS = {"note_tpub_gap": GAP_INPUTS, "sources": GAP_INPUTS, "nvd_ingestion_lag": GAP_INPUTS}       # tables whose keys read other inputs
MD = RESULTS / "RECORD_TABLES.md"
CSV = RESULTS / "record_tables.csv"
REGISTRY = RESULTS / "registry.json"
KEY_PREFIX = "record"
GROUPS = [("2023", "pub_year = 2023"), ("2024", "pub_year = 2024"), ("2025", "pub_year = 2025"),
          ("2026", "pub_year = 2026"), ("2026 before 15 Apr", "pub_half_2026 = 'before_2026-04-15'"),
          ("2026 from 15 Apr", "pub_half_2026 = 'from_2026-04-15'")]


from study_common import read_table  # noqa: E402
from study_render import newest_key, next_key, split_key, version_name  # noqa: E402  (one rule)


def P(t: str) -> str:
    """The table's read_parquet expression after its content checksum is compared with build_log."""
    return read_table(t)


# the advisories whose CVE the NVD published more than one day before GitHub published the
# advisory. Keys record.A.all.nvd_first_1d.<count|share|median_days|base>; their inputs (input_builds) are these tables.
NVD_FIRST_INPUTS = ["measures_record", "advisories_latest", "nvd_cve", "advisory_revisions"]
NVD_FIRST_SECONDS = 86400   # "more than one day": more than 86,400 seconds, as the note_tpub_gap keys count a day
NVD_FIRST_RULE = (
    "Among the advisories of Section 5.1 (Table A: published 2023 to 2026 by the advisory's own date, not withdrawn, with a "
    "measured link lag w_map_days) that have an NVD publication date (cve_class nvd_record; nvd_cve.nvd_published of the "
    "advisory's CVE), those whose CVE the NVD published more than one day before GitHub published the advisory "
    "(GitHub's date: the advisory's own publication date, the earliest published among its revisions committed at "
    "or before V2026, t_pub when it has none; more than one day: own date minus nvd_published above 86,400 seconds). The "
    "link lag is w_map_days as record.A.*.median_w_map_days measures it: the lag from t_pub to the earliest link among the "
    "advisory's packages.")
for _s, _what in (("count", "The count of those advisories."),
                  ("share", "Their share of the base (the advisories with an NVD publication date and a measured link lag)."),
                  ("median_days", "The median link lag of those advisories, in days (DuckDB median, as Table A)."),
                  ("base", "The base of the share: the advisories with an NVD publication date and a measured link lag.")):
    KEY_DESCRIPTIONS[f"record.A.all.nvd_first_1d.{_s}"] = f"{NVD_FIRST_RULE} {_what}"


def nvd_first(con, M: str, L: str, N: str, OP: str, lo: int = 2023, hi: int = 2026) -> dict:
    """Over the advisories of measures_record M published in lo to hi (pub_year), not withdrawn,
    with w_map_days measured, cve_class nvd_record and an NVD publication date (N.nvd_published through L.cve_id): the base,
    those whose own publication date (OP.own_published, else t_pub; study_rules.pub_date) is more than NVD_FIRST_SECONDS
    after nvd_published, and the median of their w_map_days (DuckDB median, as Table A). M, L, N and OP are SQL relations
    (table names or subqueries), so that a hand-made set can be passed."""
    rows = con.execute(
        f"select m.ghsa_id, l.cve_id, coalesce(op.own_published, m.t_pub) as gh, n.nvd_published, m.t_pub, m.w_map_days, "
        f"op.own_published is null as no_own "
        f"from {M} m join {L} l using (ghsa_id) join {N} n on n.cve_id = l.cve_id left join {OP} op using (ghsa_id) "
        f"where m.pub_year between {int(lo)} and {int(hi)} and not m.withdrawn and m.w_map_days is not null "
        f"and m.cve_class = 'nvd_record' and n.nvd_published is not null order by m.ghsa_id").fetchall()
    first = [r for r in rows if (r[2] - r[3]).total_seconds() > NVD_FIRST_SECONDS]
    med = con.execute("select median(x) from (select unnest(?::double[]) as x)", [[r[5] for r in first]]).fetchone()[0] \
        if first else None
    return {"base": len(rows), "count": len(first), "median": med, "first": first,
            "other": [r for r in rows if (r[2] - r[3]).total_seconds() <= NVD_FIRST_SECONDS],
            "no_own": sum(1 for r in rows if r[6])}


def fmt(v, unit: str) -> str:
    if v is None:
        return "undefined"
    if unit == "share":
        return f"{100 * v:.1f}%"
    if unit == "days":
        return f"{v:.2f}"
    if unit == "number":
        return f"{v:g}"
    return f"{int(v):,}"


def log_views():
    """current: last non-restored row per table; build: last such row that is a build (not a content row)."""
    rows = [r for r in read_build_log() if not r["restored"]]
    current = {r["table"]: r for r in rows}
    build = {r["table"]: r for r in rows if r["checksum_kind"] != "content"}
    return current, build


class Tables:
    def __init__(self, con, log):
        self.con, (self.current, self.builds) = con, log
        self.cells = []      # (table, row, statistic, value, unit, display)
        self.md = []
        self.pop_fail = 0

    def q(self, sql, args=None):
        return self.con.execute(sql, args or []).fetchone()

    def add(self, table, row, stat, value, unit):
        d = fmt(value, unit)
        self.cells.append((table, row, stat, value, unit, d))
        return d

    def share(self, num, den):
        return None if not den else num / den

    def coverage(self, names):
        parts = []
        for t in names:
            r = self.builds.get(t)
            c = self.current.get(t)
            if r is None:
                parts.append(f"{t}: no build_log row")
                continue
            inp = json.loads(r["input_checksums"])
            extra = {k: inp[k] for k in ("advisory_database_head", "fetched", "raw_file", "source", "nvd_cve")
                     if k in inp}
            cs = c.get("checksum_content") or "not recorded"
            parts.append(f"{t}: {r['rows']:,} rows, built {r['built_at']:%Y-%m-%d %H:%M} UTC by {r['script']}, "
                         f"content checksum {cs}" + (f", {json.dumps(extra)}" if extra else ""))
        return "; ".join(parts)

    def pop_note(self, table, desc, pops, counted, excluded, names):
        """counted: {row: n}; excluded: {row: {reason: n}}; checks the sums."""
        n_early = sum(self.q(f"select count(*) from {P('measures_record')} where {w} and cve_class = 'nvd_early_fetch'")[0]
                   for _, w in GROUPS[:4])
        nt = "note_" + table.split(" ")[0] + ("_" + table.split("(")[1].split(" ")[0] if "(" in table else "")
        n002_d = self.add(nt, "2023 to 2026", "rows_nvd_early_fetch", n_early, "count")
        desc = (desc + f" Rows whose CVE has only the early fetch's nvd_cve row (the refetch deferred; NVD values "
                f"fetched after the 2026 cut-off, columns added in the main fetch null): {n002_d} in `2023 to 2026`.")
        lines = []
        for row, _ in GROUPS:
            ex = excluded.get(row, {})
            ok = counted[row] + sum(ex.values()) == pops[row]
            self.pop_fail += 0 if ok else 1
            ex_s = "; ".join(f"{k}: {self.add(nt, row, 'excluded ' + k, v, 'count')}" for k, v in ex.items() if v) or "none"
            lines.append(f"{row}: population {self.add(nt, row, 'population', pops[row], 'count')}, counted "
                         f"{self.add(nt, row, 'counted', counted[row], 'count')}, excluded "
                         f"{self.add(nt, row, 'excluded', sum(ex.values()), 'count')} "
                         f"({ex_s}){'' if ok else ' [DOES NOT ADD UP]'}")
        self.md.append(f"\nPopulation note, table {table}. Population: rows of measures_record (advisories in "
                       f"advisories_latest with a PyPI package at the latest revision), by pub_year. {desc} "
                       + " | ".join(lines) + f". Sources (from build_log): {self.coverage(names)}.\n")

    def table(self, title, header, rows):
        self.md.append(f"\n## {title}\n")
        self.md.append("| " + " | ".join(header) + " |")
        self.md.append("| " + " | ".join("---" for _ in header) + " |")
        for r in rows:
            self.md.append("| " + " | ".join(r) + " |")


def build(con, log) -> Tables:
    T = Tables(con, log)
    M = P("measures_record")
    pops = {row: T.q(f"select count(*) from {M} where {w}")[0] for row, w in GROUPS}

    # Table A
    rows, counted, excluded = [], {}, {}
    for row, w in GROUPS:
        # the share above 30 days counts the advisories with 30 days observable (censored_30d
        # false), as Tables R2.2 and R2.3 do; the count, median and 90th percentile stay over every advisory
        n, med, p90, gt30, gt180, gt365, unm, nwd, nnull, n30 = T.q(
            f"select count(w_map_days) filter (where not withdrawn), "
            f"median(w_map_days) filter (where not withdrawn), quantile_cont(w_map_days, 0.9) filter (where not withdrawn), "
            f"count(*) filter (where not withdrawn and not censored_30d and w_map_days > 30), "
            f"count(*) filter (where not withdrawn and w_map_days > 180), "
            f"count(*) filter (where not withdrawn and w_map_days > 365), "
            f"count(*) filter (where not withdrawn and unmapped_at_vintage and w_map_days is not null), "
            f"count(*) filter (where withdrawn), count(*) filter (where not withdrawn and w_map_days is null), "
            f"count(w_map_days) filter (where not withdrawn and not censored_30d) "
            f"from {M} where {w}")
        counted[row] = n
        excluded[row] = {"withdrawn": nwd, "w_map_days null (t_pub before the repository's first commit)": nnull}
        rows.append([row, T.add("A", row, "count", n, "count"), T.add("A", row, "median_w_map_days", med, "days"),
                     T.add("A", row, "p90_w_map_days", p90, "days"),
                     T.add("A", row, "share_w_map_above_30d", T.share(gt30, n30), "share"),
                     T.add("A", row, "share_w_map_above_180d", T.share(gt180, n), "share"),
                     T.add("A", row, "count_w_map_above_365d", gt365, "count"),
                     T.add("A", row, "share_unmapped_at_vintage", T.share(unm, n), "share")])
    T.table("Table A. Review lag, w_map_days from t_map_eff",
            ["pub_year", "advisories", "median (days)", "p90 (days)", "share above 30 days (advisories with 30 days observable)",
             "share above 180 days", "above 365 days (count)", "share unmapped_at_vintage"], rows)
    T.pop_note("A", "Withdrawn rows are excluded. w_map_days has no cap.", pops, counted, excluded,
               ["measures_record", "advisories_latest", "advisory_revisions"])
    # 95% percentile intervals of the Table A median and 90th percentile (1,000 resamples of the advisories of each row)
    import numpy as _np
    _rng = _np.random.default_rng(20261114)
    irows = []
    for row, w in GROUPS:
        x = _np.array([r[0] for r in con.execute(f"select w_map_days from {M} where {w} and not withdrawn and w_map_days is not null "
                                  f"order by ghsa_id")   # the file order, explicit
                       .fetchall()], dtype=float)
        idx = _rng.integers(0, len(x), size=(1000, len(x)))
        med = _np.median(x[idx], axis=1)
        p90b = _np.percentile(x[idx], 90, axis=1)
        irows.append([row, T.add("A", row, "median_w_map_days.low", float(_np.percentile(med, 2.5)), "days"),
                      T.add("A", row, "median_w_map_days.high", float(_np.percentile(med, 97.5)), "days"),
                      T.add("A", row, "p90_w_map_days.low", float(_np.percentile(p90b, 2.5)), "days"),
                      T.add("A", row, "p90_w_map_days.high", float(_np.percentile(p90b, 97.5)), "days")])
    T.table("Table A intervals: 95% percentile interval of the median and the 90th percentile (1,000 resamples "
            "of the advisories within the year or the part of 2026, seed 20261114)",
            ["pub_year", "median, low (days)", "median, high (days)", "p90, low (days)", "p90, high (days)"], irows)
    # Table A's advisories whose CVE the NVD published more than one day before GitHub's date
    nf = nvd_first(con, M, P("advisories_latest"), P("nvd_cve"), Ru.own_pub_sql(P("advisory_revisions")))
    T.nvd_first = nf
    T.table("Table A, NVD first: advisories whose CVE the NVD published more than one day "
            "before GitHub published the advisory",
            ["pub_year", "advisories with an NVD date and a measured link lag", "NVD first by more than a day",
             "share NVD first", "median link lag of those NVD first (days)"],
            [["2023 to 2026", T.add("A", "all", "nvd_first_1d.base", nf["base"], "count"),
              T.add("A", "all", "nvd_first_1d.count", nf["count"], "count"),
              T.add("A", "all", "nvd_first_1d.share", T.share(nf["count"], nf["base"]), "share"),
              T.add("A", "all", "nvd_first_1d.median_days", nf["median"], "days")]])
    T.md.append("\nPopulation: Table A's advisories of `2023` to `2026` with cve_class nvd_record and an NVD publication date "
                "(nvd_cve.nvd_published of the advisory's CVE); advisories without a CVE or without an NVD record are left "
                "out. GitHub's date is the advisory's own publication date (t_pub when it has none); a day is `86,400` "
                "seconds; the link lag is Table A's w_map_days (to the earliest link among the advisory's packages).\n")

    # The NVD record's published date against the advisory's earliest GitHub date, a plain
    # statement in the population note of table B (any source); keys record.note_tpub_gap.<nvd_build>.* (inputs
    # nvd_cve, advisories_latest, advisory_revisions; GAP_INPUTS)
    gap = con.execute(
        f"with r as (select ghsa_id, least(min(published), min(nvd_published_at)) t_gh, min(nvd_published_at) t_np "
        f"from {P('advisory_revisions')} group by 1), x as (select n.nvd_build, n.nvd_published, r.t_gh, r.t_np "
        f"from {P('advisories_latest')} l join {P('nvd_cve')} n using (cve_id) join r using (ghsa_id)) "
        f"select nvd_build, count(*), count(*) filter (where nvd_published > t_gh + interval {Ru.UNSCORED_DAYS} day), "
        f"max(date_diff('day', t_gh, nvd_published)), "
        f"count(*) filter (where t_np is not null and abs(epoch(nvd_published) - epoch(t_np)) > 86400) "
        f"from x group by 1 order by 1").fetchall()
    gap_txt = " ".join(
        f"{b}: {T.add('note_tpub_gap', b, 'advisory_rows', n, 'count')} advisory rows, of which "
        f"{T.add('note_tpub_gap', b, 'record_date_above_30d_after_github', n30, 'count')} with the record's published "
        f"date more than 30 days after the advisory's earliest GitHub date (largest gap "
        f"{T.add('note_tpub_gap', b, 'largest_gap_days', mx, 'count')} days) and "
        f"{T.add('note_tpub_gap', b, 'record_date_differs_from_nvd_published_at_1d', nd1, 'count')} with it differing "
        f"from the advisory's own nvd_published_at by more than 1 day." for b, n, n30, mx, nd1 in gap)
    # NVD's ingestion lag against the CVE Program's datePublished, over every CVE whose CVE Program
    # record was read (data\\raw\\cvelist\\, scripts/55_cve_published_check.py); a sensitivity, t_pub unchanged
    import json as _json
    import datetime as _dt
    from study_common import RAW
    pubs = dict(con.execute(f"select cve_id, nvd_published from {P('nvd_cve')}").fetchall())
    tp_rest = {r[0] for r in con.execute(f"select n.cve_id from {P('nvd_cve')} n join {P('advisories_latest')} l on "
                                         f"l.cve_id = n.cve_id where abs(epoch(l.t_pub) - epoch(n.nvd_published)) < 1").fetchall()}
    n_ver = n_in = n_no = 0
    above, above_tp = [], 0
    for f in sorted((RAW / "cvelist").glob("CVE-*.json")):
        cve = f.stem
        if cve not in pubs:
            continue
        n_ver += 1
        dp = (_json.loads(f.read_text(encoding="utf-8")).get("cveMetadata") or {}).get("datePublished")
        if not dp:
            n_no += 1
            continue
        dpt = _dt.datetime.fromisoformat(dp.replace("Z", "+00:00"))
        dpt = dpt if dpt.tzinfo else dpt.replace(tzinfo=_dt.timezone.utc)
        g = (pubs[cve] - dpt).total_seconds() / 86400
        if g > 1:
            above.append(g)
            above_tp += 1 if cve in tp_rest else 0
        else:
            n_in += 1
    print(f"raw cvelist files read: {n_ver}")
    gap_txt_lag = (f" NVD ingestion lag (a sensitivity; t_pub unchanged): of "
                   f"{T.add('nvd_ingestion_lag', 'all', 'cves_verified', n_ver, 'count')} CVEs whose CVE Program record was read "
                   f"(the days flagged by the daily publication check), "
                   f"{T.add('nvd_ingestion_lag', 'all', 'within_one_day', n_in, 'count')} have the CVE Program's datePublished "
                   f"within one day of nvd_published, {T.add('nvd_ingestion_lag', 'all', 'above_one_day', len(above), 'count')} "
                   f"between {T.add('nvd_ingestion_lag', 'all', 'min_gap_above_one_day', min(above) if above else None, 'days')} and "
                   f"{T.add('nvd_ingestion_lag', 'all', 'max_gap_days', max(above) if above else None, 'days')} days before it, "
                   f"{T.add('nvd_ingestion_lag', 'all', 'without_date', n_no, 'count')} without a CVE Program date "
                   f"(unverified, unchanged; scripts/05_nvd.py --check lists them); "
                   f"{T.add('nvd_ingestion_lag', 'all', 'tpub_resting_above_one_day', above_tp, 'count')} advisories' t_pub rest "
                   f"on an NVD date more than one day after the CVE Program's.")
    gap_txt_refresh = (" First scores of the measure dated on NIST's refresh day (`2026-06-17`) in CVE Modified "
                       "events of the CNA that issued them are listed by scripts/05_nvd.py --check; they "
                       "stay in the measure.")
    gap_txt = ("NVD record date against the advisory (advisory rows of advisories_latest joined to "
               "nvd_cve by cve_id, GitHub dates over every revision): " + gap_txt)

    # Table B, two blocks
    for block, col, ucol, src in [("any source", "w_unscored_any_days", "unscored_any_at_vintage", "any"),
                                  ("NIST only", "w_unscored_nist_days", "unscored_nist_at_vintage", "nist")]:
        rows, counted, excluded = [], {}, {}
        tb = f"B_{src}"
        for row, w in GROUPS:
            base = "not withdrawn and cve_class = 'nvd_record'"
            n, med, p90, n30, u30, cens, uv, nwd, nocve, nonvd, n_early = T.q(
                f"select count(*) filter (where {base}), median({col}) filter (where {base}), "
                f"quantile_cont({col}, 0.9) filter (where {base}), "
                f"count(*) filter (where {base} and not censored_30d), "
                f"count(*) filter (where {base} and not censored_30d and {col} > 30), "
                f"count(*) filter (where {base} and censored_30d), count(*) filter (where {base} and {ucol}), "
                f"count(*) filter (where withdrawn), "
                f"count(*) filter (where not withdrawn and cve_class = 'no_cve'), "
                f"count(*) filter (where not withdrawn and cve_class = 'no_nvd_record'), "
                f"count(*) filter (where not withdrawn and cve_class = 'nvd_early_fetch') from {M} where {w}")
            vs = con.execute(
                f"select coalesce(vuln_status_v2026, 'null'), count(*) from {M} where {w} and not withdrawn "
                f"and cve_class = 'nvd_record' group by 1 order by 2 desc, 1").fetchall()
            if src == "any":
                for k, v in vs:
                    T.add("B", row, f"vuln_status_v2026 {k}", v, "count")
            counted[row] = n
            excluded[row] = {"withdrawn": nwd, "no_cve": nocve, "no_nvd_record": nonvd,
                             "nvd_early_fetch (the refetch deferred)": n_early}
            r = [row, T.add(tb, row, "count", n, "count"),
                 T.add(tb, row, f"median_{col}", med, "days"), T.add(tb, row, f"p90_{col}", p90, "days"),
                 T.add(tb, row, "count_censored_30d", cens, "count"),
                 T.add(tb, row, "share_unscored_at_30d", T.share(u30, n30), "share"),
                 T.add(tb, row, "share_unscored_at_vintage", T.share(uv, n), "share")]
            if src == "any":
                r.append(", ".join(f"{k} {v:,}" for k, v in vs))
            rows.append(r)
        head = ["pub_year", "advisories counted", "median (days)", "p90 (days)",
                "censored_30d (left out of the 30-day share)", "share unscored at 30 days", "share unscored_at_vintage"]
        if src == "any":
            head.append("vuln_status_v2026")
        T.table(f"Table B, {block}. Scoring lag, {col}.", head, rows)
        T.pop_note(f"B ({block})", "Counted: cve_class nvd_record and not withdrawn. The 30-day share has as "
                   "denominator the counted rows that are not censored_30d (both the own publication date and t_pub at least 30 days before V2026)."
                   + (" " + gap_txt + gap_txt_refresh + gap_txt_lag if src == "any" else ""),
                   pops, counted, excluded, ["measures_record", "advisories_latest", "nvd_cve"]
                   + (["advisory_revisions"] if src == "any" else []))

    # Table C
    rows, counted, excluded = [], {}, {}
    for row, w in GROUPS:
        nw = "not withdrawn"
        n, named, nfix, med, p10, p90, neg, nf, part, yk, av, nwd = T.q(
            f"select count(*) filter (where {nw}), count(*) filter (where {nw} and fix_named), "
            f"count(t_first_fix) filter (where {nw}), median(fix_lead_days) filter (where {nw}), "
            f"quantile_cont(fix_lead_days, 0.1) filter (where {nw}), quantile_cont(fix_lead_days, 0.9) filter (where {nw}), "
            f"count(*) filter (where {nw} and fix_lead_days < 0), count(*) filter (where {nw} and fix_version_not_found), "
            f"count(*) filter (where {nw} and fix_partly_found), count(*) filter (where {nw} and fix_yanked_skipped), "
            f"count(*) filter (where {nw} and fix_after_vintage), count(*) filter (where withdrawn) from {M} where {w}")
        counted[row], excluded[row] = n, {"withdrawn": nwd}
        rows.append([row, T.add("C", row, "count", n, "count"),
                     T.add("C", row, "share_fix_named", T.share(named, n), "share"),
                     T.add("C", row, "share_with_t_first_fix", T.share(nfix, n), "share"),
                     T.add("C", row, "median_fix_lead_days", med, "days"),
                     T.add("C", row, "p10_fix_lead_days", p10, "days"),
                     T.add("C", row, "p90_fix_lead_days", p90, "days"),
                     T.add("C", row, "share_fix_lead_negative", T.share(neg, nfix), "share"),
                     T.add("C", row, "share_fix_version_not_found", T.share(nf, n), "share"),
                     T.add("C", row, "count_fix_partly_found", part, "count"),
                     T.add("C", row, "count_fix_yanked_skipped", yk, "count"),
                     T.add("C", row, "count_fix_after_vintage", av, "count")])
    T.table("Table C. Fixes; fix_lead_days = t_first_fix minus t_pub, descriptive",
            ["pub_year", "advisories", "share naming a fixed version", "share with t_first_fix",
             "median fix_lead_days", "p10 fix_lead_days", "p90 fix_lead_days",
             "share fix before t_pub (of rows with t_first_fix)", "share fix_version_not_found", "fix_partly_found",
             "fix_yanked_skipped", "fix_after_vintage"], rows)
    T.pop_note("C", "Withdrawn rows are excluded. fix_lead_days is never a denominator.", pops,
               counted, excluded, ["measures_record", "releases_pypi_api", "registry_check"])

    # Table D
    rows, counted, excluded = [], {}, {}
    for row, w in GROUPS:
        n, nrr, med, dr, wd = T.q(
            f"select count(*), count(*) filter (where n_range_revisions > 0), "
            f"median(n_range_revisions) filter (where n_range_revisions > 0), "
            f"count(*) filter (where cve_alias_dropped), count(*) filter (where withdrawn) from {M} where {w}")
        counted[row], excluded[row] = n, {}
        rows.append([row, T.add("D", row, "count", n, "count"),
                     T.add("D", row, "share_with_range_revision", T.share(nrr, n), "share"),
                     T.add("D", row, "median_range_revisions_among_revised", med, "number"),
                     T.add("D", row, "share_cve_alias_dropped", T.share(dr, n), "share"),
                     T.add("D", row, "share_withdrawn_by_v2026", T.share(wd, n), "share")])
    T.table("Table D. Revisions",
            ["pub_year", "advisories", "share with n_range_revisions > 0", "median n_range_revisions among those",
             "share cve_alias_dropped", "share withdrawn by V2026"], rows)
    T.pop_note("D", "All rows, withdrawn included (withdrawn by V2026 is a revision class).", pops, counted,
               excluded, ["measures_record", "advisories_latest", "advisory_revisions"])

    # Table F data first (month and study window by own_published via study_rules)
    OP = Ru.own_pub_sql(P("advisory_revisions"))
    M_OP = f"(select m.*, coalesce(op.own_published, m.t_pub) as pub_dt from {M} m left join {OP} op using (ghsa_id))"
    lag = con.execute(
        f"select strftime(pub_dt, '%Y-%m') m, count(w_map_days), median(w_map_days), quantile_cont(w_map_days, 0.9), "
        f"count(*) filter (where w_map_days > 30), "
        f"count(w_unscored_nist_days) filter (where cve_class = 'nvd_record'), "
        f"median(w_unscored_nist_days) filter (where cve_class = 'nvd_record'), "
        f"quantile_cont(w_unscored_nist_days, 0.9) filter (where cve_class = 'nvd_record'), "
        f"count(*) filter (where cve_class = 'nvd_record' and w_unscored_nist_days > 30), "
        f"count(*) filter (where w_map_days is null) "
        f"from {M_OP} where not withdrawn and not censored_30d and pub_dt >= {Ru.STUDY_START_SQL} "   # from 2023 (Figure 2)
        f"and pub_dt < {Ru.V2026_END_SQL} group by 1 order by 1").fetchall()
    lagd = {r[0]: r for r in lag}
    lag_months = [f"{y}-{m:02d}" for y in (2023, 2024, 2025, 2026) for m in range(1, 13) if not (y == 2026 and m > 10)]   # 2023 added
    max25_p50 = max((lagd[m][2] for m in lag_months if m.startswith("2025") and m in lagd and lagd[m][2] is not None), default=None)
    max25_sh = max((lagd[m][4] / lagd[m][1] for m in lag_months if m.startswith("2025") and m in lagd and lagd[m][1]), default=None)
    import calendar
    import datetime as _dt

    def full_month(m):     # every day of the month has 30 days observable to V2026 (2026-10-31)
        y, mo = int(m[:4]), int(m[5:])
        return _dt.date(y, mo, calendar.monthrange(y, mo)[1]) + _dt.timedelta(days=30) <= _dt.date(2026, 10, 31)
    later = [m for m in lag_months if m >= "2026-04" and m in lagd and full_month(m)]
    end_p50 = max((m for m in later if lagd[m][2] is not None and max25_p50 is not None and lagd[m][2] > max25_p50), default=None)
    end_sh = max((m for m in later if lagd[m][1] and max25_sh is not None and lagd[m][4] / lagd[m][1] > max25_sh), default=None)
    max25_p90 = max((lagd[m][3] for m in lag_months if m.startswith("2025") and m in lagd and lagd[m][3] is not None), default=None)
    end_p90 = max((m for m in later if lagd[m][3] is not None and max25_p90 is not None and lagd[m][3] > max25_p90), default=None)

    # Table E
    T.md.append("\n## Table E. Regime markers and advisories per month of the own publication date\n")
    T.md.append("| marker | date |\n| --- | --- |\n| NVD enrichment policy | 2026-04-15 |\n"
                "| GitHub review episode, start (review volume record) | 2026-05 |\n"
                f"| GitHub review episode, end (Table F: last month from 2026-04, every day of it with 30 days observable, whose review-lag p50 exceeds the largest monthly p50 of 2025) | {end_p50 or 'none'} |\n"
                f"| the same rule on the share above 30 days | {end_sh or 'none'} |\n")
    months = con.execute(
        f"select strftime(pub_dt, '%Y-%m') m, count(*) from {M_OP} where pub_dt >= timestamptz '2025-01-01 00:00:00+00' "
        f"and pub_dt < {Ru.V2026_END_SQL} group by 1 order by 1").fetchall()
    have = dict(months)
    all_months = [f"{y}-{m:02d}" for y in (2025, 2026) for m in range(1, 13) if not (y == 2026 and m > 10)]
    T.md.append("| t_pub month | advisories |\n| --- | --- |")
    for m in all_months:
        T.md.append(f"| {m} | {T.add('E', m, 'advisories', have.get(m, 0), 'count')} |")
    tot = sum(have.get(m, 0) for m in all_months)
    pop_e = T.q(f"select count(*) from {M_OP} where pub_dt >= timestamptz '2025-01-01 00:00:00+00' "
                f"and pub_dt < {Ru.V2026_END_SQL}")[0]
    ok = tot == pop_e
    T.pop_fail += 0 if ok else 1
    n_early_2025 = T.q(f"select count(*) from {M_OP} where pub_dt >= timestamptz '2025-01-01 00:00:00+00' "
                f"and pub_dt < {Ru.V2026_END_SQL} and cve_class = 'nvd_early_fetch'")[0]
    T.md.append(f"\nPopulation note, table E. Population: rows of measures_record with an own publication date (t_pub when it has none) in 2025-01 to 2026-10, "
                f"withdrawn included: {T.add('note_E', 'all', 'population', pop_e, 'count')}; counted "
                f"{T.add('note_E', 'all', 'counted', tot, 'count')}; excluded "
                f"{T.add('note_E', 'all', 'excluded', 0, 'count')}{'' if ok else ' [DOES NOT ADD UP]'}. "
                f"Rows whose CVE has only the early fetch's nvd_cve row (the refetch deferred): "
                f"{T.add('note_E', 'all', 'rows_nvd_early_fetch', n_early_2025, 'count')}. "
                f"Sources (from build_log): {T.coverage(['measures_record'])}.\n")

    # Table F: the lags by month
    T.md.append("\n## Table F. Review lag and NIST scoring lag by month of the own publication date, rows with 30 days observable\n")
    T.md.append("| t_pub month | review lag n | p50 (days) | p90 (days) | share above 30 days | NIST lag n | p50 (days) | "
                "p90 (days) | share above 30 days |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    nf_null = 0
    for m in lag_months:
        r = lagd.get(m, (m, 0, None, None, 0, 0, None, None, 0, 0))
        nf_null += r[9]
        T.md.append(f"| {m}{'' if full_month(m) else ' (part of the month observable)'} | {T.add('lag', 'month', m + '.review_n', r[1], 'count')} | "
                    f"{T.add('lag', 'month', m + '.review_p50', r[2], 'days')} | {T.add('lag', 'month', m + '.review_p90', r[3], 'days')} | "
                    f"{T.add('lag', 'month', m + '.review_share_above_30d', T.share(r[4], r[1]), 'share')} | "
                    f"{T.add('lag', 'month', m + '.nist_n', r[5], 'count')} | {T.add('lag', 'month', m + '.nist_p50', r[6], 'days')} | "
                    f"{T.add('lag', 'month', m + '.nist_p90', r[7], 'days')} | "
                    f"{T.add('lag', 'month', m + '.nist_share_above_30d', T.share(r[8], r[5]), 'share')} |")
    # a NIST median or 90th percentile of Table F rests on a censored value when either of the
    # two sorted values quantile_cont interpolates between belongs to a row unscored at the vintage (its value is its
    # horizon, a lower bound). Ties sort the scored rows first. The interpolation is checked against Table F's values.
    import collections as _col
    import math as _math
    crow = con.execute(
        f"select strftime(pub_dt, '%Y-%m'), w_unscored_nist_days, unscored_nist_at_vintage from {M_OP} where not withdrawn "
        f"and not censored_30d and cve_class = 'nvd_record' and w_unscored_nist_days is not null and pub_dt >= {Ru.STUDY_START_SQL} "
        f"and pub_dt < {Ru.V2026_END_SQL}").fetchall()
    byc = _col.defaultdict(list)
    for m_, v_, u_ in crow:
        byc[m_].append((float(v_), bool(u_)))
    cflags, cdiff = [], 0
    for m in lag_months:
        xs = sorted(byc.get(m, []), key=lambda x: (x[0], x[1]))
        r = lagd.get(m)
        fl = []
        for q_, idx in ((0.5, 6), (0.9, 7)):
            if not xs:
                fl.append(None)
                continue
            pos = (len(xs) - 1) * q_
            lo_, hi_ = int(_math.floor(pos)), int(_math.ceil(pos))
            val = xs[lo_][0] + (xs[hi_][0] - xs[lo_][0]) * (pos - lo_)
            if r is not None and r[idx] is not None and abs(val - float(r[idx])) > 1e-6:
                cdiff += 1
            fl.append(1 if (xs[lo_][1] or xs[hi_][1]) else 0)
        cflags.append((m, fl))
    if cdiff:
        stop(f"{cdiff} NIST quantiles of Table F differ from their recomputation for the censoring flags")
    T.md.append("\nNIST scoring-lag quantiles of Table F resting on a row unscored at the vintage (1) or not (0): "
                + "; ".join(f"{m} median {T.add('lag', 'month', m + '.nist_p50.censored', fl[0], 'count')}, 90th percentile "
                            f"{T.add('lag', 'month', m + '.nist_p90.censored', fl[1], 'count')}" for m, fl in cflags if fl[0] is not None)
                + ".\n")
    pop_f = T.q(f"select count(*) from {M_OP} where not withdrawn and not censored_30d and pub_dt >= {Ru.STUDY_START_SQL} "
                f"and pub_dt < {Ru.V2026_END_SQL}")[0]
    T.md.append(f"\nPopulation note, table F. Population: rows of measures_record not withdrawn, with an own publication date (t_pub when it has none) in 2023-01 to 2026-10 "
                f"and 30 days observable (censored_30d false): {T.add('note_F', 'all', 'population', pop_f, 'count')}; review "
                f"lag counted {T.add('note_F', 'all', 'counted', pop_f - nf_null, 'count')}, excluded "
                f"{T.add('note_F', 'all', 'excluded', nf_null, 'count')} (w_map_days null: "
                f"{T.add('note_F', 'all', 'w_map_days_null', nf_null, 'count')}, arithmetic); "
                f"NIST lag over the rows with cve_class nvd_record, capped at the horizon H, a row unscored at the vintage "
                f"carrying its days to the vintage (a lower bound). Largest monthly review-lag p50 of 2025: "
                f"{T.add('note_F', 'all', 'max_p50_review_2025', max25_p50, 'days')} days; largest monthly share above 30 days "
                f"of 2025: {T.add('note_F', 'all', 'max_share_review_2025', max25_sh, 'share')}. Episode: "
                f"the last month from `2026-04`, every day of it with 30 days observable, whose review-lag p50 "
                f"exceeds the largest monthly p50 of `2025` ends the episode that Table E's GitHub marker starts; by it the episode "
                f"runs from `2026-05` to `{end_p50 or 'none'}`; the same rule on the share above 30 days gives `{end_sh or 'none'}`; "
                f"on the p90 it gives `{end_p90 or 'no month'}` (largest monthly p90 of `2025`: "
                f"{T.add('note_F', 'all', 'max_p90_review_2025', max25_p90, 'days')} days). Sources (from build_log): "
                f"{T.coverage(['measures_record'])}.\n")
    # two keys for one sentence of Section 5.1, the October 2025 row of this table under the names the
    # text uses (the same numbers as record.lag.month.2025-10.review_n and .review_p90, computed in the same query)
    o = lagd.get("2025-10", ("2025-10", 0, None, None))
    # the share of CVEs scored by any source within 30 days, August 2025, by the rule of
    # Figure 2(c) (65's scoring_by_month): measure 2's rows with an NVD record, the CVE from advisories_latest, a CVE named
    # by several rows counted once, the month of its earliest row, CVEs censored at 30 days left out
    sc = con.execute(
        f"with r as (select m.*, l.cve_id, coalesce(op.own_published, m.t_pub) as pub_dt from {P('measures_advisory')} m "
        f"join {P('advisories_latest')} l using (ghsa_id) left join {OP} op using (ghsa_id) where m.cve_class = 'nvd_record'), "
        f"c as (select cve_id, min(strftime(pub_dt, '%Y-%m')) m, bool_or(censored_30d) cens, "
        f"bool_or(unscored_30d_any) ua from r group by 1) "
        f"select count(*) filter (where not cens), count(*) filter (where not cens and ua) from c where m = '2025-08'").fetchone()
    KEY_DESCRIPTIONS["record.lag.month.2025-08.any_scored_30d"] = (
        "Share of the CVEs of August 2025 (CVEs with an NVD record named by advisories with a PyPI package, each counted once "
        "in the month of its earliest advisory) that had a score from any source within 30 days of publication; the value "
        "Figure 2(c) draws for that month")
    T.md.append(f"Key for Section 5.1: CVEs of 2025-08 scored by any source within 30 days "
                f"{T.add('lag', 'month', '2025-08.any_scored_30d', None if not sc[0] else 1 - sc[1] / sc[0], 'share')} "
                f"(of {sc[0]} CVEs not censored at 30 days).\n")
    T.md.append(f"Keys for Section 5.1: advisories of 2025-10 with a review lag "
                f"{T.add('lag', 'month', '2025-10.advisories', o[1], 'count')}; their 90th-percentile review lag "
                f"{T.add('lag', 'month', '2025-10.p90_link_lag_days', o[3], 'days')} days.\n")

    # Sources and populations the summary names; keys record.sources.* with their own inputs
    V23 = f"{Ru.V2023_SQL}"
    n_adv = T.q(f"select count(distinct ghsa_id) from {P('advisory_revisions')}")[0]
    nv = dict(((b, k), n) for b, k, n in con.execute(
        f"select nvd_build, split_part(coalesce(record_source, 'none'), ':', 1), count(*) from {P('nvd_cve')} group by all").fetchall())
    shared = T.q(f"select count(*) from (select cve_id from {P('advisories_latest')} where cve_id is not null group by 1 "
                 f"having count(*) = 2)")[0]
    late = T.q(f"select count(*) from {P('advisories_latest')} where t_pub <= {V23} and t_map > {V23}")[0]
    tot_nv = T.q(f"select count(*) from {P('nvd_cve')}")[0]
    T.md.append("\n## Sources and populations named by the summary\n")
    T.md.append("| count | value |\n| --- | --- |\n"
                f"| advisories in advisory_revisions (naming a PyPI package) | {T.add('sources', 'advisory_revisions', 'advisories', n_adv, 'count')} |\n"
                f"| nvd_cve rows | {T.add('sources', 'nvd_cve', 'rows', tot_nv, 'count')} |\n"
                + "".join(f"| nvd_cve rows of build {b}, record from {k} | {T.add('sources', 'nvd_cve', f'rows_{b}_record_{k}', nv.get((b, k), 0), 'count')} |\n"
                          for b in ("main_fetch", "refetch") for k in ("api", "feed"))
                + "".join(f"| nvd_cve rows of build {b} | {T.add('sources', 'nvd_cve', f'rows_{b}', sum(n for (bb, _), n in nv.items() if bb == b), 'count')} |\n"
                          for b in ("main_fetch", "refetch"))
                + f"| CVEs held by two advisories of advisories_latest | {T.add('sources', 'advisories_latest', 'cves_held_by_two_advisories', shared, 'count')} |\n"
                f"| advisories with t_pub at or before V2023 mapped after V2023 | {T.add('sources', 'advisories_latest', 'tpub_to_v2023_mapped_after_v2023', late, 'count')} |\n")
    T.md.append(f"\nSources (from build_log): {T.coverage(['advisory_revisions', 'advisories_latest', 'nvd_cve'])}.\n")
    return T


def check_display(T) -> int:
    return sum(1 for c in T.cells if fmt(c[3], c[4]) != c[5])


def base_key(t, r, s):
    return f"{KEY_PREFIX}.{t}.{r.replace(' ', '_')}.{s.replace(' ', '_')}"


def newest(reg, k):
    """(the newest version of k, the number of the next version), by the one rule."""
    return newest_key(reg, k), split_key(next_key(reg, k))[1]


def resolve(T, reg, versions: bool) -> None:
    """The key each cell is printed from: the key itself when new; the newest version when it holds the
    value; with --versions (a decided correction) the next version <key>.rN; otherwise the newest (a conflict, which
    stops the registry write). Write mode and --check use the same rule, so the sidecar is reproducible."""
    T.used = {}
    for t, r, s_, v, u, d in T.cells:
        k = base_key(t, r, s_)
        if k not in reg:
            T.used[k] = k
            continue
        nk, n = newest(reg, k)
        T.used[k] = nk if reg[nk]["value"] == v or not versions else version_name(k, n)


def csv_lines(T):
    # a key column (the checks read it), the version the number is printed from
    used = getattr(T, "used", {})
    return ["key,table,row,statistic,value,unit,display"] + [
        f"{used.get(base_key(t, r, s), base_key(t, r, s))},{t},{r},{s.replace(',', ';')},{'' if v is None else v},{u},\"{d}\""
        for t, r, s, v, u, d in T.cells]


def write(T, inspection: str | None):
    head = ["# Record-side tables", ""]
    if inspection:
        head += [f"**FOR INSPECTION ONLY.** {inspection} No key from this file is in results/registry.json.", ""]
    head += [f"Written by {SCRIPT} from measures_record. Numbers only. Medians "
             f"and percentiles by linear interpolation. Shares with a zero denominator are printed as undefined. "
             f"Days are fractional days. Every table entry is a key `{KEY_PREFIX}.<table>.<row>.<statistic>` in "
             f"results/registry.json."]
    MD.write_text("\n".join(head + T.md) + "\n", encoding="utf-8")
    CSV.write_text("\n".join(csv_lines(T)) + "\n", encoding="utf-8")


def append_registry(T, built_at, versions: bool = False) -> int:
    reg = json.loads(REGISTRY.read_text(encoding="utf-8")) if REGISTRY.exists() else {}
    new = conflicts = recomputed = nver = 0
    # the run's own time, apart from the time the table was built (built_at): the notes of recomputed and released keys carry it
    from datetime import datetime, timezone
    run_at = datetime.now(timezone.utc)
    ib = input_builds(SCRIPT_INPUTS[SCRIPT], None, nvd_layers_by_year(SCRIPT_INPUTS[SCRIPT]))
    ib_gap = input_builds(GAP_INPUTS, None, {})
    ib_nf = input_builds(NVD_FIRST_INPUTS, None, nvd_layers_by_year(NVD_FIRST_INPUTS))
    for t, r, s, v, u, d in T.cells:
        key = f"{KEY_PREFIX}.{t}.{r.replace(' ', '_')}.{s.replace(' ', '_')}"
        gap = t in OWN_INPUTS
        nfk = s.startswith("nvd_first_1d.")   # the NVD-first keys read nvd_cve and advisory_revisions too
        ibk = ib_gap if gap else ib_nf if nfk else ib
        mark_written(key)   # its input_keys are written by write_registry
        val = {"value": v, "unit": u, "display": d, "table": "nvd_cve" if gap else "measures_record", "script": SCRIPT,
               "built_at": built_at.isoformat(), "provisional": False,
               "input_builds": intern_builds(reg, compact_builds(ibk, key))}
        if key in reg:
            nk, n = newest(reg, key)          # compared with the newest version, not the first
            if reg[nk]["value"] == v:
                # a key recomputed with the same value names the builds it was computed from
                note_recomputed_ref(reg, reg[nk], compact_builds(ibk, nk), run_at.isoformat(), SCRIPT)
                recomputed += 1
            elif versions:
                # a decided correction is written as the next version with supersedes
                if version_name(key, 1) not in reg:
                    reg[version_name(key, 1)] = {**reg[key], "alias_of": key}
                vk = version_name(key, n)
                reg[vk] = {**val, "supersedes": key}
                note_release(reg, reg[vk], compact_builds(ibk, vk), run_at.isoformat(), SCRIPT)
                nver += 1
            else:
                conflicts += 1
                print(f"    registry conflict {nk}: {reg[nk]['value']} vs {v}")
            continue
        if key in KEY_DESCRIPTIONS:
            val["description"] = KEY_DESCRIPTIONS[key]
            val["table"] = "measures_record" if nfk else "measures_advisory"   # its own table
        reg[key] = val
        note_release(reg, val, compact_builds(ibk, key), run_at.isoformat(), SCRIPT)
        new += 1
    if conflicts:
        stop(f"{conflicts} registry key(s) exist with another value; registry.json is append-only; nothing written")
    write_registry(reg, REGISTRY)
    print(f"registry.json: {new:,} keys appended; {nver:,} versioned (--versions); {recomputed:,} recomputed with the same "
          f"value; {len(reg):,} keys in all")
    return new


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--interim", action="store_true")
    ap.add_argument("--versions", action="store_true", help="a decided correction; a key whose value changed is "
                    "written as its next version (supersedes) instead of stopping the run")
    a = ap.parse_args()
    __import__("study_common").require_inputs("measures_record", "measures_advisory", "advisories_latest")
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    global MD, CSV
    if a.interim:
        MD = RESULTS / "RECORD_TABLES_interim.md"
        CSV = RESULTS / "record_tables_interim.csv"
    log = log_views()
    if not (PARQUET / "measures_record.parquet").exists():
        stop("measures_record.parquet missing")
    con = duck()
    T = build(con, log)
    print(f"cells: {len(T.cells):,}")
    # ten random examples of each class of the NVD-first rule, seed 42
    import random as _rnd
    nf = T.nvd_first
    print(f"NVD first: base {nf['base']:,}; NVD first by more than a day {nf['count']:,}; advisories of the base "
          f"without an own publication date (t_pub used) {nf['no_own']:,}; ten random examples of each class (seed 42, UTC): "
          f"ghsa_id, cve_id, GitHub date, nvd_published, t_pub, w_map_days")
    for cls, rs in (("NVD first by more than a day", nf["first"]), ("not NVD first", nf["other"])):
        print(f"  {cls}:")
        for r in sorted(_rnd.Random(42).sample(rs, min(10, len(rs)))):
            print(f"    {r[0]} {r[1]} {r[2]:%Y-%m-%d %H:%M} {r[3]:%Y-%m-%d %H:%M} {r[4]:%Y-%m-%d %H:%M} {r[5]:.2f}")
    print(f"CHECK tables whose counts do not add up to the population note: {T.pop_fail} "
          f"[{'ok' if T.pop_fail == 0 else 'FAIL'}]")
    nd = check_display(T)
    print(f"CHECK display strings differing from their values: {nd} [{'ok' if nd == 0 else 'FAIL'}]")
    fails = (1 if T.pop_fail else 0) + (1 if nd else 0)
    resolve(T, json.loads(REGISTRY.read_text(encoding="utf-8")) if REGISTRY.exists() else {}, a.versions)
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([(base_key(t, r, s_), v, u, d) for t, r, s_, v, u, d in T.cells], SCRIPT, a.table_out))
    if a.check:
        same = CSV.exists() and CSV.read_text(encoding="utf-8").splitlines() == csv_lines(T)
        print(f"CHECK written CSV equals a recomputation: {'ok' if same else 'FAIL'}")
        disk_report(0)
        sys.exit(2 if fails or not same else 0)
    if (MD.exists() or CSV.exists()) and not (a.force or a.interim):
        stop("output files exist; use --check, or --force to overwrite")
    mr = log[1].get("measures_record")
    blocked = ("INTERIM: nvd_cve is an interim build in which CVEs whose advisories all have t_pub "
               "before 2023 are not fetched yet and count as nvd_early_fetch or no_nvd_record; tables for comparison with the final run."
               if a.interim else None)
    if blocked:
        pass
    elif mr is None or mr["built_at"] is None:
        blocked = "measures_record has no build_log row: its checks did not pass."
    else:
        tb = con.execute(f"select max(built_at) from {P('measures_record')}").fetchone()[0]
        if tb != mr["built_at"]:
            blocked = (f"measures_record on disk (built_at {tb}) is not the version in build_log "
                       f"(built_at {mr['built_at']}): its last build failed a check.")
    write(T, blocked)
    print("ten random rows of measures_record (seed 42, UTC):")
    rws = con.execute(f"select * exclude (built_at) from {P('measures_record')} order by ghsa_id").fetchall()
    import random as _random
    for r in sorted(_random.Random(42).sample(rws, min(10, len(rws)))):  # named order
        print(f"    {r}")
    con.close()
    nbytes = MD.stat().st_size + CSV.stat().st_size
    print(f"written: {MD} ({MD.stat().st_size:,} B), {CSV} ({CSV.stat().st_size:,} B)")
    if fails:
        disk_report(nbytes)
        stop(f"{fails} check(s) failed; files written for inspection; registry not updated")
    if a.interim:
        disk_report(nbytes)
        print("interim tables written; registry not updated")
        return
    if blocked:
        disk_report(nbytes)
        stop("BLOCKED: " + blocked + " Files written for inspection; registry not updated")
    append_registry(T, mr["built_at"], a.versions)
    disk_report(nbytes + REGISTRY.stat().st_size)


if __name__ == "__main__":
    main()
