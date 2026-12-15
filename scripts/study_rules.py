r"""One copy of each rule. The clause rule, the state rules, the windows and the thresholds
live here; scripts/25 builds its table with these functions, and the other scripts import them (90's gap_sql and
population(), 17's never examined, the thresholds of 15 and 18, the windows and dates of the 99 scripts).

Rules (case_v2023, never_examined):
  windows        the cut-off dates V2023 and V2026 (study_common; a time at or before V is included); every duration
                 counted to a cut-off date ends at 00:00 UTC of the next day (study_common.cutoff_end); the unscored window is UNSCORED_DAYS calendar days after publication, counted only for
                 advisories published at least that many days before the cut-off date
  thresholds     reach: the 90th and 99th percentiles (linear interpolation) and the reach of the 1,000th package, over
                 the packages with at least one dependent at the snapshot (study_common.p90_base_sql); slow link: a
                 median link lag above SLOW_LINK_DAYS days; long silent: a first upload at least LONG_SILENT_YEARS x
                 365.25 days before the cut-off date; a long release gap: more than RELEASE_GAP_YEARS
  advisories     naming a package at a cut-off date: at V2026 the latest revision (advisories_latest, not withdrawn);
                 at V2023 the last revision at or before V2023, not withdrawn at it; t_pub at or before V
  slow link      the median over a package's advisories of max(0, min(link of the package's own pair, end of the
                 cut-off date) - t_pub), in days; an advisory published before the day advisories entered the advisory
                 database's version history (REPO_START) has no lag
  unscored       a reviewed advisory not withdrawn at V, published at least UNSCORED_DAYS days
                 before V, with no score from any source within UNSCORED_DAYS days of t_pub, with or without a CVE;
                 a score from any source is the earliest of the NVD record's first score and
                 GitHub's score on its reviewed advisory (study_common.github_score_sql); NIST only, over the
                 advisories with an NVD record built from the raw files (NVD_BUILDS)
  widened range  an advisory naming the package with range_widened and first_range_change at or before V
  examined       a reviewed revision at or before V of an advisory that is reviewed and not withdrawn at V names the
                 package
  states         examined with no clause true: strong; examined with a clause true: weak; not examined and first upload
                 at least five years before V: long silent, weak; not examined and first upload less than five years
                 before V: young silent, not assessed; not examined and no first upload: not assessed
  slow link not assessed   a package with advisories and no lag (every advisory published before REPO_START): its
                 slow-link clause is not assessed and its class follows the other clauses
  case           not assessed when the class is; manage (material exposure, strong), caution (material exposure,
                 weak), learn (no material exposure, weak), monitor (no material exposure, strong)
"""
from __future__ import annotations

import datetime as dt

import numpy as np

from study_common import READABLE_NVD, UTC, V2023, V2026, cutoff_end, github_score_sql, p90_base_sql

# ---------------------------------------------------------------- windows and thresholds (one place each)
VINTAGES = {"V2023": V2023, "V2026": V2026}
# the cut-off instants and the start of the study window as the SQL text the scripts write (one text, so a query is
# byte-equal); V2023 and V2026 themselves live in study_common
V2023_TXT = V2023.strftime("%Y-%m-%d %H:%M:%S+00")
V2026_TXT = V2026.strftime("%Y-%m-%d %H:%M:%S+00")
V2023_SQL = f"timestamptz '{V2023_TXT}'"
V2026_SQL = f"timestamptz '{V2026_TXT}'"
STUDY_START = dt.datetime(2023, 1, 1, tzinfo=UTC)   # advisories published from 2023 to the 2026 cut-off date
STUDY_START_TXT = STUDY_START.strftime("%Y-%m-%d %H:%M:%S+00")
STUDY_START_SQL = f"timestamptz '{STUDY_START_TXT}'"
V2026_END_TXT = cutoff_end(V2026).strftime("%Y-%m-%d %H:%M:%S+00")
V2026_END_SQL = f"timestamptz '{V2026_END_TXT}'"
SLOW_LINK_DAYS = 14
UNSCORED_DAYS = 30
LONG_SILENT_YEARS = 5
YEAR_DAYS = 365.25
YEAR_SECONDS = YEAR_DAYS * 86400
RELEASE_GAP_YEARS = 3
RELEASE_GAP_DAYS = 1095            # the export's rule (sql/release_gaps_report.sql): a gap of more than 1,095 whole days
REPO_START = "2022-02-15 07:07:48+00"   # the day advisories entered the advisory database's version history (commit "backfill advisories")
REPO_START_DT = dt.datetime(2022, 2, 15, 7, 7, 48, tzinfo=UTC)
REACH_QUANTILE = {"p90": 0.9, "p99": 0.99}
TOP_N = 1000
THRESHOLD_KINDS = ("p90", "p99", "top1000")
NVD_BUILDS = tuple(READABLE_NVD)   # nvd_cve rows built from the raw files (study_common.READABLE_NVD)
NVD_BUILDS_SQL = "(" + ", ".join(f"'{b}'" for b in NVD_BUILDS) + ")"


def has_30_days(own_published: dt.datetime | None, t_pub: dt.datetime | None, cut: dt.datetime,
                days: int = UNSCORED_DAYS) -> bool:
    """An advisory has the days a measure needs after publication when
    both its own publication date and the pair's publication time lie at least `days` days before the
    cut-off instant: advisories published within 30 days before the cut-off are left out of every measure that needs 30
    days after publication, and one published exactly 30 days before the cut-off date stays in (for 31 October 2026, an
    advisory of 1 October 2026 at any time of the day). A missing date is not used; with no date at all, False."""
    xs = [t for t in (own_published, t_pub) if t is not None]
    return bool(xs) and max(xs) + dt.timedelta(days=days) <= cut


def has_30_days_sql(own: str, tpub: str, V: str, days: int = UNSCORED_DAYS) -> str:
    """has_30_days as an SQL expression over an own-date column (may be null) and a pair-time column, at the cut V (the
    SQL text of the cut-off instant)."""
    U = f"interval {int(days)} day"
    return f"({tpub} + {U} <= {V} and coalesce({own}, {tpub}) + {U} <= {V})"


def ts(vt: dt.datetime) -> str:
    return f"timestamptz '{vt.isoformat()}'"


def score_any_sql(nvd: str = "n", gh: str = "gh") -> str:
    """The first score from any source: the earliest of the NVD record's first score and GitHub's score on its reviewed
    advisory, over the aliases of an nvd_cve row and a github_score_sql row."""
    return f"least({nvd}.first_cvss_time_any, {gh}.t_score_github)"


def age_cut_sql(V: str, years: float = LONG_SILENT_YEARS) -> str:
    """The instant `years` x 365.25 days before the SQL instant V."""
    return f"{V} - interval ({years} * 365.25 * 86400) second"


def age_seconds(years: float = LONG_SILENT_YEARS) -> float:
    return years * YEAR_SECONDS


HALF_2026 = dt.datetime(2026, 4, 15, tzinfo=UTC)   # NIST's notice of 15 April 2026: the 2026 halves of the period
STUDY_YEAR_LO, STUDY_YEAR_HI = 2023, 2026


def pub_date(own_published: dt.datetime | None, t_pub: dt.datetime) -> dt.datetime:
    """The one date for every grouping by period (year, half of 2026 at 15 April,
    population window 2023 to 2026, month): the advisory's own publication date (GitHub's earliest published at or
    before V2026), falling back to t_pub when absent. The pair's publication time t_pub is used for lags only."""
    return own_published if own_published is not None else t_pub


def own_pub_sql(AR: str) -> str:
    """(ghsa_id, own_published) subquery from advisory_revisions at or before V2026."""
    return f"(select ghsa_id, min(published) as own_published from {AR} where commit_time <= {V2026_SQL} group by 1)"


def in_study_years_sql(col: str = "pub_year") -> str:
    """Membership of the 2023 to 2026 population window by pub_year (computed from own_published)."""
    return f"({col} between {STUDY_YEAR_LO} and {STUDY_YEAR_HI})"


def pub_period(own_published: dt.datetime | None, t_pub: dt.datetime):
    """The period of a pair, (pub_year, pub_half_2026). Both the year and the half of 2026
    (split at 15 April) take the advisory's own publication date (pub_date); t_pub is used for lags only."""
    d = pub_date(own_published, t_pub)
    return d.year, (None if d.year != 2026 else "before_2026-04-15" if d < HALF_2026 else "from_2026-04-15")


def in_period_window(own_published: dt.datetime | None, t_pub: dt.datetime, lo: dt.datetime, hi: dt.datetime) -> bool:
    """A pair's membership of a period window [lo, hi] by the advisory's own publication date."""
    d = pub_date(own_published, t_pub)
    return lo <= d <= hi


def add_calendar_years(t: dt.datetime, years: int) -> dt.datetime:
    """t moved by whole calendar years."""
    try:
        return t.replace(year=t.year + years)
    except ValueError:
        return t.replace(year=t.year + years, day=28)


def long_gap_calendar(end: dt.datetime, gap_days: int, start: dt.datetime | None = None, years: int = RELEASE_GAP_YEARS):
    """Is a release gap more than `years` calendar years? From the export's
    columns (sql/release_gaps_report.sql): the end of the gap (the first upload after it) and its length in whole days (TIMESTAMP_DIFF, so the
    gap lies in [gap_days, gap_days + 1) days); with `start` (the upload before the gap, known when the name has two
    releases) the answer is exact. True or False when the columns settle it; None when they cannot (the gap could equal the
    calendar span to the microsecond)."""
    if start is not None:
        return end > add_calendar_years(start, years)
    latest_start = end - dt.timedelta(days=gap_days)            # the shortest gap the whole days allow
    earliest_start = end - dt.timedelta(days=gap_days + 1)      # exclusive: the gap is less than gap_days + 1 days
    if end > add_calendar_years(latest_start, years):
        return True
    if end <= add_calendar_years(earliest_start, years):
        return False
    return None


def is_long_silent_age(first_upload: dt.datetime | None, cut: dt.datetime, years: float = LONG_SILENT_YEARS):
    """True: first upload at least `years` x 365.25 days before cut; False: less; None: no first upload."""
    if first_upload is None:
        return None
    return (cut - first_upload).total_seconds() >= age_seconds(years)


# ---------------------------------------------------------------- reach thresholds
def p90_sql(dep: str, col: str = "n") -> str:
    """A one-row relation (t, npres): the 90th percentile of reach over the packages with a dependent in `dep`."""
    return f"(select quantile_cont({col}, {REACH_QUANTILE['p90']}) t, count(*) npres from {p90_base_sql(dep, col)})"


def reach_threshold(con, dep: str, kind: str, col: str = "n"):
    """The reach threshold of `kind` (p90, p99, top1000) over the relation `dep` (reach in column `col`)."""
    D = p90_base_sql(dep, col)
    if kind in REACH_QUANTILE:
        return con.execute(f"select quantile_cont({col}, {REACH_QUANTILE[kind]}) from {D}").fetchone()[0]
    if kind == "top1000":
        return con.execute(f"select {col} from {D} order by {col} desc limit 1 offset {TOP_N - 1}").fetchone()[0]
    raise ValueError(kind)


def reach_thresholds(con, dependents: str, v: str) -> dict:
    """p90, p99 and top1000 at the snapshot of v, over the read expression `dependents` of the dependents table."""
    dep = f"(select n_dependents_transitive n from {dependents} where snapshot_role = '{v}')"
    return {k: reach_threshold(con, dep, k) for k in THRESHOLD_KINDS}


def p90_by_snapshot_sql(dependents: str) -> str:
    """(snapshot_role, p90) for every snapshot of the read expression `dependents`."""
    return (f"select snapshot_role, quantile_cont(n_dependents_transitive, {REACH_QUANTILE['p90']}) from "
            f"{p90_base_sql(dependents, 'n_dependents_transitive')} group by 1")


# ---------------------------------------------------------------- advisories, examined
def reviewed_ok_sql(AR: str, V: str) -> str:
    """The advisories reviewed and not withdrawn at V (a subquery of ghsa_id)."""
    return (f"(select ghsa_id from (select ghsa_id, arg_max(withdrawn, commit_time) w, bool_or(reviewed) rv from {AR} "
            f"where commit_time <= {V} group by 1) where (w is null or w > {V}) and rv)")


def examined_sql(AR: str, V: str, col: str = "package") -> str:
    """The packages examined at V (a subquery of `col`): a reviewed revision at or before V of an advisory reviewed and not
    withdrawn at V names it."""
    return (f"(select distinct unnest(affected_packages) as {col} from {AR} where commit_time <= {V} and reviewed "
            f"and ghsa_id in {reviewed_ok_sql(AR, V)})")


def advisories_at_sql(v: str, V: str, AL: str, AR: str, col: str = "package") -> str:
    """(ghsa_id, col): the packages each advisory names at v (V2026: the latest revision, not withdrawn, t_pub at or before
    V; V2023: the last revision at or before V, not withdrawn at it)."""
    if v == "V2026":
        return f"select l.ghsa_id, unnest(l.affected_packages) as {col} from {AL} l where not l.withdrawn and l.t_pub <= {V}"
    return (f"select ghsa_id, unnest(affected_packages) as {col} from (select ghsa_id, affected_packages, withdrawn "
            f"from {AR} where commit_time <= {V} qualify row_number() over (partition by ghsa_id order by commit_time "
            f"desc, commit_sha desc) = 1) where withdrawn is null")


# ---------------------------------------------------------------- the gap clauses
def clause_ctes(v: str, pkgs: str, AL: str, AR: str, MA: str, NV: str, lag_days: float = SLOW_LINK_DAYS,
                uns_days: int = UNSCORED_DAYS, widen: bool = True) -> str:
    """CTEs (no leading 'with') over the packages of the subquery `pkgs` (column package) at v:
      pk    the packages;
      adv   (ghsa_id, package, t_pub, cve_id, first_range_change, t_map_eff): advisories naming the package at v;
      lag   (package, ghsa_id, t_pub, cve_id, lag_days, range_rev, used_date);
      sco   (package, ghsa_id, t_pub, cve_id, score_any, first_cvss_time_nist, nvd_cve_id, nvd_build, reviewed_ok,
             observable, u_window, u_state): every advisory of lag with its first score from any source;
      scr   (package, ghsa_id, t_pub, u_any, u_nist): advisories in the unscored clause (reviewed_ok and observable);
      sagg  (package, n_ua, n_un, used_date); sst (package): the clause under the state at the reading (no score from
            any source by V); wid (package, n_w, used_date);
      agg   (package, n_adv, med_lag, n_rr, used_date).
    lag_days is read by clause_flags_sql; uns_days and widen change the windows of the variants (93)."""
    vt = VINTAGES[v]
    V, E = ts(vt), ts(cutoff_end(vt))
    U = f"interval {int(uns_days)} day"
    wid = (f"select package, count(*) n_w, max(first_range_change) used_date from {MA} "
           f"where range_widened and first_range_change <= {V} and t_pub <= {V} group by 1"
           if widen else "select null::varchar as package, 0::bigint as n_w, null::timestamptz as used_date where false")
    return f"""pk as ({pkgs}),
advs as ({advisories_at_sql(v, V, AL, AR)}),
adv_0 as (select distinct a.ghsa_id, a.package from advs a join pk using (package)),
adv as (select a.ghsa_id, a.package, l.t_pub, l.cve_id, l.first_range_change,
               list_extract(list_filter(l.package_links, x -> x.package = a.package), 1).t_link as t_map_eff
        from adv_0 a join {AL} l using (ghsa_id) where l.t_pub <= {V}),
lag as (select package, ghsa_id, t_pub, cve_id,
               case when t_pub < timestamptz '{REPO_START}' then null
                    else greatest(0, epoch(least(coalesce(t_map_eff, {E}), {E}) - t_pub) / 86400.0) end as lag_days,
               first_range_change is not null and first_range_change <= {V} as range_rev,
               greatest(t_pub, least(coalesce(t_map_eff, {V}), {V})) as used_date
        from adv),
gh as {github_score_sql(AR)},
okr as {reviewed_ok_sql(AR, V)},
opub as {own_pub_sql(AR)},
sco as (select g.package, g.ghsa_id, g.t_pub, g.cve_id, {score_any_sql('n', 'gh')} as score_any,
               n.first_cvss_time_nist, n.cve_id as nvd_cve_id, n.nvd_build,
               g.ghsa_id in (select ghsa_id from okr) as reviewed_ok,
               {has_30_days_sql('opub.own_published', 'g.t_pub', V, uns_days)} as observable,
               ({score_any_sql('n', 'gh')} is null or {score_any_sql('n', 'gh')} > g.t_pub + {U}) as u_window,
               ({score_any_sql('n', 'gh')} is null or {score_any_sql('n', 'gh')} > {V}) as u_state
        from lag g left join {NV} n on n.cve_id = g.cve_id and n.nvd_build in {NVD_BUILDS_SQL}
        left join gh on gh.ghsa_id = g.ghsa_id
        left join opub on opub.ghsa_id = g.ghsa_id),
scr as (select package, ghsa_id, t_pub, u_window as u_any,
               case when nvd_cve_id is not null then (first_cvss_time_nist is null
                                                      or first_cvss_time_nist > t_pub + {U}) end as u_nist
        from sco where observable and reviewed_ok),
sagg as (select package, count(*) filter (where u_any) n_ua, count(*) filter (where u_nist) n_un,
                max(t_pub + {U}) used_date from scr group by 1),
sst as (select distinct package from sco where reviewed_ok and u_state),
wid as ({wid}),
agg as (select package, count(*) n_adv, median(lag_days) med_lag, count(*) filter (where range_rev) n_rr,
               max(used_date) used_date from lag group by 1)"""


def clause_flags_sql(v: str, pkgs: str, AL: str, AR: str, MA: str, NV: str, lag_days: float = SLOW_LINK_DAYS,
                     uns_days: int = UNSCORED_DAYS, widen: bool = True) -> str:
    """(package, n_adv, c_lag, c_wid, c_uns) per package of `pkgs` at v: the three gap clauses."""
    return (f"with {clause_ctes(v, pkgs, AL, AR, MA, NV, lag_days, uns_days, widen)}\n"
            f"select pk.package, coalesce(agg.n_adv, 0) as n_adv, coalesce(agg.med_lag > {float(lag_days)}, false) as c_lag,\n"
            f"       wid.package is not null as c_wid, coalesce(sagg.n_ua, 0) > 0 as c_uns\n"
            f"from pk left join agg using (package) left join wid using (package) left join sagg using (package)")


def slow_link_sql(med_lag: str, lag_days: float = SLOW_LINK_DAYS) -> str:
    """The slow-link clause as an SQL expression over a median lag column."""
    return f"coalesce({med_lag} > {lag_days}, false)"


# ---------------------------------------------------------------- the states
def state_ctes(V: str, pkset: str, PA: str, AR: str, years: float = LONG_SILENT_YEARS) -> str:
    """CTEs (no leading 'with') over the relation `pkset` (column package): ex (examined at V), ne (long silent), ys
    (young silent), nfu (silent with no first upload)."""
    cut = age_cut_sql(V, years)
    return f"""ex as {examined_sql(AR, V)},
ne as (select distinct p.package from {pkset} p join {PA} a on a.package = p.package
       where not exists (select 1 from ex where ex.package = p.package) and a.first_upload_time <= {cut}),
ys as (select distinct p.package from {pkset} p join {PA} a on a.package = p.package
       where not exists (select 1 from ex where ex.package = p.package) and a.first_upload_time > {cut}),
nfu as (select distinct p.package from {pkset} p left join {PA} a on a.package = p.package
        where not exists (select 1 from ex where ex.package = p.package) and a.first_upload_time is null)"""


def class_sql(lag: str, wid: str, uns: str, ne: str, ys: str, nfu: str) -> str:
    """The knowledge class from the clause and state flags (SQL expressions)."""
    return (f"case when {ys} or {nfu} then 'not assessed' "
            f"when {lag} or {wid} or {uns} or {ne} then 'weak' else 'strong' end")


def case_sql(expo: str, lag: str, wid: str, uns: str, ne: str, ys: str, nfu: str) -> str:
    """The case from material exposure and the clause and state flags (SQL expressions)."""
    weak = f"({lag} or {wid} or {uns} or {ne})"
    return (f"case when {ys} or {nfu} then 'not assessed' when {expo} and not {weak} then 'manage' "
            f"when {expo} then 'caution' when {weak} then 'learn' else 'monitor' end")


def weak_sql(lag: str, wid: str, uns: str, ne: str) -> str:
    """The weak class's condition: a gap clause or the long-silent clause."""
    return f"({lag} or {wid} or {uns} or {ne})"


def gap_any_sql(lag: str, wid: str, uns: str) -> str:
    """A gap clause true (the examined-with-a-gap state's condition)."""
    return f"({lag} or {wid} or {uns})"


# ---------------------------------------------------------------- the states in Python (90 and the scripts that read it)
STATES = ["examined_strong", "examined_gap", "long_silent", "young_silent", "young_silent_gap", "silent_no_first_upload"]
CLASS_OF = {"examined_strong": "strong", "examined_gap": "weak", "long_silent": "weak", "young_silent": "not assessed",
            "young_silent_gap": "not assessed", "silent_no_first_upload": "not assessed"}


def evidence_states(silent, old, no_age, gap) -> np.ndarray:
    """The state of each package from numpy arrays: silent (not examined), old (first upload at least five years before
    the cut-off), no_age (no first upload), gap (a clause true)."""
    st = np.where(~silent & ~gap, "examined_strong",
         np.where(~silent & gap, "examined_gap",
         np.where(silent & no_age, "silent_no_first_upload",
         np.where(silent & old, "long_silent",
         np.where(gap, "young_silent_gap", "young_silent")))))
    return st.astype(object)


def silent_state(first_upload: dt.datetime | None, cut: dt.datetime, years: float = LONG_SILENT_YEARS) -> str:
    """The state of a silent package from its first upload: long_silent, young_silent or silent_no_first_upload."""
    old = is_long_silent_age(first_upload, cut, years)
    return "silent_no_first_upload" if old is None else ("long_silent" if old else "young_silent")


CASES = ["manage", "caution", "learn", "monitor", "not assessed"]   # the cases, with "not assessed"
CASES_ASSESSED = CASES[:4]


def package_level_interval(Mb, j: int, ncases: int = len(CASES)):
    """The package-level interval of a share of events by case. Mb holds, per draw (row),
    the events of each case over the drawn packages (columns: the cases, then the events of no case); the share of case j
    is over the events of every case (the events whose package was in the snapshot, "not assessed" included); draws with
    no such event are left out. Returns the 2.5 and 97.5 percentiles (None, None when no draw has an event)."""
    den = Mb[:, :ncases].sum(axis=1)
    sp = np.where(den > 0, Mb[:, j] / np.maximum(den, 1), np.nan)
    sp = sp[~np.isnan(sp)]
    return (float(np.percentile(sp, 2.5)), float(np.percentile(sp, 97.5))) if len(sp) else (None, None)


def case_of(knowledge_class: str, exposure: bool) -> str:
    if knowledge_class == "not assessed":
        return "not assessed"
    weak = knowledge_class == "weak"
    return ("caution" if weak else "manage") if exposure else ("learn" if weak else "monitor")


# ---------------------------------------------------------------- release history and the long-gap ties
def release_history(con, bq: str, api: str, cut: dt.datetime | None = None, extra: str | None = None) -> dict:
    """package -> sorted upload times, one per version (the earliest of both release tables, releases_bq and
    releases_pypi_api), at or before `cut` when given (rule of 99v, moved here: one copy).
    `extra`, a third table of the same columns (pypi_gap_history, the PyPI release history
    of the long-gap names the two tables hold nothing for), joins the union when given."""
    w = f" where upload_time <= timestamptz '{cut.isoformat()}'" if cut is not None else ""
    x = f" union all select package, version, upload_time from {extra}" if extra else ""
    rows = con.execute(
        f"select package, version, min(upload_time) from (select package, version, upload_time from {bq} union all "
        f"select package, version, upload_time from {api}{x}){w} group by 1, 2 order by 1, 3").fetchall()
    out: dict = {}
    for p, _, t in rows:
        out.setdefault(p, []).append(t)
    return out


RELEASE_GAPS_FILE = ("raw", "release_gaps", "release_gaps.csv")          # under the data folder (the export of sql/release_gaps_report.sql)
RELEASE_GAPS_RECORD = ("robustness", "release_gaps_input.json")         # under results/: the SHA-256 99zk recorded
PYPI_GAP_TABLE = "pypi_gap_history"                                 # (scripts/99zja)


def _gap_ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace(" UTC", "")).replace(tzinfo=UTC)


def read_release_gaps(con=None, with_pypi: bool = True) -> dict:
    """The one reader of the release-gap export (sql/release_gaps_report.sql), for 99zk and 99zj. Reads the file by the SHA-256 recorded in results/robustness/release_gaps_input.json (a mismatch stops), and settles every name by settle_release_gaps with the release history on disk (releases_bq,
    releases_pypi_api and, with_pypi and when the table has a build_log row, pypi_gap_history). Returns
      sha256, rows (the export's rows as dicts), gaps (name -> (first upload, end, largest gap in whole days, releases)),
      settled (name -> {state, end, source}), long (name -> (first upload, settled end, largest gap, releases) for every
      name whose state is not False: an open name keeps the 1,095-day state), history_names (names with history)."""
    import csv
    import hashlib
    import io
    import json
    from study_common import DATA, RESULTS, current_build_log, duck, read_table, stop
    src = DATA.joinpath(*RELEASE_GAPS_FILE)
    rec = json.loads(RESULTS.joinpath(*RELEASE_GAPS_RECORD).read_text(encoding="utf-8"))
    body = src.read_bytes()
    h = hashlib.sha256(body).hexdigest()
    if h != rec["sha256"]:
        stop(f"release_gaps.csv: SHA-256 {h} differs from results/robustness/release_gaps_input.json")
    rows = list(csv.DictReader(io.StringIO(body.decode("utf-8"))))
    gaps = {r["pkg"]: (_gap_ts(r["first_upload"]), _gap_ts(r["end_of_last_long_gap"]), int(r["max_gap_days"]),
                       int(r["releases"])) for r in rows}
    own = con is None
    if own:
        con = duck()
        con.execute("set timezone = 'UTC'")
    extra = read_table(PYPI_GAP_TABLE) if with_pypi and PYPI_GAP_TABLE in current_build_log() else None
    hist = release_history(con, read_table("releases_bq"), read_table("releases_pypi_api"), extra=extra)
    if own:
        con.close()
    settled = settle_release_gaps(gaps, hist)
    long_ = {p: (g[0], settled[p]["end"] or g[1], g[2], g[3]) for p, g in gaps.items() if settled[p]["state"] is not False}
    return {"sha256": h, "rows": rows, "gaps": gaps, "settled": settled, "long": long_, "with_pypi": extra is not None,
            "history_names": len(hist)}


def settle_release_gaps(gaps: dict, history: dict, years: int = RELEASE_GAP_YEARS, cut_end: dt.datetime | None = None) -> dict:
    """The state of each name of the release-gap export (sql/release_gaps_report.sql), by the calendar rule.
    gaps: name -> (first upload, end of the last gap of more than 1,095 whole days, largest gap in whole days, releases);
    history: name -> sorted upload times on disk (release_history). Returns name -> {state, end, source}:
      two releases: exact from the export's columns (the gap runs from the first upload to the end; source "export");
      more: from the export's columns when they settle it (long_gap_calendar with the lower bound of 1,096 whole days;
        source "export"); else from the dates on disk (source "history"), as below. With no history on disk the state
        stays open (None, source "none").
    A name settled from the dates on disk takes its uploads from either source: the
    history on disk (releases_bq, releases_pypi_api, pypi_gap_history) and the export's own uploads (its first upload and
    its end, from BigQuery's metadata, which keeps releases deleted later); only uploads before the end of the 2026
    cut-off date count (`cut_end`, default cutoff_end(V2026); a later upload on disk is left out). When the export's end
    (the first upload after the gap) is before that instant, the upload before it among those uploads is the gap's start
    and the calendar rule decides; a gap that is not long gives way to the last earlier gap that is (its end), or to none
    (state False: the name leaves the long-gap set). When the export's end falls after the cut-off, that gap has no reuse
    at the cut-off: the name keeps the last earlier long gap among the uploads that count, or leaves the set (False).
    The field "via" names the kind of end: "end on disk", "end from the export" (an upload the history on disk does not list)
    or "end after the cut-off". Before a history that did not hold the export's end left the name open
    (source "history differs")."""
    ce = cut_end if cut_end is not None else cutoff_end(V2026)
    out = {}
    for p, (f, e, g, n) in gaps.items():
        if n == 2:
            s = long_gap_calendar(e, g, start=f, years=years)
            out[p] = {"state": s, "end": e if s else None, "source": "export"}
            continue
        s = long_gap_calendar(e, RELEASE_GAP_DAYS + 1, years=years)
        if s is not None:
            out[p] = {"state": s, "end": e if s else None, "source": "export"}
            continue
        h0 = history.get(p) or []
        if not h0:
            out[p] = {"state": None, "end": e, "source": "none"}
            continue
        on_disk = [t for t in h0 if t is not None and t < ce]   # an upload with no time on disk is not used
        ups = sorted(set(on_disk) | {t for t in (f, e) if t < ce})

        def last_long(us):
            prev = [b for a, b in zip(us[:-1], us[1:]) if long_gap_calendar(b, 0, start=a, years=years)]
            return prev[-1] if prev else None
        if e >= ce:
            le = last_long(ups)
            out[p] = {"state": le is not None, "end": le, "source": "history", "via": "end after the cut-off"}
            continue
        via = "end on disk" if e in on_disk else "end from the export"
        i = ups.index(e)
        if i == 0:
            out[p] = {"state": False, "end": None, "source": "history", "via": via + ", no earlier upload"}
            continue
        if long_gap_calendar(e, 0, start=ups[i - 1], years=years):
            out[p] = {"state": True, "end": e, "source": "history", "via": via}
            continue
        le = last_long(ups[:i])
        out[p] = {"state": le is not None, "end": le, "source": "history", "via": via}
    return out


# ---------------------------------------------------------------- threshold settings
# The two percentile thresholds of reach (REACH_QUANTILE) as setting keys, written by this module, so that each place that
# prints "the 90th percentile" or "the 99th percentile" binds to a key. The value is the percentile, 90 or 99;
# the key's input_builds holds the rule (the setting itself), as a variant key carries its rule.
SETTINGS_SCRIPT = "scripts/study_rules.py"
SETTING_KEYS = {"settings.reach_threshold.p90": "p90", "settings.reach_threshold.p99": "p99"}


def threshold_settings() -> list:
    """(key, value, unit, display) of each threshold setting, from REACH_QUANTILE."""
    out = []
    for k, q in SETTING_KEYS.items():
        v = int(round(REACH_QUANTILE[q] * 100))
        out.append((k, v, "percentile", f"{v}"))
    return out


# ---------------------------------------------------------------- parameter settings
# Every parameter the text states as a number, as a setting key written from this module, so that each typed parameter
# binds to a key. The windows and thresholds above are read where they live; the parameters below are applied as
# literals by the scripts named beside each, and a test holds each constant to the literal
# its script applies, so that the two cannot drift apart.
HORIZON_DAYS = 365              # scripts/09_record_measures.py: H = min(365.0, end of the cut-off date - t_pub)
COMMON_HORIZON_DAYS = 90        # scripts/18_measures_tables.py h90_named: H = 90 days for every pair
LATE_LINK_DAYS = 30             # scripts/33_events_prior_state.py: a severe event's package linked more than 30 days after publication
CRITICAL_SCORE = 9.0            # scripts/33_events_prior_state.py: a first score of 9.0 or more from any source
COMMIT_WINDOW_DAYS = 30         # scripts/42_code_sample_tables.py: matching commits more than 30 days from every advisory date
INSPECTION_MAX_MB = 100         # scripts/39_code_sample.py: MAX_BYTES = 100 * 10**6 (a source archive above it is skipped)
INSPECTION_PER_GROUP = 150      # scripts/39_code_sample.py --extend 150; scripts/99zp_inspect.py's group size
RESAMPLES = 1000                # scripts/18_measures_tables.py BOOT_N, scripts/34_events_prior_state_tables.py DRAWS
INTERVAL_LEVEL = 95             # percentile intervals: the 2.5th and 97.5th percentiles of the resamples
ALT_LONG_SILENT_YEARS = (3, 7)  # scripts/93_thresholds.py VARIANTS age3, age7
ALT_SLOW_LINK_DAYS = (7, 30)    # scripts/93_thresholds.py VARIANTS lag7, lag30
ALT_UNSCORED_DAYS = (14, 60)    # scripts/93_thresholds.py VARIANTS uns14, uns60
LINK_LAG_QUANTILE = 0.9         # scripts/10_record_tables.py: quantile_cont(w_map_days, 0.9), the link lag's 90th percentile
                                # (Table A and the monthly series of Figure 2);
PARAMETER_KEYS = {   # key -> (value, unit, rule)
    "settings.slow_link.days": (SLOW_LINK_DAYS, "days", "study_rules.SLOW_LINK_DAYS"),
    "settings.unscored.window_days": (UNSCORED_DAYS, "days", "study_rules.UNSCORED_DAYS"),
    "settings.long_silent.years": (LONG_SILENT_YEARS, "years", "study_rules.LONG_SILENT_YEARS"),
    "settings.release_gap.years": (RELEASE_GAP_YEARS, "years", "study_rules.RELEASE_GAP_YEARS"),
    "settings.reach_threshold.top_n": (TOP_N, "count", "study_rules.TOP_N"),
    "settings.horizon.days": (HORIZON_DAYS, "days", "study_rules.HORIZON_DAYS"),
    "settings.horizon.common_days": (COMMON_HORIZON_DAYS, "days", "study_rules.COMMON_HORIZON_DAYS"),
    "settings.late_link.days": (LATE_LINK_DAYS, "days", "study_rules.LATE_LINK_DAYS"),
    "settings.critical_severity.min_score": (CRITICAL_SCORE, "score", "study_rules.CRITICAL_SCORE"),
    "settings.inspection.commit_window_days": (COMMIT_WINDOW_DAYS, "days", "study_rules.COMMIT_WINDOW_DAYS"),
    "settings.inspection.max_source_mb": (INSPECTION_MAX_MB, "MB", "study_rules.INSPECTION_MAX_MB"),
    "settings.inspection.per_group": (INSPECTION_PER_GROUP, "count", "study_rules.INSPECTION_PER_GROUP"),
    "settings.interval.resamples": (RESAMPLES, "count", "study_rules.RESAMPLES"),
    "settings.interval.level": (INTERVAL_LEVEL, "percent", "study_rules.INTERVAL_LEVEL"),
    "settings.alt.long_silent.years_low": (ALT_LONG_SILENT_YEARS[0], "years", "study_rules.ALT_LONG_SILENT_YEARS[0]"),
    "settings.alt.long_silent.years_high": (ALT_LONG_SILENT_YEARS[1], "years", "study_rules.ALT_LONG_SILENT_YEARS[1]"),
    "settings.alt.slow_link.days_low": (ALT_SLOW_LINK_DAYS[0], "days", "study_rules.ALT_SLOW_LINK_DAYS[0]"),
    "settings.alt.slow_link.days_high": (ALT_SLOW_LINK_DAYS[1], "days", "study_rules.ALT_SLOW_LINK_DAYS[1]"),
    "settings.alt.unscored.days_low": (ALT_UNSCORED_DAYS[0], "days", "study_rules.ALT_UNSCORED_DAYS[0]"),
    "settings.alt.unscored.days_high": (ALT_UNSCORED_DAYS[1], "days", "study_rules.ALT_UNSCORED_DAYS[1]"),
    "settings.link_lag.percentile": (int(round(LINK_LAG_QUANTILE * 100)), "percentile", "study_rules.LINK_LAG_QUANTILE"),
}
SOURCE_OF = {"settings.link_lag.percentile": "added after the others"}   # keys added after name their own rule

# the months Figure 2 shades, from the first day of the first month to the first day after the
# last (scripts/65_figures.py draws the span from START to END), as date settings: value yyyymmdd, unit "date"
FIG2_SHADING_START = dt.date(2026, 5, 1)
FIG2_SHADING_END = dt.date(2026, 9, 1)
DATE_KEYS = {   # key -> (date, rule)
    "settings.figure2.shading.start": (FIG2_SHADING_START, "study_rules.FIG2_SHADING_START"),
    "settings.figure2.shading.end": (FIG2_SHADING_END, "study_rules.FIG2_SHADING_END"),
}
MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
               "November", "December"]


def date_settings() -> list:
    """(key, value, unit, display) of each date setting: value yyyymmdd, display "1 May 2026"."""
    return [(k, d.year * 10000 + d.month * 100 + d.day, "date", f"{d.day} {MONTH_NAMES[d.month - 1]} {d.year}")
            for k, (d, _) in DATE_KEYS.items()]


def parameter_settings() -> list:
    """(key, value, unit, display) of each parameter setting: a whole number with thousands separators, 9.0 with one
    decimal."""
    out = []
    for k, (v, u, _) in PARAMETER_KEYS.items():
        out.append((k, v, u, f"{v:.1f}" if isinstance(v, float) else f"{v:,}"))
    return out


def all_settings() -> list:
    return threshold_settings() + parameter_settings() + date_settings()


def register_threshold_settings(built_at: str | None = None) -> list:
    """Register the threshold settings (register_cells: append-only; an unchanged value is reused and its run recorded)."""
    from study_common import register_cells
    rules = {k: ("setting", f"study_rules.REACH_QUANTILE['{q}'] = {REACH_QUANTILE[q]}")
             for k, q in SETTING_KEYS.items()}
    # the parameter settings, each with its rule
    rules.update({k: ("setting", f"{r} = {v} ({SOURCE_OF.get(k, 'study_rules.PARAMETER_KEYS')})") for k, (v, _, r) in PARAMETER_KEYS.items()})
    rules.update({k: ("setting", f"{r} = {d.isoformat()}") for k, (d, r) in DATE_KEYS.items()})
    bt = built_at or dt.datetime.now(UTC).isoformat()
    cells, new, ver = register_cells(all_settings(), "settings", SETTINGS_SCRIPT, bt, inputs=[], rules=rules)
    for k, v, u, d in cells:
        print(f"setting {k} = {d} ({u})")
    print(f"settings: keys appended {new}, versioned {ver}")
    return cells


if __name__ == "__main__":
    import argparse
    import json
    import sys
    ap = argparse.ArgumentParser(description="the threshold settings of this module as keys")
    ap.add_argument("--check", action="store_true", help="compare the settings with the registry's newest versions; write nothing")
    ap.add_argument("--force", action="store_true", help="register the settings (append-only)")
    a = ap.parse_args()
    from study_common import RESULTS, newest_key, same_value
    if a.check:
        reg = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
        bad = 0
        for k, v, u, d in all_settings():
            e = reg.get(newest_key(reg, k))
            ok = e is not None and same_value(e["value"], v) and e.get("display") == d
            bad += not ok
            print(f"CHECK {k} = {d}: registry {e['display'] if e else 'absent'} [{'ok' if ok else 'FAIL'}]")
        sys.exit(2 if bad else 0)
    register_threshold_settings()
