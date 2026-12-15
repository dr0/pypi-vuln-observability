"""Tables of the events_prior_state, read against the prior state of the record.

Run:   python -B scripts\\34_events_prior_state_tables.py
Check: ... --check   (recompute in memory; compare every printed key with the registry; write nothing)
Force: ... --force   (overwrite results/EVENTS_PRIOR_STATE.md, results/events_prior_state.csv, results/events_list.md and
                      results/events_list.csv)

From table events_prior_state (scripts/33_events_prior_state.py) and case_v2023 (unit set all):
  1 events by year and class (rows are (event, package); CVEs counted beside them)
  2 the kinds as counts and shares, by class, with the unknown-unknown condition counted per kind
  3 the prior state at V2023 (never examined, material exposure, knowledge class), by class
  4 the prior case of each event's package beside the distribution of all packages across cases at
    V2023; per case the ratio (share of events in the case among events whose package was in the
    snapshot) / (share of packages in the case), with the 2.5 and 97.5 percentiles of 1,000
    resamples of events (seed 42). A description of where events fell.
  5 days the record held the vulnerability before the event: event day minus the first revision of
    any advisory carrying the CVE, as a distribution by class (raw values, no cap)
The full event list goes to results/events_list.md. Keys events_prior.*. Population note from build_log.
The class severe_late is labelled "severe, mapped late" in the tables; "scored
before" counts three sources, NIST, CNA and github_advisory; the package-level condition is
the column first_advisory_for_package; the packages absent from the V2023 snapshot are split
into those on PyPI at V2023 with no dependent and those first uploaded after 2023-12-31.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import PARQUET, RESULTS, UTC, KeyDoc, current_build_log, disk_report, duck, stop  # noqa: E402

_s27 = importlib.util.spec_from_file_location("t27", Path(__file__).resolve().parent / "27_review_order_test.py")
t27 = importlib.util.module_from_spec(_s27)
_s27.loader.exec_module(t27)

SCRIPT = "scripts/34_events_prior_state_tables.py"
MD, CSV = RESULTS / "EVENTS_PRIOR_STATE.md", RESULTS / "events_prior_state.csv"
EV_MD, EV_CSV = RESULTS / "events_list.md", RESULTS / "events_list.csv"
SEED, DRAWS = 42, 1000
CLASSES = ["kev", "severe_late"]
KINDS = ["known", "judged negligible", "unknown known", "unknown unknown", "unclassified"]
CASES = Ru.CASES   # young silent is "not assessed"; the list of study_rules
ABSENT = "absent from the V2023 snapshot"
LABEL = {"kev": "kev", "severe_late": "severe, mapped late"}
SCORED = ["NIST", "CNA", "github_advisory", "NIST and CNA", "NIST and github_advisory", "CNA and github_advisory",
          "NIST, CNA and github_advisory", "neither", "not readable (no raw NVD history; the refetch deferred)"]


from study_common import KEY_DESCRIPTIONS, read_table  # noqa: E402  (KEY_DESCRIPTIONS)
from study_common import check_keydocs  # noqa: E402


def P(t: str) -> str:
    """The table's read_parquet expression after its content checksum is compared with build_log."""
    return read_table(t)


def slug(s: str) -> str:
    return s.replace(" ", "_").replace("-", "_")


def absent_split(con, ev):
    """Event rows (and packages) absent from the V2023 snapshot, split into: on PyPI at V2023 with no
    dependent at the snapshot (first upload at or before 2023-12-31 in package_age; no row in dependents at
    V2023, reach 0), not on PyPI at V2023 (first upload after 2023-12-31), and no package_age row."""
    pk = sorted({r["package"] for r in ev if r["case_v2023"] == ABSENT})
    if not pk:
        return [(lab, kk, (0, 0)) for lab, kk in (("absent: on PyPI at V2023, no dependent at the snapshot (reach 0)", "no_dependent"),
                                                   ("absent: not on PyPI at V2023 (first upload after `2023-12-31`)", "not_on_pypi"),
                                                   ("absent: no package_age row", "no_age_row"))]
    fu = dict(con.execute(f"select package, first_upload_time from {P('package_age')} where package in (select unnest(?))",
                          [pk]).fetchall())
    dep = {r[0] for r in con.execute(f"select package from {P('dependents')} where snapshot_role = 'V2023' and package in "
                                     f"(select unnest(?))", [pk]).fetchall()}
    cut = Ru.V2023
    cls = {}
    for p_ in pk:
        if p_ not in fu:
            cls[p_] = "no_age_row"
        elif fu[p_] <= cut:
            cls[p_] = "no_dependent" if p_ not in dep else "in_dependents"
        else:
            cls[p_] = "not_on_pypi"
    out = []
    for lab, kk in (("absent: on PyPI at V2023, no dependent at the snapshot (reach 0)", "no_dependent"),
                    ("absent: not on PyPI at V2023 (first upload after `2023-12-31`)", "not_on_pypi"),
                    ("absent: no package_age row", "no_age_row"),
                    ("absent: in dependents at V2023 although absent from case_v2023 (check, must be 0)", "in_dependents")):
        rws = [r for r in ev if r["case_v2023"] == ABSENT and cls[r["package"]] == kk]
        if kk == "in_dependents" and not rws:
            continue
        out.append((lab, kk, (len(rws), len({r["package"] for r in rws}))))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--check", action="store_true", help="recompute in memory, compare every printed key with the registry, write nothing")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    a = ap.parse_args()
    __import__("study_common").require_inputs("events_prior_state", "case_v2023", "package_age", "dependents")
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    for t in ("events_prior_state", "case_v2023", "package_age", "dependents"):
        if t not in current_build_log():
            stop(f"{t} has no build_log row")
    if MD.exists() and not a.force and not a.check:
        stop("output exists; use --force")
    con = duck()
    cols = ["event_class", "cve_id", "package", "event_day", "kind", "mapped_before", "held_before", "scored_before",
            "score_category_before", "prior_vintage", "never_examined_v2023", "material_exposure_v2023",
            "knowledge_class_v2023", "case_v2023", "first_advisory_for_package", "days_held_before_event",
            "score_category_source", "scored_nist_before", "scored_cna_before", "scored_github_before", "first_score_source"]
    R = [dict(zip(cols, r)) for r in con.execute(f"select {', '.join(cols)} from {P('events_prior_state')} "
                                                 f"order by event_class, event_day, cve_id, package").fetchall()]
    base = dict(con.execute(f"select \"case\", count(*) from {P('case_v2023')} where unit_set = 'all' group by 1").fetchall())
    n_base = sum(base.values())
    D = KeyDoc()
    D.md += ["# Surprises against the prior record", "",
             f"Written by {SCRIPT}. Events that did happen, each read against what the record said before the event day "
             "(revision history and NVD change history; never the latest state). Two event classes, kept apart: `kev` (a CVE "
             "entering the KEV catalogue at or before V2026 whose advisory names a PyPI package, joined through every CVE "
             "alias and across withdrawn copies; event day = date added) and severe, mapped late (`severe_late`: first CVSS "
             "from any source at or above `9.0`, the package mapped more than `30` days after publication; event day = the "
             "day of mapping). One row per (event, package). Events are counted, never valued. "
             "Every number is a key `events_prior.*` in `results/registry.json`. Column definitions: `docs/DATA_DICTIONARY.md` (`events_prior_state`)."]
    # 1 events by year and class
    years = sorted({r["event_day"].year for r in R})
    rows = []
    for y in years:
        row = [f"`{y}`"]
        for c in CLASSES:
            rr = [r for r in R if r["event_class"] == c and r["event_day"].year == y]
            row += [D.c(f"events_prior.events.{c}.{y}.rows", len(rr), "count"),
                    D.c(f"events_prior.events.{c}.{y}.cves", len({r['cve_id'] for r in rr}), "count")]
        rows.append(row)
    tot = ["all years"]
    for c in CLASSES:
        rr = [r for r in R if r["event_class"] == c]
        tot += [D.c(f"events_prior.events.{c}.rows", len(rr), "count"), D.c(f"events_prior.events.{c}.cves", len({r['cve_id'] for r in rr}), "count")]
    rows.append(tot)
    D.table("Events by year of the event day and class", ["year", "kev rows", "kev CVEs", "severe, mapped late rows",
                                                          "severe, mapped late CVEs"], rows)
    # 2 kinds by class
    rows = []
    for k in KINDS:
        row = [k]
        for c in CLASSES:
            rr = [r for r in R if r["event_class"] == c]
            nk = sum(1 for r in rr if r["kind"] == k)
            uu = sum(1 for r in rr if r["kind"] == k and r["first_advisory_for_package"])
            row += [D.c(f"events_prior.kinds.{c}.{slug(k)}", nk, "count"),
                    D.c(f"events_prior.kinds.{c}.{slug(k)}.share", nk / len(rr) if rr else None, "share"),
                    D.c(f"events_prior.kinds.{c}.{slug(k)}.first_advisory_for_package", uu, "count")]
        rows.append(row)
    D.table("Kinds of surprise by class (kinds applied in the order of the rows)",
            ["kind", "kev rows", "kev share", "kev rows with first_advisory_for_package", "severe, mapped late rows",
             "severe, mapped late share", "severe, mapped late rows with first_advisory_for_package"], rows)
    D.md += ["", "Kinds are applied in the order known, judged negligible, unknown known, unknown unknown (confirmed). "
             "`first_advisory_for_package`: no advisory other than the CVE's own named the package before the CVE's own "
             "advisory did; it is a property of the package, kept as its own column and counted against every kind. Every row "
             "of both classes was held by the record before the event day (an advisory revision or the NVD record), so no row "
             "reaches the kind unknown unknown. Events are defined by the record (a KEV entry has a CVE; a late-mapped CVE has "
             "an advisory), so the record holds every event before its day by construction; unknown unknowns in Aven's sense "
             "are outside what this test can see. The class severe, mapped late is unknown known by construction (its event "
             "day is the day of mapping); its informative columns are the days the record held the vulnerability before "
             "mapping and the source of the score before mapping (tables below)."]
    # prior state components
    rows = []
    for lab, f, vals in (("mapped before", "mapped_before", ["yes", "only unreviewed", "no"]),
                         ("scored before (sources)", "scored_before", SCORED),
                         ("scored before by NIST (NVD history)", "scored_nist_before", [True, False, None]),
                         ("scored before by the CNA (NVD history)", "scored_cna_before", [True, False, None]),
                         ("scored before by github_advisory (a CVSS vector in a GitHub-reviewed revision)",
                          "scored_github_before", [True, False]),
                         ("score category before", "score_category_before", ["critical", "high", "medium", "low", "none",
                                                                             "no score", "not readable", "unclassified"]),
                         ("source of the score category", "score_category_source", ["NIST", "CNA", "github_advisory", None]),
                         ("prior vintage", "prior_vintage", ["V2023", "none"]),
                         ("never examined at V2023 (p90)", "never_examined_v2023", [True, False]),
                         ("material exposure at V2023", "material_exposure_v2023", [True, False]),
                         ("knowledge class at V2023", "knowledge_class_v2023", ["weak", "strong", "not assessed"])):
        for v in vals:
            vs = {True: "yes", False: "no", None: "not readable" if f.startswith("scored_") else
                  "no rated score" if f == "score_category_source" else "none"}.get(v, v) if not isinstance(v, str) else v
            row = [lab, vs]
            for c in CLASSES:
                row.append(D.c(f"events_prior.prior.{c}.{f}.{slug(str(v if v is not None else vs).split(' (')[0]).replace(',', '')}",
                               sum(1 for r in R if r["event_class"] == c and r[f] == v), "count"))
            rows.append(row)
    D.table("Prior state of the record at the event, by class (rows; V2023 fields only for events after `2023-12-31`)",
            ["field", "value", "kev rows", "severe, mapped late rows"], rows)
    D.md += ["", "Scored before: a CVSS score anywhere in the public record before the event day counts, "
             "from three sources, NIST and the CNA (NVD change history) and `github_advisory` (a CVSS vector in a "
             "GitHub-reviewed revision of the CVE's advisories dated before the day). The rows `not readable` stay as before: their raw NVD history was not fetched (the refetch deferred); their GitHub vectors are shown in the "
             "github_advisory row. The score category is that of the latest score before the day that can be rated (v3 by the "
             "`CVSS 3.1` formula, v2 by the `CVSS 2.0` formula, v4 from the NVD record's base score, and a GitHub v4 vector by "
             "the `CVSS 4.0` rule of `scripts/38_cvss4.py`)."]
    # severe, mapped late: its informative columns
    sl = [r for r in R if r["event_class"] == "severe_late"]
    rows = []
    for v in ["NVD CNA", "NVD NIST", "advisory"]:
        rows.append(["source of the first score (the class rule)", v,
                     D.c(f"events_prior.severe_late.first_score_source.{slug(v)}", sum(1 for r in sl if r["first_score_source"] == v), "count")])
    for v in SCORED:
        n = sum(1 for r in sl if r["scored_before"] == v)
        if n:
            rows.append(["sources with a score before mapping", v.split(" (")[0],
                         D.c(f"events_prior.severe_late.scored_before.{slug(v.split(' (')[0]).replace(',', '')}", n, "count")])
    hv = np.array([r["days_held_before_event"] for r in sl if r["days_held_before_event"] is not None])
    rows.append(["days the record held the vulnerability before mapping", "median",
                 D.c("events_prior.severe_late.days_held.median", float(np.percentile(hv, 50)) if len(hv) else None, "days")])
    D.table("Severe, mapped late: source of the score and days held before mapping (rows)", ["field", "value", "rows"], rows)
    # 4 prior case against all packages
    rng = np.random.default_rng(SEED)
    rows = []
    GRP = {}   # (class, case) -> (share, event-level 2.5 and 97.5 percentiles of the share), from the draws below
    for grp, sel in (("kev", lambda r: r["event_class"] == "kev"), ("severe_late", lambda r: r["event_class"] == "severe_late"),
                     ("both classes", lambda r: True)):
        ev = [r for r in R if sel(r) and r["prior_vintage"] == "V2023"]
        g = slug(grp)
        grp = LABEL.get(grp, grp)
        cs = np.array([r["case_v2023"] for r in ev], dtype=object)
        present = cs != ABSENT
        npres = int(present.sum())
        idx = rng.integers(0, len(ev), size=(DRAWS, len(ev))) if ev else None
        for cse in CASES + [ABSENT]:
            n_c = int((cs == cse).sum())
            bshare = base.get(cse, 0) / n_base if cse != ABSENT else None
            if cse != ABSENT:
                share = n_c / npres if npres else None
                ratio = share / bshare if (share is not None and bshare) else None
                if idx is not None and bshare:
                    num = (cs[idx] == cse).sum(axis=1)
                    den = present[idx].sum(axis=1)
                    rb = np.where(den > 0, num / np.maximum(den, 1), np.nan) / bshare
                    rb = rb[~np.isnan(rb)]
                    if g in ("kev", "severe_late"):   # the share's own percentiles, the same draws
                        sh_ = np.where(den > 0, num / np.maximum(den, 1), np.nan)
                        sh_ = sh_[~np.isnan(sh_)]
                        GRP[(g, cse)] = (share, float(np.percentile(sh_, 2.5)) if len(sh_) else None,
                                         float(np.percentile(sh_, 97.5)) if len(sh_) else None)
                    lo, hi = (np.percentile(rb, 2.5), np.percentile(rb, 97.5)) if len(rb) else (None, None)
                else:
                    lo = hi = None
                    # a case with no package in the base (or no event) still has its group share; its
                    # intervals are undefined; before, GRP had no entry and the group table stopped on a KeyError
                    # (a sensitivity table can put a KEV event in "not assessed", a case with no base package there)
                    if g in ("kev", "severe_late"):
                        GRP[(g, cse)] = (share, None, None)
            else:
                share = ratio = lo = hi = None
            rows.append([grp, cse, D.c(f"events_prior.case.{g}.{slug(cse)}.rows", n_c, "count"),
                         D.c(f"events_prior.case.{g}.{slug(cse)}.share_present", share, "share") if cse != ABSENT else "",
                         D.c(f"events_prior.case.base.{slug(cse)}.packages", base.get(cse, 0), "count") if cse != ABSENT else "",
                         D.c(f"events_prior.case.base.{slug(cse)}.share", bshare, "share") if cse != ABSENT else "",
                         (D.c(f"events_prior.case.{g}.{slug(cse)}.ratio", ratio, "stat") if cse != ABSENT else ""),
                         ((D.c(f"events_prior.case.{g}.{slug(cse)}.ratio_low", lo, "stat") + " to "
                           + D.c(f"events_prior.case.{g}.{slug(cse)}.ratio_high", hi, "stat")) if cse != ABSENT else "")])
        # The absent packages split by their state at V2023 (package_age; dependents at the V2023 snapshot)
        for lab, kk, n in absent_split(con, ev):
            rows.append([grp, lab, D.c(f"events_prior.case.{g}.absent.{kk}.rows", n[0], "count"), "",
                         "packages: " + D.c(f"events_prior.case.{g}.absent.{kk}.packages", n[1], "count"), "", "", ""])
        rows.append([grp, "events after `2023-12-31`", D.c(f"events_prior.case.{g}.events_v2023", len(ev), "count"),
                     "", D.c(f"events_prior.case.{g}.present", npres, "count") + " in the snapshot", "", "", ""])
        if g == "both_classes":
            # rows by the strength of the record at V2023, summed from the cases (manage and
            # monitor are strong, caution and learn weak) and held against the knowledge_class_v2023 field of the rows
            strong_rows = sum(int((cs == c).sum()) for c in ("manage", "monitor"))
            weak_rows = sum(int((cs == c).sum()) for c in ("caution", "learn"))
            na_rows = int((cs == "not assessed").sum())   # the young-silent rows, class not assessed
            kc = collections.Counter(r["knowledge_class_v2023"] for r in ev if r["case_v2023"] != ABSENT)
            print(f"CHECK both classes, strong (manage + monitor) {strong_rows}, weak (caution + learn) {weak_rows} and "
                  f"not assessed {na_rows} against knowledge_class_v2023 {dict(kc)} and present {npres}: "
                  f"{abs(strong_rows - kc.get('strong', 0)) + abs(weak_rows - kc.get('weak', 0)) + abs(na_rows - kc.get('not assessed', 0)) + abs(strong_rows + weak_rows + na_rows - npres)}")
            if (strong_rows != kc.get("strong", 0) or weak_rows != kc.get("weak", 0) or na_rows != kc.get("not assessed", 0)
                    or strong_rows + weak_rows + na_rows != npres):
                stop("strong, weak and not-assessed rows differ from the knowledge class of the rows or do not add to the present rows")
            ev_present_prior = [r for r in ev if r["case_v2023"] != ABSENT]
    rows.append(["all packages", "in the V2023 snapshot", "", "", D.c("events_prior.case.base.packages", n_base, "count"), "", "", ""])
    D.table("Prior case at V2023 of each event's package, beside all packages at V2023 (unit set all)",
            ["events", "case at V2023", "rows", "share of rows whose package was in the snapshot", "all packages in the case",
             "share of all packages", "ratio of the two shares", "ratio, 2.5 to 97.5 percentiles of resamples"], rows)
    D.md += ["", "The ratio divides the share of event rows in a case (among rows whose package was in the V2023 snapshot) by the "
             "share of all packages in that case. Resamples draw event rows with replacement (`1,000` draws, seed `42`). "
             "A description of where events fell, read after the fact. Undefined where a share has a zero denominator."]

    # Table 4 by group, KEV listings and severe late
    # links apart, each with the share of its events (in the snapshot) by case at V2023 and two intervals: event-level,
    # the share's percentiles over the same resamples of event rows as the ratio above (GRP, filled in the loop), and
    # package-level, drawing the group's packages with replacement and keeping every event of a drawn package (a generator
    # of its own, seed 42, drawn for the KEV group, then the severe group); the packages of each group beside it
    rng_pk = np.random.default_rng(SEED)
    grows, prow = [], []
    for g, cls in (("kev", "kev"), ("severe", "severe_late")):
        ev = [r for r in R if r["event_class"] == cls and r["prior_vintage"] == "V2023"]
        pk = sorted({r["package"] for r in ev})
        pki = {p: i for i, p in enumerate(pk)}
        M = np.zeros((len(pk), len(CASES) + 1))
        for r in ev:
            M[pki[r["package"]], CASES.index(r["case_v2023"]) if r["case_v2023"] in CASES else len(CASES)] += 1
        Mb = M[rng_pk.integers(0, len(pk), size=(DRAWS, len(pk)))].sum(axis=1)
        den = Mb[:, :len(CASES)].sum(axis=1)
        kg = f"events_prior.case.group.{g}"
        KEY_DESCRIPTIONS[f"{kg}.packages"] = f"packages of the {LABEL[cls]} events after 2023-12-31"
        KEY_DESCRIPTIONS[f"{kg}.packages_present"] = f"of them, packages in the V2023 snapshot"
        prow.append([LABEL[cls], D.c(f"{kg}.events_present", int(sum(1 for r in ev if r["case_v2023"] in CASES)), "count"),
                     D.c(f"{kg}.packages", len(pk), "count"),
                     D.c(f"{kg}.packages_present", int((M[:, :len(CASES)].sum(axis=1) > 0).sum()), "count"),
                     D.c(f"{kg}.largest_package.events_present", int(M[:, :len(CASES)].sum(axis=1).max()) if len(pk) else 0, "count")])
        for j, cse in enumerate(CASES):
            share, elo, ehi = GRP[(cls, cse)]
            plo, phi = Ru.package_level_interval(Mb, j, len(CASES))   # the one interval rule
            kc_ = f"{kg}.{slug(cse)}"
            grows.append([LABEL[cls], cse, D.c(f"{kc_}.share", share, "share"),
                          D.c(f"{kc_}.event_low", elo, "share") + " to " + D.c(f"{kc_}.event_high", ehi, "share"),
                          D.c(f"{kc_}.pkg_low", plo, "share") + " to " + D.c(f"{kc_}.pkg_high", phi, "share")])
    D.table("Table 4 by group: events after `2023-12-31` whose package was in the 2023 snapshot, by group",
            ["group", "events in the snapshot", "packages", "packages in the snapshot", "events of the package with the most"], prow)
    D.table("Table 4 by group: share of the group's events by case at V2023, event-level and package-level "
            "intervals (2.5 to 97.5 percentiles of `1,000` draws, seed `42`)",
            ["group", "case at V2023", "share of events", "event-level interval", "package-level interval"], grows)
    KEY_DESCRIPTIONS["events_prior.case.both_classes.strong.rows"] = (
        "event rows of both classes after 2023-12-31 whose package was in the manage or monitor case at V2023 (a strong "
        "record); the sum of events_prior.case.both_classes.manage.rows and .monitor.rows")
    KEY_DESCRIPTIONS["events_prior.case.both_classes.weak.rows"] = (
        "event rows of both classes after 2023-12-31 whose package was in the caution or learn case at V2023 (a weak "
        "record); the sum of events_prior.case.both_classes.caution.rows and .learn.rows")
    D.md += ["", "Both classes by the strength of the record at V2023: "
             + D.c("events_prior.case.both_classes.strong.rows", strong_rows, "count")
             + " rows whose package was in the manage or monitor case (strong) and "
             + D.c("events_prior.case.both_classes.weak.rows", weak_rows, "count")
             + " in the caution or learn case (weak); together they are the rows of both classes whose package was in "
             "the snapshot (table above)."]
    # the events present in the 2023 snapshot by examination at the 2023 cut-off, by package,
    # by event type; and the events and CVE-package pairs over all rows (Table R4.1's caption)
    P5 = ev_present_prior
    V23 = f"{Ru.V2023_SQL}"
    examined_v2023 = {r[0] for r in con.execute(
        f"with r as (select ghsa_id, commit_time, commit_sha, reviewed, withdrawn, affected_packages from {P('advisory_revisions')} "
        f"where commit_time <= {V23}), last as (select ghsa_id, withdrawn from r qualify row_number() over (partition by ghsa_id "
        f"order by commit_time desc, commit_sha desc) = 1), okg as (select ghsa_id from r group by 1 having bool_or(reviewed)) "
        f"select distinct lower(regexp_replace(p, '[-_.]+', '-', 'g')) from (select ghsa_id, unnest(affected_packages) as p from r) "
        f"where ghsa_id in (select ghsa_id from okg) and ghsa_id in (select ghsa_id from last where withdrawn is null)").fetchall()}
    exm = {c_: sum(1 for r in P5 if r["case_v2023"] == c_ and r["package"] in examined_v2023) for c_ in ("manage", "monitor")}
    pk_case = {c_: len({r["package"] for r in P5 if r["case_v2023"] == c_}) for c_ in CASES}
    pk_all = len({r["package"] for r in P5})
    mon = collections.Counter(r["package"] for r in P5 if r["case_v2023"] == "monitor")
    mon_top = sorted(mon.items(), key=lambda x: (-x[1], x[0]))[0] if mon else (None, 0)
    n_kev = sum(1 for r in P5 if r["event_class"] == "kev")
    n_late = sum(1 for r in P5 if r["event_class"] == "severe_late")
    pairs = len({(r["cve_id"], r["package"]) for r in R})
    bad52 = []
    if n_kev + n_late != len(P5):
        bad52.append("KEV plus late links differ from the present events")
    if sum(pk_case.values()) != pk_all:
        bad52.append("packages per case do not add to the distinct packages (a package in two cases)")
    if exm["manage"] + exm["monitor"] > strong_rows:
        bad52.append("examined events of the strong cases exceed the strong events")
    print(f"CHECK event keys (sums): {len(bad52)} {bad52}")
    if bad52:
        stop("; ".join(bad52))
    for k_, d_ in (("events_prior.case.both_classes.strong.examined_v2023.rows",
                    "events of both classes after 2023-12-31 in the manage or monitor case at V2023 whose package was named by a "
                    "reviewed advisory, not withdrawn at its last revision at or before 2023-12-31"),
                   ("events_prior.case.both_classes.manage.examined_v2023.rows", "the same, manage case only"),
                   ("events_prior.case.both_classes.monitor.examined_v2023.rows", "the same, monitor case only"),
                   ("events_prior.case.both_classes.packages", "distinct packages of the events of both classes present in the 2023 snapshot"),
                   ("events_prior.case.both_classes.monitor.largest_package.rows",
                    "events of the package with the most events in the monitor case at V2023"),
                   ("events_prior.case.both_classes.kev.rows", "KEV listings among the events present in the 2023 snapshot"),
                   ("events_prior.case.both_classes.severe_late.rows", "severe late links among the events present in the 2023 snapshot"),
                   ("events_prior.events.rows", "events of both classes, all rows of events_prior_state"),
                   ("events_prior.events.pairs", "distinct CVE-package pairs of the events of both classes")):
        KEY_DESCRIPTIONS[k_] = d_
    for c_ in CASES:
        KEY_DESCRIPTIONS[f"events_prior.case.both_classes.{c_}.packages"] = (
            f"distinct packages of the events of both classes in the {c_} case at V2023")
    D.md += ["", "Events present in the 2023 snapshot: "
             + D.c("events_prior.case.both_classes.strong.examined_v2023.rows", exm["manage"] + exm["monitor"], "count")
             + " of the strong-case rows had a package examined at the 2023 cut-off (manage "
             + D.c("events_prior.case.both_classes.manage.examined_v2023.rows", exm["manage"], "count") + ", monitor "
             + D.c("events_prior.case.both_classes.monitor.examined_v2023.rows", exm["monitor"], "count") + "); the rows fall on "
             + D.c("events_prior.case.both_classes.packages", pk_all, "count") + " packages ("
             + ", ".join(f"{c_} " + D.c(f"events_prior.case.both_classes.{c_}.packages", pk_case[c_], "count") for c_ in CASES)
             + "); the package with the most monitor rows, " + str(mon_top[0]) + ", has "
             + D.c("events_prior.case.both_classes.monitor.largest_package.rows", mon_top[1], "count") + "; KEV listings "
             + D.c("events_prior.case.both_classes.kev.rows", n_kev, "count") + ", severe late links "
             + D.c("events_prior.case.both_classes.severe_late.rows", n_late, "count") + ". All rows: "
             + D.c("events_prior.events.rows", len(R), "count") + " events on "
             + D.c("events_prior.events.pairs", pairs, "count") + " CVE-package pairs."]
    # 5 days held
    rows = []
    for c in CLASSES:
        v = np.array([r["days_held_before_event"] for r in R if r["event_class"] == c and r["days_held_before_event"] is not None])
        nn = sum(1 for r in R if r["event_class"] == c and r["days_held_before_event"] is None)
        q = (lambda p: float(np.percentile(v, p))) if len(v) else (lambda p: None)
        rows.append([LABEL[c], D.c(f"events_prior.held.{c}.n", len(v), "count"), D.c(f"events_prior.held.{c}.no_revision", nn, "count"),
                     D.c(f"events_prior.held.{c}.not_positive", int((v <= 0).sum()), "count"),
                     D.c(f"events_prior.held.{c}.min", float(v.min()) if len(v) else None, "days"),
                     D.c(f"events_prior.held.{c}.p25", q(25), "days"), D.c(f"events_prior.held.{c}.median", q(50), "days"),
                     D.c(f"events_prior.held.{c}.p75", q(75), "days"), D.c(f"events_prior.held.{c}.max", float(v.max()) if len(v) else None, "days")])
    # the KEV listings of kind unknown known, split by when the first advisory of the vulnerability was
    # published: on or after the listing date (days held not positive), or before it without naming the package the day
    # before; every listing with days held not positive is of kind unknown known (checked by the count beside)
    uk = [r for r in R if r["event_class"] == "kev" and r["kind"] == "unknown known"]
    uk_after = sum(1 for r in uk if r["days_held_before_event"] is not None and r["days_held_before_event"] <= 0)
    uk_before = sum(1 for r in uk if r["days_held_before_event"] is not None and r["days_held_before_event"] > 0)
    np_other = sum(1 for r in R if r["event_class"] == "kev" and r["kind"] != "unknown known"
                   and r["days_held_before_event"] is not None and r["days_held_before_event"] <= 0)
    KEY_DESCRIPTIONS["events_prior.kev.unknown_known.advisory_on_or_after_listing"] = (
        "KEV listings of kind unknown known whose first advisory was published on or after the KEV listing date; "
        "the same listings as events_prior.held.kev.not_positive, as no listing of another kind has its first advisory then")
    KEV_D2 = ("KEV listings of kind unknown known whose advisory was published before the KEV listing date but did not "
              "name the package on the day before; with the listings of "
              "events_prior.kev.unknown_known.advisory_on_or_after_listing they make events_prior.kinds.kev.unknown_known")
    KEY_DESCRIPTIONS["events_prior.kev.unknown_known.advisory_before_listing_not_naming_package"] = KEV_D2
    KEY_DESCRIPTIONS["events_prior.kev.not_positive_other_kinds"] = (
        "KEV listings of a kind other than unknown known whose first advisory was published on or after the listing date")
    D.md += ["", "KEV listings of kind unknown known: "
             + D.c("events_prior.kev.unknown_known.advisory_on_or_after_listing", uk_after, "count")
             + " with the first advisory published on or after the listing date, "
             + D.c("events_prior.kev.unknown_known.advisory_before_listing_not_naming_package", uk_before, "count")
             + " with an advisory published before it that did not name the package the day before; listings of another "
             "kind with the first advisory on or after the listing date: "
             + D.c("events_prior.kev.not_positive_other_kinds", np_other, "count") + "."]
    D.table("Days the record held the vulnerability before the event (event day minus the first revision of any advisory "
            "carrying the CVE; raw values)", ["class", "rows", "rows with no revision", "rows with the first revision on or "
                                              "after the event day", "minimum", "25th percentile", "median", "75th percentile",
                                              "maximum"], rows)
    D.md += ["", "## Population", "", "Rows of `events_prior_state`: every KEV entry at or before V2026 whose CVE is carried by an "
             "advisory naming a PyPI package (all such CVEs are rows; check in `scripts/33_events_prior_state.py`), and every (CVE, "
             "package) of `measures_advisory` meeting the severe_late rule. Not measured: KEV CVEs of PyPI packages without a "
             "GitHub advisory; the prior NVD scoring of CVEs whose raw NVD history was not fetched (the refetch deferred; "
             "counted above as not readable); GitHub's own severity label.", "",
             "Generated from build_log: " + t27.coverage(["events_prior_state", "case_v2023", "never_examined", "measures_advisory",
                                                           "advisory_revisions", "advisories_latest", "kev", "nvd_cve",
                                                           "package_age", "dependents"])]
    bad = D.bad_displays()
    print("\n".join(D.md))
    print(f"CHECK display strings differing from their values: {bad} [{'ok' if not bad else 'FAIL'}]")
    # full event list
    E = KeyDoc()
    E.md += ["# Event list", "", f"Written by {SCRIPT}. Every row of `events_prior_state`, by class and event day. Days held: "
             "event day minus the first revision of any advisory carrying the CVE (negative when that revision came after the "
             "event). Each number is a key `events_prior.event.*`."]
    rows = []
    for r in R:
        k = f"events_prior.event.{r['event_class']}.{r['cve_id']}.{r['package']}"
        rows.append([LABEL[r["event_class"]], r["cve_id"], r["package"], str(r["event_day"]), r["kind"], r["mapped_before"],
                     r["scored_before"].split(" (")[0], r["score_category_before"], r["case_v2023"] or "no prior vintage",
                     {True: "yes", False: "no", None: ""}[r["never_examined_v2023"]],
                     {True: "yes", False: "no"}[r["first_advisory_for_package"]],
                     E.c(f"{k}.days_held", r["days_held_before_event"], "days")])
    E.table("Events", ["class", "CVE", "package", "event day", "kind", "mapped before", "scored before", "score category before",
                       "case at V2023", "never examined at V2023", "first advisory for the package", "days held"], rows)
    bad += E.bad_displays()
    if bad:
        stop("check failed")
    built_at = dt.datetime.now(UTC).isoformat()
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [D, E] for c in _d.cells], SCRIPT, a.table_out))
    if a.check:   # every printed key against the registry's newest value; nothing written
        sys.exit(check_keydocs([D, E], SCRIPT))
    new, ver = D.write(MD, CSV, "events_prior_state", SCRIPT, built_at)
    new2, ver2 = E.write(EV_MD, EV_CSV, "events_prior_state", SCRIPT, built_at)
    print(f"registry: {new + new2} keys appended, {ver + ver2} versioned; written {MD.name} ({MD.stat().st_size:,} B), "
          f"{EV_MD.name} ({EV_MD.stat().st_size:,} B)")
    con.close()
    disk_report(sum(p.stat().st_size for p in (MD, CSV, EV_MD, EV_CSV)))


if __name__ == "__main__":
    main()
