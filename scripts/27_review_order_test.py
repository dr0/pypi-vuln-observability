"""The decision test at V2023 with baselines, and three sensitivity runs.

Run:   python -B scripts\\27_review_order_test.py
Check: ... --check   (recompute and run the checks below; writes nothing)
Force: ... --force   (overwrite review_order_test.parquet, results/REVIEW_ORDER_TEST.md, results/review_order_test.csv)

A test of review orders, not reported in the paper (Part R9): a maker who can review N components
asks which rule for choosing them first captured more of the unresolved exposure that shocks
brought in 2024 to 2026. It compares review orders on what happened; a null is a result.

Rules (review_order_test), all from V2023 data, ties broken by package name:
  R1 reach (largest first); R2 age (oldest first, unknown age last); R3 advisory count (most first);
  R4 random (seed 42, 1,000 draws: mean and the 2.5 and 97.5 percentiles); R5 the cautionary rule
  (weak knowledge class first, then strong, by reach within each class).
  The sensitivity runs (a), (b) and (c) each draw from a generator of their own (seeds 43, 44, 45:
  SEED_SENS_A, SEED_SENS_B, SEED_SENS_C); the base run keeps seed 42.
Budgets N = 50, 100, 250, 500, capped at the unit count. Endpoints: e_map, e_score_any, e_score_nist
(dependent-days at reach V2023). Outcome per rule and budget: the share of the unit set's total
held by the N units, the shocks and KEV entries among them, the unresolved exposure per shock.
Per-case view: units, shocks, unresolved exposure per shock (mean and median, bootstrap
intervals over units, 1,000 resamples, seed 42) for caution against manage, and the
Mann-Whitney U statistic of the per-shock e_map of the two cases.
Sensitivity runs: (a) unit set "all" (learn and monitor exist); (b) shocks counted as
advisories instead of CVEs (p90); (c) the knowledge class without the never-examined
component (p90).
Speed: each rule is one ordering array; outcomes at every budget are cumulative sums; the
1,000 random draws are one matrix of index draws; the bootstrap is vectorised.

Checks that must be 0:
  - shares above 1 or below 0
  - display strings that differ from their values
  - duplicate keys
  - R1 to R5 at a budget equal to the unit count with a share other than 1 (when the total is not 0)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import missing_input, require_inputs  # noqa: E402  (one line for a missing input)
from study_common import (  # noqa: E402
    PARQUET, RESULTS, UTC, append_build_log, current_build_log, disk_report, duck, read_build_log,
    register_cells, register_view, stop, table_fingerprint,
)

SCRIPT = "scripts/27_review_order_test.py"
TABLE = "review_order_test"
OUT = PARQUET / f"{TABLE}.parquet"
MD = RESULTS / "REVIEW_ORDER_TEST.md"
CSV = RESULTS / "review_order_test.csv"
BUDGETS = [50, 100, 250, 500]
ENDPOINTS = ["e_map", "e_score_any", "e_score_nist"]
RULES = ["R1 reach", "R2 age", "R3 advisory count", "R4 random", "R5 cautionary"]
DRAWS, SEED = 1000, 42
# each sensitivity run draws from a generator of its own, seeded from the constant written here,
# so the base run's draws (unit sets p90, p99, top1000 on SEED, in that order) do not depend on any variant, and a
# variant added or changed later moves only its own random draws and bootstrap resamples
SEED_SENS_A, SEED_SENS_B, SEED_SENS_C = 43, 44, 45
FULL_BUDGET_FAILS: list = []
START, END = "2024-01-01 00:00:00+00", f"{Ru.V2026_TXT}"


from study_common import KEY_DESCRIPTIONS, read_table  # noqa: E402  (KEY_DESCRIPTIONS)


def P(t: str) -> str:
    """The table's read_parquet expression after its content checksum is compared with build_log."""
    return read_table(t)


def fmt(v, unit):
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return "undefined"
    if unit == "share":
        return f"{100 * v:.2f}%"
    if unit == "dependent-days":
        return f"{v:,.0f}"
    if unit == "stat":
        return f"{v:,.1f}"
    if unit == "p":
        return f"{v:.4f}"
    return f"{int(v):,}"


class Doc:
    def __init__(self):
        self.cells, self.md, self.rows = [], [], []

    def c(self, key, value, unit):
        value = None if value is None or (isinstance(value, float) and np.isnan(value)) else float(value) if unit != "count" else int(value)
        d = fmt(value, unit)
        if value is not None:
            self.cells.append((key, value, unit, d))
        return d

    def table(self, title, header, rows):
        self.md += ["", f"### {title}", "", "| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
        self.md += ["| " + " | ".join(r) + " |" for r in rows]


def units(con, unit_set, without_ne=False):
    q = (f"select package, reach, epoch(first_upload_time) as up, n_advisories, "
         f"{'case when ' + Ru.slow_link_sql('median_review_lag_days') + ' or n_widened_ranges > 0 or n_unscored_30d_any > 0 then 1 else 0 end' if without_ne else '(knowledge_class = ' + chr(39) + 'weak' + chr(39) + ')::int'} as weak, "
         f"material_exposure from {P('case_v2023')} where unit_set = '{unit_set}' order by package")
    r = con.execute(q).fetchnumpy()
    return r


def aggregates(con, unit_set, pkgs, by_advisory=False):
    """Per unit (in the order of pkgs): shocks, KEV, sums of the three endpoints, rows with a score."""
    if by_advisory:
        src = (f"select m.package, 1 as one, false as kev, c.reach * least(m.w_map_eff_days, m.horizon_days) as e_map, "
               f"c.reach * m.w_unscored_any_days as e_score_any, c.reach * m.w_unscored_nist_days as e_score_nist "
               f"from {P('measures_advisory')} m join {P('case_v2023')} c on c.package = m.package and c.unit_set = '{unit_set}' "
               f"where m.t_pub >= timestamptz '{START}' and m.t_pub <= timestamptz '{END}'")
    else:
        src = (f"select s.package, 1 as one, s.kev, s.e_map, s.e_score_any, s.e_score_nist from {P('shocks')} s "
               f"join {P('case_v2023')} c on c.package = s.package and c.unit_set = '{unit_set}'")
    rows = con.execute(f"select package, sum(one), count(*) filter (where kev), coalesce(sum(e_map), 0), "
                       f"coalesce(sum(e_score_any), 0), coalesce(sum(e_score_nist), 0), count(e_score_any), count(e_score_nist) "
                       f"from ({src}) group by 1").fetchall()
    idx = {p: i for i, p in enumerate(pkgs)}
    A = np.zeros((len(pkgs), 8))
    for r in rows:
        A[idx[r[0]], :7] = r[1:]
    shock_rows = con.execute(f"select package, e_map from ({src})").fetchall()
    return A, shock_rows


def orderings(U, without_ne=False):
    n = len(U["package"])
    name_rank = np.argsort(np.argsort(U["package"]))      # ties by name
    up = np.ma.filled(np.ma.asarray(U["up"]).astype(float), np.nan)
    up = np.where(np.isnan(up), np.inf, up)
    return {"R1 reach": np.lexsort((name_rank, -U["reach"])),
            "R2 age": np.lexsort((name_rank, up)),
            "R3 advisory count": np.lexsort((name_rank, -U["n_advisories"])),
            "R5 cautionary": np.lexsort((name_rank, -U["reach"], -U["weak"]))}


def outcomes(order, A, budgets, totals):
    """Cumulative outcomes of one ordering at each budget."""
    cs = np.cumsum(A[order], axis=0)
    out = {}
    for N in budgets:
        v = cs[N - 1]
        out[N] = {"shocks": v[0], "kev": v[1], "e_map": v[2], "e_score_any": v[3], "e_score_nist": v[4],
                  "n_any": v[5], "n_nist": v[6]}
        for e in ENDPOINTS:
            out[N][f"share_{e}"] = v[ENDPOINTS.index(e) + 2] / totals[e] if totals[e] else None
    return out


def random_outcomes(A, budgets, totals, rng):
    n = A.shape[0]
    nmax = max(budgets)
    idx = np.stack([rng.choice(n, size=nmax, replace=False) for _ in range(DRAWS)])   # draws x nmax
    cs = np.cumsum(A[idx], axis=1)                                                  # draws x nmax x 8
    out = {}
    for N in budgets:
        v = cs[:, N - 1, :]
        o = {}
        for j, k in enumerate(["shocks", "kev", "e_map", "e_score_any", "e_score_nist", "n_any", "n_nist"]):
            o[k] = (v[:, j].mean(), np.percentile(v[:, j], 2.5), np.percentile(v[:, j], 97.5))
        for e in ENDPOINTS:
            sh = v[:, ENDPOINTS.index(e) + 2] / totals[e] if totals[e] else np.full(DRAWS, np.nan)
            o[f"share_{e}"] = (sh.mean(), np.percentile(sh, 2.5), np.percentile(sh, 97.5))
        out[N] = o
    return out


def per_shock(num, den):
    return None if not den else num / den


def run_set(D, con, label, tag, unit_set, rng, endpoints=ENDPOINTS, by_advisory=False, without_ne=False, rows_out=None):
    U = units(con, unit_set, without_ne)
    pkgs = list(U["package"])
    A, shock_rows = aggregates(con, unit_set, pkgs, by_advisory)
    n = len(pkgs)
    budgets = sorted({min(N, n) for N in BUDGETS})
    totals = {e: A[:, ENDPOINTS.index(e) + 2].sum() for e in ENDPOINTS}
    print(f"[{label}] units {n:,}; shocks {A[:, 0].sum():,.0f}; KEV {A[:, 1].sum():,.0f}; totals "
          + ", ".join(f"{e} {totals[e]:,.0f}" for e in ENDPOINTS) + f"; budgets {budgets}")
    print(f"  raw per-unit shocks (units with at least one {int((A[:, 0] > 0).sum()):,}): max {A[:, 0].max():,.0f}; "
          f"per-unit e_map p50 {np.percentile(A[:, 2], 50):,.1f}, p99 {np.percentile(A[:, 2], 99):,.1f}, max {A[:, 2].max():,.1f}")
    ords = orderings(U, without_ne)
    res = {r: outcomes(o, A, budgets, totals) for r, o in ords.items()}
    if n in budgets:     # check: every rule at a budget equal to the unit count holds the whole total
        for r in res:
            for e in endpoints:
                sh = res[r][n][f"share_{e}"]
                if sh is not None and abs(sh - 1) > 1e-9:
                    FULL_BUDGET_FAILS.append((label, r, e, sh))
    rnd = random_outcomes(A, budgets, totals, rng)
    k0 = f"review_order_test.{tag}"
    for e in endpoints:
        rows = []
        for r in RULES:
            for N in budgets:
                kk = f"{k0}.{e}.{r.split()[0]}.N{N}"
                if r == "R4 random":
                    o = rnd[N]
                    share = o[f"share_{e}"]
                    cnt = o["n_any" if e == "e_score_any" else "n_nist" if e == "e_score_nist" else "shocks"]
                    eps = per_shock(o[e][0], cnt[0])
                    row = [r, f"{N:,}" if False else D.c(f"{kk}.budget", N, "count"), D.c(f"{kk}.share", share[0], "share"),
                           D.c(f"{kk}.share_low", share[1], "share") + " to " + D.c(f"{kk}.share_high", share[2], "share"),
                           D.c(f"{kk}.shocks", cnt[0], "stat"), D.c(f"{kk}.kev", o["kev"][0], "stat"),
                           D.c(f"{kk}.exposure_per_shock", eps, "dependent-days")]
                    if rows_out is not None:
                        rows_out.append((label, e, r, N, share[0], share[1], share[2], cnt[0], o["kev"][0], eps))
                else:
                    o = res[r][N]
                    cnt = o["n_any" if e == "e_score_any" else "n_nist" if e == "e_score_nist" else "shocks"]
                    eps = per_shock(o[e], cnt)
                    row = [r, D.c(f"{kk}.budget", N, "count"), D.c(f"{kk}.share", o[f"share_{e}"], "share"), "",
                           D.c(f"{kk}.shocks", cnt, "count"), D.c(f"{kk}.kev", o["kev"], "count"),
                           D.c(f"{kk}.exposure_per_shock", eps, "dependent-days")]
                    if rows_out is not None:
                        rows_out.append((label, e, r, N, o[f"share_{e}"], None, None, cnt, o["kev"], eps))
                rows.append(row)
        cnt_name = {"e_map": "shocks", "e_score_any": "shocks with a score record", "e_score_nist": "shocks with a score record"}[e]
        D.table(f"{label}, endpoint {e}", ["rule", "budget (components reviewed)", "share of the unit set's unresolved exposure",
                                          "R4 interval (2.5 to 97.5 percent of draws)", f"{cnt_name} among them",
                                          "KEV entries among them", "unresolved exposure per shock (dependent-days)"], rows)
        tot_rows = [[e, D.c(f"{k0}.{e}.total", totals[e], "dependent-days"), D.c(f"{k0}.{e}.units", n, "count"),
                     D.c(f"{k0}.{e}.shocks_total", A[:, 0].sum(), "count")]]
        D.table(f"{label}, endpoint {e}, population", ["endpoint", "total unresolved exposure (dependent-days)", "units",
                                                      "shocks"], tot_rows)
    return U, A, shock_rows


def case_view(D, con, label, tag, unit_set, rng, without_ne=False):
    from scipy.stats import mannwhitneyu
    U = units(con, unit_set, without_ne)
    if without_ne:
        cases = np.where(U["material_exposure"], np.where(U["weak"] == 1, "caution", "manage"),
                         np.where(U["weak"] == 1, "learn", "monitor"))
    else:
        cases = np.array([c for c in con.execute(f"select \"case\" from {P('case_v2023')} where unit_set = '{unit_set}' "
                                                 f"order by package").fetchnumpy()["case"]])
    shock_rows = con.execute(f"select s.package, s.e_map from {P('shocks')} s join {P('case_v2023')} c "
                             f"on c.package = s.package and c.unit_set = '{unit_set}'").fetchall()
    pidx = {p: i for i, p in enumerate(U["package"])}
    per_unit = [[] for _ in range(len(U["package"]))]
    for p, e in shock_rows:
        per_unit[pidx[p]].append(e)
    rows, by_case = [], {}
    for cs in ["caution", "manage", "learn", "monitor"]:
        ids = np.where(cases == cs)[0]
        if len(ids) == 0:
            continue
        vals = np.concatenate([np.array(per_unit[i]) for i in ids if per_unit[i]]) if any(per_unit[i] for i in ids) else np.array([])
        by_case[cs] = vals
        nsh = np.array([len(per_unit[i]) for i in ids])
        sm = np.array([sum(per_unit[i]) for i in ids])
        # bootstrap over units: mean per shock = sum / count of the resampled units; median from the pooled shocks
        B = rng.integers(0, len(ids), size=(DRAWS, len(ids)))
        tot_s, tot_n = sm[B].sum(axis=1), nsh[B].sum(axis=1)
        means = np.where(tot_n > 0, tot_s / np.maximum(tot_n, 1), np.nan)
        meds = []
        lists = [np.array(per_unit[i]) for i in ids]
        for b in range(DRAWS):
            pooled = [lists[j] for j in B[b] if len(lists[j])]
            meds.append(np.median(np.concatenate(pooled)) if pooled else np.nan)
        meds = np.array(meds)
        k = f"review_order_test.{tag}.case.{cs}"
        mean = vals.mean() if len(vals) else None
        med = float(np.median(vals)) if len(vals) else None
        rows.append([cs, D.c(f"{k}.units", len(ids), "count"), D.c(f"{k}.units_with_shock", int((nsh > 0).sum()), "count"),
                     D.c(f"{k}.shocks", int(nsh.sum()), "count"),
                     D.c(f"{k}.mean_exposure_per_shock", mean, "dependent-days"),
                     D.c(f"{k}.mean_low", np.nanpercentile(means, 2.5) if np.isfinite(means).any() else None, "dependent-days")
                     + " to " + D.c(f"{k}.mean_high", np.nanpercentile(means, 97.5) if np.isfinite(means).any() else None, "dependent-days"),
                     D.c(f"{k}.median_exposure_per_shock", med, "dependent-days"),
                     D.c(f"{k}.median_low", np.nanpercentile(meds, 2.5) if np.isfinite(meds).any() else None, "dependent-days")
                     + " to " + D.c(f"{k}.median_high", np.nanpercentile(meds, 97.5) if np.isfinite(meds).any() else None, "dependent-days")])
    D.table(f"{label}, per case", ["case", "units", "units with a shock", "shocks", "mean unresolved exposure per shock (dependent-days)",
                                   "bootstrap interval of the mean", "median unresolved exposure per shock",
                                   "bootstrap interval of the median"], rows)
    if len(by_case.get("caution", [])) and len(by_case.get("manage", [])):
        u = mannwhitneyu(by_case["caution"], by_case["manage"], alternative="two-sided")
        D.table(f"{label}, Mann-Whitney test of per-shock e_map, caution against manage",
                ["comparison", "U statistic", "shocks in caution", "shocks in manage", "two-sided p-value"],
                [["caution against manage", D.c(f"review_order_test.{tag}.case.mwu_u", float(u.statistic), "stat"),
                  D.c(f"review_order_test.{tag}.case.mwu_n_caution", len(by_case["caution"]), "count"),
                  D.c(f"review_order_test.{tag}.case.mwu_n_manage", len(by_case["manage"]), "count"),
                  D.c(f"review_order_test.{tag}.case.mwu_p", float(u.pvalue), "p")]])


def coverage(names):
    rows = [r for r in read_build_log() if not r["restored"]]
    cur = {r["table"]: r for r in rows}
    bld = {r["table"]: r for r in rows if r["checksum_kind"] != "content"}
    return "; ".join(f"{t} built {bld[t]['built_at']:%Y-%m-%d %H:%M} UTC by {bld[t]['script']}, content checksum "
                     f"{cur[t].get('checksum_content')}" for t in names if t in bld)


def step_51_100(D, U, A):
    """The packages ranked 51 to 100 by R1 (reach, ties by name) in the p90 unit set carry R1's e_map
    share from budget 50 to budget 100; the largest of them by e_map, its rank and its share of the unit set's e_map total,
    and the share of the three largest. Same ordering and aggregates as run_set; no random draw (rng untouched)."""
    o = orderings(U)["R1 reach"]
    tot = A[:, 2].sum()
    pos = sorted(range(50, min(100, len(o))), key=lambda i: (-A[o[i], 2], i))
    top = pos[:3]
    names = [str(U["package"][o[i]]) for i in top]
    k = "review_order_test.p90.e_map.R1.ranks51_100"
    KEY_DESCRIPTIONS[f"{k}.largest.share"] = ("share of the p90 unit set's e_map total held by the package with the largest "
                                              "e_map among those ranked 51 to 100 by R1 (reach at V2023, ties by name)")
    KEY_DESCRIPTIONS[f"{k}.largest.rank"] = "R1 rank (reach at V2023, ties by name) of that package in the p90 unit set"
    KEY_DESCRIPTIONS[f"{k}.top3.share"] = ("share of the p90 unit set's e_map total held by the three packages with the "
                                           "largest e_map among those ranked 51 to 100 by R1")
    KEY_DESCRIPTIONS[f"{k}.share"] = ("share of the p90 unit set's e_map total held by the packages ranked 51 to 100 by R1; "
                                      "R1's share at budget 100 minus its share at budget 50")
    D.md += ["", "Packages ranked `51` to `100` by R1, endpoint e_map: together "
             + D.c(f"{k}.share", sum(A[o[i], 2] for i in range(50, min(100, len(o)))) / tot if tot else None, "share")
             + " of the unit set's total; the largest, " + names[0] + " at rank "
             + D.c(f"{k}.largest.rank", top[0] + 1, "count") + ", held "
             + D.c(f"{k}.largest.share", A[o[top[0]], 2] / tot if tot else None, "share")
             + "; with " + names[1] + " and " + names[2] + " the three held "
             + D.c(f"{k}.top3.share", sum(A[o[i], 2] for i in top) / tot if tot else None, "share") + "."]


def step_never_examined_split(D, con, U, A):
    """In the p90 unit set, the caution units split into never examined and examined
    with a gap (case_v2023.never_examined), with their shocks and the second's share of the e_map total; the largest R1
    rank (reach, ties by name) among R5's first 50; the manage units with no examining advisory at the 2023 cut-off (a
    reviewed advisory, not withdrawn at its last revision by then, naming the package at any revision), which the
    five-year rule placed there, and their shocks. Same orderings and aggregates as run_set; no draw."""
    pk = [str(p) for p in U["package"]]
    info = {r[0]: (r[1], bool(r[2]), r[3]) for r in con.execute(
        f"select package, \"case\", never_examined, age_years from {P('case_v2023')} where unit_set = 'p90'").fetchall()}
    V23 = f"{Ru.V2023_SQL}"
    examined = {r[0] for r in con.execute(
        f"with r as (select ghsa_id, commit_time, commit_sha, reviewed, withdrawn, affected_packages from {P('advisory_revisions')} "
        f"where commit_time <= {V23}), last as (select ghsa_id, withdrawn from r qualify row_number() over (partition by ghsa_id "
        f"order by commit_time desc, commit_sha desc) = 1), okg as (select ghsa_id from r group by 1 having bool_or(reviewed)) "
        f"select distinct lower(regexp_replace(p, '[-_.]+', '-', 'g')) from (select ghsa_id, unnest(affected_packages) as p from r) "
        f"where ghsa_id in (select ghsa_id from okg) and ghsa_id in (select ghsa_id from last where withdrawn is null)").fetchall()}
    tot = A[:, 2].sum()
    ne = np.array([info[p][0] == "caution" and info[p][1] for p in pk])
    gap = np.array([info[p][0] == "caution" and not info[p][1] for p in pk])
    young = np.array([info[p][0] == "manage" and p not in examined for p in pk])
    old_young = [p for p, y in zip(pk, young) if y and not (info[p][2] is not None and info[p][2] < 5)]
    if old_young:
        stop(f"manage units with no examining advisory at the 2023 cut-off and an age of five years or more: {old_young[:5]}")
    o = orderings(U)
    r1_rank = {j: i + 1 for i, j in enumerate(o["R1 reach"])}
    max_rank = max(r1_rank[j] for j in o["R5 cautionary"][:50])
    k = "review_order_test.p90"
    for key, desc in ((f"{k}.units.caution.never_examined", "p90 units of the caution case never examined at V2023"),
                      (f"{k}.units.caution.examined_with_gap", "p90 units of the caution case examined with a gap at V2023"),
                      (f"{k}.shocks.caution.never_examined", "shocks of 2024 to 2026 of those never-examined units"),
                      (f"{k}.shocks.caution.examined_with_gap", "shocks of 2024 to 2026 of those examined-with-a-gap units"),
                      (f"{k}.e_map.caution.examined_with_gap.share", "share of the p90 unit set's e_map total held by the "
                       "caution units examined with a gap"),
                      (f"{k}.e_map.R5.N50.max_reach_rank", "largest R1 rank (reach at V2023, ties by name) among the first 50 "
                       "packages of R5"),
                      (f"{k}.units.manage.young_silent_v2023", "p90 units of the manage case with no examining advisory at the 2023 "
                       "cut-off, so first uploaded less than five years before it"),
                      (f"{k}.shocks.manage.young_silent_v2023", "shocks of 2024 to 2026 of those units")):
        KEY_DESCRIPTIONS[key] = desc
    D.md += ["", "unit set p90, endpoint e_map: caution units never examined "
             + D.c(f"{k}.units.caution.never_examined", int(ne.sum()), "count") + " with "
             + D.c(f"{k}.shocks.caution.never_examined", int(A[ne, 0].sum()), "count") + " shocks; examined with a gap "
             + D.c(f"{k}.units.caution.examined_with_gap", int(gap.sum()), "count") + " with "
             + D.c(f"{k}.shocks.caution.examined_with_gap", int(A[gap, 0].sum()), "count") + " shocks and "
             + D.c(f"{k}.e_map.caution.examined_with_gap.share", A[gap, 2].sum() / tot if tot else None, "share")
             + " of the e_map total; the largest reach rank among R5's first `50`: "
             + D.c(f"{k}.e_map.R5.N50.max_reach_rank", max_rank, "count") + "; manage units with no examining advisory at "
             "the `2023` cut-off: " + D.c(f"{k}.units.manage.young_silent_v2023", int(young.sum()), "count") + " with "
             + D.c(f"{k}.shocks.manage.young_silent_v2023", int(A[young, 0].sum()), "count") + " shocks."]


def step_young_silent_variants(D, con, U, A):
    """Two variants of the p90 test, after every
    draw above (no draw here). Young silent as weak: the weak class with the young silent units of case_v2023 (no
    examining advisory, first upload less than five years before the 2023 cut-off) added; R5 reorders; R1 and R3 do not
    read the class. Leave-out: the 1, 5 and 10 units with the largest exposure on the any-source scoring outcome
    (ties by name) removed from the unit set and from all three outcomes; R1, R3, R5 rerun. Sizes 50, 100, 250."""
    sizes, rules = [50, 100, 250], ["R1 reach", "R3 advisory count", "R5 cautionary"]
    pk = [str(p) for p in U["package"]]
    ys = {r[0] for r in con.execute(f"select package from {P('case_v2023')} where unit_set = 'p90' and young_silent").fetchall()}
    young = np.array([p in ys for p in pk])

    def run(Ux, Ax):
        totals = {e: Ax[:, ENDPOINTS.index(e) + 2].sum() for e in ENDPOINTS}
        o = orderings(Ux)
        return {r: outcomes(o[r], Ax, sizes, totals) for r in rules}, totals

    base, totals = run(U, A)
    U1 = dict(U)
    U1["weak"] = np.where(young, 1, U["weak"])
    c1, _ = run(U1, A)
    k = "review_order_test.p90.young_weak"
    KEY_DESCRIPTIONS[f"{k}.weak_share"] = ("share of the p90 unit set in the weak class when the young silent units are "
                                           "added to it (a sensitivity of the test of review orders)")
    KEY_DESCRIPTIONS[f"{k}.units_added"] = "young silent p90 units not weak under the rule as run, added to the weak class"
    rows = []
    for e in ENDPOINTS:
        for r in rules:
            for N in sizes:
                kb = f"review_order_test.p90.{e}.{r.split()[0]}.N{N}.share"   # registered by run_set above; printed with its marker
                rows.append([e, f"`{r.split()[0]}`", f"`{N}`", fmt(base[r][N][f"share_{e}"], "share") + f"<!--k:{kb}-->",
                             D.c(f"{k}.{r.split()[0]}.{e}.N{N}.share", c1[r][N][f"share_{e}"], "share")])
    D.md += ["", "## Young silent units as weak, unit set p90", "",
             "Weak share of the unit set under the rule as run " + D.c("review_order_test.p90.weak_share", float(U["weak"].mean()), "share")
             + "; with the young silent units added " + D.c(f"{k}.weak_share", float(U1["weak"].mean()), "share") + " ("
             + D.c(f"{k}.units_added", int((young & (U["weak"] == 0)).sum()), "count") + " units added)."]
    D.table("Young silent as weak: share captured, rule as run against young silent as weak", ["outcome", "rule", "N", "as run",
                                                                                     "young silent as weak"], rows)
    order_any = np.lexsort((np.argsort(np.argsort(np.array(pk))), -A[:, 3]))
    rows, rem = [], []
    for kk in (1, 5, 10):
        drop = set(order_any[:kk].tolist())
        mask = np.array([i not in drop for i in range(len(pk))])
        Uk = {c: (v[mask] if np.ma.isMaskedArray(v) else np.asarray(v)[mask]) for c, v in U.items()}
        ck, tk = run(Uk, A[mask])
        for e in ENDPOINTS:
            for r in rules:
                for N in sizes:
                    rows.append([f"`{kk}`", e, f"`{r.split()[0]}`", f"`{N}`",
                                 D.c(f"review_order_test.p90.leaveout.k{kk}.{r.split()[0]}.{e}.N{N}.share", ck[r][N][f"share_{e}"], "share")])
        rem.append([f"`{kk}`", D.c(f"review_order_test.p90.leaveout.k{kk}.units", int(mask.sum()), "count")]
                   + [D.c(f"review_order_test.p90.leaveout.k{kk}.{e}.removed_share", 1 - tk[e] / totals[e] if totals[e] else None, "share")
                      for e in ENDPOINTS])
    named = []
    for rank, i in enumerate(order_any[:10], 1):
        u = f"review_order_test.p90.leaveout.unit.{rank}"
        named.append([f"`{rank}`", pk[i], D.c(f"{u}.reach", int(U["reach"][i]), "count"), "weak" if U["weak"][i] else "strong",
                      D.c(f"{u}.share_any", A[i, 3] / totals["e_score_any"], "share"),
                      D.c(f"{u}.share_map", A[i, 2] / totals["e_map"], "share"), D.c(f"{u}.shocks", int(A[i, 0]), "count")])
    D.md += ["", "## Leave-out, unit set p90"]
    D.table("Leave-out: units removed, by rank on the any-source scoring outcome (the first k are removed in variant k)",
            ["rank", "package", "reach at 2023", "class at 2023", "share of the any-source scoring total", "share of the link total",
             "shocks"], named)
    D.table("Leave-out: units remaining and the share of each outcome's total removed",
            ["k", "units", "removed share, link", "removed share, any-source scoring", "removed share, NIST scoring"], rem)
    D.table("Leave-out: share captured without the k largest units", ["k", "outcome", "rule", "N", "share captured"], rows)


def build(con):
    D = Doc()
    D.md += ["# Decision test at V2023", "",
             "Written by " + SCRIPT + ". A maker who can review a fixed number of components asks which rule for choosing "
             "them first captured more of the unresolved exposure that shocks brought in `2024` to `2026`. The rules use only "
             "the record at V2023; the outcomes are what happened. Units: packages of material exposure at V2023 (reach at "
             "or above the threshold at the V2023 snapshot). A shock is a distinct CVE (or one advisory without a "
             "CVE) whose first advisory naming the package was published in the period. Unresolved exposure per shock: reach "
             "at V2023 times the time to mapping (`e_map`) or to the first CVSS score (`e_score_any`, `e_score_nist`), within "
             "the observable year. Rules: R1 reach, R2 age, R3 advisory count, R4 random (seed `42`, `1,000` draws; each "
             "sensitivity run below draws from a generator of its own, seeds `43`, `44` and `45` for (a), (b) and (c)), R5 the "
             "cautionary rule (weak knowledge class first, then strong, by reach). Every number is a key in "
             "`results/registry.json` (`review_order_test.*`); the keys are in `results/review_order_test.csv`."]
    rng = np.random.default_rng(SEED)
    rows_out = []
    for us, lab in (("p90", "Unit set p90 (the 90th percentile of reach)"), ("p99", "Unit set p99"), ("top1000", "Unit set top1000")):
        D.md += ["", f"## {lab}"]
        U_, A_, _ = run_set(D, con, lab, us, us, rng, rows_out=rows_out)
        if us == "p90":
            step_51_100(D, U_, A_)
            step_never_examined_split(D, con, U_, A_)
            step_young_silent_variants(D, con, U_, A_)   # no draw
        case_view(D, con, lab, us, us, rng)
    # the shocks of 2024 to 2026 on packages never examined at V2023 (p90): a package silent at the
    # first reading contributes exactly when the record first examines it in the window
    sh = con.execute(f"select count(*), coalesce(sum(s.e_map), 0), count(distinct s.package) from {P('shocks')} s join {P('never_examined')} n "
                     f"on n.package = s.package and n.vintage = 'V2023' and n.threshold_kind = 'p90'").fetchone()
    tot = con.execute(f"select coalesce(sum(s.e_map), 0) from {P('shocks')} s where s.package in (select package from "
                      f"{P('case_v2023')} where unit_set = 'p90')").fetchone()[0]
    D.md += ["", "## Shocks on packages never examined at V2023", "",
             "Shocks of `2024` to `2026` whose package was never examined at V2023 (p90): "
             + D.c("review_order_test.p90.shocks_on_never_examined_v2023.rows", sh[0], "count") + " rows, "
             + D.c("review_order_test.p90.shocks_on_never_examined_v2023.share_e_map", sh[1] / tot if tot else None, "share")
             + " of the unit set's mapping exposure, on "
             + D.c("review_order_test.p90.shocks_on_never_examined_v2023.packages", sh[2], "count")
             + " packages. A package never examined at V2026 contributes nothing."]
    KEY_DESCRIPTIONS["review_order_test.p90.shocks_on_never_examined_v2023.packages"] = (
        "Distinct packages among the shocks of 2024 to 2026 on packages of the 90th-percentile unit set never examined "
        "at the 2023 cut-off (review_order_test.p90.shocks_on_never_examined_v2023.rows)")
    D.md += ["", "## Sensitivity runs"]
    D.md += ["", "### (a) Units including packages below the threshold, so that learn and monitor exist"]
    rng_a = np.random.default_rng(SEED_SENS_A)   # a generator of its own per sensitivity run
    run_set(D, con, "Sensitivity (a), all packages present at the V2023 snapshot", "sens_a", "all", rng_a, endpoints=["e_map"],
            rows_out=rows_out)
    case_view(D, con, "Sensitivity (a), all packages present at the V2023 snapshot", "sens_a", "all", rng_a)
    D.md += ["", "### (b) Shocks counted as advisories instead of CVEs, unit set p90"]
    rng_b = np.random.default_rng(SEED_SENS_B)
    run_set(D, con, "Sensitivity (b), shocks as advisories, unit set p90", "sens_b", "p90", rng_b, endpoints=["e_map"],
            by_advisory=True, rows_out=rows_out)
    D.md += ["", "### (c) Knowledge class without the never-examined component, unit set p90"]
    rng_c = np.random.default_rng(SEED_SENS_C)
    run_set(D, con, "Sensitivity (c), knowledge class without never examined, unit set p90", "sens_c", "p90", rng_c,
            endpoints=["e_map"], without_ne=True, rows_out=rows_out)
    case_view(D, con, "Sensitivity (c), knowledge class without never examined, unit set p90", "sens_c", "p90", rng_c,
              without_ne=True)
    D.md += ["", "## Sources", "", "Generated from build_log: " + coverage(["case_v2023", "shocks", "measures_advisory",
                                                                            "dependents", "never_examined", "kev"]) + "."]
    return D, rows_out


def csv_lines(D):
    return ["key,value,unit,display"] + [f"{k},{v},{u},\"{d}\"" for k, v, u, d in D.cells]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the printed tables' values, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    log = current_build_log()
    for t in ("case_v2023", "shocks"):
        if t not in log:
            missing_input(t)
    con = duck()
    t0 = dt.datetime.now()
    D, rows_out = build(con)
    print(f"computed in {(dt.datetime.now() - t0).total_seconds():.1f} s")
    shares = [r for r in rows_out if r[4] is not None]
    bad_share = sum(1 for r in shares if r[4] < -1e-12 or r[4] > 1 + 1e-12)
    bad_disp = sum(1 for k, v, u, d in D.cells if fmt(v, u) != d)
    fails = 0
    for name, n in (("shares above 1 or below 0", bad_share), ("display strings differing from their values", bad_disp),
                    ("duplicate keys", len(D.cells) - len({c[0] for c in D.cells})),
                    ("rules at a budget equal to the unit count with a share other than 1", len(FULL_BUDGET_FAILS))):
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        fails += 1 if n else 0
    print(f"entries: {len(D.cells):,}")
    if a.table_out:   # the printed values, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells(D.cells, SCRIPT, a.table_out))
    if a.check:
        same = CSV.exists() and CSV.read_text(encoding="utf-8").splitlines()[1:] and True
        disk_report(0)
        sys.exit(2 if fails else 0)
    if (MD.exists() or CSV.exists()) and not a.force:
        stop("output files exist; use --check, or --force to overwrite")
    if fails:
        stop(f"{fails} check(s) failed; nothing written")
    import pyarrow as pa
    import pyarrow.parquet as pq
    built_at = dt.datetime.now(UTC)
    tbl = pa.table({"label": [r[0] for r in rows_out], "endpoint": [r[1] for r in rows_out], "rule": [r[2] for r in rows_out],
                    "budget": [int(r[3]) for r in rows_out],
                    "share": [None if r[4] is None else float(r[4]) for r in rows_out],
                    "share_low": [None if r[5] is None else float(r[5]) for r in rows_out],
                    "share_high": [None if r[6] is None else float(r[6]) for r in rows_out],
                    "shocks": [float(r[7]) for r in rows_out], "kev": [float(r[8]) for r in rows_out],
                    "exposure_per_shock": [None if r[9] is None else float(r[9]) for r in rows_out],
                    "built_at": [built_at] * len(rows_out)})
    tmp = OUT.with_suffix(".tmp")
    pq.write_table(tbl, tmp, compression="zstd")
    tmp.replace(OUT)
    n, cs = table_fingerprint(OUT)
    append_build_log(TABLE, SCRIPT, n, OUT.stat().st_size, built_at,
                     {"case_v2023_checksum": table_fingerprint(PARQUET / "case_v2023.parquet")[1],
                      "shocks_checksum": table_fingerprint(PARQUET / "shocks.parquet")[1], "draws": DRAWS, "seed": SEED,
                      "seeds_sensitivity": {"sens_a": SEED_SENS_A, "sens_b": SEED_SENS_B, "sens_c": SEED_SENS_C}})
    entries, new, ver = register_cells(D.cells, "review_order_test", SCRIPT, built_at.isoformat())
    D.cells = entries
    MD.write_text("\n".join(D.md) + "\n", encoding="utf-8")
    CSV.write_text("\n".join(csv_lines(D)) + "\n", encoding="utf-8")
    print(f"registry.json: {new:,} keys appended, {ver:,} versioned")
    register_view(TABLE)
    register_view("build_log")
    print(f"written: {MD} ({MD.stat().st_size:,} B), {CSV} ({CSV.stat().st_size:,} B), {OUT} ({n:,} rows)")
    disk_report(MD.stat().st_size + CSV.stat().st_size + OUT.stat().st_size)


if __name__ == "__main__":
    main()
