"""The tables of the inspection, results/CODE_SAMPLE.md, keys code_sample.*.

Run:   python -B scripts\\42_code_sample_tables.py
Check: ... --check   (recompute in memory; compare every printed key with the registry; write nothing)
Force: ... --force   (overwrite results/CODE_SAMPLE.md, results/code_sample.csv; rewrite part A of
                      results/outside_check_sample_3.md, part B kept)

Primary: the selected rows of code_sample (150 per stratum after the extension).
Per package: loc (bandit); hh (high severity, high confidence) and mm_plus (at least medium in both), per 1,000 lines;
commits in the period, matching commits and their share (undefined, and left out of the share's mean, without a commit
in the period); at least one match (0 or 1). Stratum E only: matching commits more than 30 days from every t_pub of the
package's advisories (not withdrawn) are matches_without_advisory.
Comparison: ratio S over E of the stratum means; 1,000 resamples of packages within stratum (seed 42; 2.5 and 97.5
percentiles; draws with an E statistic of 0 left out and counted); permutation test of the difference, 10,000
permutations (seed 42), two-sided, p = (count + 1) / (10,000 + 1). Generators seeded afresh for every table.
Variants (each key carries its rule in input_builds):
  (a) bot commits left out (scripts/41_code_sample_commits.py bot(): author name or e-mail naming dependabot, renovate,
      pre-commit-ci or github-actions; or a subject starting with "bump" or "[pre-commit.ci]")
  (b) variant (a), and the packages whose repository is shared with another package of the population left out
      (code_sample_population.shared_repo; listed)
  (c) bandit test B413 left out for every package (hh and mm_plus)
  (d) the ratio of stratum medians instead of means (hh, mm_plus, matching share), same bootstrap and permutation
      test on the medians; undefined where the E median is 0
Lines of code per package by stratum (median, mean, sum), keys code_sample.loc.*.
Reach quintiles within each stratum: the four measures' means, no test.
Readings: silent lower (interval below 1), silent similar (holds 1), silent higher (above 1); undefined when the ratio
is. Words: examination workload.
Outside check: part A, five packages per stratum sample (seed 7); part A2,
five per stratum among the rows added (seed 7); each with its hh count and up to two matching commits.
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import random
import re
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import PARQUET, RESULTS, UTC, V2026, KeyDoc, current_build_log, disk_report, duck, stop, write_registry  # noqa: E402

_s41 = importlib.util.spec_from_file_location("c41", Path(__file__).resolve().parent / "41_code_sample_commits.py")
c41 = importlib.util.module_from_spec(_s41)
_s41.loader.exec_module(c41)
_s27 = importlib.util.spec_from_file_location("t27", Path(__file__).resolve().parent / "27_review_order_test.py")
t27 = importlib.util.module_from_spec(_s27)
_s27.loader.exec_module(t27)

SCRIPT = "scripts/42_code_sample_tables.py"
MD, CSV, SAMPLE = RESULTS / "CODE_SAMPLE.md", RESULTS / "code_sample.csv", RESULTS / "outside_check_sample_3.md"
SEED, BOOT, PERM, N_FIRST = 42, 1000, 10000, 40
MEASURES = [("hh_rate", "high-high findings per 1,000 lines", "stat"), ("mm_rate", "medium-or-above findings per 1,000 lines", "stat"),
            ("match_share", "share of commits matching a keyword", "share"), ("any_match", "at least one matching commit", "share")]
RULES = {"a": "bot commits left out: author name or e-mail naming dependabot, renovate, pre-commit-ci or github-actions "
              "(any case), or a subject starting with bump (any case) or [pre-commit.ci]",
         "b": "variant (a), and the packages whose repository is shared with another package of the population "
              "(code_sample_population.shared_repo) left out",
         "c": "bandit test B413 left out for every package",
         "d": "ratio of the stratum medians instead of the means, same bootstrap and permutation test on the medians; "
              "undefined where the E median is 0"}
# The reading of variant (d) where a median is 0; stated in CODE_SAMPLE.md, not part of the rule text that
# the variant keys carry in input_builds (the text stays, so the keys that do not change keep their sets)
RULE_D_UNDEFINED = ("a ratio of medians whose S or E median is 0 reads undefined, both medians printed beside it; the "
                    "fixed readings apply only where both medians are above 0")


from study_common import KEY_DESCRIPTIONS, read_table  # noqa: E402  (KEY_DESCRIPTIONS)
from study_common import check_keydocs  # noqa: E402
from study_render import base_of  # noqa: E402  (one rule)


def P(t: str) -> str:
    """The table's read_parquet expression after its content checksum is compared with build_log."""
    return read_table(t)


def packages(con):
    sel = con.execute(f"select package, stratum, reach, repo_url, release, draw_order from {P('code_sample')} "
                      f"where status = 'selected' order by stratum, draw_order").fetchall()
    loc = dict(con.execute(f"select package, loc from {P('code_sample_findings')} where row_kind = 'package'").fetchall())

    def cnt(where):
        return dict(con.execute(f"select package, count(*) from {P('code_sample_findings')} where row_kind = 'finding' and {where} "
                                f"group by 1").fetchall())
    HH, MM = "severity = 'HIGH' and confidence = 'HIGH'", "severity in ('MEDIUM', 'HIGH') and confidence in ('MEDIUM', 'HIGH')"
    hh, mm, hhc, mmc = cnt(HH), cnt(MM), cnt(HH + " and test_id <> 'B413'"), cnt(MM + " and test_id <> 'B413'")
    com = {}
    for p, subj, an, ae, m in con.execute(f"select package, subject, author_name, author_email, matched from "
                                          f"{P('code_sample_commits')}").fetchall():
        c = com.setdefault(p, [0, 0, 0, 0])
        b = c41.bot({"subject": subj, "author_name": an, "author_email": ae})
        c[0] += 1
        c[1] += int(m)
        c[2] += int(not b)
        c[3] += int(m and not b)
    adv = {}
    for p, t in con.execute(f"select unnest(affected_packages), t_pub from {P('advisories_latest')} where not withdrawn").fetchall():
        adv.setdefault(p, []).append(t)
    mwa = {}
    for p, ad in con.execute(f"select package, author_date from {P('code_sample_commits')} where matched and stratum = 'E'").fetchall():
        mwa[p] = mwa.get(p, 0) + int(all(abs((ad - t).total_seconds()) > 30 * 86400 for t in adv.get(p, [])))
    shared = {r[0] for r in con.execute(f"select package from {P('code_sample_population')} where shared_repo").fetchall()}
    out, seen = [], {}
    for p, st, reach, url, rel, do in sel:
        n, m, na, ma = com.get(p, (0, 0, 0, 0))
        seen[st] = seen.get(st, 0) + 1
        out.append({"package": p, "stratum": st, "reach": reach, "repo_url": url, "release": rel, "draw_order": do,
                    "first40": seen[st] <= N_FIRST, "loc": loc.get(p, 0), "hh": hh.get(p, 0), "mm": mm.get(p, 0),
                    "commits": n, "matches": m, "shared": p in shared,
                    "hh_rate": 1000 * hh.get(p, 0) / loc[p], "mm_rate": 1000 * mm.get(p, 0) / loc[p],
                    "hh_rate_c": 1000 * hhc.get(p, 0) / loc[p], "mm_rate_c": 1000 * mmc.get(p, 0) / loc[p],
                    "match_share": (m / n) if n else None, "any_match": 1.0 if m else 0.0,
                    "match_share_a": (ma / na) if na else None, "any_match_a": 1.0 if ma else 0.0,
                    "matches_without_advisory": mwa.get(p, 0) if st == "E" else None})
    return out


def mean(v):
    v = [x for x in v if x is not None]
    return float(np.mean(v)) if v else None


def compare(S, E, rng_b, rng_p, stat="mean"):
    f = np.mean if stat == "mean" else np.median
    s = np.array([x for x in S if x is not None], float)
    e = np.array([x for x in E if x is not None], float)
    ratio = f(s) / f(e) if len(s) and len(e) and f(e) > 0 else None
    bs, left_out = [], 0
    for _ in range(BOOT):
        ms, me = f(s[rng_b.integers(0, len(s), len(s))]), f(e[rng_b.integers(0, len(e), len(e))])
        if me > 0:
            bs.append(ms / me)
        else:
            left_out += 1
    lo, hi = (float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))) if bs and ratio is not None else (None, None)
    obs = f(s) - f(e)
    pool = np.concatenate([s, e])
    cnt = 0
    for _ in range(PERM):
        perm = rng_p.permutation(pool)
        cnt += abs(f(perm[:len(s)]) - f(perm[len(s):])) >= abs(obs) - 1e-12
    p = (cnt + 1) / (PERM + 1)
    reading = (None if lo is None else "silent lower" if hi < 1 else "silent higher" if lo > 1 else "silent similar")
    if stat == "median" and len(s) and len(e) and (f(s) == 0 or f(e) == 0):
        # A ratio of medians with a median of 0 reads undefined (both medians printed beside it);
        # the fixed readings apply only where both medians are above 0. The draws above still run, so the generators
        # stay in step for the next measure.
        ratio, lo, hi, reading = None, None, None, None
    return ratio, lo, hi, p, reading, left_out


def section(D, R, pre, con, rows_sample, heading):
    """The tables for the packages R, keys under pre."""
    D.md += ["", f"## {heading}"]
    rows = [[st, rs, D.c(f"{pre}.sample.{st}.{rs.split(' (')[0].replace(' ', '_').replace(',', '')}", n, "count")]
            for st, rs, n in rows_sample]
    rows += [[st, "candidates examined", D.c(f"{pre}.sample.{st}.candidates", sum(n for s_, r_, n in rows_sample if s_ == st),
                                             "count")] for st in ("E", "S")]
    D.table("Sample: candidates by stratum, selected and skipped by reason", ["stratum", "outcome", "packages"], rows)
    rows = []
    for st in ("S", "E"):
        rr = [r for r in R if r["stratum"] == st]
        for k, lab, u in MEASURES:
            v = [r[k] for r in rr if r[k] is not None]
            rows.append([st, lab, D.c(f"{pre}.stratum.{st}.{k}.n", len(v), "count"),
                         D.c(f"{pre}.stratum.{st}.{k}.median", float(np.median(v)) if v else None, u),
                         D.c(f"{pre}.stratum.{st}.{k}.mean", mean(v), u)])
        rows.append([st, "share of packages with at least one high-high finding", D.c(f"{pre}.stratum.{st}.hh_any.n", len(rr), "count"),
                     "", D.c(f"{pre}.stratum.{st}.hh_any.share", mean([1.0 if r["hh"] else 0.0 for r in rr]), "share")])
        rows.append([st, "lines of code (bandit), sum", D.c(f"{pre}.stratum.{st}.loc.n", len(rr), "count"), "",
                     D.c(f"{pre}.stratum.{st}.loc.sum", sum(r["loc"] for r in rr), "count")])
        lp = "code_sample.loc" if pre == "code_sample" else f"{pre}.loc"
        rows.append([st, "lines of code per package", D.c(f"{lp}.{st}.n", len(rr), "count"),
                     D.c(f"{lp}.{st}.median", float(np.median([r["loc"] for r in rr])), "count_median"),
                     D.c(f"{lp}.{st}.mean", mean([r["loc"] for r in rr]), "stat")])
        if pre == "code_sample":
            # the median reach at the 2026 snapshot of the group's selected packages (code_sample.reach,
            # the sample frame of 39); Part R3 prints both groups' medians
            KEY_DESCRIPTIONS[f"code_sample.stratum.{st}.reach.median"] = (
                f"median reach (n_dependents_transitive at the 2026 snapshot, code_sample.reach) of the {len(rr)} selected "
                f"packages of inspection group {st}")
            rows.append([st, "reach at the 2026 snapshot per package", "",
                         D.c(f"code_sample.stratum.{st}.reach.median", float(np.median([r["reach"] for r in rr])), "count_median"), ""])
        rows.append([st, "commits in the period, sum", "", "", D.c(f"{pre}.stratum.{st}.commits.sum", sum(r["commits"] for r in rr), "count")])
        rows.append([st, "matching commits, sum", "", "", D.c(f"{pre}.stratum.{st}.matches.sum", sum(r["matches"] for r in rr), "count")])
    rr = [r for r in R if r["stratum"] == "E"]
    rows.append(["E", "matching commits more than 30 days from every advisory date (matches_without_advisory), sum", "", "",
                 D.c(f"{pre}.stratum.E.matches_without_advisory.sum", sum(r["matches_without_advisory"] or 0 for r in rr), "count")])
    D.table("Per stratum (packages; medians and means over packages)", ["stratum", "measure", "packages", "median", "mean"], rows)
    rng_b, rng_p = np.random.default_rng(SEED), np.random.default_rng(SEED)
    rows = []
    for k, lab, u in MEASURES:
        ratio, lo, hi, p, reading, lo_out = compare([r[k] for r in R if r["stratum"] == "S"], [r[k] for r in R if r["stratum"] == "E"],
                                                    rng_b, rng_p)
        kk = f"{pre}.compare.{k}"
        rows.append([lab, D.c(kk + ".ratio", ratio, "stat"), D.c(kk + ".low", lo, "stat") + " to " + D.c(kk + ".high", hi, "stat"),
                     D.c(kk + ".p", p, "p"), D.c(kk + ".draws_left_out", lo_out, "count"), reading or "undefined"])
    D.table("Silent against examined: ratio S over E of the stratum means (1,000 resamples within stratum, seed 42; "
            "permutation test of the difference, 10,000 permutations, seed 42)",
            ["measure", "ratio S over E", "2.5 to 97.5 percentiles", "permutation p", "draws left out (E mean 0)", "reading"], rows)
    rows = []
    for st in ("S", "E"):
        rr = sorted([r for r in R if r["stratum"] == st], key=lambda r: (r["reach"], r["package"]))
        for qi in range(5):
            grp = rr[qi * len(rr) // 5:(qi + 1) * len(rr) // 5]
            row = [st, f"quintile {qi + 1}", D.c(f"{pre}.quintile.{st}.q{qi + 1}.n", len(grp), "count"),
                   D.c(f"{pre}.quintile.{st}.q{qi + 1}.reach_min", min(r["reach"] for r in grp), "count") + " to "
                   + D.c(f"{pre}.quintile.{st}.q{qi + 1}.reach_max", max(r["reach"] for r in grp), "count")]
            row += [D.c(f"{pre}.quintile.{st}.q{qi + 1}.{k}", mean([r[k] for r in grp]), u) for k, _, u in MEASURES]
            rows.append(row)
    D.table("By reach quintile within each stratum (means; no test)", ["stratum", "quintile", "packages", "reach",
                                                                        "high-high per 1,000 lines", "medium-or-above per 1,000 lines",
                                                                        "share of commits matching", "at least one match"], rows)


def variant(D, R, key, title, measures, stat="mean"):
    rng_b, rng_p = np.random.default_rng(SEED), np.random.default_rng(SEED)
    rule = (key, RULES[key])
    rows = []
    for k, lab in measures:
        ratio, lo, hi, p, reading, lo_out = compare([r[k] for r in R if r["stratum"] == "S"], [r[k] for r in R if r["stratum"] == "E"],
                                                    rng_b, rng_p, stat)
        kk = f"code_sample.variant.{key}.{k}"
        n_s = sum(1 for r in R if r["stratum"] == "S" and r[k] is not None)
        n_e = sum(1 for r in R if r["stratum"] == "E" and r[k] is not None)
        row = [lab, D.c(kk + ".n_s", n_s, "count", rule) + " and " + D.c(kk + ".n_e", n_e, "count", rule)]
        if stat == "median":     # Both medians beside the ratio
            ms = float(np.median([r[k] for r in R if r["stratum"] == "S" and r[k] is not None]))
            me = float(np.median([r[k] for r in R if r["stratum"] == "E" and r[k] is not None]))
            row += [D.c(kk + ".median_s", ms, "stat", rule), D.c(kk + ".median_e", me, "stat", rule)]
        row += [D.c(kk + ".ratio", ratio, "stat", rule), D.c(kk + ".low", lo, "stat", rule) + " to " + D.c(kk + ".high", hi, "stat", rule),
                D.c(kk + ".p", p, "p", rule), D.c(kk + ".draws_left_out", lo_out, "count", rule), reading or "undefined"]
        rows.append(row)
    D.table(title, ["measure", "packages S and E"] + (["median S", "median E"] if stat == "median" else [])
            + [f"ratio S over E ({'medians' if stat == 'median' else 'means'})",
               "2.5 to 97.5 percentiles", "permutation p", "draws left out", "reading"], rows)


def skip_rows(con, where=""):
    return con.execute(f"select stratum, coalesce(skip_reason, 'selected'), count(*) from {P('code_sample')} {where} "
                       f"group by all order by 1, 2").fetchall()


# ---------------------------------------------------------------- Table R3.2, adjusted ratios

def poisson_fit(X, y, off):
    """Poisson regression by iteratively reweighted least squares (the model); None when it does
    not converge."""
    b = np.zeros(X.shape[1])
    b[0] = np.log(max(y.sum(), 1e-12) / np.exp(off).sum())
    for _ in range(200):
        eta = X @ b + off
        mu = np.exp(eta)
        z = eta - off + (y - mu) / mu
        try:
            nb = np.linalg.solve(X.T @ (mu[:, None] * X), X.T @ (mu * z))
        except np.linalg.LinAlgError:
            return None
        if np.max(np.abs(nb - b)) < 1e-10:
            return nb
        b = nb
    return None


def reweighted_ratio(Sr, Er, m, cuts_from):
    """Ratio S over E with E reweighted to S's joint strata of reach (quintiles) and lines (terciles); cut points from S
    or from S and E pooled; strata with S packages and no E package left out of both means. (ratio, S share left out,
    effective E sample)."""
    import collections as _c
    src = Sr if cuts_from == "S" else Sr + Er
    qc = np.quantile([r["reach"] for r in src], [0.2, 0.4, 0.6, 0.8])
    tc = np.quantile([r["loc"] for r in src], [1 / 3, 2 / 3])
    cell = lambda r: (int(np.searchsorted(qc, r["reach"], side="right")), int(np.searchsorted(tc, r["loc"], side="right")))  # noqa: E731
    cs, ce = [cell(r) for r in Sr], [cell(r) for r in Er]
    ecell = _c.defaultdict(list)
    for c, r in zip(ce, Er):
        ecell[c].append(r[m])
    sup = [i for i, c in enumerate(cs) if c in ecell]
    if not sup:
        return None, 1.0, 0.0
    ns = _c.Counter(cs[i] for i in sup)
    den = sum(ns[c] / len(sup) * np.mean(ecell[c]) for c in ns)
    num = np.mean([Sr[i][m] for i in sup])
    w = {c: ns[c] / len(sup) / len(ecell[c]) for c in ns}
    wv = np.array([w[c] for c in ce if c in w])
    ess = wv.sum() ** 2 / (wv ** 2).sum() if len(wv) else 0.0
    return (num / den if den > 0 else None), 1 - len(sup) / len(Sr), ess


def regression_ratio(Sr, Er, m, covariates=True):
    cnt = {"hh_rate": "hh", "mm_rate": "mm"}[m]
    rows = Sr + Er
    y = np.array([r[cnt] for r in rows], float)
    if y[:len(Sr)].sum() == 0:
        return 0.0
    if y[len(Sr):].sum() == 0:
        return None
    cols = [np.ones(len(rows)), np.array([1.0] * len(Sr) + [0.0] * len(Er))]
    if covariates:
        cols += [np.log([r["reach"] for r in rows]), np.log([r["loc"] for r in rows])]
    b = poisson_fit(np.column_stack(cols), y, np.log(np.array([r["loc"] for r in rows], float) / 1000))
    return None if b is None else float(np.exp(b[1]))


def adjusted(D, R):
    """The ratios of Table R3.1 adjusted
    for reach and size, as Table R3.2. Keys code_sample.compare.<measure>.reweighted.*, .reweighted_pooled.*, .regression.*,
    .regression_unadjusted.*; the packages with no finding per group, code_sample.stratum.<S|E>.no_hh_finding, .no_mm_finding.
    Generators of their own (seed 42, one per method and measure), so the draws of the tables above are untouched."""
    S = [r for r in R if r["stratum"] == "S"]
    E = [r for r in R if r["stratum"] == "E"]
    rows = []
    for m in ("hh_rate", "mm_rate"):
        for meth, fn in (("reweighted", lambda s, e, m=m: reweighted_ratio(s, e, m, "S")[0]),
                         ("reweighted_pooled", lambda s, e, m=m: reweighted_ratio(s, e, m, "pooled")[0]),
                         ("regression", lambda s, e, m=m: regression_ratio(s, e, m, True)),
                         ("regression_unadjusted", lambda s, e, m=m: regression_ratio(s, e, m, False))):
            point = fn(S, E)
            rng = np.random.default_rng(SEED)
            bs, left = [], 0
            for _ in range(BOOT):
                s_ = [S[i] for i in rng.integers(0, len(S), len(S))]
                e_ = [E[i] for i in rng.integers(0, len(E), len(E))]
                v = fn(s_, e_)
                if v is None:
                    left += 1
                else:
                    bs.append(v)
            lo, hi = (float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))) if bs else (None, None)
            k = f"code_sample.compare.{m}.{meth}"
            sup = ""
            if meth.startswith("reweighted"):
                _, lost, ess = reweighted_ratio(S, E, m, "S" if meth == "reweighted" else "pooled")
                sup = (D.c(f"{k}.silent_share_unsupported", lost, "share") + " of the silent packages in strata with no "
                       "examined package; effective examined sample " + D.c(f"{k}.effective_n", ess, "stat"))
            rows.append([m, meth.replace("_", " "), D.c(f"{k}.ratio", point, "stat"),
                         D.c(f"{k}.low", lo, "stat") + " to " + D.c(f"{k}.high", hi, "stat"),
                         D.c(f"{k}.draws_left_out", left, "count"), sup])
    D.table("Table R3.2: silent against examined, adjusted for reach and size (ratio silent over examined; "
            "`1,000` resamples within each group, seed `42`, a generator of its own for each method and measure)",
            ["measure", "method", "ratio", "2.5 to 97.5 percentiles", "draws left out", "support"], rows)
    zr = []
    for st, rr in (("S", S), ("E", E)):
        zr.append([st, D.c(f"code_sample.stratum.{st}.packages_with_no_hh_finding", sum(1 for r in rr if r["hh"] == 0), "count"),
                   D.c(f"code_sample.stratum.{st}.packages_with_no_mm_finding", sum(1 for r in rr if r["mm"] == 0), "count")])
    D.table("Packages with no finding, by group", ["group", "no high-high finding", "no medium-or-above finding"], zr)
    D.md += ["", "Reweighted: the examined group weighted to the silent group's joint distribution of reach (quintiles) and "
             "lines (terciles); the cut points from the silent group, or from both groups pooled; strata with silent packages "
             "and no examined package are left out of both means. Regression: a Poisson model of the finding count with the "
             "log of lines (in thousands) as offset and group, log reach and log lines as terms (a regression of the log "
             "rate that keeps the packages with no finding); the ratio is the exponential of the group "
             "term. Unadjusted regression: the same model with the group term alone, the ratio of the pooled rates. Every "
             "resample repeats the whole procedure; draws where the examined value is `0` or the model does not converge "
             "are left out and counted."]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--check", action="store_true", help="recompute in memory, compare every printed key with the registry, write nothing")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    a = ap.parse_args()
    __import__("study_common").require_inputs("code_sample", "code_sample_findings", "code_sample_commits", "code_sample_population")
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    for t in ("code_sample", "code_sample_findings", "code_sample_commits", "code_sample_population"):
        if t not in current_build_log():
            stop(f"{t} has no build_log row")
    if MD.exists() and not a.force and not a.check:
        stop("output exists; use --force")
    con = duck()
    R = packages(con)
    R40 = [r for r in R if r["first40"]]
    last = {st: max(r["draw_order"] for r in R40 if r["stratum"] == st) for st in ("S", "E")}
    n_sel = {st: sum(1 for r in R if r["stratum"] == st) for st in ("S", "E")}
    neither = con.execute(f"select count(*) from {P('code_sample_population')} where stratum = 'neither'").fetchone()[0]
    D = KeyDoc()
    D.md += ["# Examination workload of silent components", "",
             f"Written by {SCRIPT}. The top `1,000` packages by reach at V2026; stratum S (silent: no advisory at any revision by "
             "V2026) and stratum E (examined: a reviewed advisory by V2026, not withdrawn), drawn in a fixed order (seed `42`); "
             "the packages in neither stratum are left out: " + D.c("code_sample.population.neither", neither, "count") + ". Primary: "
             + D.c("code_sample.sample.S.selected_n", n_sel["S"], "count") + " silent and " + D.c("code_sample.sample.E.selected_n", n_sel["E"], "count")
             + " examined packages (the draw continued). Probe `1`: bandit (default profile) over the Python "
             "files of the V2026 sdist, tests, docs, examples and benchmarks left out. Probe `2`: commits of the repository's "
             "default branch, author date `2023-01-01` to `2026-10-31`, whose message names a security keyword. Both measure "
             "examination workload: what an examiner would have to resolve; most static findings resolve as acceptable code. "
             "Every number is a key `code_sample.*`."]
    section(D, R, "code_sample", con, skip_rows(con), "Primary: the extended sample")
    # stratum S is silent (no advisory at any revision, any age); its split by age for the methods
    ys = con.execute(f"select count(*) filter (where a.first_upload_time > {Ru.age_cut_sql(Ru.ts(V2026))}), "
                     f"count(*) filter (where a.first_upload_time is null) from {P('code_sample')} p left join "
                     f"{P('package_age')} a using (package) where p.status = 'selected' and p.stratum = 'S'").fetchone()
    D.md += ["", "Stratum S is silent: no advisory at any revision, of any age. Of its packages, "
             + D.c("code_sample.sample.S.under_five_years", ys[0], "count") + " were first uploaded less than five years before "
             "the 2026 reading and " + D.c("code_sample.sample.S.age_missing", ys[1], "count") + " have no recorded first upload; "
             "the others are never examined as well."]
    # the Table R3.1 ratios with S restricted to its never-examined packages (first upload at least
    # five years before the 2026 cut-off), E unchanged; the same bootstrap and permutation counts and seed, drawn from
    # generators of their own so the draws above are untouched
    s_ne = {r[0] for r in con.execute(
        f"select p.package from {P('code_sample')} p join {P('package_age')} a using (package) where p.status = 'selected' "
        f"and p.stratum = 'S' and a.first_upload_time <= {Ru.age_cut_sql(Ru.ts(V2026))}").fetchall()}
    rng_b2, rng_p2 = np.random.default_rng(SEED), np.random.default_rng(SEED)
    KEY_DESCRIPTIONS["code_sample.sample.S.never_examined"] = ("packages of group S first uploaded at least five years before the "
                                                         "2026 cut-off, the never-examined part of S")
    parts = []
    for k_, lab_ in (("hh_rate", "high-high findings per 1,000 lines"), ("mm_rate", "medium-or-above findings per 1,000 lines"),
                     ("match_share", "share of commits matching a keyword")):
        ratio, lo, hi, p_, reading, lo_out = compare([r[k_] for r in R if r["stratum"] == "S" and r["package"] in s_ne],
                                                     [r[k_] for r in R if r["stratum"] == "E"], rng_b2, rng_p2)
        kk = f"code_sample.compare.{k_}.ratio_never_examined_only"
        KEY_DESCRIPTIONS[kk] = f"ratio S over E of the group means of {lab_}, S restricted to its never-examined packages"
        parts.append(f"{lab_} " + D.c(kk, ratio, "stat") + " (" + D.c(kk + ".low", lo, "stat") + " to "
                     + D.c(kk + ".high", hi, "stat") + ")")
    D.md += ["", "S restricted to its never-examined packages: "
             + D.c("code_sample.sample.S.never_examined", len(s_ne), "count") + " packages; ratios S over E, 2.5 to 97.5 "
             "percentiles of 1,000 resamples within each group (seed `42`, generators of their own): " + "; ".join(parts) + "."]
    D.md += ["", "In stratum S every matching commit is a security-related change with no advisory anywhere, by the stratum's "
             "definition. A package whose repository has no commit in the period has no matching share and is left out of "
             "that measure (counted in the packages column). Readings fixed before any figure: silent lower (the interval "
             "lies below `1`), silent similar (it holds `1`), silent higher (it lies above `1`). Each measure is examination "
             "workload; none is a count of vulnerabilities."]
    # variants on the primary sample
    D.md += ["", "## Variants (beside the primary readings, which they do not change)"]
    variant(D, R, "a", "Variant (a): bot commits left out", [("match_share_a", "share of commits matching a keyword"),
                                                                ("any_match_a", "at least one matching commit")])
    Rb = [r for r in R if not r["shared"]]
    shared = sorted(r["package"] for r in R if r["shared"])
    variant(D, Rb, "b", "Variant (b): variant (a), and the packages sharing a repository with another package of the population "
            "left out", [("match_share_a", "share of commits matching a keyword"), ("any_match_a", "at least one matching commit")])
    D.md += ["", "Packages of the sample left out under variant (b), sharing a repository: "
             + D.c("code_sample.variant.b.left_out", len(shared), "count", ("b", RULES["b"])) + (": " + ", ".join(f"`{x}`" for x in shared)
                                                                                         if shared else "") + "."]
    variant(D, R, "c", "Variant (c): bandit test B413 left out", [("hh_rate_c", "high-high findings per 1,000 lines"),
                                                                    ("mm_rate_c", "medium-or-above findings per 1,000 lines")])
    variant(D, R, "d", "Variant (d): ratio of the stratum medians", [("hh_rate", "high-high findings per 1,000 lines"),
                                                                     ("mm_rate", "medium-or-above findings per 1,000 lines"),
                                                                     ("match_share", "share of commits matching a keyword")], "median")
    D.md += ["", "Rules of the variants, also carried by every variant key in `input_builds`: (a) " + RULES["a"] + "; (b) "
             + RULES["b"] + "; (c) " + RULES["c"] + "; (d) " + RULES["d"] + ". The reading rule is that of the primary; "
             "under (d), " + RULE_D_UNDEFINED + "."]
    # sample
    rs40 = [(st, rs, n) for st, rs, n in con.execute(
        f"select stratum, coalesce(skip_reason, 'selected'), count(*) from {P('code_sample')} where "
        f"(stratum = 'S' and draw_order <= {last['S']}) or (stratum = 'E' and draw_order <= {last['E']}) group by all "
        f"order by 1, 2").fetchall()]
    adjusted(D, R)   # Table R3.2, generators of its own
    section(D, R40, "code_sample.first40", con, rs40, "The first sample (40 per stratum, kept for the change log)")
    # the packages of the population whose stratum would differ under the definition of examined of study_rules
    # (examined_sql: a reviewed, non-withdrawn advisory naming the package at a reviewed revision); the sample
    # stays as drawn
    named = Ru.examined_sql(P('advisory_revisions'), Ru.ts(V2026))
    moved = con.execute(f"select package, package in {named} from {P('code_sample_population')} where stratum = 'neither' "
                        f"order by reach desc, package").fetchall()
    to_e = [f"`{x}`" for x, e in moved if e]
    to_ne = [f"`{x}`" for x, e in moved if not e]
    D.md += ["", "The sample was drawn under the definition of examined (named at the latest revision of a reviewed "
             "advisory that is not withdrawn). Under the definition (a reviewed, non-withdrawn advisory naming the "
             "package at a reviewed revision), the packages in neither stratum would be placed differently: "
             + (", ".join(to_e) or "none") + " would be examined; " + (", ".join(to_ne) or "none")
             + " are named only by withdrawn or unreviewed advisories and would be never examined. The sample is not redrawn"
             "."]
    D.md += ["", "## Population", "", "Population: the top `1,000` packages by reach at the V2026 snapshot (`dependents`); the "
             "packages in neither stratum (named only at earlier revisions, only by withdrawn or only by unreviewed advisories) "
             "are left out and counted above. Not measured: findings in compiled code, in non-Python files and in the excluded "
             "paths; commits on branches other than the default; security work recorded outside commit messages; the share of "
             "findings that resolve as acceptable code (no finding was judged). Skips are listed above with their reasons.", "",
             "Generated from build_log: " + t27.coverage(["code_sample", "code_sample_findings", "code_sample_commits", "code_sample_population",
                                                           "dependents", "advisories_latest", "advisory_revisions"])]
    bad = D.bad_displays()
    print("\n".join(D.md))
    print(f"CHECK display strings differing from their values: {bad} [{'ok' if not bad else 'FAIL'}]")
    if bad:
        stop("check failed")
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [D] for c in _d.cells], SCRIPT, a.table_out))
    if a.check:   # every printed key against the registry's newest value; nothing written
        sys.exit(check_keydocs([D], SCRIPT))
    new, ver = D.write(MD, CSV, "code_sample", SCRIPT, dt.datetime.now(UTC).isoformat())
    print(f"registry: {new} keys appended, {ver} versioned; written {MD.name} ({MD.stat().st_size:,} B)")
    # Keys of variant (d) no longer printed (a ratio and interval now undefined) are retired, every
    # version of them, the entry otherwise unchanged
    reg = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
    printed = {base_of(k) for k, *_ in D.cells}
    n_ret = 0
    for k, v in reg.items():
        b = base_of(k)
        if b.startswith("code_sample.variant.d.") and b not in printed and "retired" not in v and "alias_of" not in v:
            v["retired"] = {"replaced_by": "undefined: a ratio of medians with a median of 0; "
                            "the medians are " + b.rsplit(".", 1)[0] + ".median_s and .median_e"}
            n_ret += 1
    write_registry(reg)
    print(f"registry: keys of variant (d) retired in this run: {n_ret}")
    # outside check sample: part A (sample, seed 7), part A2 among the new rows, part B kept
    head = ["| stratum | package | V2026 release | repository | high-high findings | matching commits in the period | commit | author date | subject |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]

    def picks(rows_, out):
        rnd = random.Random(7)
        for st in ("S", "E"):
            for r in sorted(rnd.sample([x for x in rows_ if x["stratum"] == st], 5), key=lambda x: x["package"]):
                cm = con.execute(f"select commit_hash, author_date, subject from {P('code_sample_commits')} where package = ? and matched "
                                 f"order by author_date, commit_hash limit 2", [r["package"]]).fetchall()
                if not cm:
                    out.append(f"| {st} | {r['package']} | {r['release']} | {r['repo_url']} | {r['hh']} | {r['matches']} | none | | |")
                for h, ad, subj in cm:
                    out.append(f"| {st} | {r['package']} | {r['release']} | {r['repo_url']} | {r['hh']} | {r['matches']} | "
                               f"{r['repo_url']}/commit/{h} | {ad:%Y-%m-%d} | {(subj or '').replace('|', '/')[:90]} |")
    lines = ["# Outside-the-pipeline check sample", "", "## Part A: packages of the first draw", "",
             f"Written by {SCRIPT}. Five packages per stratum (seed `7`), with their count of high-severity, high-confidence "
             "bandit findings and up to two matching commits, to read on GitHub (the commit page: "
             "message and date) and on PyPI (the release and its sdist). For each matching commit, the reader records one of the "
             "rule's four outcomes: `security fix` (the commit fixes or hardens a security weakness), "
             "`bot` (written by an automated account or a dependency bump), `not security` (the keyword matched text of "
             "another meaning), `cannot tell` (the message and the diff do not decide it). For each package, the reader "
             "also records whether the high-high finding count matches the bandit report: `matches`, `differs` (with the "
             "count read), `cannot tell`.", ""] + head
    picks(R40, lines)
    lines += ["", "## Part A2: packages added", "", "Five packages per stratum among the rows added "
              "(seed `7`), with the same fields and the same four outcomes per commit.", ""] + head
    picks([r for r in R if not r["first40"]], lines)
    old = SAMPLE.read_text(encoding="utf-8") if SAMPLE.exists() else ""
    partb = ("\n## Part B" + old.split("\n## Part B", 1)[1]) if "\n## Part B" in old else ""
    SAMPLE.write_text("\n".join(lines) + "\n" + partb, encoding="utf-8")
    print(f"written {SAMPLE} ({SAMPLE.stat().st_size:,} B)")
    con.close()
    disk_report(MD.stat().st_size + CSV.stat().st_size + SAMPLE.stat().st_size)


if __name__ == "__main__":
    main()
