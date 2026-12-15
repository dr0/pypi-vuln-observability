r"""The inspection. No existing key, table or script
changes.

Run:   python -B scripts\91_inspection.py
Check: ... --check   (recompute in memory; compare every key with the registry; write no file; make the folder results/evidence when absent)
Force: ... --force   (overwrite this script's own results files; registry keys are appended or reused, never changed)

Population: the selected packages of the inspection as scripts/42_code_sample_tables.py reads them (its function `packages`,
imported unchanged): 150 silent (S) and 150 examined (E) packages of the 1,000 of largest reach at the 2026 cut-off.
Finding definitions: hh (severity HIGH and confidence HIGH) and mm (severity and confidence each MEDIUM or HIGH); per
line of code: the count with the logarithm of lines in thousands as offset.

2.2 Poisson model (42's poisson_fit, imported unchanged; adjusted: group, log reach, log lines; unadjusted: group alone):
    Pearson dispersion X2 / (n - p) and deviance / (n - p); observed zeros against expected zeros (sum of exp(-mu)) and
    against the central 95% of the zero counts of 1,000 samples simulated from the fitted model (seed 42, a generator of
    its own per model); influence: the model refitted with each package left out (300 fits), the largest change of the
    ratio in each direction and the package behind it.
2.3 Negative-binomial regression (NB2: variance mu + alpha mu^2), the same terms and offset, by maximum likelihood
    (scipy L-BFGS-B over the coefficients and log alpha, log alpha bounded in [-20, 10], started from the Poisson fit);
    ratio = exp(group coefficient). Intervals: 2.5 and 97.5 percentiles of 1,000 resamples of packages within each group,
    the whole fit repeated in each, a generator of its own per measure and form seeded 42 (so the resamples are those of
    42's regression intervals); a draw whose fit does not converge, or whose examined group has no finding, is left out
    and counted (a draw whose silent group has no finding has ratio 0, as 42's rule). Zeros check as for the Poisson
    model (NB samples drawn with numpy's negative_binomial(1/alpha, 1/(1 + alpha mu))). Rule fixed before any result
    was read: a zero-inflated form (ZINB, intercept-only inflation) is fitted only for a measure and form whose NB fit
    fails the zeros check, that is whose observed zero count lies outside the central 95% of its simulated zero counts.
2.4 Candidates of code_sample by group and skip reason, with reach (at the 2026 snapshot) and sdist size (bytes, where
    recorded) of the skipped against the kept; the draws each group needed (largest draw_order of a selected package
    plus one; draw_order counts from 0).
2.5 One table of every estimate for both finding definitions: the ratio of group means of per-package rates (Table R3.1),
    both reweightings, Poisson and NB, adjusted and unadjusted, each with its population, quantity and interval.

Controls (each must hold, else the script stops before writing): 42's ratios and intervals of Table R3.1 (hh_rate,
mm_rate) and Table R3.2 (reweighted, reweighted_pooled, regression, regression_unadjusted: ratio, low, high) recomputed
with 42's functions and generators against the registry; the medians of reach and lines against Table R3.1's keys.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import numpy as np
from scipy.optimize import minimize
from scipy.special import digamma, gammaln

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    REPO, RESULTS, UTC, KeyDoc, check_keydocs, current_build_log, disk_report, duck, free_memory_bytes, missing_input,
    other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


p42 = _load("p42", "42_code_sample_tables.py")

SCRIPT = "scripts/91_inspection.py"
OUTDIR = RESULTS / "evidence"
STEM = "inspection_report"
SEED, DRAWS, SIMS = 42, 1000, 1000
INPUTS = ["code_sample", "code_sample_findings", "code_sample_commits", "advisories_latest", "code_sample_population"]
CNT = {"hh_rate": "hh", "mm_rate": "mm"}
MLAB = {"hh_rate": "high severity and high confidence", "mm_rate": "medium or higher severity and confidence"}
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
CONTROL_FAILS: list = []


def newest(k: str) -> str:
    return newest_key(REG, k)


def reg_value(k: str):
    kk = newest(k)
    if kk not in REG:
        stop(f"control key {k} is not in the registry")
    return kk, REG[kk]["value"], REG[kk]["display"]


def control(label: str, key: str, value, fmt=None) -> bool:
    kk, v, d = reg_value(key)
    ok = (fmt(value) == d) if (fmt is not None and isinstance(value, float)) else same_value(v, value)
    line = f"CONTROL {label}: recomputed {value!r} | registry {kk} = {v!r} ({d}) [{'ok' if ok else 'FAIL'}]"
    print(line)
    if not ok:
        CONTROL_FAILS.append(line)
    return ok


def marked(key: str) -> str:
    kk, _, d = reg_value(key)
    return f"{d}<!--k:{kk}-->"


def coverage(tables: list[str]) -> str:
    log = current_build_log()
    return "; ".join(f"`{t}` (build_log: {log[t]['rows']:,} rows, built {log[t]['built_at']:%Y-%m-%d %H:%M} UTC by "
                     f"{log[t]['script']}, content checksum {log[t]['checksum_content']})" for t in tables)


F3 = lambda x: f"{x:,.3f}"  # noqa: E731


# ---------------------------------------------------------------- model pieces

def design(S, E, m, covariates):
    rows = S + E
    y = np.array([r[CNT[m]] for r in rows], float)
    cols = [np.ones(len(rows)), np.array([1.0] * len(S) + [0.0] * len(E))]
    if covariates:
        cols += [np.log([r["reach"] for r in rows]), np.log([r["loc"] for r in rows])]
    off = np.log(np.array([r["loc"] for r in rows], float) / 1000)
    return np.column_stack(cols), y, off


def nb_fit(X, y, off, b0=None):
    """NB2 by maximum likelihood; returns (beta, alpha, loglik) or None when the optimiser does not converge."""
    if b0 is None:
        b0 = p42.poisson_fit(X, y, off)
        if b0 is None:
            b0 = np.zeros(X.shape[1])
    lgy1 = gammaln(y + 1)

    def f(th):
        b, la = th[:-1], th[-1]
        r = np.exp(-la)
        mu = np.exp(X @ b + off)
        ll = gammaln(y + r) - gammaln(r) - lgy1 + r * np.log(r / (r + mu)) + y * np.log(mu / (r + mu))
        gb = X.T @ ((y - mu) * r / (r + mu))
        gr = (digamma(y + r) - digamma(r) + np.log(r / (r + mu)) + (mu - y) / (r + mu)).sum()
        return -ll.sum(), -np.concatenate([gb, [gr * -r]])

    th0 = np.concatenate([b0, [0.0]])
    bounds = [(None, None)] * X.shape[1] + [(-20.0, 10.0)]
    res = minimize(f, th0, jac=True, method="L-BFGS-B", bounds=bounds, options={"maxiter": 2000, "gtol": 1e-8})
    if not res.success:
        return None
    return res.x[:-1], float(np.exp(res.x[-1])), -float(res.fun)


def zinb_fit(X, y, off):
    """ZINB with intercept-only inflation (fitted only when NB fails the zeros check); (beta, alpha, pi, loglik) or None."""
    nb = nb_fit(X, y, off)
    if nb is None:
        return None
    b0, a0, _ = nb
    lgy1 = gammaln(y + 1)
    z = y == 0

    def nll(th):
        b, la, lp = th[:-2], th[-2], th[-1]
        r, pi = np.exp(-la), 1 / (1 + np.exp(-lp))
        mu = np.exp(X @ b + off)
        lnb = gammaln(y + r) - gammaln(r) - lgy1 + r * np.log(r / (r + mu)) + y * np.log(mu / (r + mu))
        ll = np.where(z, np.log(pi + (1 - pi) * np.exp(lnb)), np.log(1 - pi) + lnb)
        return -ll.sum()

    res = minimize(nll, np.concatenate([b0, [np.log(a0), -2.0]]), method="Nelder-Mead",
                   options={"maxiter": 40000, "maxfev": 40000, "xatol": 1e-9, "fatol": 1e-10})
    if not res.success:
        return None
    return res.x[:-2], float(np.exp(res.x[-2])), float(1 / (1 + np.exp(-res.x[-1]))), -float(res.fun)


def ratio_nb(S, E, m, covariates):
    X, y, off = design(S, E, m, covariates)
    if y[:len(S)].sum() == 0:
        return 0.0
    if y[len(S):].sum() == 0:
        return None
    f = nb_fit(X, y, off)
    return None if f is None else float(np.exp(f[0][1]))


def poisson_diag(X, y, off, b, rng):
    mu = np.exp(X @ b + off)
    n, p = X.shape
    pearson = float(((y - mu) ** 2 / mu).sum())
    with np.errstate(divide="ignore", invalid="ignore"):
        dev = 2 * float(np.where(y > 0, y * np.log(y / mu), 0.0).sum() - (y - mu).sum())
    sim0 = (rng.poisson(mu, size=(SIMS, n)) == 0).sum(axis=1)
    return {"pearson_disp": pearson / (n - p), "dev_disp": dev / (n - p), "obs0": int((y == 0).sum()),
            "exp0": float(np.exp(-mu).sum()), "sim0_lo": float(np.percentile(sim0, 2.5)), "sim0_hi": float(np.percentile(sim0, 97.5)),
            "ll": float((y * np.log(mu) - mu - gammaln(y + 1)).sum())}


def nb_diag(X, y, off, b, a, rng):
    mu = np.exp(X @ b + off)
    n, p = X.shape
    pearson = float(((y - mu) ** 2 / (mu + a * mu ** 2)).sum())
    r = 1 / a
    sim = rng.negative_binomial(r, r / (r + mu), size=(SIMS, n))
    sim0 = (sim == 0).sum(axis=1)
    return {"pearson_disp": pearson / (n - p - 1), "obs0": int((y == 0).sum()), "exp0": float(((r / (r + mu)) ** r).sum()),
            "sim0_lo": float(np.percentile(sim0, 2.5)), "sim0_hi": float(np.percentile(sim0, 97.5))}


# ---------------------------------------------------------------- 2.2, 2.3, 2.5

def part_models(con, D: KeyDoc):
    print("\n== 2.2 and 2.3 models")
    R = p42.packages(con)
    S = [r for r in R if r["stratum"] == "S"]
    E = [r for r in R if r["stratum"] == "E"]
    print(f"packages: S {len(S)}, E {len(E)}")
    for st, rr in (("S", S), ("E", E)):
        control(f"2 median reach {st}", f"code_sample.stratum.{st}.reach.median", float(np.median([r["reach"] for r in rr])))
        control(f"2 median lines {st}", f"code_sample.loc.{st}.median", float(np.median([r["loc"] for r in rr])))
    # control: Table R3.1's ratios with 42's compare and generators (hh_rate, then mm_rate, as 42 runs them first)
    rb, rp = np.random.default_rng(p42.SEED), np.random.default_rng(p42.SEED)
    for m in ("hh_rate", "mm_rate"):
        ratio, lo, hi, _, _, _ = p42.compare([r[m] for r in S], [r[m] for r in E], rb, rp)
        for part, val in (("ratio", ratio), ("low", lo), ("high", hi)):
            control(f"2 R3.1 {m} {part}", f"code_sample.compare.{m}.{part}", float(val), fmt=F3)
    est = {}     # (m, method) -> (point, lo, hi, left)
    diag_rows, inf_rows, nb_rows, zi_rows = [], [], [], []
    for m in ("hh_rate", "mm_rate"):
        for meth, fn in (("reweighted", lambda s, e, m=m: p42.reweighted_ratio(s, e, m, "S")[0]),
                         ("reweighted_pooled", lambda s, e, m=m: p42.reweighted_ratio(s, e, m, "pooled")[0]),
                         ("regression", lambda s, e, m=m: p42.regression_ratio(s, e, m, True)),
                         ("regression_unadjusted", lambda s, e, m=m: p42.regression_ratio(s, e, m, False))):
            point = fn(S, E)
            rng = np.random.default_rng(SEED)
            bs, left = [], 0
            for _ in range(DRAWS):
                s_ = [S[i] for i in rng.integers(0, len(S), len(S))]
                e_ = [E[i] for i in rng.integers(0, len(E), len(E))]
                v = fn(s_, e_)
                if v is None:
                    left += 1
                else:
                    bs.append(v)
            lo, hi = float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))
            est[(m, meth)] = (point, lo, hi, left)
            for part, val in (("ratio", point), ("low", lo), ("high", hi)):
                control(f"2 R3.2 {m} {meth} {part}", f"code_sample.compare.{m}.{meth}.{part}", float(val), fmt=F3)
        for form, cov in (("adjusted", True), ("unadjusted", False)):
            X, y, off = design(S, E, m, cov)
            b = p42.poisson_fit(X, y, off)
            k = f"inspection.poisson.{m}.{form}"
            dg = poisson_diag(X, y, off, b, np.random.default_rng(SEED))
            ratio = float(np.exp(b[1]))
            # influence: each package left out
            loo = []
            for i in range(len(y)):
                msk = np.arange(len(y)) != i
                bi = p42.poisson_fit(X[msk], y[msk], off[msk])
                loo.append(np.nan if bi is None else float(np.exp(bi[1])))
            loo = np.array(loo)
            names = [r["package"] for r in S + E]
            groups = ["S"] * len(S) + ["E"] * len(E)
            iup, idn = int(np.nanargmax(loo)), int(np.nanargmin(loo))
            diag_rows.append([m, form, D.c(f"{k}.ratio", ratio, "stat"), D.c(f"{k}.pearson_dispersion", dg["pearson_disp"], "stat"),
                              D.c(f"{k}.deviance_dispersion", dg["dev_disp"], "stat"), D.c(f"{k}.zeros.observed", dg["obs0"], "count"),
                              D.c(f"{k}.zeros.expected", dg["exp0"], "stat"),
                              D.c(f"{k}.zeros.sim_low", dg["sim0_lo"], "stat") + " to " + D.c(f"{k}.zeros.sim_high", dg["sim0_hi"], "stat"),
                              "fails" if not dg["sim0_lo"] <= dg["obs0"] <= dg["sim0_hi"] else "passes",
                              D.c(f"{k}.loglik", dg["ll"], "stat")])
            inf_rows.append([m, form, f"{F3(ratio)}<!--k:{k}.ratio-->",
                             D.c(f"{k}.loo.max", float(loo[iup]), "stat") + f" (without `{names[iup]}`, group {groups[iup]}, "
                             + D.c(f"{k}.loo.max.findings", int(y[iup]), "count") + " findings)",
                             D.c(f"{k}.loo.min", float(loo[idn]), "stat") + f" (without `{names[idn]}`, group {groups[idn]}, "
                             + D.c(f"{k}.loo.min.findings", int(y[idn]), "count") + " findings)",
                             D.c(f"{k}.loo.not_converged", int(np.isnan(loo).sum()), "count")])
            # negative binomial
            fit = nb_fit(X, y, off, b)
            if fit is None:
                CONTROL_FAILS.append(f"NB fit on the full sample did not converge: {m} {form}")
                continue
            bn, a, lln = fit
            kn = f"inspection.nb.{m}.{form}"
            dn = nb_diag(X, y, off, bn, a, np.random.default_rng(SEED))
            rng = np.random.default_rng(SEED)
            bs, left = [], 0
            for _ in range(DRAWS):
                s_ = [S[i] for i in rng.integers(0, len(S), len(S))]
                e_ = [E[i] for i in rng.integers(0, len(E), len(E))]
                v = ratio_nb(s_, e_, m, cov)
                if v is None:
                    left += 1
                else:
                    bs.append(v)
            lo, hi = float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))
            rn = float(np.exp(bn[1]))
            est[(m, f"nb_{form}")] = (rn, lo, hi, left)
            fails = not dn["sim0_lo"] <= dn["obs0"] <= dn["sim0_hi"]
            lr = 2 * (lln - dg["ll"])
            nb_rows.append([m, form, D.c(f"{kn}.ratio", rn, "stat"),
                            D.c(f"{kn}.low", lo, "stat") + " to " + D.c(f"{kn}.high", hi, "stat"),
                            D.c(f"{kn}.draws_left_out", left, "count"), D.c(f"{kn}.alpha", a, "stat"),
                            D.c(f"{kn}.pearson_dispersion", dn["pearson_disp"], "stat"),
                            D.c(f"{kn}.zeros.expected", dn["exp0"], "stat") + " against " + f"{dn['obs0']}<!--k:{k}.zeros.observed-->",
                            D.c(f"{kn}.zeros.sim_low", dn["sim0_lo"], "stat") + " to " + D.c(f"{kn}.zeros.sim_high", dn["sim0_hi"], "stat"),
                            "fails" if fails else "passes", D.c(f"{kn}.lr_against_poisson", lr, "stat")])
            print(f"NB {m} {form}: ratio {rn:.3f} ({lo:.3f} to {hi:.3f}), alpha {a:.3f}, zeros {dn['obs0']} against "
                  f"simulated {dn['sim0_lo']:.0f} to {dn['sim0_hi']:.0f}: {'FAILS' if fails else 'passes'}")
            if fails:
                z = zinb_fit(X, y, off)
                kz = f"inspection.zinb.{m}.{form}"
                if z is None:
                    zi_rows.append([m, form, "fit did not converge", "", ""])
                else:
                    zi_rows.append([m, form, D.c(f"{kz}.ratio", float(np.exp(z[0][1])), "stat"), D.c(f"{kz}.alpha", z[1], "stat"),
                                    D.c(f"{kz}.inflation", z[2], "share")])
    D.md += ["", "## 2.2 Poisson model checks", "",
             "Population: the `300` selected packages (`150` per group). Dispersion: Pearson X2 and deviance over the residual "
             "degrees of freedom (`1` under a Poisson model). Zeros: packages with no finding, observed against the model's "
             "expectation and against the central `95%` of `1,000` simulated zero counts (seed `42`). The ratio is the model's "
             "ratio silent over examined per line of code (Table `R3.2`'s regression ratios, reproduced: control lines in the log)."]
    D.table("Poisson regression: dispersion and zeros", ["finding", "form", "ratio", "Pearson dispersion", "deviance dispersion",
                                                          "zeros observed", "zeros expected", "zeros, simulated 95% range",
                                                          "zeros check", "log-likelihood"], diag_rows)
    D.table("Poisson regression: influence, the model refitted with each package left out (300 fits per row)",
            ["finding", "form", "ratio (all packages)", "largest ratio with one package left out", "smallest ratio with one package left out",
             "fits not converged"], inf_rows)
    D.md += ["", "## 2.3 Negative-binomial regression", "",
             "NB2 (variance mu + alpha mu^2) with the same terms and offset. Intervals: `2.5` and `97.5` percentiles of "
             "`1,000` resamples of packages within each group, the fit repeated in each (the resamples of Table `R3.2`'s "
             "regression intervals: seed `42`, a generator per measure and form). The likelihood-ratio statistic against the "
             "Poisson fit has one degree of freedom on the boundary (alpha `0`)."]
    D.table("Negative-binomial regression", ["finding", "form", "ratio silent over examined", "2.5 to 97.5 percentiles",
                                             "draws left out", "alpha", "Pearson dispersion", "zeros expected against observed",
                                             "zeros, simulated 95% range", "zeros check", "likelihood ratio against Poisson"], nb_rows)
    if zi_rows:
        D.table("Zero-inflated negative binomial (fitted because the NB fit failed the zeros check)",
                ["finding", "form", "ratio", "alpha", "inflation share"], zi_rows)
    else:
        D.md += ["", "No negative-binomial fit failed the zeros check, so no zero-inflated form was fitted (the rule in the "
                 "script's docstring, fixed before the results were read)."]
    return R, S, E, est


def part_table(D: KeyDoc, S, E, est):
    print("\n== 2.5 every estimate")
    pop = f"`{len(S)}` silent and `{len(E)}` examined packages of the 1,000 of largest reach at the 2026 cut-off"
    rows = []
    for m in ("hh_rate", "mm_rate"):
        q_rate = f"ratio of the group means of findings ({MLAB[m]}) per 1,000 lines, silent over examined"
        q_line = f"ratio of findings ({MLAB[m]}) per line of code, silent over examined"
        rows.append([m, "group means of per-package rates (Table R3.1)", pop, q_rate, marked(f"code_sample.compare.{m}.ratio"),
                     marked(f"code_sample.compare.{m}.low") + " to " + marked(f"code_sample.compare.{m}.high"),
                     "bootstrap of packages within groups, `1,000`, seed `42`"])
        for meth, lab, q in (("reweighted", "examined reweighted to the silent strata, cut points from the silent group", q_rate),
                             ("reweighted_pooled", "examined reweighted, cut points from both groups", q_rate),
                             ("regression", "Poisson, adjusted for log reach and log lines", q_line),
                             ("regression_unadjusted", "Poisson, unadjusted (ratio of pooled rates)", q_line)):
            pop_ = pop + (", strata with no examined package left out" if meth.startswith("reweighted") else "")
            rows.append([m, lab, pop_, q, marked(f"code_sample.compare.{m}.{meth}.ratio"),
                         marked(f"code_sample.compare.{m}.{meth}.low") + " to " + marked(f"code_sample.compare.{m}.{meth}.high"),
                         "bootstrap of packages within groups, `1,000`, seed `42`, the procedure repeated in each"])
        for form, lab in (("adjusted", "negative binomial, adjusted for log reach and log lines"),
                          ("unadjusted", "negative binomial, unadjusted")):
            if (m, f"nb_{form}") in est:
                kn = f"inspection.nb.{m}.{form}"
                rows.append([m, lab, pop, q_line, f"{F3(est[(m, f'nb_{form}')][0])}<!--k:{kn}.ratio-->",
                             f"{F3(est[(m, f'nb_{form}')][1])}<!--k:{kn}.low--> to {F3(est[(m, f'nb_{form}')][2])}<!--k:{kn}.high-->",
                             "bootstrap of packages within groups, `1,000`, seed `42`, the fit repeated in each"])
    D.md += ["", "## 2.5 Every estimate of the inspection (for Table R3.2)", "",
             "Each estimate with its population, its quantity and its interval. Existing values are printed from the registry "
             "with their keys; the negative-binomial values are this run's."]
    D.table("Silent against examined: every estimate", ["finding", "method", "population", "quantity", "estimate", "interval",
                                                        "interval method"], rows)


# ---------------------------------------------------------------- 2.4 skips

def part_skips(con, D: KeyDoc):
    print("\n== 2.4 candidates skipped")
    PS = read_table("code_sample")
    rows = []
    for st, lab in (("S", "silent"), ("E", "examined")):
        q = (f"select coalesce(skip_reason, 'kept') r, count(*), median(reach), quantile_cont(reach, 0.25), quantile_cont(reach, 0.75), "
             f"count(sdist_bytes), median(sdist_bytes) from {PS} where stratum = '{st}' group by 1 order by (r = 'kept') desc, 1")
        for r, n, med, q1, q3, nb, mb in con.execute(q).fetchall():
            slug = re.sub(r"[^a-z0-9]+", "_", r.lower()).strip("_")
            k = f"inspection.skips.{st}.{slug}"
            rows.append([lab, r, D.c(f"{k}.packages", n, "count"), D.c(f"{k}.reach.median", med, "count_median"),
                         D.c(f"{k}.reach.q1", q1, "dependents") + " to " + D.c(f"{k}.reach.q3", q3, "dependents"),
                         D.c(f"{k}.sdist.recorded", nb, "count"),
                         D.c(f"{k}.sdist.median_bytes", mb, "count_median") if mb is not None else "not recorded"])
        n_all, n_sel, mx = con.execute(f"select count(*), count(*) filter (where status = 'selected'), "
                                       f"max(draw_order) filter (where status = 'selected') from {PS} where stratum = '{st}'").fetchone()
        kk = f"inspection.skips.{st}"
        rows.append([lab, "all candidates examined", D.c(f"{kk}.candidates", n_all, "count"), "", "",
                     "draws needed to reach " + D.c(f"{kk}.selected", n_sel, "count") + ": " + D.c(f"{kk}.draws_needed", mx + 1, "count"), ""])
        sk = con.execute(f"select median(reach) from {PS} where stratum = '{st}' and status = 'skipped'").fetchone()[0]
        rows.append([lab, "all skipped", D.c(f"{kk}.skipped", n_all - n_sel, "count"), D.c(f"{kk}.skipped.reach.median", sk, "count_median"),
                     "", "", ""])
    pop = dict(con.execute(f"select stratum, count(*) from {read_table('code_sample_population')} group by 1").fetchall())
    D.md += ["", "## 2.4 Candidates skipped, by group and reason", "",
             "Base: the candidates of `code_sample`, drawn in each group's shuffled order (seed `42`) until `150` qualified; "
             "the group populations among the 1,000 of largest reach: silent " + D.c("inspection.population.S", pop.get("S", 0), "count")
             + ", examined " + D.c("inspection.population.E", pop.get("E", 0), "count") + ", neither "
             + D.c("inspection.population.neither", pop.get("neither", 0), "count") + ". Reach at the 2026 snapshot; "
             "sdist size in bytes where the step recorded it (a candidate skipped before its sdist was read has none). Lines "
             "of code exist only for the kept packages (bandit ran on them alone), so the size of the skipped is the sdist's."]
    D.table("Candidates by group and outcome", ["group", "outcome", "packages", "median reach", "reach, quartiles",
                                                "sdist size recorded (packages)", "median sdist size (bytes)"], rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.table_out:   # the option runs the --check path, which writes no file (it makes results/evidence when absent)
        a.check = True
    t0 = time.time()
    others = other_study_processes()
    print(f"free memory {free_memory_bytes() / 2**30:.1f} GB; other study scripts running: {len(others)} {others}")
    if others:
        stop("another study script is running; not started (one job at a time)")
    log = current_build_log()
    miss = sorted(set(INPUTS) - set(log))
    if miss:
        missing_input(miss[0])
    OUTDIR.mkdir(exist_ok=True)
    md, csv = OUTDIR / f"{STEM}.md", OUTDIR / f"{STEM}.csv"
    if not a.check and not a.force and (md.exists() or csv.exists()):
        stop("output files exist; use --check, or --force to overwrite")
    con = duck()
    D = KeyDoc()
    D.md += ["# Inspection", "",
             f"Written by `{SCRIPT}`. Every new number is a registry key; numbers copied from existing keys carry their "
             "key marker. Methods are in the script's docstring; parameters are in code spans; the sources are at the end."]
    _, S, E, est = part_models(con, D)
    part_skips(con, D)
    part_table(D, S, E, est)
    D.md += ["", "## Sources", "", "Generated from build_log: " + coverage(INPUTS) + "."]
    print(f"\ncomputed in {time.time() - t0:.1f} s")
    keys = [c[0] for c in D.cells]
    existing = [k for k in keys if k in REG]
    bad = D.bad_displays()
    print(f"CHECK displays differing from their values: {bad}")
    print(f"CHECK duplicate keys: {len(keys) - len(set(keys))}")
    print(f"CHECK control lines failed: {len(CONTROL_FAILS)}")
    for x in CONTROL_FAILS:
        print("    " + x)
    print(f"keys: {len(keys):,}; already in the registry: {len(existing)}")
    nfail = bad + len(keys) - len(set(keys)) + len(CONTROL_FAILS)
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [D] for c in _d.cells], SCRIPT, a.table_out))
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        sys.exit(2 if nfail or rc else 0)
    if nfail:
        stop(f"{nfail} check(s) failed; nothing written")
    if existing and not a.force:
        stop(f"{len(existing)} key(s) exist in the registry already; a first run writes new keys only")
    would_change = [k for k, v, u, d in D.cells if k in REG and not (
        (REG[newest(k)]["value"] == v or same_value(REG[newest(k)]["value"], v)) and REG[newest(k)].get("display") == d)]
    if would_change:
        lifted_stop(f"{len(would_change)} key(s) would change in the registry (stop rule): {would_change[:5]}", "")
    built_at = dt.datetime.now(UTC).isoformat()
    new, ver = D.write(md, csv, "p2", SCRIPT, built_at, inputs=INPUTS)
    print(f"written {md.relative_to(RESULTS.parent).as_posix()} ({md.stat().st_size:,} B), {csv.name} ({csv.stat().st_size:,} B)")
    print(f"registry.json: {new:,} keys appended, {ver:,} versioned")
    if ver:
        lifted_stop(f"{ver} key(s) versioned: a merge changed an existing key (stop rule)", "")
    print(f"runtime {time.time() - t0:.1f} s")
    disk_report(md.stat().st_size + csv.stat().st_size)


if __name__ == "__main__":
    main()
