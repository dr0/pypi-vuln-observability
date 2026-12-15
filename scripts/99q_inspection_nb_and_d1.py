r"""The numbers that Tables R3.2 and R3.1 need beyond what 42 registered.

Run:   python -B scripts\99q_inspection_nb_and_d1.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results file; write nothing)
Force: ... --force

The text of Part R3 says: "Table R3.2 also gives negative binomial regressions with the same offset, with the
same terms and with the group term alone, and the Pearson dispersion statistic of each Poisson model." So:
- Negative binomial (NB2: variance mu + alpha mu^2) regressions of the finding count, high-high and medium-or-above, with
  the logarithm of lines of code (in thousands) as offset, the model of 42's Poisson rows: (a) group, log reach and log
  lines as terms; (b) the group term alone. Fitted by maximum likelihood (scipy.optimize, L-BFGS-B, analytic gradient,
  log alpha bounded to [-15, 10]); the ratio per line of code is the exponential of the group coefficient. Convergence
  rule: the optimiser reports success, or it stops with every gradient component below GRAD_TOL = 1e-3 in units of the
  log-likelihood (the alpha component left out when alpha is at its lower bound; L-BFGS-B ends some fits at the
  optimum with a line-search message); the resamples accepted by the
  gradient part of the rule are counted (draws_gradient_rule). Any other fit does not converge and returns no value.
  Point estimates checked once against statsmodels' NegativeBinomial (nb2), outside the pipeline.
  As in 42: a resample whose silent group has no finding gives 0; one whose examined
  group has no finding gives no value.
- Intervals: the 2.5th and 97.5th percentiles over 1,000 resamples of packages within each group, the whole fit repeated
  in each resample; numpy default_rng(42), a generator of its own for each model and measure, as 42's adjusted() draws
  them (so each resample holds the same packages as 42's Poisson row of that measure). Resamples with no value are left
  out and counted (draws_left_out).
- The Pearson dispersion statistic of each Poisson model of Table R3.2 (42's regression and regression_unadjusted, point
  estimate on the full sample): the sum over packages of (y - mu)^2 / mu, divided by the residual degrees of freedom
  (packages less parameters).
Keys (new): code_sample.compare.<hh_rate|mm_rate>.nb.{ratio,low,high,draws_left_out,alpha},
code_sample.compare.<m>.nb_unadjusted.{ratio,low,high,draws_left_out,alpha}, and .draws_gradient_rule for both,
code_sample.compare.<m>.regression.pearson_dispersion, code_sample.compare.<m>.regression_unadjusted.pearson_dispersion,
code_sample.compare.nb.gradient_tolerance (the rule's parameter, printed in Table R3.2's caption).

Table R3.1's row of packages with at least one finding of medium or higher severity and confidence, per group,
as a count of the group's packages and a share: code_sample.stratum.<S|E>.mm_any.packages and .mm_any.share (new keys).

Controls (separate paths where one exists): (1) 42's Poisson point ratios and intervals, recomputed here with
42's own regression code on the packages read here, against code_sample.compare.<m>.regression(.unadjusted).{ratio,low,high,
draws_left_out} (the same inputs and draws); (2) the group sizes against code_sample.stratum.<S|E>.loc.n; (3) the packages with
at least one medium-or-above finding against the group size less code_sample.stratum.<S|E>.packages_with_no_mm_finding, and
the count of such packages from the findings table by SQL against the count from the package rows; (4) the Pearson
dispersion against inspection.poisson.<m>.<form>.pearson_dispersion, and the negative binomial ratio, interval and
alpha against inspection.nb.<m>.<form>.* of scripts/91 at display precision, its resamples left out against them.
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import sys
import time
from pathlib import Path

import numpy as np
from scipy.optimize import minimize
from scipy.special import digamma, gammaln

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from study_common import (  # noqa: E402
    RESULTS, UTC, KeyDoc, check_keydocs, disk_report, duck, other_study_processes, read_table, same_value, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99q_inspection_nb_and_d1.py"
OUT = RESULTS / "evidence"
STEM = "third_state_inspection_nb_d1"
SEED, BOOT = 42, 1000
INPUTS = ["code_sample", "code_sample_findings", "code_sample_commits", "code_sample_population", "advisories_latest"]
FAILS: list[str] = []
GRAD_TOL = 1e-3
GRAD_RULE = [0]   # fits accepted by the gradient part of the convergence rule, counted per bootstrap


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m42 = _load("m42", "42_code_sample_tables.py")
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def newest(k):
    nk = newest_key(REG, k)   # the one rule
    return nk if nk in REG else None


def reg_value(k):
    nk = newest(k)
    return REG[nk]["value"] if nk else None


def control(label, key, value):
    rv = reg_value(key)
    ok = rv is not None and same_value(rv, value)
    print(f"CONTROL {label}: computed {value!r}, {key} {rv!r} [{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(f"{label}: {value!r} against {key} {rv!r}")


def design(Sr, Er, cnt, covariates):
    rows = Sr + Er
    y = np.array([r[cnt] for r in rows], float)
    cols = [np.ones(len(rows)), np.array([1.0] * len(Sr) + [0.0] * len(Er))]
    if covariates:
        cols += [np.log([r["reach"] for r in rows]), np.log([r["loc"] for r in rows])]
    return np.column_stack(cols), y, np.log(np.array([r["loc"] for r in rows], float) / 1000)


def nb2_fit(X, y, off):
    """NB2 maximum likelihood; (coefficients, alpha) or None when the optimiser does not converge."""
    b0 = m42.poisson_fit(X, y, off)
    if b0 is None:
        b0 = np.zeros(X.shape[1])
        b0[0] = np.log(max(y.sum(), 1e-12) / np.exp(off).sum())
    p = X.shape[1]

    def f(th):
        b, la = th[:p], th[p]
        r = np.exp(-la)
        eta = X @ b + off
        mu = np.exp(eta)
        ll = gammaln(y + r) - gammaln(r) - gammaln(y + 1) + r * (np.log(r) - np.log(r + mu)) + y * (eta - np.log(r + mu))
        g_eta = r * (y - mu) / (r + mu)
        d_r = digamma(y + r) - digamma(r) + np.log(r) - np.log(r + mu) + (mu - y) / (r + mu)
        grad = np.concatenate([X.T @ g_eta, [np.sum(d_r) * -r]])
        return -ll.sum(), -grad
    th0 = np.concatenate([b0, [0.0]])
    res = minimize(f, th0, jac=True, method="L-BFGS-B", bounds=[(None, None)] * p + [(-15.0, 10.0)],
                   options={"maxiter": 2000, "gtol": 1e-8, "ftol": 1e-14})
    if not np.all(np.isfinite(res.x)):
        return None
    if not res.success:
        g = np.abs(res.jac)
        if res.x[p] <= -15.0 + 1e-9:      # alpha at its lower bound: the bounded component is not tested
            g = g[:p]
        if not np.all(g < GRAD_TOL):
            return None
        GRAD_RULE[0] += 1
    return res.x[:p], float(np.exp(res.x[p]))


def nb_ratio(Sr, Er, m, covariates):
    cnt = {"hh_rate": "hh", "mm_rate": "mm"}[m]
    X, y, off = design(Sr, Er, cnt, covariates)
    if y[:len(Sr)].sum() == 0:
        return 0.0, None
    if y[len(Sr):].sum() == 0:
        return None, None
    fit = nb2_fit(X, y, off)
    return (None, None) if fit is None else (float(np.exp(fit[0][1])), fit[1])


def pearson_dispersion(Sr, Er, m, covariates):
    cnt = {"hh_rate": "hh", "mm_rate": "mm"}[m]
    X, y, off = design(Sr, Er, cnt, covariates)
    b = m42.poisson_fit(X, y, off)
    if b is None:
        return None
    mu = np.exp(X @ b + off)
    return float(np.sum((y - mu) ** 2 / mu) / (len(y) - X.shape[1]))


def boot(S, E, fn):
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
    return lo, hi, left


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--table-out", metavar="DIR", help="write the cells of the printed tables, computed as --check computes them, into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.table_out:   # the option runs the --check path, which writes nothing
        a.check = True
    t0 = time.time()
    if other_study_processes():
        stop("another study script is running; not started (one job at a time)")
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if not a.check and not a.force and md.exists():
        stop("output exists; use --check or --force")
    con = duck()
    R = m42.packages(con)
    S = [r for r in R if r["stratum"] == "S"]
    E = [r for r in R if r["stratum"] == "E"]
    D = KeyDoc()
    D.md += ["# Inspection: negative binomial rows and dispersion of Table R3.2; Table R3.1's medium-or-above row", "",
             f"Written by `{SCRIPT}`. Rules and controls are in the script's docstring. Population: the "
             f"inspection sample, {len(S)} silent (S) and {len(E)} examined (E) packages of the 1,000 of largest reach at "
             "the 2026 cut-off; no package left out."]
    # controls on the inputs
    for st, rr in (("S", S), ("E", E)):
        control(f"group size {st}", f"code_sample.stratum.{st}.loc.n", len(rr))
    # Table R3.1 row
    rows3 = []
    sql_any = dict(con.execute(
        f"select s.stratum, count(distinct f.package) from {read_table('code_sample_findings')} f join "
        f"{read_table('code_sample')} s on s.package = f.package and s.status = 'selected' where f.row_kind = 'finding' and "
        "f.severity in ('MEDIUM', 'HIGH') and f.confidence in ('MEDIUM', 'HIGH') group by 1").fetchall())
    for st, rr in (("S", S), ("E", E)):
        n_any = sum(1 for r in rr if r["mm"] > 0)
        control(f"R3.1 {st} packages with a medium-or-above finding, from the group less the packages with none",
                f"code_sample.stratum.{st}.packages_with_no_mm_finding", len(rr) - n_any)
        ok = sql_any.get(st) == n_any
        print(f"CONTROL R3.1 {st} from the findings table by SQL: {sql_any.get(st)} against {n_any} [{'ok' if ok else 'FAIL'}]")
        if not ok:
            FAILS.append(f"R3.1 {st} SQL {sql_any.get(st)} against {n_any}")
        rows3.append([st, D.c(f"code_sample.stratum.{st}.mm_any.packages", n_any, "count"),
                      D.c(f"code_sample.stratum.{st}.mm_any.share", n_any / len(rr), "share")])
    D.table("Table R3.1, added row: packages with at least one finding of medium or higher severity and confidence",
            ["group", "packages with such a finding (count)", "share of the group's packages (`code_sample.stratum.<group>.loc.n`)"], rows3)
    # control of 42's Poisson rows, then the negative binomial rows and the dispersion
    rows2 = []
    for m in ("hh_rate", "mm_rate"):
        for meth, cov in (("regression", True), ("regression_unadjusted", False)):
            fn = (lambda s, e, m=m, cov=cov: m42.regression_ratio(s, e, m, cov))
            pt = fn(S, E)
            lo, hi, left = boot(S, E, fn)
            k = f"code_sample.compare.{m}.{meth}"
            for suf, v in (("ratio", pt), ("low", lo), ("high", hi), ("draws_left_out", left)):
                control(f"Poisson {m} {meth} {suf} (42's code, this script's inputs and draws)", f"{k}.{suf}", v)
            disp = pearson_dispersion(S, E, m, cov)
            control(f"Poisson {m} {meth} Pearson dispersion against 91", f"inspection.poisson.{m}."
                    f"{'adjusted' if cov else 'unadjusted'}.pearson_dispersion", disp)
            rows2.append([m, "Poisson, " + ("adjusted for reach and lines" if cov else "group term alone"),
                          f"Table R3.2's Poisson row (`{k}.ratio`)", "", "", D.c(f"{k}.pearson_dispersion", disp, "stat"), ""])
        for meth, cov in (("nb", True), ("nb_unadjusted", False)):
            GRAD_RULE[0] = 0
            pt, alpha = nb_ratio(S, E, m, cov)
            if GRAD_RULE[0]:
                FAILS.append(f"{m} {meth}: the full-sample fit converged only by the gradient rule")
            lo, hi, left = boot(S, E, lambda s, e, m=m, cov=cov: nb_ratio(s, e, m, cov)[0])
            by_grad = GRAD_RULE[0]
            # the same model is registered by scripts/91 (inspection.nb.*), which the
            # documentation prints (Table R3.2); this script's values are held to 91's at display precision (91 uses the optimiser's own
            # success flag and its default ftol, and leaves out no resample)
            k91 = f"inspection.nb.{m}.{'adjusted' if cov else 'unadjusted'}"
            for suf, v in (("ratio", pt), ("low", lo), ("high", hi), ("alpha", alpha)):
                rv = reg_value(f"{k91}.{suf}")
                ok = rv is not None and f"{v:,.3f}" == f"{rv:,.3f}"
                print(f"CONTROL NB {m} {meth} {suf} against {k91}.{suf} at display precision: {v:,.3f} against "
                      f"{rv:,.3f} [{'ok' if ok else 'FAIL'}]")
                if not ok:
                    FAILS.append(f"NB {m} {meth} {suf}: {v} against 91's {rv}")
            control(f"NB {m} {meth} resamples left out against 91 (91 leaves out none; here the gradient rule)",
                    f"{k91}.draws_left_out", left)
            k = f"code_sample.compare.{m}.{meth}"
            rows2.append([m, "negative binomial, " + ("adjusted for reach and lines" if cov else "group term alone"),
                          D.c(f"{k}.ratio", pt, "stat"),
                          D.c(f"{k}.low", lo, "stat") + " to " + D.c(f"{k}.high", hi, "stat"),
                          D.c(f"{k}.draws_left_out", left, "count") + " (converged by the gradient rule: "
                          + D.c(f"{k}.draws_gradient_rule", by_grad, "count") + ")",
                          "not applicable", D.c(f"{k}.alpha", alpha, "stat")])
    D.md += ["", "Convergence rule of the negative binomial fits: the optimiser reports success, or every gradient component "
             "is below " + D.c("code_sample.compare.nb.gradient_tolerance", GRAD_TOL, "stat") + " (log-likelihood units)."]
    D.table("Table R3.2, added rows: negative binomial regressions and the Pearson dispersion of each Poisson model "
            f"(1,000 resamples within each group, numpy default_rng({SEED}), a generator of its own per model and measure)",
            ["measure", "model", "ratio S over E", "2.5 to 97.5 percentiles", "resamples left out", "Pearson dispersion",
             "alpha (NB2)"], rows2)
    keys = [c[0] for c in D.cells]
    bad = (D.bad_displays() + sum(1 for k in keys if not k.startswith(("code_sample.compare.", "code_sample.stratum."))) + len(keys)
           - len(set(keys)) + len(FAILS) + sum(1 for k in keys if "@" in k))
    print(f"\nkeys {len(keys)}; check failures {bad}; control failures {len(FAILS)} {FAILS[:5]}; computed in {time.time() - t0:.0f} s")
    for k, v, u, d in D.cells:
        print(f"    {k} = {d}")
    if a.table_out:   # the printed cells, computed now, into a new folder; nothing else written
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds table_out.py"); _s = _u.spec_from_file_location("table_out", Path(_d) / "table_out.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_cells([c for _d in [D] for c in _d.cells], SCRIPT, a.table_out))
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same else 0)
    if bad:
        stop("checks failed; nothing written")
    moved = [k for k, v, u, d in D.cells if k in REG and not same_value(reg_value(k), v)]
    if moved:
        stop(f"{len(moved)} key(s) would change (new keys only): {moved[:5]}")
    new, ver = D.write(md, csvp, "third_state", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")
    print(f"runtime {time.time() - t0:.0f} s")
    disk_report(md.stat().st_size + csvp.stat().st_size)


if __name__ == "__main__":
    main()
