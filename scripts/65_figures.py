"""The paper's figures.

Run:   python -B scripts\\65_figures.py --force   (writes paper\\figures\\)
Check: ... --check   (recomputes every data file in memory and compares; writes nothing)

Each figure n is written as fig<n>.pdf (vector) and fig<n>.png (300 dpi), with fig<n>_data.csv (every plotted number),
fig<n>_caption.md (the caption) and fig<n>.provenance.txt (the data file and its sources: tables and keys). Nothing is
registered here: every plotted number is a registered value or is computed from the derived tables.

The rules for every figure: Arial throughout, text 8 to 9 pt at printed size (each figure is drawn at the text
width, 6.5 in, and saved without trimming, so it prints at 100%); one line width; direct labels at the line ends in
place of a legend where a panel has five series or fewer; panel letters (a), (b), (c) named in the caption; the
Okabe-Ito palette with line style as a second cue, legible in grey scale; each figure at most about 45% of the page
height (about 4.5 in).

  1 concept map in three bands read left to right (the record; the measures; the decision), the cut-off date as a banner
    over them; only the relations the text uses, short labels, right-angle routes, no crossing lines. Each box names the
    concepts of the study it stands for (fig1_data.csv, column frame_concepts).
  2 speed of coverage by month of publication, three panels on one time axis 2023 to 2026: (a) the share of advisories
    linked more than 30 days after publication and (b) the median and 90th percentile of the link lag (log scale), both
    from the keys record.lag.month.<YYYY-MM>.review_* (the monthly table begins in January 2023); (c) the share of CVEs
    scored within 30 days, from any source and NIST-authored (the CVEs with an NVD record of the advisories with a PyPI
    package, each counted once; a month holding CVEs published less than 30 days before the 2026 cut-off is left blank). One
    line at 15 April 2026, labelled once at the top; May to August 2026 shaded (the long review queue).
  3 exposure by reach rank at the 2026 cut-off: (a) dependent-days before the link per package (exposure_shape: e_pkg)
    against reach rank (the 2026 snapshot, reach above zero, by reach, ties by name); (b) the share of never-examined
    packages in four bands of reach rank, from the keys measures.T4.V2026.band.<band>.* (18).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import importlib.util
import io
import json
import re
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import REPO, RESULTS, current_build_log, disk_report, duck, read_build_log, read_table, stop  # noqa: E402
from study_common import newest_run_bases  # noqa: E402
from study_render import newest_map, split_key  # noqa: E402  (one rule)

OUT = REPO / "paper" / "figures"
V2026 = Ru.V2026
FONT = "Arial"                      # Arial throughout
W_IN = 6.5                          # the text width; every figure is drawn at it and saved untrimmed
FS = 8.5                            # text size at printed size (8 to 9 pt)
LW = 1.0                            # one line width
# Okabe-Ito palette (colour-blind safe); every series also has its own line style or marker
OI = {"black": "#000000", "orange": "#E69F00", "sky": "#56B4E9", "green": "#009E73", "yellow": "#F0E442",
      "blue": "#0072B2", "vermillion": "#D55E00", "purple": "#CC79A7"}
NUMBERS = {1: "concept map", 2: "speed of coverage", 3: "exposure by reach rank"}
# The figure of the test of review orders left with the third research question; this
# script no longer computes, draws or captions it


def newest_values() -> dict:
    reg = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
    # the one rule (.r1 is version 1; before, the base and a .r1 both read as 1, the base won)
    nm = newest_map(reg, skip=lambda k, v: k == "registry.input_build_sets" or "alias_of" in v)
    return {b: (split_key(k)[1], k, reg[k].get("value"), reg[k].get("display")) for b, k in nm.items()}


def build_ref(table: str) -> str:
    row = current_build_log()[table]
    # the first build_log row of the latest unbroken run of builds with the current content checksum
    rows = [(i, r["checksum_content"]) for i, r in enumerate(read_build_log()) if r["table"] == table and not r["restored"]]
    idx = rows[-1][0]
    for i, cs in reversed(rows):
        if cs != row["checksum_content"]:
            break
        idx = i
    return f"{table} (build {idx} of the build log, content checksum {row['checksum_content']})"


def csv_text(header, rows) -> str:
    b = io.StringIO()
    w = csv.writer(b, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow(["" if x is None else (f"{x:.10g}" if isinstance(x, float) else x) for x in r])
    return b.getvalue()


# ------------------------------------------------------------------ figure 1: the concept map
# x, y in inches on a 6.5 x 3.9 in canvas: record columns A (0.70) and B (2.20), measures 3.90, decision 5.75;
# rows 3.00, 2.45, 1.90, 1.35, 0.80
BW, BH = 1.15, 0.36
XA, XB, XM, XD = 0.70, 2.20, 3.90, 5.75
Y6, Y5, Y4, Y3, Y2, Y1 = 3.00, 2.45, 1.90, 1.35, 0.80, 0.25   # Y1 for the young-silent state
BOXES = [  # (band, name as printed, x, y, the concepts of the study it stands for)
    ("record", "CVE", XA, Y6, "CVE and score"),
    ("record", "Advisory", XA, Y5, "Advisory and advisory–package pair"),
    ("record", "Advisory–package\npair", XA, Y4, "Advisory and advisory–package pair"),
    ("record", "Score", XB, Y6, "CVE and score"),
    ("record", "Link time", XB, Y5, "Link time and link lag"),
    ("record", "Package", XB, Y4, "Package"),
    ("measures", "Exposure", XM, Y6, "Exposure; Horizon"),
    ("measures", "Link and\nscoring lags", XM, Y5, "Link time and link lag; Scoring lag; Publication time"),
    ("measures", "Knowledge class", XM, Y4, "Knowledge class and case"),
    ("measures", "Long silent", XM, Y3, "Examined, silent, long silent"),   # was Never examined
    ("measures", "Young silent", XM, Y2, "Examined, silent, long silent"),   # the third state
    ("measures", "Reach percentile", XM, Y1, "Reach"),
    # the boxes of the test of review orders, which left the paper, are out
    ("decision", "Case", XD, Y4, "Knowledge class and case"),
    # the removal thread left the concept figure (box Removal, arrow Case -> Removal)
]
BANNER = ("Cut-off date", "Cut-off date: every concept below is taken as it stood at the cut-off date", "Cut-off date")  # (name, printed text, the concept it stands for)
# (from, to, label, route): route "v" a vertical arrow between stacked boxes, "h" a horizontal one between boxes on one
# row, or a list of points (inches) for a right-angle route from the source's edge to the target's edge
ARROWS = [
    ("Advisory", "CVE", "carries", "v"),
    ("CVE", "Score", "has", "h"),
    ("Advisory", "Link time", "has", "h"),
    ("Advisory", "Advisory–package\npair", "names", "v"),
    ("Advisory–package\npair", "Package", "is for", "h"),
    ("Link time", "Link and\nscoring lags", "link lag", "h"),
    ("Score", "Link and\nscoring lags", "scoring", [(XB + BW / 2, Y6), (2.86, Y6), (2.86, Y5 + 0.11), (XM - BW / 2, Y5 + 0.11)]),   # leg moved left
    # the arrows from Package leave its lower edge, run down the free column, and are labelled
    # above their last leg (LEG_LABELS)
    ("Package", "Long silent", "silent five years\nor more", [(XB, Y4 - BH / 2), (XB, Y3), (XM - BW / 2, Y3)]),
    ("Package", "Young silent", "silent less than\nfive years", [(XB, Y3), (XB, Y2), (XM - BW / 2, Y2)]),
    ("Package", "Reach percentile", "dependents", [(XB, Y2), (XB, Y1), (XM - BW / 2, Y1)]),
    ("Link and\nscoring lags", "Exposure", "times reach", "v"),
    ("Link and\nscoring lags", "Knowledge class", "clauses", "v"),
    ("Long silent", "Knowledge class", "clause", "v"),
    ("Knowledge class", "Case", "class", "h"),
    ("Reach percentile", "Case", "material exposure", [(XM + BW / 2, Y1), (5.09, Y1), (5.09, Y4 - 0.14), (XD - BW / 2, Y4 - 0.14)]),   # legs in the gap
    ("Young silent", "Case", "not assessed", [(XM + BW / 2, Y2), (5.03, Y2), (5.03, Y4 - 0.07), (XD - BW / 2, Y4 - 0.07)]),
]
BANDS = [("Record", 0.05, 2.85), ("Measures", 3.24, 4.56), ("Decision", 5.09, 6.41)]


def fig1_rows():
    rows = [["banner", BANNER[0], "", "", "", BANNER[2]]]
    rows += [["box", n.replace("\n", " "), x, y, band, fc] for band, n, x, y, fc in BOXES]
    rows += [["arrow", f"{a.replace(chr(10), ' ')} -> {b.replace(chr(10), ' ')}", "", "", lab, ""] for a, b, lab, _ in ARROWS]
    return ["kind", "name", "x", "y", "band_or_label", "frame_concepts"], rows


def draw1(plt):
    fig = plt.figure(figsize=(W_IN, 4.45))   # one row more (young silent)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W_IN)
    ax.set_ylim(-0.10, 4.35)
    ax.axis("off")
    pos = {n: (x, y) for _, n, x, y, _ in BOXES}
    for lab, x0, x1 in BANDS:
        ax.add_patch(plt.Rectangle((x0, -0.05), x1 - x0, 3.73, facecolor="0.94", edgecolor="none", zorder=0))
        ax.text((x0 + x1) / 2, 3.45, lab, ha="center", va="center", fontsize=FS + 0.5, fontweight="bold")
    ax.add_patch(plt.Rectangle((0.05, 3.80), 6.36, 0.40, facecolor="white", edgecolor="0.0", linewidth=LW, zorder=1))
    ax.text(3.23, 4.0, BANNER[1], ha="center", va="center", fontsize=FS)
    for _, n, x, y, _ in BOXES:
        ax.add_patch(plt.Rectangle((x - BW / 2, y - BH / 2), BW, BH, facecolor="white", edgecolor="0.0", linewidth=LW, zorder=2))
        ax.text(x, y, n, ha="center", va="center", fontsize=FS, linespacing=1.0, zorder=3)
    kw = dict(arrowstyle="-|>", mutation_scale=7, linewidth=LW, color="0.15", shrinkA=0, shrinkB=0)
    for a, b, lab, route in ARROWS:
        (xa, ya), (xb, yb) = pos[a], pos[b]
        if route == "v":
            y0 = ya + (BH / 2 if yb > ya else -BH / 2)
            y1 = yb - (BH / 2 if yb > ya else -BH / 2)
            ax.annotate("", xy=(xa, y1), xytext=(xa, y0), arrowprops=kw, zorder=4)
            if lab:
                ax.text(xa + 0.05, (y0 + y1) / 2, lab, ha="left", va="center", fontsize=FS - 0.5, zorder=4)
        elif route == "h":
            x0 = xa + (BW / 2 if xb > xa else -BW / 2)
            x1 = xb - (BW / 2 if xb > xa else -BW / 2)
            ax.annotate("", xy=(x1, yb), xytext=(x0, ya), arrowprops=kw, zorder=4)
            if lab == "link lag":   # below its line: the scoring arrow enters the same box just above
                ax.text((x0 + x1) / 2, ya - 0.04, lab, ha="center", va="top", fontsize=FS - 0.5, zorder=4)
            elif lab:
                ax.text((x0 + x1) / 2, ya + 0.04, lab, ha="center", va="bottom", fontsize=FS - 0.5, zorder=4)
        else:
            pts = route
            ax.plot([p[0] for p in pts[:-1]], [p[1] for p in pts[:-1]], color="0.15", linewidth=LW, zorder=4,
                    solid_joinstyle="miter")
            ax.annotate("", xy=pts[-1], xytext=pts[-2], arrowprops=kw, zorder=4)
            if lab == "scoring":   # right-aligned, clear of the box's border and of the vertical leg
                ax.text(pts[-1][0] - 0.05, pts[-1][1] + 0.03, lab, ha="right", va="bottom", fontsize=FS - 0.5, zorder=4)
            elif a == "Package":   # above the last leg
                ax.text((pts[-2][0] + pts[-1][0]) / 2, pts[-1][1] + 0.03, lab, ha="center", va="bottom", fontsize=FS - 0.5,
                        linespacing=1.0, zorder=4)
            elif lab in ("not assessed", "material exposure"):   # horizontal, two lines, above the
                # first leg, in the gap between the bands; no rotated text
                ax.text((pts[0][0] + pts[1][0]) / 2 + 0.01, pts[0][1] + 0.03, lab.replace(" ", "\n"), ha="center",
                        va="bottom", fontsize=FS - 0.5, linespacing=1.0, zorder=4)
            elif lab:   # along the vertical leg, turned
                xv, (ya_, yb_) = pts[1][0], (pts[1][1], pts[2][1])
                ax.text(xv + 0.05, (ya_ + yb_) / 2, lab, ha="left", va="center", rotation=90, fontsize=FS - 0.5, zorder=4)
    return fig


# ------------------------------------------------------------------ figure 2: speed of coverage

def scoring_by_month(con):
    """CVEs with an NVD record (measure 2's rows, cve_class nvd_record, the CVE from advisories_latest);
    a CVE named by several rows counted once. Month by own_published via study_rules."""
    M, L, AR = read_table("measures_advisory"), read_table("advisories_latest"), read_table("advisory_revisions")
    rows = con.execute(
        f"with r as (select m.*, l.cve_id, coalesce(op.own_published, m.t_pub) as pub_dt from {M} m join {L} l using (ghsa_id) "
        f"left join {Ru.own_pub_sql(AR)} op using (ghsa_id) where m.cve_class = 'nvd_record'), "
        f"c as (select cve_id, min(strftime(pub_dt, '%Y-%m')) m, count(*) n_rows, bool_or(censored_30d) cens, "
        f"bool_or(unscored_30d_any) ua, bool_or(unscored_30d_nist) un from r group by 1) "
        f"select m, sum(n_rows), count(*), count(*) filter (where cens), count(*) filter (where not cens), "
        f"count(*) filter (where not cens and ua), count(*) filter (where not cens and un) from c group by 1 order by 1").fetchall()
    return {m: (int(nr), n, c, n30, ua, un) for m, nr, n, c, n30, ua, un in rows}


def fig2_data(nw, con):
    sc = scoring_by_month(con)
    months = sorted(set(sc) | {m.group(1) for b in nw for m in [re.match(r"record\.lag\.month\.(\d{4}-\d{2})\.review_n$", b)] if m})
    months = [m for m in months if "2023-01" <= m <= "2026-10"]
    out = []
    for m in months:
        b = f"record.lag.month.{m}"
        has = f"{b}.review_n" in nw
        g = lambda s: nw[f"{b}.{s}"][2] if has else None   # noqa: E731
        s = sc.get(m)
        blank = s is None or s[2] > 0 or not s[3]
        out.append([m, g("review_n"), g("review_p50"), g("review_p90"), g("review_share_above_30d"),
                    *(s if s else (None,) * 6),
                    None if blank else 1 - s[4] / s[3], None if blank else 1 - s[5] / s[3]])
    return ["month", "advisories_link_lag", "link_lag_median_days", "link_lag_p90_days", "share_linked_after_30d",
            "rows_nvd_record", "cves", "cves_censored_30d", "cves_not_censored", "cves_unscored_any_30d",
            "cves_unscored_nist_30d", "share_scored_30d_any", "share_scored_30d_nist"], out


def end_label(ax, x, y, text, color, dy=0.0):
    ax.annotate(text, xy=(x, y), xytext=(4, dy), textcoords="offset points", va="center", ha="left", fontsize=FS,
                color=color, annotation_clip=False)


def draw2(plt, rows):
    import matplotlib.dates as mdates
    fig, axes = plt.subplots(3, 1, figsize=(W_IN, 4.4), sharex=True, gridspec_kw={"hspace": 0.18})
    fig.subplots_adjust(left=0.11, right=0.84, top=0.93, bottom=0.10)
    x = [dt.datetime(int(r[0][:4]), int(r[0][5:]), 15) for r in rows]
    notice = dt.datetime(2026, 4, 15)
    # the shaded months are settings of study_rules (settings.figure2.shading.start, .end)
    q0, q1 = (dt.datetime.combine(d, dt.time()) for d in (Ru.FIG2_SHADING_START, Ru.FIG2_SHADING_END))

    def series(i, scale=1.0):
        return [np.nan if r[i] is None else scale * r[i] for r in rows]
    for ax in axes:
        ax.axvspan(q0, q1, color="0.88", linewidth=0, zorder=0)
        ax.axvline(notice, color="0.2", linestyle=(0, (4, 2)), linewidth=LW, zorder=1)
    axes[0].plot(x, series(4, 100), color=OI["blue"], linewidth=LW, marker="o", markersize=2.5)
    axes[0].set_ylim(0, 100)
    axes[0].set_ylabel("linked after\n30 days (%)")
    med, p90 = series(2), series(3)
    # dashes with short gaps, so a short last segment in (c) reaches its marker
    DASH = (0, (3.0, 1.2))
    axes[1].plot(x, p90, color=OI["vermillion"], linewidth=LW, linestyle=DASH, marker="^", markersize=2.5)
    axes[1].plot(x, med, color=OI["blue"], linewidth=LW, linestyle="-", marker="o", markersize=2.5)
    axes[1].set_yscale("log")
    # a 90th percentile can pass 1,000 days; the top follows the data, and a value
    # outside the axis stops the figure
    vals_b = [v for v in med + p90 if not np.isnan(v)]
    top_b = max(1000.0, 1.5 * max(vals_b))
    if min(vals_b) < 0.001 or max(vals_b) > top_b:
        raise SystemExit(f"Figure 2(b): a value outside the axis 0.001 to {top_b:,.0f} days")
    axes[1].set_ylim(0.001, top_b)
    axes[1].set_yticks([0.001, 0.01, 0.1, 1, 10, 100, 1000])
    axes[1].set_yticklabels(["0.001", "0.01", "0.1", "1", "10", "100", "1,000"])
    from matplotlib.ticker import NullFormatter
    axes[1].yaxis.set_minor_formatter(NullFormatter())   # no minor-tick label beside the decade labels
    axes[1].set_ylabel("link lag\n(days, log scale)")
    any_, nist = series(11, 100), series(12, 100)
    axes[2].plot(x, any_, color=OI["blue"], linewidth=LW, linestyle="-", marker="o", markersize=2.5)
    axes[2].plot(x, nist, color=OI["vermillion"], linewidth=LW, linestyle=DASH, marker="s", markersize=2.5)
    axes[2].set_ylim(0, 100)
    axes[2].set_ylabel("scored within\n30 days (%)")

    def last(xs, ys):
        i = max(j for j, v in enumerate(ys) if not np.isnan(v))
        return xs[i], ys[i]
    (xp, yp), (xm, ym) = last(x, p90), last(x, med)
    close_ = abs(np.log10(yp) - np.log10(ym)) < 0.6     # line ends less than 0.6 of a decade apart
    end_label(axes[1], xp, yp, "90th percentile", OI["vermillion"], dy=6 if close_ else 0)
    end_label(axes[1], xm, ym, "median", OI["blue"], dy=-6 if close_ else 0)
    end_label(axes[2], *last(x, any_), "any source", OI["blue"])
    end_label(axes[2], *last(x, nist), "NIST-authored", OI["vermillion"])
    axes[0].text(notice, 1.04, "NIST notice, 15 April 2026", transform=axes[0].get_xaxis_transform(), ha="center",
                 va="bottom", fontsize=FS)
    for ax, letter in zip(axes, "abc"):   # above the panel's top left, clear of a series at the top of (c)
        ax.text(0.0, 1.02, f"({letter})", transform=ax.transAxes, ha="left", va="bottom", fontsize=FS, fontweight="bold")
    axes[2].xaxis.set_major_locator(mdates.MonthLocator(bymonth=[1, 7]))
    axes[2].xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
    axes[2].set_xlim(dt.datetime(2023, 1, 1), dt.datetime(2026, 11, 1))
    axes[2].set_xlabel("month of publication")
    return fig


# ------------------------------------------------------------------ figure 3: exposure by reach rank

BANDS3 = [("r1_10", 1, 10), ("r11_100", 11, 100), ("r101_1000", 101, 1000), ("r1001_p90", 1001, None)]


def fig3_data(con, nw):
    dep = con.execute(f"select package, n_dependents_transitive from {read_table('dependents')} "
                      f"where snapshot_role = 'V2026' and n_dependents_transitive > 0 order by 2 desc, 1").fetchall()
    rank = {p: i + 1 for i, (p, _) in enumerate(dep)}
    ex = con.execute(f"select package, any_value(e_pkg), any_value(d_pkg) from {read_table('exposure_shape')} "
                     f"group by 1 order by 1").fetchall()
    out = [["exposure", p, rank.get(p), d, e, None, None, None, None, None] for p, e, d in ex]
    top = nw["measures.T4.V2026.above_p90"][2]
    for b, lo, hi in BANDS3:
        k = f"measures.T4.V2026.band.{b}"
        out.append(["band", b, None, None, None, lo, hi or top, nw[k + ".packages"][2], nw[k + ".never_examined"][2],
                    nw[k + ".share"][2]])
    return ["series", "name", "reach_rank", "reach", "dependent_days_before_link", "rank_from", "rank_to", "packages",
            "never_examined", "share_long_silent"], out, len(dep)


def draw3(plt, rows, n_rank, nw):
    fig = plt.figure(figsize=(W_IN, 4.2))
    gs = fig.add_gridspec(2, 1, height_ratios=[3.0, 1.25], hspace=0.12, left=0.16, right=0.97, top=0.97, bottom=0.12)   # left 0.16 (was 0.12), room for the plain tick labels and the axis title
    ax, bx = fig.add_subplot(gs[0]), fig.add_subplot(gs[1])
    ex = [r for r in rows if r[0] == "exposure" and r[2]]
    ax.scatter([r[2] for r in ex], [r[4] for r in ex], s=5, marker="o", color=OI["blue"], alpha=0.45, linewidth=0)
    t = [r for r in ex if r[1] == "torch"]
    if t:
        ax.annotate("torch", xy=(t[0][2], t[0][4]), xytext=(t[0][2] * 4, t[0][4] * 0.3), fontsize=FS,
                    arrowprops=dict(arrowstyle="-", linewidth=0.6, color="0.3"))
    r1 = min(ex, key=lambda r: r[2])   # the point at reach rank 1, named from the data
    ax.annotate(r1[1], xy=(r1[2], r1[4]), xytext=(r1[2] * 1.6, r1[4] * 0.04), fontsize=FS,
                arrowprops=dict(arrowstyle="-", linewidth=0.6, color="0.3"))
    ax.set_xscale("log")
    ax.set_yscale("log")
    from matplotlib.ticker import LogLocator   # a tick at every decade, below 0.01 too
    ax.yaxis.set_major_locator(LogLocator(base=10, numticks=30))
    ax.set_ylabel("dependent-days before the link")
    ax.tick_params(labelbottom=False)
    for r in (r for r in rows if r[0] == "band"):
        lo, hi, share = r[5], r[6], r[9]
        left, right = max(lo - 0.5, 0.8), hi + 0.5
        bx.bar(left, 100 * share, width=right - left, align="edge", color=OI["orange"], edgecolor="0.0", linewidth=0.6)
        disp = nw[f"measures.T4.V2026.band.{r[1]}.share"][3]
        bx.text(np.sqrt(max(lo - 0.5, 0.8) * (hi + 0.5)), 100 * share + 4, disp, ha="center", va="bottom", fontsize=FS)
    bx.set_xscale("log")
    bx.set_ylim(0, 100)
    bx.set_yticks([0, 50, 100])
    bx.set_ylabel("long\nsilent (%)")
    for a in (ax, bx):
        a.set_xlim(0.8, n_rank * 1.2)
    bx.set_xlabel("reach rank at the 2026 cut-off (1 = most dependents)")
    # the log-axis ticks as plain numbers (0.01, 1, 100, 10,000, ...), so that every label is 8.5 pt;
    # matplotlib's 10 to the power n set the exponent at 70% of the label size (5.95 pt). Same tick positions; no label on
    # a minor tick
    from matplotlib.ticker import FuncFormatter, NullFormatter
    plain = FuncFormatter(lambda v, _: f"{v:,.0f}" if v >= 1 else f"{v:g}")
    for axis in (ax.xaxis, ax.yaxis, bx.xaxis):
        axis.set_major_formatter(plain)
        axis.set_minor_formatter(NullFormatter())
    ax.text(0.005, 0.98, "(a)", transform=ax.transAxes, ha="left", va="top", fontsize=FS, fontweight="bold")
    bx.text(0.005, 0.96, "(b)", transform=bx.transAxes, ha="left", va="top", fontsize=FS, fontweight="bold")
    return fig


# ------------------------------------------------------------------ captions (the paper's words)

CAPTIONS = {
    # the paper's captions, copied character for character from the paper's caption templates;
    # each {{key}} is filled from the key's newest value, with its marker, as the paper's rendering prints it
    1: "**Figure 1.** Concepts of the study in three bands, from left to right: the record, the measures built from it, and the decision they inform. Each box is a term defined in the text or a threshold (R1.1), and each arrow is a relation the text uses, in the direction of the arrow. The cut-off date fixes every concept below it.",
    2: "**Figure 2.** Speed of coverage by month of publication, January 2023 to October 2026. Part (a) gives the share of advisories linked more than 30 days after publication, and part (b) the median and the {{settings.link_lag.percentile}}th percentile of the link lag, in days on a logarithmic scale. Part (c) gives the share of CVEs scored within 30 days, from any source and NIST-authored. October 2026 rests in (a) and (b) on the {{record.lag.month.2026-10.review_n}} advisories published on its first day, the only ones with 30 days before the 2026 cut-off, and is left blank in (c). The two highest points of the {{settings.link_lag.percentile}}th percentile in (b) are April 2023 and July 2026. In April 2023, {{figures.f2.peak.2023-04.late}} of the {{record.lag.month.2023-04.review_n}} advisories were linked more than 30 days after publication; in July 2026, {{figures.f2.peak.2026-07.late.openbabel}} of the {{figures.f2.peak.2026-07.late}} advisories linked that late were for openbabel. In (c), NIST scored none of the CVEs published from April 2024 to May 2024 or from December 2024 to February 2025 within 30 days. The dashed line marks NIST's notice of 15 April 2026. The shading runs from {{settings.figure2.shading.start}} to {{settings.figure2.shading.end}}. It covers the months for which a vendor reported medians of 15.0 to 38.5 days from a CVE's NVD publication to GitHub's review (Safeguard Security Team 2026).",
    3: "**Figure 3.** Exposure by reach rank at the 2026 cut-off (31 October 2026). (a) Dependent-days before the link, where above zero, for each package with an advisory and a reach rank, against that rank, both axes logarithmic. The largest value is torch's; the point at rank {{figures.f3.rank1.idna.rank}} is idna ({{figures.f3.rank1.idna.reach}} dependents), whose {{figures.f3.rank1.idna.advisories}} advisories were each linked within {{figures.f3.rank1.idna.max_link_lag_seconds}} seconds of publication. (b) The share of long-silent packages in four bands of reach rank holding {{measures.T4.V2026.band.r1_10.packages}}, {{measures.T4.V2026.band.r11_100.packages}}, {{measures.T4.V2026.band.r101_1000.packages}} and {{measures.T4.V2026.band.r1001_p90.packages}} packages, up to rank {{measures.T4.V2026.above_p90}}, the last package at or above the {{settings.reach_threshold.p90}}th percentile. The long-silent share was {{measures.T4.V2026.band.r11_100.share}} in the band of {{measures.T4.V2026.band.r11_100.packages}} packages and {{measures.T4.V2026.band.r101_1000.share}} in the band of {{measures.T4.V2026.band.r101_1000.packages}}.",
}

MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November",
          "December"]


def month_name(m: str) -> str:
    return f"{MONTHS[int(m[5:7]) - 1]} {m[:4]}"


def fact_keys(nw, pattern):
    """The figures.* keys (scripts/99s) whose name matches pattern."""
    rx = re.compile(pattern)
    return [k for k in nw if rx.fullmatch(k)]


def one(nw, pattern):
    ks = fact_keys(nw, pattern)
    if len(ks) > 1:
        # a fact key named after a package gets a
        # new name when a rebuild moves the package; the key written last is
        # the current one. Before, two keys stopped the figures and their value records.
        reg = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
        last = max(ks, key=lambda k: str(reg[nw[k][1]].get("built_at") or ""))
        print(f"caption: {len(ks)} keys match {pattern}; the one written last is taken: {last}")
        ks = [last]
    if len(ks) != 1:
        raise SystemExit(f"caption: {len(ks)} keys match {pattern} (one expected; scripts/99s)")
    return ks[0]


def mk_of(nw):
    return lambda k: f"{nw[k][3]}<!--k:{k}-->"


F2_SCRIPT = "scripts/99s_figure_facts.py"


def f2_newest_run(nw):
    """The facts of Figure 2 (keys figures.f2.*) from the keys of scripts/99s's newest
    run only. A key of an earlier run (a peak month or a run of months that the one-date rule moved) is no fact of the
    figure as it now stands; before, 65 found the old and the new peak months and stopped."""
    reg = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))
    reg = {k: v for k, v in reg.items() if not (isinstance(v, dict) and v.get("provenance"))}   # not runs of the script
    _, bases = newest_run_bases(reg, F2_SCRIPT)
    return {k: v for k, v in nw.items() if not k.startswith("figures.f2.") or k in bases}


def f2_peak_months(nw):
    """The two peak months of Figure 2 (b), in the order of their rank (p90_rank), from scripts/99s's newest run."""
    nf = f2_newest_run(nw)
    F = re.escape("figures.f2")
    return sorted({k.split(".")[3] for k in fact_keys(nf, F + r"\.peak\.\d{4}-\d{2}\.p90_rank")},
                  key=lambda m: nf[f"figures.f2.peak.{m}.p90_rank"][2])


def fill(text, nw):
    """A caption with each {{key}} replaced by the key's newest display and its marker (mk_of), as the paper's
    rendering prints it; a key with no value stops the script."""
    mk = mk_of(nw)
    miss = [k for k in re.findall(r"\{\{([^}]+)\}\}", text) if k not in nw]
    if miss:
        raise SystemExit(f"caption: keys without a value: {miss}")
    return re.sub(r"\{\{([^}]+)\}\}", lambda m: mk(m.group(1)), text)


def caption2(nw):
    """Figure 2's caption: the paper's, its numbers from their keys."""
    return fill(CAPTIONS[2], nw)


def caption3(nw):
    """Figure 3's caption: the paper's, its numbers from their keys."""
    return fill(CAPTIONS[3], nw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--value-record", metavar="DIR", help="write, for each figure, the values it would draw now and the sha256 of every file it reads into DIR, a new or empty folder, and nothing else")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--only", type=int, default=None, help="with --force, render this figure only (1 to 3); "
                    "the data, caption and provenance files of every figure are still checked")
    a = ap.parse_args()
    if a.value_record:   # the figures' value records, computed now; nothing else written
        a.check = True
    if not (a.check or a.force):
        stop("use --force to write the figures, or --check")
    t0 = time.time()
    con = duck()
    nw = newest_values()
    data = {1: fig1_rows(), 2: fig2_data(nw, con)}
    h3, r3, n3 = fig3_data(con, nw)
    data[3] = (h3, r3)
    sources = {
        1: "the concepts each box stands for (the data file's frame_concepts field); the "
           "relations of the text",
        2: "keys `record.lag.month.<YYYY-MM>.review_n`, `.review_p50`, `.review_p90`, `.review_share_above_30d` "
           "(`results/registry.json`, newest versions); " + build_ref("measures_advisory") + "; "
           + build_ref("advisories_latest") + " (the CVE of each advisory–package pair); the pairs of measure 2 "
           "(cve_class nvd_record), whose yearly counts are the keys `measures.T1.note.<year>.rows_nvd_record`; keys "
           "`figures.f2.*` (the caption's peaks and runs of months, scripts/99s)",
        3: build_ref("exposure_shape") + "; " + build_ref("dependents") + " (snapshot of the 2026 cut-off); keys "
           "`measures.T4.V2026.band.<band>.packages`, `.never_examined`, `.share` and `measures.T4.V2026.above_p90`; "
           "keys `shape.tails.e_pkg.*`; keys `figures.f3.*` (the point at rank 1, scripts/99s)",
    }
    texts = {n: csv_text(h, r) for n, (h, r) in data.items()}
    cap = {n: fill(t, nw) for n, t in CAPTIONS.items()}
    cap[3] = caption3(nw)
    cap[2] = caption2(nw)   # numbers from keys
    caps = {n: cap[n] + "\n" for n in data}
    provs = {n: f"Data: `fig{n}_data.csv` ({len(data[n][1]):,} lines). Source: {sources[n]}.\n" for n in data}
    if a.value_record:
        import importlib.util as _u, os as _os; _d = _os.environ.get("STUDY_CHECKS") or sys.exit("this option needs STUDY_CHECKS, the folder that holds value_record.py"); _s = _u.spec_from_file_location("value_record", Path(_d) / "value_record.py"); _m = _u.module_from_spec(_s); _s.loader.exec_module(_m)
        sys.exit(_m.write_records(data, texts, OUT, a.value_record))
    fails = 0
    if a.force:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        plt.rcParams.update({"font.family": FONT, "font.size": FS, "axes.spines.top": False, "axes.spines.right": False,
                             "axes.linewidth": 0.6, "xtick.major.width": 0.6, "ytick.major.width": 0.6,
                             "xtick.labelsize": FS, "ytick.labelsize": FS, "axes.labelsize": FS, "lines.linewidth": LW,
                             "pdf.fonttype": 42, "savefig.dpi": 300, "legend.frameon": False})
        OUT.mkdir(parents=True, exist_ok=True)
        figs = {1: lambda: draw1(plt), 2: lambda: draw2(plt, data[2][1]), 3: lambda: draw3(plt, r3, n3, nw)}
        for n, f in figs.items():
            if a.only is not None and n != a.only:
                continue
            fig = f()
            # saved untrimmed at the text width, so that the PDF prints at 100%
            fig.savefig(OUT / f"fig{n}.pdf", metadata={"CreationDate": None, "ModDate": None})
            fig.savefig(OUT / f"fig{n}.png", dpi=300)
            w, h = fig.get_size_inches()
            plt.close(fig)
            (OUT / f"fig{n}_data.csv").write_text(texts[n], encoding="utf-8")
            (OUT / f"fig{n}_caption.md").write_text(caps[n], encoding="utf-8")
            (OUT / f"fig{n}.provenance.txt").write_text(provs[n], encoding="utf-8")
            print(f"  figure {n} ({NUMBERS[n]}): {w:.2f} x {h:.2f} in; {len(data[n][1]):,} data rows; "
                  f"fig{n}.pdf {(OUT / f'fig{n}.pdf').stat().st_size:,} B, fig{n}.png {(OUT / f'fig{n}.png').stat().st_size:,} B")
        print(f"matplotlib {matplotlib.__version__}, numpy {np.__version__}, font {FONT}")
    differ = [f"fig{n}_data.csv" for n in data if not (OUT / f"fig{n}_data.csv").exists()
              or (OUT / f"fig{n}_data.csv").read_text(encoding="utf-8") != texts[n]]
    differ += [f"fig{n}_caption.md" for n in data if not (OUT / f"fig{n}_caption.md").exists()
               or (OUT / f"fig{n}_caption.md").read_text(encoding="utf-8") != caps[n]]
    differ += [f"fig{n}.provenance.txt" for n in data if not (OUT / f"fig{n}.provenance.txt").exists()
               or (OUT / f"fig{n}.provenance.txt").read_text(encoding="utf-8") != provs[n]]
    differ = [d for d in differ if not d.startswith("fig4")]   # fig4 left the paper
    stale = sorted(p.name for p in OUT.glob("fig*") if not re.match(r"fig[1-5](\.pdf|\.png|_data\.csv|_caption\.md|\.provenance\.txt)$|fig1_concepts\.json$", p.name))
    missing = [f"fig{n}.{x}" for n in data for x in ("pdf", "png") if not (OUT / f"fig{n}.{x}").exists()]
    banned = [f"fig{n}_{kind}: {m.group(0)}" for n in data for kind, t, pat in (
              ("caption", cap[n], r"\b(vintages?|V2023|V2026)\b"),
              ("caption.md", caps[n], r"\b(reading dates?|20(?:23|26) readings?)\b"),
              ("data.csv", texts[n], r"\b(reading dates?|20(?:23|26) readings?)\b"))
              for m in re.finditer(pat, re.sub(r"<!--k:[^>]*-->", "", t), re.I)]
    banned += [f"fig{n}_caption.md: unpaired asterisk" for n in data
               if "*" in re.sub(r"\*\*", "", re.sub(r"`[^`\n]*`", "", caps[n]))]
    # the paper's words; the words the paper no longer uses for its own measures
    banned += [f"fig{n}_caption.md: '{m.group(0)}'" for n in data
               for m in re.finditer(r"\b(review lag|endpoint|mapping|unmapped|budgets?|held)\b", re.sub(r"<!--k:[^>]*-->", "", caps[n]), re.I)]
    for name, n, xs in (("data or caption files differing from a recomputation", len(differ), differ),
                        ("figure files missing", len(missing), missing),
                        ("figure files of a retired number left in paper/figures", len(stale), stale),
                        ("words vintage, V2023, V2026, reading date, the 2023/2026 reading in a caption or data file, and the retired words review lag, endpoint, mapping, budget, held in a caption", len(banned), banned)):
        print(f"CHECK {name}: {n} [{'ok' if n == 0 else 'FAIL'}]")
        for x in xs[:10]:
            print(f"    {x}")
        fails += 1 if n else 0
    print(f"run time {time.time() - t0:.1f} s; reach ranks {n3:,} packages")
    disk_report(sum(p.stat().st_size for p in OUT.glob("*")) if a.force else 0)
    sys.exit(2 if fails else 0)


if __name__ == "__main__":
    main()
