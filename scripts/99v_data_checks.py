r"""Four data checks (1.2, 1.3, 1.5, 1.6), a fifth with --left (1.4), and a caption search with --captions (no key).
No existing key, table, figure or caption changes.

Run:   python -B scripts\99v_data_checks.py
Check: ... --check   (recompute in memory; compare every key with the registry and the results file; write nothing)
Force: ... --force   (overwrite this script's own results files; registry keys are appended or reused, never changed)

1.2 The silent packages at or above the 90th percentile at either cut-off (key nvd_full.silent_packages.p90)
    against the panel (the packages at or above the threshold at both cut-offs, keys transitions.panel.*). Silent =
    not examined (scripts/90's states long silent, young silent, young silent with a gap clause, and silent with no
    first upload). Every package of the union in one category;
    the categories add to the union. Every panel package examined at the 2023 cut-off and silent at the 2026 cut-off is
    named, with its examining advisories at the 2023 cut-off and their state at the 2026 cut-off (withdrawn, or no revision
    at or before the 2026 cut-off naming the package).
1.3 NVD status (Table R2.3). Table R2.3's population: measures_record rows not withdrawn with cve_class nvd_record (scripts/10's
    table B), in the periods 2023, 2024, 2025, 2026 before and from 15 April 2026. The status is read from the raw NVD record
    of the advisory's CVE (data\raw\nvd\<CVE>.json), its field
    vulnStatus, a separate path from nvd_cve.vuln_status_v2026. Counted per advisory (control: scripts/10's record.B keys)
    and per distinct CVE (new keys). The record text and the CVE change history files are searched, case-insensitive, for the
    phrases "lowest priority", "not scheduled", "modified after enrichment", "deferred", "enrichment" and "scheduled"; the
    event names and the detail types of the change history, and the records' CVE tags, are counted. The NVD yearly feed
    of 2026 (gzip SHA-256 as in results/nvd_feeds.json) is streamed for every vulnStatus value it holds and the phrases. The fetch time of each record is its file's
    timestamp field (the API response time, or the feed's timestamp for a record taken from a yearly feed).
1.4 Distinct CVEs (only with --left: the review orders R1, R3 and R5 left the paper with the third
    research question, and their keys, which the controls read, are written by no script the release ships). The shares
    of distinct shocks captured by R1, R3 and R5 at 100 units and by R1 and R5 at 500 units, recomputed in
    SQL (window ranks over case_v2023's p90 unit set; ties by name, as scripts/27) from shocks and case_v2023, a separate path
    from the step that wrote the keys; the base is the distinct shock_ids of the unit set. Rule: a shock is a CVE, or an advisory without a CVE
    (shock_id); one shock_id that names two or more units of the set is one row per unit in shocks and counts once.
1.5 KEV listings of 2021 and 2022. The listings of Table 4 whose first advisory revision came on or after the KEV date
    (events_prior.held.kev.not_positive): for each, the advisory, its folder, and its date fields in the version history
    (published, the same in every revision; github_reviewed_at and nvd_published_at as first stated) against the KEV
    date and against 15 February 2022; and the listings of the catalogue's first day.
1.6 Torch shares. Torch's link exposure (shocks.e_map, reach at the 2023 cut-off) over the unit set's (p90 at the 2023
    cut-off; controlled against figures.f5.e_map.top.torch.share and the leave-out key of torch's row), and torch's E_pkg
    over the sum of E_pkg of the packages of exposure_shape (scripts/29; against shape.tails.e_pkg.max_to_sum.share). The
    captions of three floats the paper no longer holds are searched for the base they name only with --captions, which
    reads paper sources and writes no key.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import study_rules as Ru  # noqa: E402  (one copy of each rule)
from study_common import (  # noqa: E402
    RAW, REPO, RESULTS, UTC, V2023, V2026, KeyDoc, check_keydocs, disk_report, duck, other_study_processes,
    read_table, same_value, sha256_file, stop,
)
from study_common import lifted_stop  # noqa: E402  (the stop rules lifted for the controlled rerun)
from study_render import newest_key  # noqa: E402  (one rule)

SCRIPT = "scripts/99v_data_checks.py"
OUT = RESULTS / "robustness"
STEM = "data_audit_data_checks"
# the key prefix (empty: the keys are written as named)
KP = ""
INPUTS = ["package_age", "releases_bq", "releases_pypi_api", "dependents", "advisories_latest",
          "advisory_revisions", "measures_advisory", "measures_record", "nvd_cve", "shocks", "case_v2023", "events_prior_state", "kev",
          "exposure_shape"]
HISTORY_START = dt.datetime.combine(Ru.REPO_START_DT.date(), dt.time(), tzinfo=UTC)
PERIODS = [("2023", "pub_year = 2023"), ("2024", "pub_year = 2024"), ("2025", "pub_year = 2025"),
           ("2026_before_15_Apr", "pub_half_2026 = 'before_2026-04-15'"),
           ("2026_from_15_Apr", "pub_half_2026 = 'from_2026-04-15'")]
PLAB = {"2023": "2023", "2024": "2024", "2025": "2025", "2026_before_15_Apr": "2026 to 15 April",
        "2026_from_15_Apr": "2026 from 15 April"}
PHRASES = ["lowest priority", "not scheduled", "modified after enrichment", "deferred", "enrichment", "scheduled"]
FAILS: list[str] = []
REG = json.loads((RESULTS / "registry.json").read_text(encoding="utf-8"))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def newest(k):
    return newest_key(REG, k)


def reg_value(k):
    nk = newest(k)
    return REG[nk]["value"] if nk in REG else None


def control(label, key, value):
    rv = reg_value(key) if isinstance(key, str) else key
    ok = rv is not None and same_value(rv, value)
    print(f"CONTROL {label}: computed {value!r}, against {key if isinstance(key, str) else 'path 2'} {rv!r} "
          f"[{'ok' if ok else 'FAIL'}]")
    if not ok:
        FAILS.append(f"{label}: {value!r} against {rv!r}")


def slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_")


def ts(x) -> str:
    return "none" if x is None else x.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def day(x) -> str:
    return "none" if x is None else x.astimezone(UTC).strftime("%Y-%m-%d")


# ---------------------------------------------------------------- release history (helpers; main() does not call them)

def release_history(con) -> dict:
    """package -> sorted upload times (one per version, the earliest of both release tables, at or before V2026).
    The rule's one copy is study_rules.release_history (the same query)."""
    return collections.defaultdict(list, Ru.release_history(con, read_table("releases_bq"), read_table("releases_pypi_api"), V2026))


def leaveout_unit_key(package: str, text: str | None = None) -> str:
    """The key of the leave-out unit that is `package`, named by its package, not by its
    position, which a rebuild can move. The rank is that of the package's row in
    the list of units removed in the leave-out as scripts/27 last wrote it (results/REVIEW_ORDER_TEST.md, its section of
    the units removed, by rank); a package in no row, or in two, stops the control."""
    text = text if text is not None else (RESULTS / "REVIEW_ORDER_TEST.md").read_text(encoding="utf-8")
    part, ranks = None, []
    for line in text.splitlines():
        if line.startswith("### "):
            part = line
        elif part and "units removed, by rank" in part and line.startswith("| `"):
            c = [x.strip() for x in line.strip().strip("|").split("|")]
            if len(c) > 1 and c[1] == package:
                ranks.append(int(c[0].strip("`")))
    if len(ranks) != 1:
        stop(f"1.6: {package} is in {len(ranks)} rows of the leave-out's units removed (results/REVIEW_ORDER_TEST.md); one expected")
    return f"review_order_test.p90.leaveout.unit.{ranks[0]}.share_map"


def largest_gap(times: list):
    best = None
    for a, b in zip(times, times[1:]):
        g = (b - a).total_seconds() / 86400
        if best is None or g > best[0]:
            best = (g, a, b)
    return best


# ---------------------------------------------------------------- 1.2 the silent packages of either cut-off and the panel

def part_panel(con, D: KeyDoc, pops):
    AR = read_table("advisory_revisions")
    above = {v: {str(p) for p, r, pr in zip(P["package"], P["reach"], P["present"]) if pr and r >= thr["p90"]}
             for v, (P, thr) in pops.items()}
    silent = {v: {str(p) for p, s in zip(P["package"], P["silent"]) if s} for v, (P, _) in pops.items()}
    present = {v: {str(p) for p, pr in zip(P["package"], P["present"]) if pr} for v, (P, _) in pops.items()}
    st = {v: {str(p): str(s) for p, s in zip(P["package"], P["state"])} for v, (P, _) in pops.items()}
    s23, s26 = above["V2023"] & silent["V2023"], above["V2026"] & silent["V2026"]
    union = s23 | s26
    panel = above["V2023"] & above["V2026"]
    cats = collections.OrderedDict([
        ("panel.silent_both", "panel: silent at both cut-offs"),
        ("panel.silent_2023_only", "panel: silent at the 2023 cut-off, examined at the 2026 cut-off"),
        ("panel.silent_2026_only", "panel: examined at the 2023 cut-off, silent at the 2026 cut-off"),
        ("above_2026_only.below_2023", "at or above at the 2026 cut-off only; below the threshold in the 2023 snapshot"),
        ("above_2026_only.absent_2023", "at or above at the 2026 cut-off only; absent from the 2023 snapshot"),
        ("above_2023_only.below_2026", "at or above at the 2023 cut-off only; below the threshold in the 2026 snapshot"),
        ("above_2023_only.absent_2026", "at or above at the 2023 cut-off only; absent from the 2026 snapshot")])
    cnt = collections.Counter()
    for p in union:
        if p in panel:
            c = "panel.silent_both" if p in s23 and p in s26 else "panel.silent_2023_only" if p in s23 else "panel.silent_2026_only"
        elif p in above["V2026"]:
            c = "above_2026_only.below_2023" if p in present["V2023"] else "above_2026_only.absent_2023"
        else:
            c = "above_2023_only.below_2026" if p in present["V2026"] else "above_2023_only.absent_2026"
        cnt[c] += 1
    rows = [[lab, D.c(f"{KP}panel.recon.{c}", cnt[c], "count")] for c, lab in cats.items()]
    rows.append(["union: silent at or above the 90th percentile at either cut-off", D.c(f"{KP}panel.recon.union", len(union), "count")])
    tot = sum(cnt.values())
    print(f"CONTROL 1.2 categories add to the union: {tot} against {len(union)} [{'ok' if tot == len(union) else 'FAIL'}]")
    if tot != len(union):
        FAILS.append("1.2 categories do not add to the union")
    control("1.2 panel", "transitions.panel.packages", len(panel))
    p23 = cnt["panel.silent_both"] + cnt["panel.silent_2023_only"]
    p26 = cnt["panel.silent_both"] + cnt["panel.silent_2026_only"]
    control("1.2 panel silent 2023 (long + young)", reg_value("transitions.panel.V2023.long_silent")
            + reg_value("transitions.panel.V2023.young_silent"), p23)
    control("1.2 panel silent 2026 (long + young)", reg_value("transitions.panel.V2026.long_silent")
            + reg_value("transitions.panel.V2026.young_silent"), p26)
    D.md += ["", "## 1.2 The silent packages of either cut-off and the panel (Part R5)", "",
             "The panel is the " + D.c(f"{KP}panel.packages_data_check", len(panel), "count") + " packages at or above the 90th percentile at "
             "both cut-offs; " + D.c(f"{KP}panel.silent.V2023", p23, "count") + " of them were silent (long or young) at the 2023 "
             "cut-off and " + D.c(f"{KP}panel.silent.V2026", p26, "count") + " at the 2026 cut-off. The union (Part R5's silent packages at or above the 90th percentile at either cut-off date) is every package "
             "silent at a cut-off date at which it was at or above the threshold; the panel's silent packages are "
             + D.c(f"{KP}panel.recon.panel_silent_either", cnt["panel.silent_both"] + cnt["panel.silent_2023_only"]
                   + cnt["panel.silent_2026_only"], "count")
             + " of them, and the rest were at or above the threshold at one cut-off date only. Every package in one line; "
             "the lines add to the union."]
    D.table("The union by category", ["category", "packages"], rows)
    e2s = sorted(p for p in panel if p not in silent["V2023"] and p in silent["V2026"])
    D.md += ["", "Panel packages examined at the 2023 cut-off and silent at the 2026 cut-off: "
             + D.c(f"{KP}panel.examined_to_silent", len(e2s), "count") + ". Each with the advisories that examined it at the "
             "2023 cut-off (reviewed, not withdrawn by then, naming the package at a revision at or before then; scripts/90's "
             "rule) and their state at the 2026 cut-off."]
    if len(e2s) != cnt["panel.silent_2026_only"]:
        FAILS.append("1.2 examined_to_silent differs from its category")
    rows = []
    for p in e2s:
        advs = con.execute(
            f"select ghsa_id from {AR} where commit_time <= timestamptz '{V2023.isoformat()}' and list_contains(affected_packages, ?) "
            f"group by 1 order by 1", [p]).fetchall()
        for (g,) in advs:
            rv = con.execute(f"select commit_time, reviewed, withdrawn, affected_packages from {AR} where ghsa_id = ? "
                             f"order by commit_time, commit_sha", [g]).fetchall()
            r23 = [r for r in rv if r[0] <= V2023]
            r26 = [r for r in rv if r[0] <= V2026]
            w23 = r23[-1][2] if r23 else None
            examining = bool(r23) and any(r[1] for r in r23) and (w23 is None or w23 > V2023)
            if not examining:
                continue
            w26 = r26[-1][2]
            names26 = any(p in (r[3] or []) for r in r26)
            reason = (f"withdrawn {day(w26)}" if w26 is not None and w26 <= V2026 else
                      "no revision names the package" if not names26 else "still examining (FAIL)")
            if reason.startswith("still"):
                FAILS.append(f"1.2 {p} {g}: still examining at the 2026 cut-off")
            rows.append([f"`{p}`", m90_slab(st["V2023"][p]), m90_slab(st["V2026"][p]), g,
                         ", ".join(f"`{x}`" for x in (r23[-1][3] or [])) or "none",
                         ", ".join(f"`{x}`" for x in (r26[-1][3] or [])) or "none", reason])
    D.table("Panel packages examined at the 2023 cut-off and silent at the 2026 cut-off, listed in full",
            ["package", "state, 2023 cut-off", "state, 2026 cut-off", "examining advisory at the 2023 cut-off",
             "packages named by its latest revision at the 2023 cut-off", "at the 2026 cut-off", "state of the advisory at the 2026 cut-off"],
            rows)


SLAB = {}


def m90_slab(s):
    return SLAB.get(s, s)


# ---------------------------------------------------------------- 1.3 NVD status

def stream_status(gz: Path):
    pat = re.compile(rb'"vulnStatus"\s*:\s*"([^"]*)"')
    phr = {p: re.compile(re.escape(p.encode()), re.I) for p in PHRASES}
    keep = 400
    cnt, pc = collections.Counter(), collections.Counter()
    carry = b""
    with gzip.open(gz, "rb") as fh:
        while True:
            chunk = fh.read(8 * 2**20)
            last = not chunk
            buf = carry + chunk
            lim = len(buf) if last else len(buf) - keep
            for m in pat.finditer(buf):
                if m.end() <= lim:
                    cnt[m.group(1).decode()] += 1
            for p, rx in phr.items():
                for m in rx.finditer(buf):
                    if m.end() <= lim:
                        pc[p] += 1
            if last:
                break
            # matches ending before lim were counted; the next buffer starts at lim
            carry = buf[lim:]
    return cnt, pc


def part_nvd(con, D: KeyDoc):
    MR, AL = read_table("measures_record"), read_table("advisories_latest")
    rec_cache = {}

    def record(cve):
        if cve not in rec_cache:
            p = RAW / "nvd" / f"{cve}.json"
            if not p.exists():
                rec_cache[cve] = None
            else:
                txt = p.read_text(encoding="utf-8")
                js = json.loads(txt)
                c = js["vulnerabilities"][0]["cve"]
                h = RAW / "nvd" / f"{cve}.history.json"
                hist = None
                if h.exists():
                    hist = json.loads(h.read_text(encoding="utf-8"))
                rec_cache[cve] = dict(status=c.get("vulnStatus"), tags=[t for x in c.get("cveTags") or [] for t in x.get("tags", [])],
                                      ts=js.get("timestamp"), source=js.get("source") or "api", text=txt.lower(),
                                      hist=hist, htext=h.read_text(encoding="utf-8").lower() if h.exists() else "")
        return rec_cache[cve]

    D.md += ["", "## 1.3 NVD status labels (Table R2.3)", "",
             "Table R2.3's population (advisories with an NVD record, withdrawn excluded), the status read from each CVE's raw NVD "
             "record as fetched (field `vulnStatus`). Per advisory, the counts are controls against Table R2.3 (scripts/10's "
             "`record.B` keys); per distinct CVE they are new keys."]
    allstat = set()
    per = {}
    for lab, w in PERIODS:
        rows = con.execute(f"select m.ghsa_id, l.cve_id from {MR} m join {AL} l using (ghsa_id) where {w} and not m.withdrawn "
                           f"and m.cve_class = 'nvd_record' order by 1").fetchall()
        adv, cv = collections.Counter(), collections.Counter()
        seen = set()
        missing = 0
        tsr = collections.defaultdict(list)
        for g, c in rows:
            r = record(c)
            if r is None:
                missing += 1
                continue
            adv[r["status"]] += 1
            if c not in seen:
                seen.add(c)
                cv[r["status"]] += 1
                tsr["feed" if str(r["source"]).startswith("feed") else "api"].append(r["ts"])
        if missing:
            FAILS.append(f"1.3 {lab}: {missing} advisories without a raw NVD record")
        allstat |= set(adv)
        per[lab] = (adv, cv, seen, tsr, len(rows))
        for s, n in adv.items():
            control(f"1.3 {lab} {s} (advisories)", f"record.B.{lab}.vuln_status_v2026_{s.replace(' ', '_')}", n)
        for s in list(adv):
            pass
    statuses = sorted(allstat)
    hdr = ["period", "advisories", "distinct CVEs"] + [f"{s} (CVEs)" for s in statuses]
    rows = []
    for lab, _ in PERIODS:
        adv, cv, seen, tsr, n = per[lab]
        row = [PLAB[lab], f"{n:,}", D.c(f"{KP}nvd_status.{lab}.cves", len(seen), "count")]
        for s in statuses:
            row.append(D.c(f"{KP}nvd_status.{lab}.{slug(s)}", cv[s], "count") if cv[s] else "none")
        rows.append(row)
    D.table("NVD status as fetched, per distinct CVE, by period of Table R2.3 (a status with no CVE in a period: none)", hdr, rows)
    rows = []
    for lab, _ in PERIODS:
        adv, cv, seen, tsr, n = per[lab]
        for src in ("feed", "api"):
            if tsr[src]:
                rows.append([PLAB[lab], {"feed": "NVD yearly feed", "api": "NVD CVE API"}[src],
                             D.c(f"{KP}nvd_status.{lab}.fetched.{src}", len(tsr[src]), "count"), min(tsr[src])[:10], max(tsr[src])[:10]])
    D.table("Fetch dates of the records (the record file's timestamp: the API response time, or the yearly feed's timestamp)",
            ["period", "source of the record", "CVEs", "earliest", "latest"], rows)
    # phrases and change history
    cves = sorted({c for lab in per for c in per[lab][2]})
    pc = collections.Counter()
    hc = collections.Counter()
    ev, dtyp = collections.Counter(), collections.Counter()
    tags = collections.Counter()
    for c in cves:
        r = record(c)
        for p in PHRASES:
            pc[p] += p in r["text"]
            hc[p] += p in r["htext"]
        for t in r["tags"]:
            tags[t] += 1
        for ch in (r["hist"] or {}).get("cveChanges", []):
            chg = ch.get("change", {})
            ev[chg.get("eventName")] += 1
            for d in chg.get("details") or []:
                dtyp[d.get("type")] += 1
    D.md += ["", "Phrases searched, case-insensitive, in the raw record and in the change history of the "
             + D.c(f"{KP}nvd_status.cves_all", len(cves), "count") + " CVEs of Table R2.3 (CVEs with the phrase)."]
    D.table("Phrases in the records and change histories", ["phrase", "records", "change histories"],
            [[f"\"{p}\"", D.c(f"{KP}nvd_status.phrase.{slug(p)}.record", pc[p], "count"),
              D.c(f"{KP}nvd_status.phrase.{slug(p)}.history", hc[p], "count")] for p in PHRASES])
    D.table("Event names of the change histories of these CVEs (changes)", ["event name", "changes"],
            [[f"`{e}`", D.c(f"{KP}nvd_history.event.{slug(str(e))}", n, "count")] for e, n in sorted(ev.items(), key=lambda x: (-x[1], str(x[0])))])
    D.table("Detail types of the change histories (details)", ["detail type", "details"],
            [[f"`{e}`", D.c(f"{KP}nvd_history.detail.{slug(str(e))}", n, "count")] for e, n in sorted(dtyp.items(), key=lambda x: (-x[1], str(x[0])))])
    D.table("CVE tags of the records (cveTags)", ["tag", "CVEs"],
            [[f"`{t}`", D.c(f"{KP}nvd_status.tag.{slug(t)}", n, "count")] for t, n in sorted(tags.items(), key=lambda x: (-x[1], x[0]))]
            or [["none", "none"]])
    # the 2026 yearly feed, every vulnStatus value
    man = json.loads((RESULTS / "nvd_feeds.json").read_text(encoding="utf-8"))["feeds"]["nvdcve-2.0-2026.json.gz"]
    gz = RAW / "nvd_feeds" / "nvdcve-2.0-2026.json.gz"
    h = sha256_file(gz)
    if h != man["gzip_sha256"]:
        stop(f"nvdcve-2.0-2026.json.gz: SHA-256 {h} differs from results/nvd_feeds.json ({man['gzip_sha256']})")
    print("raw file nvdcve-2.0-2026.json.gz: SHA-256 equals results/nvd_feeds.json")
    fc, fp = stream_status(gz)
    tot = sum(fc.values())
    print(f"CONTROL 1.3 feed 2026 status values counted against items read: {tot} against {man['items_read']} "
          f"[{'ok' if tot == man['items_read'] else 'FAIL'}]")
    if tot != man["items_read"]:
        FAILS.append("1.3 feed 2026 status count differs from items read")
    D.md += ["", f"The NVD yearly feed of 2026 (timestamp {man['timestamp'][:10]}, " + D.c(f"{KP}nvd_status.feed2026.items", tot, "count")
             + " CVE records, every CVE published in 2026 as NVD numbers them), every value of `vulnStatus`, and the phrases "
             "anywhere in the feed (occurrences)."]
    D.table("vulnStatus values of the 2026 yearly feed", ["value", "CVE records"],
            [[f"`{s}`", D.c(f"{KP}nvd_status.feed2026.{slug(s)}", n, "count")] for s, n in sorted(fc.items(), key=lambda x: (-x[1], x[0]))])
    D.table("Phrases in the 2026 yearly feed", ["phrase", "occurrences"],
            [[f"\"{p}\"", D.c(f"{KP}nvd_status.feed2026.phrase.{slug(p)}", fp[p], "count")] for p in PHRASES])


# ---------------------------------------------------------------- 1.4 distinct CVEs

def part_distinct(con, D: KeyDoc):
    S, C = read_table("shocks"), read_table("case_v2023")
    n_rows, n_dist, multi, extra, nocve, nocve_multi = con.execute(
        f"with s as (select s.shock_id, s.package, s.no_cve from {S} s join {C} c on c.package = s.package and c.unit_set = 'p90'), "
        f"g as (select shock_id, count(*) n, bool_or(no_cve) nc from s group by 1) "
        f"select (select count(*) from s), count(*), count(*) filter (where n > 1), sum(n - 1), count(*) filter (where nc), "
        f"count(*) filter (where nc and n > 1) from g").fetchone()
    control("1.4 shock rows", "unweighted.shock_rows", n_rows)
    control("1.4 distinct shocks", "unweighted.distinct_shocks", n_dist)
    ranks = {"R1": "c.reach desc, c.package", "R3": "c.n_advisories desc, c.package",
             "R5": "(c.knowledge_class = 'weak')::int desc, c.reach desc, c.package"}
    rows = []
    for r, N in (("R1", 100), ("R5", 100), ("R3", 100), ("R1", 500), ("R5", 500)):
        num = con.execute(
            f"with u as (select c.package, row_number() over (order by {ranks[r]}) rk from {C} c where c.unit_set = 'p90') "
            f"select count(distinct s.shock_id) from {S} s join u on u.package = s.package where u.rk <= {N}").fetchone()[0]
        sh = num / n_dist
        control(f"1.4 {r} N{N} distinct-shock share", f"unweighted.{r}.N{N}.shocks.share", sh)
        rows.append([r, f"`{N}`", D.c(f"{KP}distinct.{r}.N{N}.shocks", num, "count"), D.c(f"{KP}distinct.{r}.N{N}.share", sh, "share"),
                     f"`unweighted.{r}.N{N}.shocks.share`"])
    D.md += ["", "## 1.4 Distinct CVEs (the test of review orders)", "",
             "Rule: a shock is a CVE, or an advisory without a CVE (`shock_id`); `shocks` holds one row per unit and shock, so a "
             "shock that names two or more units of the set is two or more rows and one distinct shock. Of the "
             + D.c(f"{KP}distinct.shock_rows", n_rows, "count") + " rows, " + D.c(f"{KP}distinct.shocks", n_dist, "count")
             + " are distinct; " + D.c(f"{KP}distinct.shared", multi, "count") + " shocks name more than one unit and give "
             + D.c(f"{KP}distinct.extra_rows", extra, "count") + " rows beyond the first. Shocks without a CVE: "
             + D.c(f"{KP}distinct.no_cve", nocve, "count") + ", of which " + D.c(f"{KP}distinct.no_cve_shared", nocve_multi, "count")
             + " name more than one unit. The five shares of the test of review orders, recomputed in SQL over the distinct shocks of the unit "
             "set as the base (each is equal to the printed key named)."]
    D.table("The five distinct-CVE shares of the test of review orders, recomputed", ["rule", "review size", "distinct shocks of the first units",
            "share of the distinct shocks", "printed key"], rows)
    if n_rows - n_dist != extra:
        FAILS.append("1.4 rows minus distinct differs from the extra rows")


# ---------------------------------------------------------------- 1.5 KEV listings of 2021 and 2022

def part_kev(con, D: KeyDoc):
    SU, AR, KV = read_table("events_prior_state"), read_table("advisory_revisions"), read_table("kev")
    ev = con.execute(f"select cve_id, package, event_day, first_revision_time from {SU} where event_class = 'kev' "
                     f"order by event_day, cve_id, package").fetchall()
    five = [e for e in ev if e[3] is not None and e[3].astimezone(UTC).date() >= e[2]]
    control("1.5 listings of Table 4", "events_prior.events.kev.rows", len(ev))
    control("1.5 listings whose first advisory came on or after the KEV date", "events_prior.held.kev.not_positive", len(five))
    rows, before_kev, before_hist = [], 0, 0
    for cve, pkg, kday, frt in five:
        gid = con.execute(f"select ghsa_id from {AR} where list_contains(cve_ids, ?) and list_contains(affected_packages, ?) "
                          f"order by commit_time, commit_sha limit 1", [cve, pkg]).fetchone()[0]
        rv = con.execute(f"select commit_time, file_path, published, github_reviewed_at, nvd_published_at, affected_packages "
                         f"from {AR} where ghsa_id = ? and commit_time <= timestamptz '{V2026.isoformat()}' "
                         f"order by commit_time, commit_sha", [gid]).fetchall()
        first, named = rv[0], next(r for r in rv if pkg in (r[5] or []))
        pub = first[2]
        if any(r[2] != pub for r in rv):
            FAILS.append(f"1.5 {gid}: published differs between revisions")

        def stated(i):
            r = next((r for r in rv if r[i] is not None), None)
            return f"{day(r[i])} (stated from {day(r[0])})" if r else "never stated"
        lead = (dt.datetime.combine(kday, dt.time(0, 0), UTC) - pub).total_seconds() / 86400
        before_kev += pub.date() < kday
        before_hist += pub < HISTORY_START
        rows.append([cve, f"`{pkg}`", str(kday), gid, f"{day(first[0])}, {first[1].split('/')[1]}",
                     f"{day(named[0])}, {named[1].split('/')[1]}", day(pub), stated(3), stated(4),
                     D.c(f"{KP}kev.{cve}.published_to_kev_days", lead, "days")])
    first = sum(1 for e in ev if str(e[2]) == "2021-11-03")
    cat_first = con.execute(f"select count(*) from {KV} where date_added = date '2021-11-03'").fetchone()[0]
    D.md += ["", "## 1.5 KEV listings of 2021 and 2022 (Table R4.1)", "",
             "The " + D.c(f"{KP}kev.five", len(five), "count") + " listings whose first advisory revision in the version history "
             "came on or after the KEV date. The version history begins on 15 February 2022 (its first commit); a revision dated "
             "then may hold an advisory published earlier. The advisory's own `published` field dates it before the KEV date in "
             + D.c(f"{KP}kev.five.published_before_kev", before_kev, "count") + " of them, and before 15 February 2022 in "
             + D.c(f"{KP}kev.five.published_before_history", before_hist, "count") + ". Listings of Table 4 dated 2021-11-03, "
             "the first day of the catalogue: " + D.c(f"{KP}kev.first_day_listings", first, "count") + " (the catalogue holds "
             + D.c(f"{KP}kev.catalogue_first_day", cat_first, "count") + " entries of that day)."]
    D.table("The listings whose first advisory revision came on or after the KEV date (the advisory's date fields; published is "
            "the same in every revision, the other two fields are given as first stated and the revision that first states them)",
            ["CVE", "package", "KEV date", "advisory", "first revision (commit date, folder)",
             "first revision naming the package", "published", "GitHub reviewed", "NVD published",
             "published to KEV date (days; positive: published before the KEV date)"], rows)


# ---------------------------------------------------------------- 1.6 torch

def part_torch(con, D: KeyDoc):
    S, C, X = read_table("shocks"), read_table("case_v2023"), read_table("exposure_shape")
    tn, tb, ts_, ta = con.execute(f"select sum(e_map) filter (where s.package = 'torch'), sum(e_map), count(*) filter (where "
                                  f"s.package = 'torch'), count(*) from {S} s join {C} c on c.package = s.package and c.unit_set = 'p90'").fetchone()
    control("1.6 review-order figure and leave-out table torch share", leaveout_unit_key("torch"), tn / tb)
    control("1.6 review-order figure torch share (99s)", "figures.f5.e_map.top.torch.share", tn / tb)
    hn, hb, hp, hr = con.execute(f"with p as (select package, any_value(e_pkg) e, count(*) n from {X} group by 1) "
                                 f"select max(e) filter (where package = 'torch'), sum(e), count(*), "
                                 f"max(n) filter (where package = 'torch') from p").fetchone()
    control("1.6 further-measures table torch share", "shape.tails.e_pkg.max_to_sum.share", hn / hb)
    control("1.6 further-measures table packages", "shape.tails.pop.packages", hp)
    D.md += ["", "## 1.6 Torch shares (the review-order figure and leave-out table; the further-measures table)", ""]
    D.table("Numerator and base of the two torch shares", ["share", "numerator (dependent-days)", "base (dependent-days)", "share",
            "torch rows", "rows of the base", "population of the base"],
            [["review-order figure and leave-out table", D.c(f"{KP}torch.f5.numerator", tn, "dependent-days"), D.c(f"{KP}torch.f5.base", tb, "dependent-days"),
              D.c(f"{KP}torch.f5.share", tn / tb, "share"), D.c(f"{KP}torch.f5.shocks", ts_, "count"), D.c(f"{KP}torch.f5.shocks_total", ta, "count"),
              "the shocks of 1 January 2024 to 31 October 2026 of the 90th-percentile unit set at the 2023 cut-off, link outcome "
              "(dependent-days before the link at the reach of the 2023 snapshot)"],
             ["further-measures table", D.c(f"{KP}torch.h1.numerator", hn, "dependent-days"), D.c(f"{KP}torch.h1.base", hb, "dependent-days"),
              D.c(f"{KP}torch.h1.share", hn / hb, "share"), D.c(f"{KP}torch.h1.rows", hr, "count"), D.c(f"{KP}torch.h1.packages", hp, "count") + " packages",
              "the advisory and package pairs of 2023 to 2026 with reach above zero (exposure_shape), every package, dependent-days "
              "before the link (measures_advisory e1), summed per package"]])


def caption_check(D: KeyDoc):
    """The string search of three captions for the base they name, taken out of the
    path that writes the keys: it reads paper sources (the figure left the paper), writes no key, and runs only
    with --captions."""
    cap = {"review-order figure": (REPO / "paper/figures/fig5_caption.md").read_text(encoding="utf-8"),
           "review-order leave-out table": (REPO / "paper/tables/F3_decision_leaveout.md").read_text(encoding="utf-8").split("\n\n")[0],
           "further-measures table": (REPO / "paper/tables/H1_further_measures.md").read_text(encoding="utf-8").split("\n\n")[0]}
    # element of the base -> the string searched for in the caption (the strings stay in the script, the labels are printed)
    names = {"review-order figure": {"unit-set size": "4,915", "shock count": "1,526", "first day of the shocks": "1 January 2024",
                          "last day of the shocks": "31 October 2026", "outcome (link exposure)": "link exposure"},
             "review-order leave-out table": {"unit-set size": "4,915", "reach date (2023 cut-off)": "2023 cut-off",
                          "first day of the shocks": "1 January 2024", "shock count": "1,526",
                          "outcome (each outcome's exposure)": "each outcome's exposure"},
             "further-measures table": {"package count": "773", "reach date (2026 cut-off)": "2026 cut-off",
                          "years of publication (from 2023)": "2023", "outcome (unresolved dependent-days)": "unresolved dependent-days"}}
    rows = []
    for c, txt in cap.items():
        flat = " ".join(txt.split())
        found = [lab for lab, x in names[c].items() if x in flat]
        rows.append([c, ", ".join(found) or "none", ", ".join(lab for lab in names[c] if lab not in found) or "none"])
    D.table("Which elements of the base each caption names (string search of the caption, as generated for an earlier version of the paper)",
            ["caption", "named", "not named"], rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--left", action="store_true",
                    help="also run part 1.4, the distinct shocks of the review orders R1, R3 and R5 (not in the release)")
    ap.add_argument("--captions", action="store_true",
                    help="also search the three captions under paper\\ (writes no key; not in the release)")
    a = ap.parse_args()
    t0 = time.time()
    if other_study_processes():
        stop("another study script is running; not started (one job at a time)")
    md, csvp = OUT / f"{STEM}.md", OUT / f"{STEM}.csv"
    if not a.check and not a.force and md.exists():
        stop("output exists; use --check or --force")
    con = duck()
    con.execute("set timezone = 'UTC'")
    m90 = _load("m90", "90_evidence_states.py")
    SLAB.update(m90.SLAB)
    pops = {v: m90.population(con, v) for v in ("V2023", "V2026")}
    D = KeyDoc()
    D.md += ["# Data checks", "",
             f"Written by `{SCRIPT}`. Rules, populations and controls are in the script's docstring. Every number is a "
             "registry key; times are UTC."]
    part_panel(con, D, pops)
    part_nvd(con, D)
    if a.left:   # part 1.4 belongs to the test of review orders that left the paper
        part_distinct(con, D)
    part_kev(con, D)
    part_torch(con, D)
    if a.captions:   # printed only; the results file is the path without it
        Dc = KeyDoc()
        caption_check(Dc)
        print("\n".join(Dc.md))
    keys_ = [c[0] for c in D.cells]
    bad = D.bad_displays() + sum(1 for k in keys_ if not k.startswith(KP)) + len(keys_) - len(set(keys_)) + sum("@" in k for k in keys_)
    print(f"\nkeys {len(keys_)}; display or key failures {bad}; control failures {len(FAILS)} {FAILS[:8]}; "
          f"computed in {time.time() - t0:.0f} s")
    for k, v, u, d in D.cells:
        print(f"    {k} = {d}")
    if a.check:
        rc = check_keydocs([D], SCRIPT)
        same = md.exists() and md.read_text(encoding="utf-8") == "\n".join(D.md) + "\n"
        print(f"CHECK results file equal: {same} [{'ok' if same else 'FAIL'}]")
        sys.exit(2 if bad or rc or not same or FAILS else 0)
    # control failures against keys of the test of review orders (the R1 and R5 orders, the
    # unweighted outcome, the decision test), which leave with the third research question and are not rerun, are lifted
    # under STUDY_LIFT_STOP_RULES=1; every other failure still stops the run
    _rq3 = [x for x in FAILS if re.search(r"\bR[15]\b|unweighted|decision", str(x))]
    if bad or [x for x in FAILS if x not in _rq3]:
        stop("checks failed; nothing written")
    if _rq3:
        lifted_stop(f"{len(_rq3)} control failure(s) against keys of the test of review orders, not rerun: {_rq3[:3]}",
                    "controls against values of scripts not rerun")
    OUT.mkdir(parents=True, exist_ok=True)
    new, ver = D.write(md, csvp, "data_audit", SCRIPT, dt.datetime.now(UTC).isoformat(), inputs=INPUTS)
    print(f"written {md.name} ({md.stat().st_size:,} B), {csvp.name} ({csvp.stat().st_size:,} B); keys appended {new}, versioned {ver}")
    if ver:
        lifted_stop("a key was versioned (new keys only)", "new keys only")
    disk_report(md.stat().st_size + csvp.stat().st_size)


if __name__ == "__main__":
    main()
