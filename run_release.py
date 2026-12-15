"""Reruns the study's scripts offline and compares the values they write with the values the paper prints.

Usage:
  python run_release.py <run folder> [--with-inputs] [--try-all] [--timeout SECONDS]

The run folder must not exist. The runner copies this repository into it (the folders .git, .venv and logs left out), starts the copy
with a registry (results/registry.json) that holds only the values taken from a record, sets STUDY_DATA to the copy's folder data/, and runs the steps of
values/steps.json one at a time in their order, each in its own Python process with the network blocked (netguard/,
put on PYTHONPATH): every attempt to open a connection fails and is logged, and every file a step opens is logged.

values/values.json holds every value the paper and the documentation print, with its key, value, unit, display and
route:
  offline   recomputed by this run from the scripts alone (settings of the code); the run must write the same value
            and display;
  inputs    needs the downloaded inputs (docs/DOWNLOADS.md); compared only with --with-inputs, after the inputs
            are placed where the download steps put them;
  record    taken from a record held by the authors (RECORDED_VALUES.json); reported with its recorded value.
A value is the same when it is equal, or within 1e-9 relative with the same display.
--try-all runs the steps of every route and compares every key that is not taken from a record.
Writes <run folder>/run_result.json and <run folder>/logs/<step>.log; prints the counts. Exit 0 when every compared key
is the same, no step of the offline route failed and no network attempt was made."""
from __future__ import annotations

import argparse, json, os, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RTOL = 1e-9


def same_value(a, b) -> bool:
    if a == b:
        return True
    try:
        fa, fb = float(a), float(b)
    except (TypeError, ValueError):
        return False
    return abs(fa - fb) <= RTOL * max(abs(fa), abs(fb), 1e-300)


def newest(reg: dict) -> dict:
    """key -> its newest entry: a key's versions are key (version 0), key.r1, key.r2, ...; the highest is the newest."""
    best = {}
    for k, v in reg.items():
        base, n = k, 0
        head, _, tail = k.rpartition(".r")
        if head and tail.isdigit():
            base, n = head, int(tail)
        if base not in best or n > best[base][0]:
            best[base] = (n, v)
    return {k: v for k, (n, v) in best.items()}


def order_steps(steps: list) -> list:
    """The steps in their order in steps.json, each moved after the steps that its field 'after' names (the steps
    that write the keys its checks read). A cycle stops the run."""
    by = {s["script"]: s for s in steps}
    done, busy, out = set(), [], []

    def visit(s):
        if s["script"] in done:
            return
        if s["script"] in busy:
            raise SystemExit("the order of the steps has a cycle: " + " -> ".join(busy + [s["script"]]))
        busy.append(s["script"])
        for a in s.get("after", []):
            if a in by:
                visit(by[a])
        busy.pop()
        done.add(s["script"])
        out.append(s)

    for s in steps:
        visit(s)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("run")
    ap.add_argument("--with-inputs", action="store_true")
    ap.add_argument("--try-all", action="store_true")
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    run = Path(a.run).resolve()
    if run.exists():
        print(f"the run folder exists: {run.name}; give a folder that does not exist")
        return 2
    shutil.copytree(HERE, run, ignore=shutil.ignore_patterns(".git", ".venv", "logs"))
    (run / "logs").mkdir()
    (run / "results").mkdir(exist_ok=True)
    values = json.loads((run / "values" / "values.json").read_text(encoding="utf-8"))
    steps = order_steps(json.loads((run / "values" / "steps.json").read_text(encoding="utf-8")))
    recorded = json.loads((run / "RECORDED_VALUES.json").read_text(encoding="utf-8"))
    recorded = {e["key"]: e for e in recorded} if isinstance(recorded, list) else recorded
    # the recorded values are in the run's registry before the first step, so that a check that reads one finds
    # it; the report still counts them as taken from a record
    (run / "results" / "registry.json").write_text(json.dumps(
        {k: {"value": e["value"], "unit": e["unit"], "display": e["display"]} for k, e in recorded.items()},
        indent=1) + "\n", encoding="utf-8")
    routes = {"offline"} | ({"inputs"} if a.with_inputs or a.try_all else set())
    env = dict(os.environ, STUDY_DATA=str(run / "data"), PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=str(run / "netguard"), STUDY_NET_LOG=str(run / "logs" / "net_attempts.jsonl"),
               STUDY_OPEN_LOG=str(run / "logs" / "files_opened.jsonl"))
    status = {}
    for s in steps:
        if s["route"] not in routes:
            continue
        p = run / s["script"]
        t0 = time.time()
        try:
            r = subprocess.run([sys.executable, "-B", str(p)] + s.get("args", []), cwd=run, env=env, capture_output=True,
                               text=True, encoding="utf-8", errors="replace", timeout=a.timeout)
            out, code = r.stdout + r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            out, code = f"timeout after {a.timeout} s", -1
        out = out.replace(str(run), "<run>")
        sec = round(time.time() - t0)
        (run / "logs" / f"{p.stem}.log").write_text(out + f"\nexit {code} ({sec} s)\n", encoding="utf-8", newline="\n")
        last = ([x for x in out.strip().splitlines() if x.strip()] or [""])[-1]
        status[s["script"]] = {"route": s["route"], "exit": code, "seconds": sec, "last": last[:300]}
        print(f"{s['script']}: exit {code} ({sec} s); {last[:160]}", flush=True)
    wrote = newest(json.loads((run / "results" / "registry.json").read_text(encoding="utf-8")))
    rows, counts = [], {}
    for k, v in sorted(values.items()):
        route = v["route"]
        if route == "record":
            e = recorded.get(k, {})
            res = "taken from a record held by the authors"
            if e.get("display") != v.get("display") or not same_value(e.get("value"), v.get("value")):
                res = "record differs from the printed value"
            rows.append({"key": k, "route": route, "result": res, "printed": v.get("display"), "recorded": e.get("display")})
        elif route in routes:
            w = wrote.get(k)
            if w is None:
                st = status.get(v.get("script"), {})
                res = "not recomputed"
                rows.append({"key": k, "route": route, "result": res, "printed": v.get("display"),
                             "why": f"step exit {st.get('exit')}: {st.get('last', '')}" if st else "its step was not run"})
            else:
                eq = same_value(w.get("value"), v.get("value")) and str(w.get("display")) == str(v.get("display"))
                res = "equal" if eq else "different"
                rows.append({"key": k, "route": route, "result": res, "printed": v.get("display"), "run": w.get("display")})
        else:
            res = "needs the downloaded inputs"
            rows.append({"key": k, "route": route, "result": res, "printed": v.get("display")})
        counts[res] = counts.get(res, 0) + 1
    net = (run / "logs" / "net_attempts.jsonl")
    nets = net.read_text(encoding="utf-8").splitlines() if net.exists() else []
    failed = [s for s, x in status.items() if x["exit"] != 0 and x["route"] == "offline"]
    res = {"counts": counts, "network_attempts": len(nets), "steps": status, "rows": rows}
    (run / "run_result.json").write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("; ".join(f"{k} {n}" for k, n in sorted(counts.items())))
    print(f"network attempts {len(nets)}; offline steps that failed {len(failed)}")
    bad = counts.get("different", 0) + counts.get("not recomputed", 0) + counts.get("record differs from the printed value", 0)
    return 0 if not bad and not nets and not failed else 1


if __name__ == "__main__":
    sys.exit(main())
