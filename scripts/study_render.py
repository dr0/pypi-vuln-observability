r"""One copy of the rule of a key's versions (the base key is version 0, <base>.rN version N; the newest is the highest
N present), and newest_tables, which resolves every number followed by a key marker <!--k:key--> to the newest
version of its key.
"""
from __future__ import annotations

import re

MARK = re.compile(r"<!--k:([^>]+?)-->")
VERSION = re.compile(r"^(.*?)(?:\.r(\d+))?$", re.S)   # re.S: any text matches


# ---------------------------------------------------------------- the versions of a key: one rule
# A key's versions: the base key is version 0, <base>.rN is version N, and .r1 is version 1 everywhere (an alias of the
# base, written by register_cells beside a .r2, carries the base's value, so it reads the same either way). The newest
# version is the highest N present. Every reader and writer of the registry takes versions through these functions.
def split_key(k: str) -> tuple[str, int]:
    """(base, version) of a key: version N for <base>.rN, 0 for the base itself."""
    m = VERSION.match(k)
    return m.group(1), int(m.group(2) or 0)


def base_of(k: str) -> str:
    """The base key of k (k without its .rN)."""
    return VERSION.match(k).group(1)


def version_name(b: str, n: int) -> str:
    """The key of version n of base b (b itself for 0)."""
    return b if n == 0 else f"{b}.r{n}"


def newest_number(reg: dict, b: str) -> int:
    """The newest version number of base b in reg (the highest N; the base is 0); -1 when b has no entry at all.
    Version numbers have no gaps above 2, so the scan in order is the highest N."""
    n = 0 if b in reg else -1
    if f"{b}.r1" in reg:
        n = 1
    m = 2
    while f"{b}.r{m}" in reg:
        n, m = m, m + 1
    return n


# every read of a key's newest version is reported to the recorder that
# study_common sets here (study_common.note_key_read), which keeps the registry keys a script read; None when study_common
# is not loaded (a renderer on its own records nothing)
READ_HOOK = None


def newest_key(reg: dict, k: str) -> str:
    """The key of the newest version of k: a key that names a version (<base>.rN) is pinned and returned as given;
    for a base, the highest version present (k itself when it has none, or no entry). The read is
    reported to READ_HOOK."""
    if READ_HOOK is not None:
        READ_HOOK(k)
    if split_key(k)[1]:
        return k
    return version_name(k, max(newest_number(reg, k), 0))


def newest_entry(reg: dict, k: str):
    """reg's entry of the newest version of k (None when absent)."""
    return reg.get(newest_key(reg, k))


def next_key(reg: dict, b: str) -> str:
    """The key a new version of base b is written under: the next number after the newest, and at least .r2 (.r1 is
    kept for the alias of the base that register_cells writes beside the first new version)."""
    return version_name(b, max(2, newest_number(reg, b) + 1))


def previous_key(reg: dict, k: str) -> str:
    """The version before k (<base>.rN): the highest version below N present in reg, the base when none."""
    b, n = split_key(k)
    for m in range(n - 1, 0, -1):
        if f"{b}.r{m}" in reg:
            return f"{b}.r{m}"
    return b


def versions_of(reg: dict, b: str) -> list[str]:
    """Every key of base b in reg, in version order (the base first)."""
    return [version_name(b, n) for n in range(0, newest_number(reg, b) + 1) if version_name(b, n) in reg]


def newest_at(reg: dict, k: str, t: str, inclusive: bool = True) -> str:
    """The newest version of k written at or before t (before t with inclusive False), in version order; the base
    when no later version qualifies."""
    best = k
    for kk in versions_of(reg, k)[1:]:
        bt = reg[kk]["built_at"]
        if (bt <= t) if inclusive else (bt < t):
            best = kk
        else:
            break
    return best


def newest_map(reg: dict, skip=None) -> dict[str, str]:
    """base key -> the key of its newest version (the highest .rN, the base itself as version 0). skip(key, entry), when
    given, leaves entries out (a check that reads the newest version apart from aliases or retired entries)."""
    best: dict[str, tuple[int, str]] = {}
    for k in reg:
        if skip is not None and skip(k, reg[k]):
            continue
        b, v = split_key(k)
        if b not in best or v > best[b][0]:
            best[b] = (v, k)
    return {b: k for b, (v, k) in best.items()}


def newest_tables(text: str, reg: dict, nm: dict[str, str] | None = None,
                  pinned: set[str] | None = None) -> tuple[str, dict]:
    """Re-resolve every pre-rendered number followed by <!--k:key--> to the newest version of its
    key in reg (apart from any exact marker name in pinned). Returns (text, stats) where stats
    holds {"resolved": int, "already_newest": int, "unresolved": list[str]}."""
    nm = nm if nm is not None else newest_map(reg)
    pinned = pinned or set()
    versions: dict[str, list[str]] = {}
    for k in reg:
        versions.setdefault(VERSION.match(k).group(1), []).append(k)
    out: list[str] = []
    pos = 0
    st = {"resolved": 0, "already_newest": 0, "unresolved": []}
    for m in MARK.finditer(text):
        key = m.group(1)
        before = text[pos:m.start()]
        if key in pinned:
            st["already_newest"] += 1
            out.append(before + m.group(0))
            pos = m.end()
            continue
        base = VERSION.match(key).group(1) if key not in nm else key
        if base not in nm and key in reg:
            base = key
        if base not in nm:
            st["unresolved"].append(f"{key}: no such key")
            out.append(before + m.group(0))
            pos = m.end()
            continue
        e_new = reg[nm[base]]
        new = str(e_new.get("display", e_new["value"]))
        cands = set()
        for k in versions.get(base, [base]):
            e = reg[k]
            if not isinstance(e, dict) or "value" not in e:
                continue
            cands.add(str(e.get("display", e["value"])))
            cands.add(str(e["value"]))
        # longest version display the text ends with, not cut out of a longer number
        hit = max((c for c in cands if c and before.endswith(c)
                   and not (len(before) > len(c) and before[-len(c) - 1] in "0123456789.,\u2212-")),
                  key=len, default=None)
        if hit is None:
            st["unresolved"].append(f"{key}: the text before the marker ends with no version's display ({before[-24:]!r})")
            out.append(before + m.group(0))
            pos = m.end()
            continue
        if hit == new:
            st["already_newest"] += 1
            out.append(before + f"<!--k:{base}-->")
        else:
            st["resolved"] += 1
            out.append(before[:len(before) - len(hit)] + new + f"<!--k:{base}-->")
        pos = m.end()
    out.append(text[pos:])
    return "".join(out), st
