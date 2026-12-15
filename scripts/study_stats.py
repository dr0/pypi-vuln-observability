r"""One copy of each statistics helper used in more than one script.

Helpers held here:
  - wilson(k, n, z=Z_95, empty=(None, None)): 95% Wilson score interval
  - hill(x_sorted_desc, k): Hill tail exponent estimator from the k largest positive values
  - cohen_kappa(a, b, categories=None): Cohen's unweighted kappa
  - cvss_category(score): CVSS qualitative severity band (none / low / medium / high / critical / unclassified)
"""
from __future__ import annotations

import math
from typing import Iterable

import numpy as np

Z_95 = 1.959963984540054


def wilson(k: float, n: int, z: float = Z_95, empty=(None, None)) -> tuple[float | None, float | None]:
    """Two-sided Wilson score interval at normal quantile z (default 95%: 1.959963984540054)."""
    if not n:
        return empty
    p = k / n
    d = 1.0 + z * z / n
    c = (p + z * z / (2.0 * n)) / d
    h = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def hill(x_sorted_desc, k: int) -> float | None:
    """Hill estimate of the tail exponent from the k largest values (positive values sorted descending)."""
    arr = np.asarray(x_sorted_desc, dtype=float)
    top = np.log(arr[:k])
    h = float(top.mean() - np.log(arr[k]))
    return 1.0 / h if h > 0 else None


def cohen_kappa(a: Iterable, b: Iterable, categories: Iterable | None = None) -> float | None:
    """Cohen's unweighted kappa between two equal-length sequences of labels."""
    aa = np.asarray(list(a))
    bb = np.asarray(list(b))
    if len(aa) == 0:
        return None
    cats = tuple(categories) if categories is not None else tuple(sorted(set(aa.tolist()) | set(bb.tolist())))
    po = float((aa == bb).mean())
    pe = float(sum((aa == c).mean() * (bb == c).mean() for c in cats))
    return None if pe >= 1.0 else (po - pe) / (1.0 - pe)


def cvss_category(score: float | None) -> str:
    """CVSS v3/v4 qualitative severity rating band."""
    if score is None:
        return "unclassified"
    return "none" if score == 0 else "low" if score < 4 else "medium" if score < 7 else "high" if score < 9 else "critical"
