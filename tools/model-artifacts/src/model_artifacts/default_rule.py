"""The agreed rule that picks the default download (F16 or Q8_0) from benchmark ranks."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

import numpy as np

# Float slack so a drop that is exactly the tolerance on paper is not rejected by rounding.
EPS = 1e-12
TOLERANCE = 0.005  # the agreed MRR drop that still keeps Q8_0 as the default


@dataclass(frozen=True)
class DefaultDecision:
    default: Literal["F16", "Q8_0"]
    mrr_f16: float
    mrr_q8: float
    delta: float  # MRR(F16) - MRR(Q8_0): positive means Q8_0 ranks worse
    ci_low: float
    ci_high: float
    reason: str


def _check_ranks(name: str, rr: dict[str, float]) -> None:
    for qid, value in rr.items():
        if not (isinstance(value, int | float) and math.isfinite(value) and 0.0 <= value <= 1.0):
            raise ValueError(f"{name} reciprocal rank for {qid!r} is not in [0, 1]: {value!r}")


def decide_default(
    f16_rr: dict[str, float],
    q8_rr: dict[str, float],
    n_boot: int = 10000,
    seed: int = 0,
    tolerance: float = TOLERANCE,
) -> DefaultDecision:
    """Pick the default file from per-query reciprocal ranks keyed by query id.

    Q8_0 is the default when the paired-bootstrap 95% CI of MRR(F16) - MRR(Q8_0) contains 0,
    or when that drop is at most ``tolerance``; otherwise F16. Each bootstrap draw resamples
    query ids once and uses the same ids for both files.
    """
    if f16_rr.keys() != q8_rr.keys():
        only_f16 = sorted(f16_rr.keys() - q8_rr.keys())[:5]
        only_q8 = sorted(q8_rr.keys() - f16_rr.keys())[:5]
        raise ValueError(
            f"query ids differ between F16 and Q8_0 (only F16: {only_f16}, only Q8_0: {only_q8})"
        )
    if not f16_rr:
        raise ValueError("no queries to compare")
    if n_boot < 1:
        raise ValueError("n_boot must be at least 1")
    _check_ranks("F16", f16_rr)
    _check_ranks("Q8_0", q8_rr)

    # Sort ids so the result does not depend on dict insertion order.
    qids = sorted(f16_rr)
    f16 = np.array([f16_rr[q] for q in qids], dtype=np.float64)
    q8 = np.array([q8_rr[q] for q in qids], dtype=np.float64)
    diffs = f16 - q8

    mrr_f16 = float(f16.mean())
    mrr_q8 = float(q8.mean())
    delta = float(diffs.mean())

    rng = np.random.default_rng(seed)
    n = len(qids)
    boot = np.empty(n_boot, dtype=np.float64)
    for start in range(0, n_boot, 1000):
        stop = min(start + 1000, n_boot)
        idx = rng.integers(0, n, size=(stop - start, n))
        boot[start:stop] = diffs[idx].mean(axis=1)
    ci_low, ci_high = (float(x) for x in np.percentile(boot, [2.5, 97.5]))

    ci_text = f"95% CI of F16 - Q8_0 MRR [{ci_low:.4f}, {ci_high:.4f}]"
    if ci_low - EPS <= 0.0 <= ci_high + EPS:
        default, reason = "Q8_0", f"{ci_text} contains 0"
    elif delta <= tolerance + EPS:
        default, reason = (
            "Q8_0",
            f"drop {delta:.4f} is within tolerance {tolerance:g} ({ci_text} excludes 0)",
        )
    else:
        default, reason = (
            "F16",
            f"drop {delta:.4f} exceeds tolerance {tolerance:g} and {ci_text} excludes 0",
        )
    return DefaultDecision(
        default=default,
        mrr_f16=mrr_f16,
        mrr_q8=mrr_q8,
        delta=delta,
        ci_low=ci_low,
        ci_high=ci_high,
        reason=reason,
    )
