"""Recognize the model on any server by comparing fixed probe vectors."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True)
class MatchResult:
    ok: bool
    min_cosine: float
    per_probe: list[float]


def matches(
    reference: list[list[float]], candidate: list[list[float]], threshold: float
) -> MatchResult:
    """Compare candidate probe vectors with the reference ones, probe by probe.

    The candidate is the model when every probe's cosine to its reference vector is finite and at
    least ``threshold``. Vectors need not be normalized; cosine ignores length. A candidate value
    that is NaN, infinite or null (how a JSON writer may emit a non-finite float) never matches:
    its cosine is NaN, ``min_cosine`` is NaN and ``ok`` is False. A non-finite reference value is
    an error (the fingerprint itself is broken).
    """
    if not reference:
        raise ValueError("fingerprint has no probe vectors")
    if len(candidate) != len(reference):
        raise ValueError(
            f"probe count differs: reference has {len(reference)}, candidate {len(candidate)}"
        )
    dims = {len(v) for v in reference} | {len(v) for v in candidate}
    if len(dims) != 1:
        raise ValueError(f"vector dimension differs across probes: lengths {sorted(dims)}")
    ref = np.asarray(reference, dtype=np.float64)  # None becomes NaN
    cand = np.asarray(candidate, dtype=np.float64)
    if not np.all(np.isfinite(ref)):
        raise ValueError("fingerprint reference vectors must be finite numbers")
    ref_norm = np.linalg.norm(ref, axis=1)
    if np.any(ref_norm == 0):
        raise ValueError("cannot compare a zero vector")
    cand_norm = np.linalg.norm(cand, axis=1)
    # A non-finite or all-zero server vector has no direction: never this model, never an error
    # (a broken server must not abort a run that has already embedded hours of inputs).
    finite = np.all(np.isfinite(cand), axis=1) & (cand_norm > 0)
    with np.errstate(invalid="ignore", divide="ignore"):
        cosines = np.einsum("ij,ij->i", ref, cand) / (ref_norm * cand_norm)
    cosines[~finite] = np.nan
    per_probe = [float(c) for c in cosines]
    min_cosine = float(np.min(cosines))  # NaN when any probe is NaN
    ok = bool(np.all(np.isfinite(cosines)) and np.all(cosines >= threshold))
    return MatchResult(ok=ok, min_cosine=min_cosine, per_probe=per_probe)
