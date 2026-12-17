import math

import pytest

from model_artifacts.fingerprint import MatchResult, matches

THRESHOLD = 0.999


def rotated(cosine: float, scale: float = 1.0) -> list[float]:
    """A 3-d vector whose cosine to (1, 0, 0) is exactly ``cosine``."""
    return [scale * cosine, scale * math.sqrt(1.0 - cosine * cosine), 0.0]


REFERENCE = [[1.0, 0.0, 0.0], [1.0, 0.0, 0.0], [1.0, 0.0, 0.0]]


def test_ok_when_every_probe_is_at_0_9995():
    candidate = [rotated(0.9995)] * 3

    result = matches(REFERENCE, candidate, THRESHOLD)

    assert isinstance(result, MatchResult)
    assert result.ok
    assert result.min_cosine == pytest.approx(0.9995)
    assert result.per_probe == pytest.approx([0.9995] * 3)


def test_not_ok_when_one_probe_is_at_0_998():
    candidate = [rotated(0.9995), rotated(0.998), rotated(1.0)]

    result = matches(REFERENCE, candidate, THRESHOLD)

    assert not result.ok
    assert result.min_cosine == pytest.approx(0.998)
    assert result.per_probe == pytest.approx([0.9995, 0.998, 1.0])


def test_cosine_ignores_vector_length():
    candidate = [rotated(0.9995, scale=3.0)] * 3

    assert matches(REFERENCE, candidate, THRESHOLD).ok


def test_probe_count_mismatch_raises():
    with pytest.raises(ValueError, match="probe"):
        matches(REFERENCE, [rotated(1.0)] * 2, THRESHOLD)


def test_dimension_mismatch_raises():
    with pytest.raises(ValueError, match="vector dimension differs"):
        matches(REFERENCE, [[1.0, 0.0]] * 3, THRESHOLD)


def test_a_zero_reference_vector_raises():
    # The stored fingerprint is broken; a zero server vector is only "no match" (see below).
    with pytest.raises(ValueError, match="zero"):
        matches([[0.0, 0.0, 0.0]] * 3, [rotated(1.0)] * 3, THRESHOLD)


def test_empty_reference_raises():
    with pytest.raises(ValueError, match="probe"):
        matches([], [], THRESHOLD)


def test_ragged_candidate_raises_dimension_error():
    with pytest.raises(ValueError, match="vector dimension differs"):
        matches(REFERENCE, [[1.0, 0.0, 0.0], [1.0, 0.0], [1.0, 0.0, 0.0]], THRESHOLD)


# ---- non-finite values never match ----


@pytest.mark.parametrize("bad", [float("nan"), None, float("inf"), float("-inf")])
@pytest.mark.parametrize("position", [0, 1, 2])
def test_a_non_finite_or_null_candidate_value_never_matches(bad, position):
    candidate = [rotated(0.9999) for _ in range(3)]
    candidate[position] = [bad, 0.0, 0.0] if position != 1 else [1.0, bad, 0.0]

    result = matches(REFERENCE, candidate, THRESHOLD)

    assert result.ok is False
    assert math.isnan(result.min_cosine)


def test_the_review_reproduction_is_refused():
    result = matches([[1, 0], [0, 1], [1, 1]], [[1, 0], [None, 1], [1, 1]], 0.995)

    assert result.ok is False
    assert math.isnan(result.min_cosine)


@pytest.mark.parametrize("bad", [float("nan"), None, float("inf")])
def test_a_non_finite_reference_value_is_an_error(bad):
    reference = [[1.0, 0.0, 0.0], [bad, 0.0, 0.0], [1.0, 0.0, 0.0]]

    with pytest.raises(ValueError, match="finite"):
        matches(reference, [rotated(1.0)] * 3, THRESHOLD)


def test_a_zero_candidate_vector_is_no_match_not_an_error():
    candidate = [rotated(0.9999), [0.0, 0.0, 0.0], rotated(0.9999)]

    result = matches(REFERENCE, candidate, THRESHOLD)

    assert result.ok is False
    assert math.isnan(result.per_probe[1])
