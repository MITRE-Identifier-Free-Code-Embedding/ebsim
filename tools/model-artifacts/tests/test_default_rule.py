import pytest

from model_artifacts.default_rule import DefaultDecision, decide_default


def ids(n: int) -> list[str]:
    return [f"q{i:04d}" for i in range(n)]


def test_identical_ranks_choose_q8():
    rr = {q: 1.0 / (1 + i % 7) for i, q in enumerate(ids(200))}

    decision = decide_default(rr, dict(rr))

    assert isinstance(decision, DefaultDecision)
    assert decision.default == "Q8_0"
    assert decision.delta == pytest.approx(0.0)
    assert decision.ci_low == pytest.approx(0.0)
    assert decision.ci_high == pytest.approx(0.0)
    assert decision.mrr_f16 == pytest.approx(decision.mrr_q8)


def test_consistent_drop_of_0_004_is_within_tolerance_and_chooses_q8():
    f16 = {q: 0.5 for q in ids(300)}
    q8 = {q: 0.496 for q in ids(300)}

    decision = decide_default(f16, q8)

    assert decision.delta == pytest.approx(0.004)
    # The CI excludes 0, so only the tolerance makes Q8_0 the default.
    assert decision.ci_low > 0
    assert decision.default == "Q8_0"
    assert "0.005" in decision.reason


def test_ci_containing_zero_chooses_q8_even_when_the_drop_exceeds_tolerance():
    # Noisy paired differences: mean drop 0.01 (> 0.005) but the CI spans 0.
    f16, q8 = {}, {}
    for i, q in enumerate(ids(40)):
        f16[q] = 0.5
        q8[q] = 0.5 - (0.31 if i % 2 == 0 else -0.29)

    decision = decide_default(f16, q8)

    assert decision.delta == pytest.approx(0.01)
    assert decision.ci_low < 0 < decision.ci_high
    assert decision.default == "Q8_0"
    assert "contains 0" in decision.reason


def test_consistent_drop_of_0_02_chooses_f16():
    f16 = {q: 0.8 for q in ids(300)}
    q8 = {q: 0.78 for q in ids(300)}

    decision = decide_default(f16, q8)

    assert decision.delta == pytest.approx(0.02)
    assert decision.ci_low > 0
    assert decision.default == "F16"


def test_reports_mrr_of_each_file():
    f16 = {"a": 1.0, "b": 0.5}
    q8 = {"a": 0.5, "b": 0.5}

    decision = decide_default(f16, q8, n_boot=200)

    assert decision.mrr_f16 == pytest.approx(0.75)
    assert decision.mrr_q8 == pytest.approx(0.5)
    assert decision.delta == pytest.approx(0.25)


def test_q8_better_than_f16_chooses_q8():
    f16 = {q: 0.7 for q in ids(100)}
    q8 = {q: 0.75 for q in ids(100)}

    assert decide_default(f16, q8).default == "Q8_0"


def test_mismatched_query_ids_raise():
    f16 = {"a": 1.0, "b": 0.5}
    q8 = {"a": 1.0, "c": 0.5}

    with pytest.raises(ValueError, match="query ids"):
        decide_default(f16, q8)


def test_empty_input_raises():
    with pytest.raises(ValueError, match="no queries"):
        decide_default({}, {})


@pytest.mark.parametrize("bad", [-0.1, 1.5, float("nan")])
def test_reciprocal_rank_outside_0_1_raises(bad):
    with pytest.raises(ValueError, match="reciprocal rank"):
        decide_default({"a": bad}, {"a": 0.5})


def test_same_seed_gives_same_interval():
    f16, q8 = {}, {}
    for i, q in enumerate(ids(50)):
        f16[q] = 1.0 / (1 + i % 5)
        q8[q] = 1.0 / (1 + (i * 3) % 5)

    first = decide_default(f16, q8, seed=7)
    second = decide_default(dict(reversed(list(f16.items()))), q8, seed=7)

    assert (first.ci_low, first.ci_high) == (second.ci_low, second.ci_high)


def test_bootstrap_pairs_queries_rather_than_resampling_files_independently():
    # F16 and Q8_0 rank every query the same except a tiny constant drop, while queries
    # themselves vary wildly. Paired resampling gives a CI tight around 0.001; independent
    # resampling of each file would give a CI that spans 0 because of between-query spread.
    f16, q8 = {}, {}
    for i, q in enumerate(ids(400)):
        base = 1.0 if i % 2 == 0 else 0.1
        f16[q] = base
        q8[q] = base - 0.001

    decision = decide_default(f16, q8)

    assert decision.ci_low == pytest.approx(0.001)
    assert decision.ci_high == pytest.approx(0.001)
