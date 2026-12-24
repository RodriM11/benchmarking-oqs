# SPDX-License-Identifier: Apache-2.0
import math
import random

import pytest

from oqsbench import stats


def test_quantile_interpolates_between_ranks():
    assert stats.quantile([1, 2, 3, 4], 0.5) == 2.5
    assert stats.quantile([1, 2, 3, 4], 0.25) == 1.75
    assert stats.quantile([7], 0.99) == 7


def test_interval_mean_weights_partial_samples():
    # [1/8, 3/8] of four samples is the second half of the first one and the
    # first half of the second.
    assert stats.interval_mean([10, 20, 30, 40], 1 / 8, 3 / 8) == pytest.approx(15)
    assert stats.interval_mean(list(range(8)), 3 / 8, 5 / 8) == pytest.approx(3.5)


def test_stabilised_median_does_not_jump_on_a_coin_flip_distribution():
    rng = random.Random(1)
    medians, stabilised = [], []
    for _ in range(50):
        draw = [[rng.choice([100, 200]) for _ in range(501)]]
        summary = stats.summarise(draw)
        medians.append(summary["median"])
        stabilised.append(summary["stq2"])
    assert set(medians) == {100, 200}
    assert max(stabilised) - min(stabilised) <= 100
    assert any(100 < value < 200 for value in stabilised)


def test_summary_of_known_values():
    summary = stats.summarise([[1, 2, 3], [4, 5, 6]])
    assert summary["n"] == 6
    assert summary["mean"] == summary["median"] == 3.5
    assert summary["stdev"] == pytest.approx(math.sqrt(3.5))
    # Round means are 2 and 5: standard error 1.5, one degree of freedom.
    assert summary["ci95_high"] - 3.5 == pytest.approx(12.706 * 1.5)
    assert summary["round_spread"] == pytest.approx(3 / 3.5)


def test_one_round_has_no_confidence_interval():
    summary = stats.summarise([[5]])
    assert summary["ci95_low"] is None
    assert summary["stdev"] is None
    assert summary["round_spread"] is None


def test_confidence_interval_covers_the_true_mean():
    rng = random.Random(2)
    hits = 0
    for _ in range(400):
        rounds = []
        for _ in range(5):
            shift = rng.gauss(0, 3)
            rounds.append([100 + shift + rng.gauss(0, 1) for _ in range(20)])
        summary = stats.summarise(rounds)
        hits += summary["ci95_low"] <= 100 <= summary["ci95_high"]
    assert 0.91 < hits / 400 < 0.98
