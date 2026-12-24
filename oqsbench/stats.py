# SPDX-License-Identifier: Apache-2.0
"""Statistics over timing samples. See docs/METHODOLOGY.md for the reasoning."""

import math
import statistics

# Two-sided 95% Student t quantiles for 1 to 30 degrees of freedom.
T95 = [
    12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
    2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
    2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042,
]

FIELDS = [
    "n", "rounds", "mean", "stdev", "ci95_low", "ci95_high", "median", "q1", "q3",
    "stq1", "stq2", "stq3", "min", "max", "p95", "p99", "round_spread",
]


def quantile(ordered, p):
    """Linear interpolation between closest ranks (type 7, the R and NumPy default)."""
    position = p * (len(ordered) - 1)
    low = math.floor(position)
    high = math.ceil(position)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def interval_mean(ordered, low, high):
    """Mean of the empirical distribution between quantiles low and high.

    Samples straddling a boundary count in proportion to their overlap.
    """
    n = len(ordered)
    start, end = low * n, high * n
    total = 0.0
    for i in range(math.floor(start), min(math.ceil(end), n)):
        total += ordered[i] * (min(i + 1, end) - max(i, start))
    return total / (end - start)


def summarise(rounds):
    """Summarise samples grouped by round (one independent process per round)."""
    ordered = sorted(x for samples in rounds for x in samples)
    mean = statistics.fmean(ordered)
    median = quantile(ordered, 0.5)
    round_means = [statistics.fmean(samples) for samples in rounds]
    round_medians = [statistics.median(samples) for samples in rounds]
    r = len(rounds)
    if r > 1:
        t = T95[r - 2] if r - 2 < len(T95) else 1.96
        centre = statistics.fmean(round_means)
        half = t * statistics.stdev(round_means) / math.sqrt(r)
        ci = (centre - half, centre + half)
        spread = (max(round_medians) - min(round_medians)) / median if median else 0.0
    else:
        ci = (None, None)
        spread = None
    return {
        "n": len(ordered),
        "rounds": r,
        "mean": mean,
        "stdev": statistics.stdev(ordered) if len(ordered) > 1 else None,
        "ci95_low": ci[0],
        "ci95_high": ci[1],
        "median": median,
        "q1": quantile(ordered, 0.25),
        "q3": quantile(ordered, 0.75),
        "stq1": interval_mean(ordered, 1 / 8, 3 / 8),
        "stq2": interval_mean(ordered, 3 / 8, 5 / 8),
        "stq3": interval_mean(ordered, 5 / 8, 7 / 8),
        "min": ordered[0],
        "max": ordered[-1],
        "p95": quantile(ordered, 0.95),
        "p99": quantile(ordered, 0.99),
        "round_spread": spread,
    }
