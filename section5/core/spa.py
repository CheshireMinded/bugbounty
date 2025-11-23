"""
Sample Pair Analysis (SPA) - simplified variant.

We compute counts of pairs (2k, 2k+1) and derive a simple imbalance metric.
This is NOT a full SPA implementation but is useful as a heuristic.
"""

import numpy as np


def sample_pair_analysis(arr: np.ndarray) -> dict:
    flat = arr.flatten().astype(int)

    # count even/odd pairs directly
    max_val = 255
    pair_counts = []
    imbalance_sum = 0.0

    for k in range(0, max_val, 2):
        n_even = np.sum(flat == k)
        n_odd = np.sum(flat == k + 1)
        pair_counts.append((n_even, n_odd))
        if n_even + n_odd > 0:
            frac = abs(n_even - n_odd) / (n_even + n_odd)
            imbalance_sum += frac

    if pair_counts:
        avg_imbalance = imbalance_sum / len(pair_counts)
    else:
        avg_imbalance = 0.0

    return {
        "avg_pair_imbalance": avg_imbalance,
        "imbalance": avg_imbalance,  # alias used in main heuristic
    }

