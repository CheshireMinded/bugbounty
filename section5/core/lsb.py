"""
LSB analysis utilities.
"""

import numpy as np


def analyze_lsb(arr: np.ndarray) -> dict:
    """
    Compute simple LSB statistics for a grayscale image array (H x W, uint8).
    """
    flat = arr.flatten()
    lsbs = flat & 1  # extract least significant bit

    mean_lsb = float(np.mean(lsbs))
    var_lsb = float(np.var(lsbs))
    zeros = int(np.sum(lsbs == 0))
    ones = int(np.sum(lsbs == 1))
    total = len(lsbs)

    return {
        "mean_lsb": mean_lsb,
        "var_lsb": var_lsb,
        "zeros": zeros,
        "ones": ones,
        "total": total,
        "zero_fraction": zeros / total if total else 0.0,
        "one_fraction": ones / total if total else 0.0,
    }

