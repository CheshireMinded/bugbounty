"""
Chi-square analysis on LSB pairs.
"""

import numpy as np
from math import isfinite

try:
    from scipy.stats import chi2
    HAS_SCIPY = True
except ImportError:
    HAS_SCIPY = False


def chi_square_test(arr: np.ndarray) -> dict:
    """
    Simple chi-square test on even/odd value pairs.
    This is a simplified approach for LSB steganalysis.
    """
    flat = arr.flatten().astype(int)
    # counts for pairs (2k, 2k+1)
    max_val = 255
    chi = 0.0
    df = 0

    for k in range(0, max_val, 2):
        n_even = np.sum(flat == k)
        n_odd = np.sum(flat == k + 1)
        n_pair = n_even + n_odd
        if n_pair == 0:
            continue

        expected = n_pair / 2.0
        df += 1
        chi += ((n_even - expected) ** 2) / expected + ((n_odd - expected) ** 2) / expected

    p_value = 1.0
    if df > 0 and isfinite(chi) and HAS_SCIPY:
        try:
            p_value = float(chi2.sf(chi, df))
        except Exception:
            p_value = 1.0

    return {
        "chi_square": float(chi),
        "degrees_of_freedom": df,
        "p_value": p_value,
    }

