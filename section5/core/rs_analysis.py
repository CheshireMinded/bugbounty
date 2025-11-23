"""
RS analysis (simplified) for LSB steganalysis.

This is a simplified implementation:
- Groups pixels in 2x2 blocks
- Uses a simple discrimination function
- Compares regular vs singular groups before/after flipping LSBs
"""

import numpy as np


def _discrimination(block: np.ndarray) -> float:
    """
    Simple discrimination function: sum of absolute differences between neighbors.
    """
    diffs = np.abs(np.diff(block, axis=0)).sum() + np.abs(np.diff(block, axis=1)).sum()
    return float(diffs)


def rs_analysis(arr: np.ndarray) -> dict:
    """
    Perform a simplified RS analysis on a grayscale image.
    Returns R, S, and ratio.
    """
    h, w = arr.shape
    # ensure even dimensions
    h2 = h - (h % 2)
    w2 = w - (w % 2)
    cropped = arr[:h2, :w2]

    R = 0
    S = 0
    total_blocks = 0

    for i in range(0, h2, 2):
        for j in range(0, w2, 2):
            block = cropped[i:i+2, j:j+2].astype(int)
            f_orig = _discrimination(block)

            # flip LSBs (simple mask)
            flipped = block ^ 1
            f_flip = _discrimination(flipped)

            total_blocks += 1
            if f_flip > f_orig:
                R += 1  # regular
            elif f_flip < f_orig:
                S += 1  # singular

    rs_ratio = R / S if S > 0 else 1.0

    return {
        "R": int(R),
        "S": int(S),
        "total_blocks": int(total_blocks),
        "rs_ratio": rs_ratio,
    }

