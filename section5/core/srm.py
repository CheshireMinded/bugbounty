"""
Mini-SRM extractor.

Applies a small set of high-pass filters to approximate SRM-style residual features.
"""

import numpy as np

try:
    from scipy import ndimage
    HAS_SCIPY = True
except ImportError:
    HAS_SCIPY = False


def extract_mini_srm(arr: np.ndarray) -> np.ndarray:
    """
    Extract a mini-SRM feature vector from a grayscale image.
    Returns a 1D numpy array of concatenated histograms from several residual filters.
    """

    # Ensure float
    img = arr.astype(np.float32)

    # Some simple high-pass filters
    filters = {
        "hp1": np.array([[0, -1, 0],
                         [-1, 4, -1],
                         [0, -1, 0]], dtype=np.float32),

        "hp2": np.array([[-1, 2, -1],
                         [2, -4, 2],
                         [-1, 2, -1]], dtype=np.float32),

        "hp3": np.array([[1, -2, 1],
                         [-2, 4, -2],
                         [1, -2, 1]], dtype=np.float32),

        "hp4": np.array([[0, 0, 0],
                         [-1, 2, -1],
                         [0, 0, 0]], dtype=np.float32),
    }

    features = []

    if HAS_SCIPY:
        for name, ker in filters.items():
            residual = ndimage.convolve(img, ker, mode="reflect")
            # Quantize residuals to a limited range for histogram (e.g., -4..4)
            clipped = np.clip(np.round(residual), -4, 4).astype(int)
            # build histogram
            bins = np.arange(-4, 5)  # -4..4 inclusive
            hist, _ = np.histogram(clipped, bins=bins)
            # normalize
            hist = hist.astype(np.float32)
            if hist.sum() > 0:
                hist /= hist.sum()
            features.append(hist)
    else:
        # Fallback: simple manual convolution
        for name, ker in filters.items():
            h, w = img.shape
            kh, kw = ker.shape
            residual = np.zeros_like(img)
            pad_h, pad_w = kh // 2, kw // 2
            
            for i in range(pad_h, h - pad_h):
                for j in range(pad_w, w - pad_w):
                    patch = img[i-pad_h:i-pad_h+kh, j-pad_w:j-pad_w+kw]
                    residual[i, j] = np.sum(patch * ker)
            
            clipped = np.clip(np.round(residual), -4, 4).astype(int)
            bins = np.arange(-4, 5)
            hist, _ = np.histogram(clipped, bins=bins)
            hist = hist.astype(np.float32)
            if hist.sum() > 0:
                hist /= hist.sum()
            features.append(hist)

    return np.concatenate(features, axis=0) if features else np.array([])

