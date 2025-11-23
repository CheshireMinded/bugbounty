"""
CNN wrappers for steganalysis (XuNet/SRNet-style).

This file provides a simple interface:
    StegoCNNWrapper().predict(image_array)

If PyTorch or a model file is not available, it will gracefully return
a default result indicating that CNN analysis was not performed.
"""

import os
import numpy as np

try:
    import torch
    import torch.nn as nn
    HAS_TORCH = True
except ImportError:
    torch = None
    nn = None
    HAS_TORCH = False


class DummyStegoNet(nn.Module):
    """
    Placeholder architecture. In a real setup, you would:
    - replace this with XuNet/SRNet implementation
    - load trained weights from a .pth file
    """

    def __init__(self):
        super().__init__()
        self.conv = nn.Conv2d(1, 8, 3, padding=1)
        self.pool = nn.AdaptiveAvgPool2d((8, 8))
        self.fc = nn.Linear(8 * 8 * 8, 1)

    def forward(self, x):
        x = torch.relu(self.conv(x))
        x = self.pool(x)
        x = x.view(x.size(0), -1)
        x = self.fc(x)
        return x


class StegoCNNWrapper:
    def __init__(self, model_path: str | None = None, device: str | None = None):
        self.available = False
        self.device = device or "cpu"
        self.model = None

        if not HAS_TORCH:
            return

        if model_path is None or not os.path.isfile(model_path):
            # No model provided; keep as unavailable but graceful
            return

        try:
            self.model = DummyStegoNet()
            self.model.load_state_dict(torch.load(model_path, map_location=self.device))
            self.model.to(self.device)
            self.model.eval()
            self.available = True
        except Exception:
            self.model = None
            self.available = False

    def predict(self, arr: np.ndarray) -> dict | None:
        """
        arr: grayscale uint8 image array (H x W)
        Returns a dict like:
            {"p_stego": 0.5, "used_cnn": True/False}
        """
        if not self.available or self.model is None:
            return {
                "p_stego": 0.5,
                "used_cnn": False,
                "note": "CNN model not available; default probability used.",
            }

        # normalize and resize to some fixed size (e.g., 256x256)
        img = arr.astype(np.float32) / 255.0
        img_t = torch.from_numpy(img).unsqueeze(0).unsqueeze(0)  # [1,1,H,W]
        img_t = torch.nn.functional.interpolate(img_t, size=(256, 256), mode="bilinear", align_corners=False)
        img_t = img_t.to(self.device)

        with torch.no_grad():
            logits = self.model(img_t)
            probs = torch.sigmoid(logits)
            p_stego = float(probs.item())

        return {
            "p_stego": p_stego,
            "used_cnn": True,
            "note": "DummyStegoNet wrapper; replace with real XuNet/SRNet if desired.",
        }

