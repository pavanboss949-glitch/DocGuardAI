"""
High-Frequency Noise & Gradient Splicing Analyzer.
Detects image splicing where edited patches/inserted text exhibit inconsistent sensor noise
or artificial edge gradient discontinuities compared to the background document.
"""

import numpy as np
from PIL import Image, ImageFilter
from typing import Dict, Any, Tuple

class NoiseSplicingAnalyzer:

    @classmethod
    def analyze_noise(cls, pil_image: Image.Image) -> Tuple[Image.Image, float, Dict[str, Any]]:
        """
        Extracts high-frequency noise residue using high-pass filtering
        and computes local noise variance inconsistency across the document.
        """
        img_rgb = pil_image.convert('RGB')
        img_gray = pil_image.convert('L')

        # High pass filter: Original - Gaussian Blur = Noise Residue
        blurred = img_gray.filter(ImageFilter.GaussianBlur(radius=1.5))
        orig_arr = np.asarray(img_gray, dtype=np.float32)
        blur_arr = np.asarray(blurred, dtype=np.float32)
        noise_residue = np.abs(orig_arr - blur_arr)

        h, w = noise_residue.shape
        grid = 32
        local_variances = []

        for y in range(0, h - grid + 1, grid):
            for x in range(0, w - grid + 1, grid):
                patch = noise_residue[y:y+grid, x:x+grid]
                local_variances.append(np.var(patch))

        var_arr = np.array(local_variances) if local_variances else np.array([0.0])
        global_mean_var = float(np.mean(var_arr))
        global_std_var = float(np.std(var_arr))

        # Outliers with abnormal noise characteristics (either abnormally clean digital paste or noisy patch)
        threshold_upper = global_mean_var + 3.0 * global_std_var
        threshold_lower = max(0.0, global_mean_var - 2.5 * global_std_var)
        
        abnormal_blocks = np.sum((var_arr > threshold_upper) | (var_arr < threshold_lower))
        inconsistency_ratio = float(abnormal_blocks / len(var_arr)) if len(var_arr) > 0 else 0.0

        # Normalized noise map for visual display
        norm_noise = ((noise_residue / (np.max(noise_residue) + 1e-5)) * 255.0).astype(np.uint8)
        noise_visual = Image.fromarray(norm_noise).convert('RGB')

        anomaly_score = min(100.0, inconsistency_ratio * 350.0 + (global_std_var / (global_mean_var + 1.0)) * 20.0)
        has_splicing = inconsistency_ratio > 0.10

        return noise_visual, round(anomaly_score, 2), {
            "noise_inconsistency_ratio": round(inconsistency_ratio, 4),
            "global_noise_mean": round(global_mean_var, 2),
            "global_noise_std": round(global_std_var, 2),
            "splicing_detected": has_splicing
        }
