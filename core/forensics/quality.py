"""
Document Image Quality Assessment Module.
Checks:
- Blur & Sharpness (Laplacian variance)
- Specular Glare & Overexposure
- Low-light & Underexposure
- Minimum Resolution & DPI Adequacy
"""

import numpy as np
from PIL import Image
from typing import Dict, Any, Tuple

class ImageQualityEngine:
    
    @classmethod
    def assess_quality(cls, pil_image: Image.Image) -> Dict[str, Any]:
        """
        Assesses visual quality metrics of a document image.
        """
        # Convert to grayscale array
        gray_img = pil_image.convert('L')
        gray_np = np.asarray(gray_img, dtype=np.float32)
        h, w = gray_np.shape

        # 1. Blur Detection using discrete Laplacian approximation
        # Laplacian kernel: [[0, 1, 0], [1, -4, 1], [0, 1, 0]]
        laplacian = (
            np.roll(gray_np, 1, axis=0) +
            np.roll(gray_np, -1, axis=0) +
            np.roll(gray_np, 1, axis=1) +
            np.roll(gray_np, -1, axis=1) -
            4 * gray_np
        )[1:-1, 1:-1]
        
        blur_variance = float(np.var(laplacian))
        is_blurry = blur_variance < 100.0  # Common threshold for document sharpness

        # 2. Glare & Overexposure Detection (pixels with brightness > 250)
        glare_ratio = float(np.sum(gray_np >= 250) / (h * w))
        has_glare = glare_ratio > 0.15

        # 3. Low-light / Underexposure Detection (mean brightness < 45)
        mean_brightness = float(np.mean(gray_np))
        is_low_light = mean_brightness < 45.0

        # 4. Resolution check (minimum 600x400 for reliable OCR)
        is_low_resolution = (w < 600 or h < 400)

        # Composite Quality Score (0 to 100)
        quality_score = 100.0
        quality_flags = []

        if is_blurry:
            penalty = min(50.0, (100.0 - blur_variance) * 0.5)
            quality_score -= penalty
            quality_flags.append(f"Image is blurry (sharpness score: {blur_variance:.1f})")

        if has_glare:
            penalty = min(40.0, glare_ratio * 150.0)
            quality_score -= penalty
            quality_flags.append(f"Glare / overexposure detected ({glare_ratio * 100:.1f}% washed out)")

        if is_low_light:
            quality_score -= 30.0
            quality_flags.append(f"Image is too dark (average luminance: {mean_brightness:.1f})")

        if is_low_resolution:
            quality_score -= 25.0
            quality_flags.append(f"Low resolution ({w}x{h} px)")

        quality_score = max(0.0, min(100.0, quality_score))

        status = "EXCELLENT" if quality_score >= 80 else ("ACCEPTABLE" if quality_score >= 50 else "POOR")

        return {
            "quality_score": round(quality_score, 1),
            "status": status,
            "sharpness_variance": round(blur_variance, 1),
            "is_blurry": is_blurry,
            "glare_ratio": round(glare_ratio, 4),
            "has_glare": has_glare,
            "mean_brightness": round(mean_brightness, 1),
            "is_low_light": is_low_light,
            "resolution": f"{w}x{h}",
            "is_low_resolution": is_low_resolution,
            "quality_flags": quality_flags
        }
