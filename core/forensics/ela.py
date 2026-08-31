"""
Error Level Analysis (ELA) Engine for Document Image Forensics.
Detects digital manipulation, inserted text, and spliced photo regions by analyzing
compression rate differences across JPEG error levels.
"""

import io
import numpy as np
from PIL import Image, ImageChops, ImageEnhance
from typing import Dict, Any, Tuple

class ErrorLevelAnalysis:
    
    @classmethod
    def perform_ela(cls, image_input: Any, quality: int = 90, scale_factor: float = 15.0) -> Tuple[Image.Image, float, Dict[str, Any]]:
        """
        Performs Error Level Analysis on an image.
        
        Args:
            image_input: PIL Image or path or numpy array
            quality: JPEG resave quality (default 90)
            scale_factor: Multiplier to enhance visual difference
            
        Returns:
            (ela_image, ela_anomaly_score, metrics_dict)
        """
        if isinstance(image_input, np.ndarray):
            # RGB numpy array
            if len(image_input.shape) == 2:
                original = Image.fromarray(image_input).convert("RGB")
            elif image_input.shape[2] == 4:
                original = Image.fromarray(image_input).convert("RGB")
            else:
                original = Image.fromarray(image_input)
        elif isinstance(image_input, str):
            original = Image.open(image_input).convert("RGB")
        else:
            original = image_input.convert("RGB")

        # Save to in-memory buffer at specified JPEG quality
        buffer = io.BytesIO()
        original.save(buffer, format='JPEG', quality=quality)
        buffer.seek(0)
        resaved = Image.open(buffer).convert("RGB")

        # Calculate difference between original and resaved
        ela_diff = ImageChops.difference(original, resaved)
        
        # Scale brightness for visual human analysis
        enhancer = ImageEnhance.Brightness(ela_diff)
        ela_enhanced = enhancer.enhance(scale_factor)

        # Statistical analysis on differences
        diff_np = np.asarray(ela_diff, dtype=np.float32)
        mean_diff = float(np.mean(diff_np))
        max_diff = float(np.max(diff_np))
        std_diff = float(np.std(diff_np))

        # Localized variance analysis (block grid) to detect localized tampering
        h, w, _ = diff_np.shape
        grid_size = 32
        block_means = []
        
        for y in range(0, h - grid_size + 1, grid_size):
            for x in range(0, w - grid_size + 1, grid_size):
                block = diff_np[y:y+grid_size, x:x+grid_size]
                block_means.append(np.mean(block))

        block_means_arr = np.array(block_means) if block_means else np.array([mean_diff])
        high_diff_blocks = np.sum(block_means_arr > (mean_diff + 2.5 * std_diff))
        localized_tamper_ratio = float(high_diff_blocks / len(block_means_arr)) if len(block_means_arr) > 0 else 0.0

        # Anomaly score from 0.0 to 100.0
        # High localized variance indicates spliced or edited regions
        anomaly_score = min(100.0, (mean_diff * 4.0) + (localized_tamper_ratio * 400.0) + (std_diff * 3.0))

        is_tampered = anomaly_score > 45.0 or localized_tamper_ratio > 0.08

        return ela_enhanced, round(anomaly_score, 2), {
            "mean_error": round(mean_diff, 3),
            "max_error": round(max_diff, 3),
            "std_error": round(std_diff, 3),
            "tamper_hotspot_ratio": round(localized_tamper_ratio, 4),
            "tampering_detected": is_tampered,
            "forensic_flag": "HIGH_COMPRESSION_VARIANCE" if is_tampered else "UNIFORM_COMPRESSION"
        }
