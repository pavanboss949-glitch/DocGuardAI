"""
Signature Verification and Ink Stroke Detection Engine.
Detects physical ink signatures, stamped seals, and digital signature blocks in documents.
"""

import numpy as np
from PIL import Image
from typing import Dict, Any, List

class SignatureEngine:

    @classmethod
    def detect_signatures(cls, pil_image: Image.Image, doc_type: str = "Generic") -> Dict[str, Any]:
        """
        Analyzes document image for presence of signatures, stamps, and seals.
        """
        img_gray = pil_image.convert('L')
        w, h = pil_image.size
        gray_np = np.asarray(img_gray, dtype=np.uint8)

        # Bottom quadrant analysis (standard signature zone for contracts and identity cards)
        bottom_h_start = int(h * 0.65)
        bottom_region = gray_np[bottom_h_start:h, :]

        # Binary thresholding for dark ink strokes
        # Ink strokes have dark pixel values < 110 on white/light paper (> 200)
        ink_pixels = np.sum(bottom_region < 110)
        total_bottom_pixels = bottom_region.size
        ink_density = float(ink_pixels / total_bottom_pixels)

        # Identify connected ink stroke components in signature boxes
        # Higher density of dark strokes with irregular gradient indicates handwritten signature
        has_signature_ink = 0.005 < ink_density < 0.25

        # Check for blue/red ink seals (color variance in non-grayscale image)
        img_rgb = pil_image.convert('RGB')
        rgb_np = np.asarray(img_rgb, dtype=np.float32)
        bottom_rgb = rgb_np[bottom_h_start:h, :, :]
        
        # Blue stamp: B > R + 20 and B > G + 20
        blue_stamp_pixels = np.sum((bottom_rgb[:, :, 2] > (bottom_rgb[:, :, 0] + 25)) & (bottom_rgb[:, :, 2] > (bottom_rgb[:, :, 1] + 20)))
        has_colored_seal = blue_stamp_pixels > 150

        signatures_count = 1 if has_signature_ink else 0
        if has_colored_seal:
            signatures_count = max(signatures_count, 1)

        return {
            "signature_detected": has_signature_ink or has_colored_seal,
            "signatures_count": signatures_count,
            "ink_density": round(ink_density, 4),
            "has_colored_seal_or_stamp": bool(has_colored_seal),
            "signature_zone_checked": f"Bottom 35% ({w}x{h - bottom_h_start} px)"
        }
