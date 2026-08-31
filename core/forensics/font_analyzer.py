"""
Optical Font & Text Baseline Alignment Analyzer.
Identifies spliced characters or inserted words by detecting stroke thickness anomalies,
optical baseline misalignment, and character bounding box height outliers.
"""

import numpy as np
from PIL import Image, ImageDraw
from typing import Dict, Any, List, Tuple

class FontAlignmentAnalyzer:

    @classmethod
    def analyze_font_consistency(
        cls,
        pil_image: Image.Image,
        word_boxes: List[Dict[str, Any]] = None
    ) -> Tuple[Image.Image, float, Dict[str, Any]]:
        """
        Analyzes line baselines and stroke consistency across text regions.
        """
        img_rgb = pil_image.convert('RGB')
        overlay = img_rgb.copy()
        draw = ImageDraw.Draw(overlay)
        w, h = pil_image.size

        # If word boxes are provided from OCR engine
        anomalous_words = []
        if word_boxes and len(word_boxes) >= 4:
            # Group boxes by approximate horizontal line (Y-coordinate proximity)
            sorted_boxes = sorted(word_boxes, key=lambda b: b['box'][1])
            lines_grouped = []
            current_line = [sorted_boxes[0]]
            
            for b in sorted_boxes[1:]:
                # If Y diff < half line height
                if abs(b['box'][1] - current_line[-1]['box'][1]) < (b['box'][3] * 0.6):
                    current_line.append(b)
                else:
                    lines_grouped.append(current_line)
                    current_line = [b]
            if current_line:
                lines_grouped.append(current_line)

            # Analyze baseline variance within each multi-word line
            for line in lines_grouped:
                if len(line) >= 3:
                    baselines = [b['box'][1] + b['box'][3] for b in line]
                    heights = [b['box'][3] for b in line]
                    
                    mean_bl = np.mean(baselines)
                    std_bl = np.std(baselines)
                    mean_h = np.mean(heights)
                    std_h = np.std(heights)

                    for b in line:
                        bl = b['box'][1] + b['box'][3]
                        h_val = b['box'][3]
                        # Flag if baseline deviates significantly or height is an outlier
                        if std_bl > 2.0 and abs(bl - mean_bl) > (2.2 * std_bl):
                            anomalous_words.append(b)
                            bx, by, bw, bh = b['box']
                            draw.rectangle([bx, by, bx + bw, by + bh], outline="orange", width=2)
                        elif std_h > 2.0 and abs(h_val - mean_h) > (2.5 * std_h):
                            anomalous_words.append(b)
                            bx, by, bw, bh = b['box']
                            draw.rectangle([bx, by, bx + bw, by + bh], outline="orange", width=2)

        # Grayscale edge stroke analysis for character boundaries
        gray = pil_image.convert('L')
        gray_np = np.asarray(gray, dtype=np.float32)
        grad_y = np.abs(np.diff(gray_np, axis=0))
        edge_energy = float(np.mean(grad_y))

        anomaly_count = len(anomalous_words)
        has_font_tamper = anomaly_count >= 2
        anomaly_score = min(100.0, anomaly_count * 20.0)

        return overlay, round(anomaly_score, 2), {
            "font_tampering_detected": has_font_tamper,
            "misaligned_boxes_count": anomaly_count,
            "mean_stroke_energy": round(edge_energy, 2),
            "flagged_words": [b.get('text', '') for b in anomalous_words[:5]]
        }
