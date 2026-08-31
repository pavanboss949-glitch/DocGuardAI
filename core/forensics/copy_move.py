"""
Copy-Move Forgery and Clone Detection Module.
Identifies duplicated patches (e.g. cloned rubber stamps, forged duplicate signatures,
or duplicated digits/characters) within the same document image.
"""

import numpy as np
from PIL import Image, ImageDraw
from typing import Dict, Any, Tuple, List

class CopyMoveDetector:

    @classmethod
    def detect_copy_move(cls, pil_image: Image.Image, block_size: int = 16, stride: int = 8, min_distance: int = 50) -> Tuple[Image.Image, float, Dict[str, Any]]:
        """
        Detects copy-move forgery by extracting overlapping image blocks,
        computing intensity feature representations, and finding identical/near-identical matches
        that are separated by a physical spatial distance.
        """
        img_rgb = pil_image.convert('RGB')
        img_gray = np.asarray(img_rgb.convert('L'), dtype=np.float32)
        h, w = img_gray.shape

        # Downsample large images for fast processing if necessary
        scale = 1.0
        if max(h, w) > 800:
            scale = 800.0 / max(h, w)
            new_w, new_h = int(w * scale), int(h * scale)
            img_resized = pil_image.resize((new_w, new_h), Image.Resampling.BILINEAR)
            img_gray = np.asarray(img_resized.convert('L'), dtype=np.float32)
            h, w = img_gray.shape

        blocks = []
        positions = []

        # Extract blocks across grid (filter out plain paper or simple uniform text lines)
        for y in range(0, h - block_size + 1, stride):
            for x in range(0, w - block_size + 1, stride):
                block = img_gray[y:y+block_size, x:x+block_size]
                # Filter out flat paper & standard uniform typography: look for complex texture (stamps, intricate seals)
                if np.var(block) > 650.0:
                    sub_h, sub_w = block_size // 2, block_size // 2
                    q1 = np.mean(block[0:sub_h, 0:sub_w])
                    q2 = np.mean(block[0:sub_h, sub_w:])
                    q3 = np.mean(block[sub_h:, 0:sub_w])
                    q4 = np.mean(block[sub_h:, sub_w:])
                    feat = np.array([q1, q2, q3, q4, np.mean(block), np.std(block)], dtype=np.float32)
                    blocks.append(feat)
                    positions.append((x, y))

        match_pairs = []
        if len(blocks) > 0:
            blocks_arr = np.array(blocks)
            sort_idx = np.lexsort((blocks_arr[:, 1], blocks_arr[:, 0]))
            sorted_blocks = blocks_arr[sort_idx]
            sorted_pos = [positions[i] for i in sort_idx]

            window = 6
            for i in range(len(sorted_blocks)):
                for j in range(i + 1, min(i + window, len(sorted_blocks))):
                    dist_feat = np.linalg.norm(sorted_blocks[i] - sorted_blocks[j])
                    if dist_feat < 0.8:  # Exact clone feature distance
                        p1 = sorted_pos[i]
                        p2 = sorted_pos[j]
                        spatial_dist = np.hypot(p1[0] - p2[0], p1[1] - p2[1])
                        if spatial_dist >= (min_distance * scale):
                            match_pairs.append((p1, p2, spatial_dist))

        displacement_vectors = []
        for p1, p2, _ in match_pairs:
            dx = round((p2[0] - p1[0]) / 15.0) * 15
            dy = round((p2[1] - p1[1]) / 15.0) * 15
            displacement_vectors.append((dx, dy))

        from collections import Counter
        vector_counts = Counter(displacement_vectors)
        significant_clusters = [vec for vec, count in vector_counts.items() if count >= 10]

        verified_tamper_pairs = [
            (p1, p2) for p1, p2, _ in match_pairs
            if (round((p2[0] - p1[0]) / 15.0) * 15, round((p2[1] - p1[1]) / 15.0) * 15) in significant_clusters
        ]

        overlay = img_rgb.copy()
        draw = ImageDraw.Draw(overlay)
        orig_w, orig_h = pil_image.size
        sx = orig_w / float(w)
        sy = orig_h / float(h)

        for p1, p2 in verified_tamper_pairs:
            x1, y1 = int(p1[0] * sx), int(p1[1] * sy)
            x2, y2 = int(p2[0] * sx), int(p2[1] * sy)
            bs_x = int(block_size * sx)
            bs_y = int(block_size * sy)
            
            draw.rectangle([x1, y1, x1 + bs_x, y1 + bs_y], outline="red", width=2)
            draw.rectangle([x2, y2, x2 + bs_x, y2 + bs_y], outline="magenta", width=2)
            draw.line([(x1 + bs_x//2, y1 + bs_y//2), (x2 + bs_x//2, y2 + bs_y//2)], fill="yellow", width=2)

        cloned_count = len(verified_tamper_pairs)
        has_cloning = cloned_count >= 12
        anomaly_score = min(100.0, cloned_count * 5.0) if has_cloning else 0.0

        return overlay, round(anomaly_score, 2), {
            "cloned_patch_pairs_count": cloned_count,
            "has_copy_move_forgery": has_cloning,
            "distinct_cluster_vectors": len(significant_clusters)
        }
