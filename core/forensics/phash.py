"""
Perceptual Hashing (pHash) and Duplicate Document Detection Module.
Computes a robust visual fingerprint to detect re-uploaded, cropped, or slightly altered documents.
"""

import numpy as np
from PIL import Image
from typing import Dict, Any

class PerceptualHasher:

    @classmethod
    def compute_phash(cls, pil_image: Image.Image, hash_size: int = 8) -> str:
        """
        Computes 64-bit DCT perceptual hash for an image.
        """
        # 1. Reduce size to 32x32 for DCT
        img = pil_image.convert('L').resize((32, 32), Image.Resampling.BILINEAR)
        pixels = np.asarray(img, dtype=np.float32)

        # 2. Compute 2D Discrete Cosine Transform (DCT)
        # Using basic DCT basis function
        N = 32
        dct_result = np.zeros((N, N), dtype=np.float32)
        for u in range(hash_size):
            for v in range(hash_size):
                alpha_u = np.sqrt(1.0 / N) if u == 0 else np.sqrt(2.0 / N)
                alpha_v = np.sqrt(1.0 / N) if v == 0 else np.sqrt(2.0 / N)
                
                # Basis computation for top-left 8x8 low frequencies
                x_coords = np.arange(N)
                y_coords = np.arange(N)
                cos_x = np.cos((2 * x_coords + 1) * u * np.pi / (2.0 * N))
                cos_y = np.cos((2 * y_coords + 1) * v * np.pi / (2.0 * N))
                
                dct_val = alpha_u * alpha_v * np.sum(pixels * np.outer(cos_x, cos_y))
                dct_result[u, v] = dct_val

        # 3. Extract top 8x8 low frequency coefficients (exclude DC term at [0,0])
        low_freq = dct_result[:hash_size, :hash_size].flatten()
        median_val = np.median(low_freq[1:])

        # 4. Generate binary bitstring
        bits = (low_freq > median_val).astype(int)
        
        # Convert 64 bits to hexadecimal string
        hex_str = ''.join(f'{b}' for b in bits)
        hex_hash = hex(int(hex_str, 2))[2:].zfill(hash_size * hash_size // 4)
        return hex_hash

    @classmethod
    def hamming_distance(cls, hash1: str, hash2: str) -> int:
        """Computes Hamming distance between two hex hashes (number of differing bits)."""
        try:
            int1 = int(hash1, 16)
            int2 = int(hash2, 16)
            xor_val = int1 ^ int2
            return bin(xor_val).count('1')
        except Exception:
            return 64

    @classmethod
    def is_duplicate(cls, hash1: str, hash2: str, threshold: int = 8) -> Dict[str, Any]:
        """
        Determines if two images are perceptual duplicates / near-duplicates.
        Distance <= 5: Near identical.
        Distance <= 10: High probability duplicate/variation.
        """
        dist = cls.hamming_distance(hash1, hash2)
        is_dup = dist <= threshold
        return {
            "hamming_distance": dist,
            "is_duplicate": is_dup,
            "similarity_percent": round(max(0.0, (64 - dist) / 64.0 * 100.0), 2)
        }
