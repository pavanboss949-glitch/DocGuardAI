"""
Verhoeff Checksum Algorithm Implementation.
Used for validating 12-digit Indian Aadhaar Numbers based on dihedral group D5 arithmetic.
"""

class Verhoeff:
    # Multiplication table for D5 (dihedral group of order 10)
    _d = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
    ]

    # Permutation table
    _p = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
    ]

    # Inverse table
    _inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]

    @classmethod
    def validate(cls, number_str: str) -> bool:
        """
        Validates a number string using the Verhoeff algorithm.
        Returns True if the check digit is valid, False otherwise.
        """
        clean_num = ''.join(c for c in str(number_str) if c.isdigit())
        if not clean_num:
            return False
        
        c = 0
        reversed_digits = [int(x) for x in reversed(clean_num)]
        for i, digit in enumerate(reversed_digits):
            p_val = cls._p[i % 8][digit]
            c = cls._d[c][p_val]
        
        return c == 0

    @classmethod
    def generate_check_digit(cls, number_str: str) -> str:
        """
        Computes the Verhoeff check digit for an incomplete number.
        """
        clean_num = ''.join(c for c in str(number_str) if c.isdigit())
        c = 0
        reversed_digits = [int(x) for x in reversed(clean_num)]
        for i, digit in enumerate(reversed_digits):
            p_val = cls._p[(i + 1) % 8][digit]
            c = cls._d[c][p_val]
        
        return str(cls._inv[c])

    @classmethod
    def validate_aadhaar(cls, aadhaar_str: str) -> dict:
        """
        Validates an Indian Aadhaar number format and Verhoeff checksum.
        """
        clean_num = ''.join(c for c in str(aadhaar_str) if c.isdigit())
        
        if len(clean_num) != 12:
            return {
                "valid": False,
                "clean_number": clean_num,
                "masked_number": f"XXXX XXXX {clean_num[-4:]}" if len(clean_num) >= 4 else clean_num,
                "reason": f"Aadhaar must be exactly 12 digits (found {len(clean_num)} digits)"
            }
        
        # Aadhaar numbers cannot start with 0 or 1
        if clean_num[0] in ['0', '1']:
            return {
                "valid": False,
                "clean_number": clean_num,
                "masked_number": f"XXXX XXXX {clean_num[-4:]}",
                "reason": "Invalid Aadhaar: Cannot begin with 0 or 1"
            }

        is_valid = cls.validate(clean_num)
        return {
            "valid": is_valid,
            "clean_number": clean_num,
            "masked_number": f"XXXX XXXX {clean_num[-4:]}",
            "reason": "Valid Aadhaar checksum" if is_valid else "Checksum mismatch: Verhoeff algorithm verification failed"
        }
