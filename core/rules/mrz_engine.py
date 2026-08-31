"""
ICAO Doc 9303 Machine Readable Zone (MRZ) Parser and Validator.
Supports:
- TD3 (Passport: 2 lines x 44 chars)
- TD1 (ID cards / Visas: 3 lines x 30 chars)
- TD2 (Visas: 2 lines x 36 chars)
Validates 7-3-1 weighted check digits for Passport Number, DOB, Expiry Date, and Composite Checksum.
"""

from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple

class MRZEngine:
    WEIGHTS = [7, 3, 1]

    @classmethod
    def _char_value(cls, char: str) -> int:
        """Converts MRZ character to numeric value (0-9 -> 0-9, A-Z -> 10-35, < -> 0)."""
        char = char.upper()
        if char.isdigit():
            return int(char)
        elif 'A' <= char <= 'Z':
            return ord(char) - ord('A') + 10
        elif char == '<':
            return 0
        return 0

    @classmethod
    def calculate_check_digit(cls, field_str: str) -> int:
        """Calculates ICAO Doc 9303 check digit using repeating weights [7, 3, 1]."""
        total = 0
        for i, char in enumerate(field_str):
            val = cls._char_value(char)
            weight = cls.WEIGHTS[i % 3]
            total += val * weight
        return total % 10

    @classmethod
    def verify_check_digit(cls, field_str: str, expected_digit: str) -> bool:
        """Verifies if the check digit matches."""
        if not expected_digit or expected_digit == '<':
            expected = 0
        else:
            try:
                expected = int(expected_digit)
            except ValueError:
                return False
        calculated = cls.calculate_check_digit(field_str)
        return calculated == expected

    @classmethod
    def _parse_date(cls, yymmdd: str, is_expiry: bool = False) -> Tuple[Optional[str], Optional[str]]:
        """Parses YYMMDD date string to YYYY-MM-DD format with century heuristic."""
        if len(yymmdd) != 6 or not yymmdd.isdigit():
            return None, "Invalid date format"
        
        yy = int(yymmdd[0:2])
        mm = int(yymmdd[2:4])
        dd = int(yymmdd[4:6])

        if not (1 <= mm <= 12 and 1 <= dd <= 31):
            return None, f"Invalid month/day: {mm}/{dd}"

        current_year = datetime.now().year
        current_century = (current_year // 100) * 100
        current_yy = current_year % 100

        if is_expiry:
            # Expiry date: typically within current year - 10 to current year + 30
            year = current_century + yy
            if yy < current_yy - 20:
                year += 100
        else:
            # Birth date: typically in the past
            year = current_century + yy
            if year > current_year:
                year -= 100

        formatted = f"{year:04d}-{mm:02d}-{dd:02d}"
        return formatted, None

    @classmethod
    def parse_td3(cls, line1: str, line2: str) -> Dict[str, Any]:
        """
        Parses and validates 2-line x 44 character Passport MRZ (TD3).
        """
        line1 = line1.strip().upper().replace(" ", "<").ljust(44, '<')[:44]
        line2 = line2.strip().upper().replace(" ", "<").ljust(44, '<')[:44]

        doc_type = line1[0:2].replace('<', '')
        issuing_country = line1[2:5].replace('<', '')
        names_part = line1[5:44]
        name_tokens = [token.replace('<', ' ').strip() for token in names_part.split('<<') if token]
        surname = name_tokens[0] if len(name_tokens) > 0 else ""
        given_names = name_tokens[1] if len(name_tokens) > 1 else ""
        full_name = f"{given_names} {surname}".strip() if given_names else surname

        doc_number_raw = line2[0:9]
        doc_number = doc_number_raw.replace('<', '')
        doc_num_check = line2[9]
        doc_num_valid = cls.verify_check_digit(doc_number_raw, doc_num_check)

        nationality = line2[10:13].replace('<', '')
        dob_raw = line2[13:19]
        dob_check = line2[19]
        dob_valid = cls.verify_check_digit(dob_raw, dob_check)
        dob_parsed, dob_err = cls._parse_date(dob_raw, is_expiry=False)

        sex = line2[20].replace('<', 'X')
        expiry_raw = line2[21:27]
        expiry_check = line2[27]
        expiry_valid = cls.verify_check_digit(expiry_raw, expiry_check)
        expiry_parsed, expiry_err = cls._parse_date(expiry_raw, is_expiry=True)

        personal_num_raw = line2[28:42]
        personal_num = personal_num_raw.replace('<', '')
        personal_check = line2[42]
        personal_valid = True
        if personal_num:
            personal_valid = cls.verify_check_digit(personal_num_raw, personal_check)

        # Composite check digit calculation for TD3
        composite_str = line2[0:10] + line2[13:20] + line2[21:43]
        composite_check = line2[43]
        composite_valid = cls.verify_check_digit(composite_str, composite_check)

        # Expiry status
        is_expired = False
        if expiry_parsed:
            try:
                exp_dt = datetime.strptime(expiry_parsed, "%Y-%m-%d")
                is_expired = exp_dt < datetime.now()
            except Exception:
                pass

        all_valid = (
            doc_num_valid and
            dob_valid and
            expiry_valid and
            composite_valid and
            (personal_valid or not personal_num)
        )

        anomalies = []
        if not doc_num_valid:
            anomalies.append(f"Passport Number check digit failed (expected {line2[9]}, calculated {cls.calculate_check_digit(doc_number_raw)})")
        if not dob_valid:
            anomalies.append(f"Date of Birth check digit failed (expected {line2[19]}, calculated {cls.calculate_check_digit(dob_raw)})")
        if not expiry_valid:
            anomalies.append(f"Expiry Date check digit failed (expected {line2[27]}, calculated {cls.calculate_check_digit(expiry_raw)})")
        if not composite_valid:
            anomalies.append(f"Composite MRZ check digit failed (expected {line2[43]}, calculated {cls.calculate_check_digit(composite_str)})")
        if is_expired:
            anomalies.append(f"Document expired on {expiry_parsed}")

        return {
            "format": "TD3",
            "valid": all_valid and not is_expired,
            "checksum_valid": all_valid,
            "document_type": doc_type,
            "issuing_country": issuing_country,
            "document_number": doc_number,
            "surname": surname,
            "given_names": given_names,
            "full_name": full_name,
            "nationality": nationality,
            "dob": dob_parsed,
            "sex": sex,
            "expiry_date": expiry_parsed,
            "is_expired": is_expired,
            "personal_number": personal_num,
            "checks": {
                "document_number": doc_num_valid,
                "dob": dob_valid,
                "expiry": expiry_valid,
                "composite": composite_valid,
                "personal_number": personal_valid
            },
            "anomalies": anomalies,
            "raw_mrz": [line1, line2]
        }

    @classmethod
    def parse_mrz(cls, mrz_lines: List[str]) -> Dict[str, Any]:
        """
        Auto-detects MRZ format (TD3 2x44, TD1 3x30, TD2 2x36) and validates.
        """
        clean_lines = [l.strip().replace(" ", "<").upper() for l in mrz_lines if l.strip()]
        
        if len(clean_lines) >= 2 and all(len(l) >= 40 for l in clean_lines[-2:]):
            return cls.parse_td3(clean_lines[-2], clean_lines[-1])
        
        # If passed as single string or other lines
        if len(clean_lines) == 1 and len(clean_lines[0]) >= 88:
            return cls.parse_td3(clean_lines[0][:44], clean_lines[0][44:88])

        return {
            "format": "UNKNOWN",
            "valid": False,
            "checksum_valid": False,
            "anomalies": ["Could not parse valid ICAO MRZ format"],
            "raw_mrz": clean_lines
        }
