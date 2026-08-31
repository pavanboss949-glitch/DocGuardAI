"""
Indian Driving Licence (DL) Validator per MoRTH / Parivahan Standards.
Standard Format: SS-RR-YYYYNNNNNNN or SSRRYYYYNNNNNNN
SS = 2-letter State/UT Code (e.g. MH, DL, KA, TN, AP, TS, UP, etc.)
RR = 2-digit RTO Code
YYYY = 4-digit Year of Issue
NNNNNNN = 4 to 7 digit Unique Serial Number
"""

import re
from datetime import datetime
from typing import Dict, Any, Optional

class DrivingLicenceValidator:
    # 2-letter Indian State & UT Codes
    STATE_CODES = {
        'AN', 'AP', 'AR', 'AS', 'BR', 'CG', 'CH', 'DD', 'DL', 'DN', 'GA',
        'GJ', 'HP', 'HR', 'JH', 'JK', 'KA', 'KL', 'LA', 'LD', 'MH', 'ML',
        'MN', 'MP', 'MZ', 'NL', 'OD', 'PB', 'PY', 'RJ', 'SK', 'TN', 'TR',
        'TS', 'UK', 'UP', 'WB'
    }

    # Standard DL Regex pattern
    DL_PATTERN = re.compile(r'^([A-Z]{2})[- ]?(\d{2})[- ]?(\d{4})[- ]?(\d{4,7})$')

    @classmethod
    def validate(cls, dl_str: str, issue_date_str: Optional[str] = None, expiry_date_str: Optional[str] = None) -> Dict[str, Any]:
        """
        Validates Driving Licence format, state code, issue year, and expiry dates.
        """
        if not dl_str:
            return {
                "valid": False,
                "dl_number": "",
                "anomalies": ["Driving Licence number is empty"]
            }

        dl_clean = dl_str.strip().upper().replace("/", "-")
        anomalies = []

        match = cls.DL_PATTERN.match(dl_clean.replace(" ", ""))
        if not match:
            # Try relaxing spaces / dashes
            condensed = re.sub(r'[^A-Z0-9]', '', dl_clean)
            if len(condensed) >= 15 and condensed[:2].isalpha():
                state = condensed[:2]
                rto = condensed[2:4]
                year_part = condensed[4:8]
                serial = condensed[8:]
            else:
                anomalies.append(f"Invalid DL number format '{dl_str}'. Expected 'SS-RR-YYYYNNNNNNN'")
                return {
                    "valid": False,
                    "dl_number": dl_clean,
                    "anomalies": anomalies
                }
        else:
            state, rto, year_part, serial = match.groups()

        if state not in cls.STATE_CODES:
            anomalies.append(f"Invalid State/UT code '{state}' in DL number")

        current_year = datetime.now().year
        try:
            issue_year = int(year_part)
            if issue_year < 1960 or issue_year > current_year:
                anomalies.append(f"Invalid issue year '{issue_year}' in DL number (must be between 1960 and {current_year})")
        except ValueError:
            anomalies.append(f"Non-numeric issue year '{year_part}' in DL number")

        # Check expiry date if provided
        is_expired = False
        if expiry_date_str:
            try:
                for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%Y/%m/%d"):
                    try:
                        exp_dt = datetime.strptime(expiry_date_str.strip(), fmt)
                        if exp_dt < datetime.now():
                            is_expired = True
                            anomalies.append(f"Driving licence expired on {expiry_date_str}")
                        break
                    except ValueError:
                        continue
            except Exception:
                pass

        is_valid = len(anomalies) == 0

        return {
            "valid": is_valid and not is_expired,
            "dl_number": dl_clean,
            "state_code": state,
            "rto_code": rto,
            "issue_year": year_part,
            "serial_number": serial,
            "is_expired": is_expired,
            "anomalies": anomalies
        }
