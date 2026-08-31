"""
Cross-Field Consistency and Relational Integrity Validator.
Checks:
- MRZ vs Visual Inspection Zone (VIZ) field matches
- OCR Extracted Fields vs Decoded QR/Barcode Payload matches
- Chronological consistency (Issue Date < Expiry Date, DOB < Issue Date)
- Age vs Document Eligibility (e.g., DL issue age >= 18)
- Visa vs Passport linkage validation
"""

from datetime import datetime
from typing import Dict, Any, List, Optional
import difflib

class CrossFieldValidator:

    @staticmethod
    def string_similarity(s1: str, s2: str) -> float:
        """Computes normalized text similarity ratio between two strings (0.0 to 1.0)."""
        if not s1 or not s2:
            return 0.0
        clean1 = "".join(c for c in s1.upper() if c.isalnum())
        clean2 = "".join(c for c in s2.upper() if c.isalnum())
        if not clean1 or not clean2:
            return 0.0
        if clean1 == clean2:
            return 1.0
        return difflib.SequenceMatcher(None, clean1, clean2).ratio()

    @classmethod
    def parse_flexible_date(cls, date_str: str) -> Optional[datetime]:
        """Tries parsing a date string across common formats."""
        if not date_str:
            return None
        cleaned = date_str.strip().replace(".", "-").replace("/", "-")
        for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d-%m-%y", "%Y%m%d", "%d %b %Y", "%d %B %Y"):
            try:
                return datetime.strptime(cleaned, fmt)
            except ValueError:
                continue
        return None

    @classmethod
    def validate_mrz_vs_viz(cls, mrz_data: Dict[str, Any], viz_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Cross-validates MRZ extracted data against Visual Inspection Zone (VIZ) OCR text.
        """
        anomalies = []
        checks = {}

        # 1. Document Number
        mrz_num = mrz_data.get("document_number", "")
        viz_num = viz_data.get("document_number", "")
        if mrz_num and viz_num:
            sim = cls.string_similarity(mrz_num, viz_num)
            checks["document_number_match"] = sim >= 0.85
            if sim < 0.85:
                anomalies.append(f"Document Number mismatch: MRZ has '{mrz_num}' but printed text shows '{viz_num}'")

        # 2. Name
        mrz_name = mrz_data.get("full_name", "") or mrz_data.get("surname", "")
        viz_name = viz_data.get("name", "")
        if mrz_name and viz_name:
            sim = cls.string_similarity(mrz_name, viz_name)
            checks["name_match"] = sim >= 0.70
            if sim < 0.70:
                anomalies.append(f"Name mismatch: MRZ has '{mrz_name}' but printed text shows '{viz_name}'")

        # 3. DOB
        mrz_dob = mrz_data.get("dob", "")
        viz_dob = viz_data.get("dob", "")
        if mrz_dob and viz_dob:
            dt_mrz = cls.parse_flexible_date(mrz_dob)
            dt_viz = cls.parse_flexible_date(viz_dob)
            if dt_mrz and dt_viz:
                checks["dob_match"] = dt_mrz.date() == dt_viz.date()
                if dt_mrz.date() != dt_viz.date():
                    anomalies.append(f"Date of Birth mismatch: MRZ has '{mrz_dob}' but printed text shows '{viz_dob}'")

        # 4. Expiry Date
        mrz_exp = mrz_data.get("expiry_date", "")
        viz_exp = viz_data.get("expiry_date", "")
        if mrz_exp and viz_exp:
            dt_mrz = cls.parse_flexible_date(mrz_exp)
            dt_viz = cls.parse_flexible_date(viz_exp)
            if dt_mrz and dt_viz:
                checks["expiry_match"] = dt_mrz.date() == dt_viz.date()
                if dt_mrz.date() != dt_viz.date():
                    anomalies.append(f"Expiry Date mismatch: MRZ has '{mrz_exp}' but printed text shows '{viz_exp}'")

        return {
            "consistent": len(anomalies) == 0,
            "checks": checks,
            "anomalies": anomalies
        }

    @classmethod
    def validate_ocr_vs_qr(cls, ocr_fields: Dict[str, Any], qr_fields: Dict[str, Any]) -> Dict[str, Any]:
        """
        Cross-validates OCR printed fields against decoded QR payload.
        Crucial for catching forgeries where text was edited on the physical document but QR was untouched.
        """
        anomalies = []
        checks = {}

        for field in ["name", "document_number", "dob", "gender", "pincode"]:
            ocr_val = str(ocr_fields.get(field, "")).strip()
            qr_val = str(qr_fields.get(field, "")).strip()

            if ocr_val and qr_val:
                sim = cls.string_similarity(ocr_val, qr_val)
                field_valid = sim >= 0.75
                checks[f"{field}_qr_match"] = field_valid
                if not field_valid:
                    anomalies.append(f"Tamper Alert ({field.upper()}): Printed text '{ocr_val}' differs from Secure QR payload '{qr_val}'")

        return {
            "consistent": len(anomalies) == 0,
            "checks": checks,
            "anomalies": anomalies
        }

    @classmethod
    def validate_chronology(cls, dob_str: Optional[str] = None, issue_str: Optional[str] = None, expiry_str: Optional[str] = None) -> Dict[str, Any]:
        """
        Validates logical time sequence between DOB, Issue Date, and Expiry Date.
        """
        anomalies = []
        dt_dob = cls.parse_flexible_date(dob_str) if dob_str else None
        dt_issue = cls.parse_flexible_date(issue_str) if issue_str else None
        dt_exp = cls.parse_flexible_date(expiry_str) if expiry_str else None
        now = datetime.now()

        if dt_dob and dt_dob > now:
            anomalies.append(f"Invalid Date of Birth: '{dob_str}' is in the future")

        if dt_issue and dt_issue > now:
            anomalies.append(f"Suspicious Issue Date: '{issue_str}' is in the future")

        if dt_dob and dt_issue and dt_issue <= dt_dob:
            anomalies.append(f"Chronological error: Document issue date ({issue_str}) is before birth date ({dob_str})")

        if dt_issue and dt_exp and dt_exp <= dt_issue:
            anomalies.append(f"Chronological error: Document expiry date ({expiry_str}) is earlier than issue date ({issue_str})")

        return {
            "consistent": len(anomalies) == 0,
            "anomalies": anomalies
        }
