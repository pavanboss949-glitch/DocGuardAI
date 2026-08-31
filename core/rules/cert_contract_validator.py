"""
Academic Certificate, Property Document, and Legal Contract Rule Validators.
Handles domain-specific structural verification as specified in the SIH document.
"""

import re
from typing import Dict, Any, List, Optional

class AcademicCertificateValidator:
    """Validates Academic Marksheets & Degree Certificates."""

    @classmethod
    def validate(cls, fields: Dict[str, Any]) -> Dict[str, Any]:
        anomalies = []
        institution = fields.get("institution", "")
        roll_no = fields.get("roll_number", "") or fields.get("certificate_number", "")
        cgpa = fields.get("cgpa")
        percentage = fields.get("percentage")
        marks_obtained = fields.get("marks_obtained")
        max_marks = fields.get("max_marks")

        if not institution:
            anomalies.append("Missing issuing University / Board / Institution name")
        
        if not roll_no:
            anomalies.append("Missing Roll Number / Certificate Serial Number")

        # Grade / Marks mathematical sanity check
        if cgpa is not None:
            try:
                cgpa_val = float(cgpa)
                if cgpa_val < 0.0 or cgpa_val > 10.0:
                    anomalies.append(f"Invalid CGPA value: {cgpa_val} (must be between 0.0 and 10.0)")
            except ValueError:
                anomalies.append(f"Non-numeric CGPA value: '{cgpa}'")

        if marks_obtained is not None and max_marks is not None:
            try:
                obt = float(marks_obtained)
                total = float(max_marks)
                if total <= 0:
                    anomalies.append("Maximum marks must be greater than zero")
                elif obt > total:
                    anomalies.append(f"Mathematical anomaly: Obtained marks ({obt}) exceed Maximum marks ({total})")
                elif percentage is not None:
                    try:
                        pct = float(percentage)
                        calculated_pct = (obt / total) * 100
                        if abs(pct - calculated_pct) > 1.5:
                            anomalies.append(f"Percentage calculation mismatch: Printed {pct}% vs Computed {calculated_pct:.2f}%")
                    except ValueError:
                        pass
            except ValueError:
                pass

        return {
            "valid": len(anomalies) == 0,
            "anomalies": anomalies
        }


class PropertyDocumentValidator:
    """Validates Property Sale Deeds, Title Deeds, and Land Records."""

    @classmethod
    def validate(cls, fields: Dict[str, Any], page_count: int = 1) -> Dict[str, Any]:
        anomalies = []
        reg_number = fields.get("registration_number", "")
        survey_number = fields.get("survey_number", "")
        executant = fields.get("executant", "") or fields.get("seller", "")
        claimant = fields.get("claimant", "") or fields.get("buyer", "")
        stamp_duty = fields.get("stamp_duty", "")
        pages_detected = fields.get("pages_detected", page_count)
        expected_pages = fields.get("expected_pages")

        if not reg_number:
            anomalies.append("Missing Sub-Registrar Document Registration Number")

        if not survey_number:
            anomalies.append("Missing Land / Survey / Plot Number")

        if not executant or not claimant:
            anomalies.append("Missing Seller/Executant or Buyer/Claimant party details")

        # Missing page check
        if expected_pages and pages_detected < expected_pages:
            anomalies.append(f"Missing page anomaly: Document has {pages_detected} pages, but index references {expected_pages} pages")

        return {
            "valid": len(anomalies) == 0,
            "anomalies": anomalies
        }


class ContractValidator:
    """Validates Commercial and Legal Agreements / Contracts."""

    MANDATORY_CLAUSES = [
        ("termination", ["termination", "term of agreement", "exit clause"]),
        ("confidentiality", ["confidential", "non-disclosure", "proprietary information"]),
        ("governing_law", ["governing law", "jurisdiction", "dispute resolution", "arbitration"]),
        ("liability", ["limitation of liability", "indemnification", "damages"])
    ]

    @classmethod
    def validate(cls, text: str, fields: Dict[str, Any]) -> Dict[str, Any]:
        anomalies = []
        text_lower = text.lower() if text else ""

        # Party check
        party1 = fields.get("party1", "")
        party2 = fields.get("party2", "")
        if not party1 or not party2:
            # Try searching text
            if "between" not in text_lower or "and" not in text_lower:
                anomalies.append("Contract parties could not be clearly identified")

        # Clause checking
        missing_clauses = []
        for clause_name, keywords in cls.MANDATORY_CLAUSES:
            found = any(kw in text_lower for kw in keywords)
            if not found:
                missing_clauses.append(clause_name.replace("_", " ").title())

        if missing_clauses:
            anomalies.append(f"Missing standard legal clauses: {', '.join(missing_clauses)}")

        # Signatures check
        signatures_found = fields.get("signatures_count", 0)
        if signatures_found == 0 and "signed" not in text_lower and "signature" not in text_lower:
            anomalies.append("No execution signatures or signature blocks detected")

        return {
            "valid": len(anomalies) == 0,
            "missing_clauses": missing_clauses,
            "anomalies": anomalies
        }
