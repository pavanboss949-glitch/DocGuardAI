"""
Automated Document Type Classifier.
Identifies document categories from OCR text, keyword density, layout characteristics, and regex tokens:
1. Passport
2. Visa
3. Aadhaar
4. PAN
5. Driving_Licence
6. Academic_Certificate
7. Property_Document
8. Contract
"""

import re
from typing import Dict, Any, Tuple

class DocumentClassifier:

    # Keyword weights for distinct document types
    DOCUMENT_SIGNATURES = {
        "Passport": {
            "keywords": ["PASSPORT", "REPUBLIC OF INDIA", "PASSPORT NO", "TYPE P", "COUNTRY CODE IND", "GIVEN NAMES", "NATIONALITY", "MRZ", "P<IND", "P<UTO"],
            "regex": [r"P<[A-Z]{3}", r"[A-Z][0-9]{7}", r"PASSPORT\s*NO"],
            "weight": 1.2
        },
        "Visa": {
            "keywords": ["VISA", "ENTRY VISA", "TOURIST VISA", "BUSINESS VISA", "VALID FOR", "ENTRIES", "IMMIGRATION", "ISSUING POST", "V<IND", "V<USA"],
            "regex": [r"VISA\s*NO", r"V<[A-Z0-9<]{5}", r"TYPE\s*[A-Z]\s*VISA"],
            "weight": 1.1
        },
        "Aadhaar": {
            "keywords": ["AADHAAR", "UIDAI", "UNIQUE IDENTIFICATION AUTHORITY OF INDIA", "GOVERNMENT OF INDIA", "ENROLMENT NO", "MERA AADHAAR", "VID", "HELP@UIDAI"],
            "regex": [r"\b\d{4}\s+\d{4}\s+\d{4}\b", r"UIDAI", r"MERA\s+AADHAAR"],
            "weight": 1.3
        },
        "PAN": {
            "keywords": ["INCOME TAX DEPARTMENT", "GOVT. OF INDIA", "PERMANENT ACCOUNT NUMBER", "FATHER'S NAME", "SIGNATURE", "NSDL", "UTIITSL"],
            "regex": [r"\b[A-Z]{5}\d{4}[A-Z]\b", r"PERMANENT\s*ACCOUNT\s*NUMBER"],
            "weight": 1.4
        },
        "Driving_Licence": {
            "keywords": ["DRIVING LICENCE", "DRIVING LICENSE", "UNION OF INDIA", "TRANSPORT DEPARTMENT", "FORM 7", "DL NO", "LMV", "MCWG", "PARIVAHAN", "SARATHI", "VALID TILL"],
            "regex": [r"\b[A-Z]{2}[- ]?\d{2}[- ]?\d{4}[- ]?\d{4,7}\b", r"DRIVING\s*LICEN[CS]E"],
            "weight": 1.3
        },
        "Academic_Certificate": {
            "keywords": ["UNIVERSITY", "BOARD OF SECONDARY", "DEGREE OF", "BACHELOR OF", "MASTER OF", "CERTIFICATE OF", "STATEMENT OF MARKS", "GRADE SHEET", "ROLL NO", "CGPA", "SEMESTER", "PROVISIONAL CERTIFICATE", "ACADEMIC YEAR"],
            "regex": [r"ROLL\s*NO", r"MARKS\s*SHEET", r"GRADE\s*POINT", r"BACHELOR\s*OF", r"UNIVERSITY"],
            "weight": 1.0
        },
        "Property_Document": {
            "keywords": ["SALE DEED", "TITLE DEED", "SUB-REGISTRAR", "SCHEDULE OF PROPERTY", "STAMP DUTY", "SURVEY NUMBER", "PLOT NO", "EXECUTANT", "CLAIMANT", "REGISTRATION DISTRICT", "BOUNDARIES"],
            "regex": [r"SALE\s*DEED", r"SURVEY\s*NO", r"SUB-REGISTRAR", r"STAMP\s*DUTY"],
            "weight": 1.1
        },
        "Contract": {
            "keywords": ["AGREEMENT", "MEMORANDUM OF UNDERSTANDING", "THIS AGREEMENT IS MADE", "PARTY OF THE FIRST PART", "TERMS AND CONDITIONS", "CONFIDENTIALITY", "TERMINATION CLAUSE", "IN WITNESS WHEREOF", "INDEMNIFICATION", "GOVERNING LAW"],
            "regex": [r"THIS\s*AGREEMENT", r"NOW\s*THEREFORE", r"IN\s*WITNESS\s*WHEREOF"],
            "weight": 1.0
        }
    }

    @classmethod
    def classify(cls, text: str, mrz_lines: list = None) -> Dict[str, Any]:
        """
        Classifies document type given raw OCR text and optional MRZ lines.
        Returns predicted type, confidence score, and distribution.
        """
        if not text and not mrz_lines:
            return {
                "detected_type": "Unknown",
                "confidence": 0.0,
                "scores": {}
            }

        text_upper = (text or "").upper()
        scores = {doc_type: 0.0 for doc_type in cls.DOCUMENT_SIGNATURES}

        # Check MRZ indicators
        if mrz_lines and len(mrz_lines) >= 2:
            first_line = mrz_lines[0].upper()
            if first_line.startswith("P<") or first_line.startswith("P+"):
                scores["Passport"] += 50.0
            elif first_line.startswith("V<") or first_line.startswith("V+"):
                scores["Visa"] += 50.0
            elif first_line.startswith("I<") or first_line.startswith("A<"):
                scores["Aadhaar"] += 25.0

        # Check keywords and regex across document signatures
        for doc_type, config in cls.DOCUMENT_SIGNATURES.items():
            kw_hits = 0
            for kw in config["keywords"]:
                if kw in text_upper:
                    kw_hits += 1
            
            regex_hits = 0
            for pattern in config["regex"]:
                if re.search(pattern, text_upper):
                    regex_hits += 1

            total_points = (kw_hits * 10.0 + regex_hits * 25.0) * config["weight"]
            scores[doc_type] += total_points

        # Determine winner
        best_type = max(scores, key=scores.get)
        best_score = scores[best_type]

        if best_score == 0.0:
            return {
                "detected_type": "Generic_Official_Document",
                "confidence": 30.0,
                "scores": scores
            }

        total_all_scores = sum(scores.values())
        confidence = min(99.0, round((best_score / (total_all_scores + 1e-5)) * 100.0, 1))

        # Absolute threshold sanity
        if best_score < 15.0:
            best_type = "Generic_Official_Document"
            confidence = 40.0

        return {
            "detected_type": best_type,
            "confidence": confidence,
            "raw_score": best_score,
            "scores": {k: round(v, 1) for k, v in scores.items() if v > 0}
        }
