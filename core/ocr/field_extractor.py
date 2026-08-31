"""
Structured Field Extractor.
Extracts document-specific key fields (Name, ID number, DOB, Expiry Date, Issue Date,
issuing authority, clauses, marks, MRZ lines) from raw OCR text using regex and spatial anchors.
"""

import re
from typing import Dict, Any, List, Optional

class FieldExtractor:

    @classmethod
    def extract_fields(cls, text: str, doc_type: str, lines: List[str] = None) -> Dict[str, Any]:
        """
        Extracts structured fields based on detected document type.
        """
        if lines is None:
            lines = [l.strip() for l in text.splitlines() if l.strip()]

        raw_upper = (text or "").upper()
        fields: Dict[str, Any] = {
            "name": "",
            "document_number": "",
            "dob": "",
            "gender": "",
            "issue_date": "",
            "expiry_date": "",
            "issuing_authority": "",
            "address": "",
            "pincode": "",
            "mrz_lines": [],
            "raw_matches": {}
        }

        # Extract MRZ lines if present
        mrz_candidates = []
        for line in lines:
            cleaned = line.replace(" ", "").upper()
            if "<" in cleaned and len(cleaned) >= 28:
                mrz_candidates.append(cleaned)
        if len(mrz_candidates) >= 2:
            fields["mrz_lines"] = mrz_candidates[-2:]

        # Generic date extraction patterns
        dates_found = re.findall(r'\b(\d{2}[/-]\d{2}[/-]\d{4}|\d{4}[/-]\d{2}[/-]\d{2})\b', text)

        # 1. PASSPORT SPECIFIC EXTRACTION
        if doc_type == "Passport":
            fields["issuing_authority"] = "Republic of India / Passport Authority"
            doc_no_match = re.search(r'\b([A-PR-WYa-pr-wy][1-9]\d{6,7})\b', text)
            if doc_no_match:
                fields["document_number"] = doc_no_match.group(1).upper()
            
            # Check for DOB / Expiry
            dob_match = re.search(r'(?:DATE OF BIRTH|DOB|D\.O\.B)[\s:]*([0-9]{2}[/-][0-9]{2}[/-][0-9]{4})', raw_upper)
            if dob_match:
                fields["dob"] = dob_match.group(1)
            elif len(dates_found) > 0:
                fields["dob"] = dates_found[0]

            exp_match = re.search(r'(?:DATE OF EXPIRY|EXPIRY DATE|EXPIRY)[\s:]*([0-9]{2}[/-][0-9]{2}[/-][0-9]{4})', raw_upper)
            if exp_match:
                fields["expiry_date"] = exp_match.group(1)
            elif len(dates_found) > 1:
                fields["expiry_date"] = dates_found[-1]

            # Name extraction
            name_match = re.search(r'(?:GIVEN NAMES?|NAME)[\s:]*([A-Z\s]+)', raw_upper)
            if name_match:
                fields["name"] = name_match.group(1).split("\n")[0].strip()

        # 2. AADHAAR SPECIFIC EXTRACTION
        elif doc_type == "Aadhaar":
            fields["issuing_authority"] = "Unique Identification Authority of India (UIDAI)"
            
            # 12-digit Aadhaar pattern
            aadhaar_match = re.search(r'\b([2-9]\d{3}\s+\d{4}\s+\d{4})\b', text)
            if not aadhaar_match:
                aadhaar_match = re.search(r'\b([2-9]\d{11})\b', text)

            if aadhaar_match:
                fields["document_number"] = aadhaar_match.group(1).replace(" ", "")

            # Gender
            if "FEMALE" in raw_upper:
                fields["gender"] = "Female"
            elif "MALE" in raw_upper:
                fields["gender"] = "Male"
            elif "TRANSGENDER" in raw_upper:
                fields["gender"] = "Transgender"

            # DOB / YOB
            dob_match = re.search(r'(?:DOB|DATE OF BIRTH)[\s:]*([0-9]{2}[/-][0-9]{2}[/-][0-9]{4})', raw_upper)
            if dob_match:
                fields["dob"] = dob_match.group(1)
            else:
                yob_match = re.search(r'(?:YEAR OF BIRTH|YOB)[\s:]*([0-9]{4})', raw_upper)
                if yob_match:
                    fields["dob"] = f"01/01/{yob_match.group(1)}"
                elif len(dates_found) > 0:
                    fields["dob"] = dates_found[0]

            # Pincode
            pin_match = re.search(r'\b([1-9][0-9]{5})\b', text)
            if pin_match:
                fields["pincode"] = pin_match.group(1)

            # Name
            for i, l in enumerate(lines):
                if any(kw in l.upper() for kw in ["GOVERNMENT OF INDIA", "UIDAI", "ENROLMENT"]):
                    if i + 1 < len(lines) and not any(kw in lines[i+1].upper() for kw in ["DOB", "YEAR", "MALE", "FEMALE"]):
                        fields["name"] = lines[i+1].strip()
                        break

        # 3. PAN SPECIFIC EXTRACTION
        elif doc_type == "PAN":
            fields["issuing_authority"] = "Income Tax Department, Govt. of India"
            
            pan_match = re.search(r'\b([A-Z]{5}[0-9]{4}[A-Z])\b', raw_upper)
            if pan_match:
                fields["document_number"] = pan_match.group(1)

            # DOB
            dob_match = re.search(r'(?:DATE OF BIRTH|DOB)[\s:]*([0-9]{2}[/-][0-9]{2}[/-][0-9]{4})', raw_upper)
            if dob_match:
                fields["dob"] = dob_match.group(1)
            elif len(dates_found) > 0:
                fields["dob"] = dates_found[0]

            # Father's name and Name
            for i, l in enumerate(lines):
                if "NAME" in l.upper() and "FATHER" not in l.upper():
                    if i + 1 < len(lines):
                        fields["name"] = lines[i+1].strip()
                if "FATHER" in l.upper() and i + 1 < len(lines):
                    fields["father_name"] = lines[i+1].strip()

        # 4. DRIVING LICENCE SPECIFIC EXTRACTION
        elif doc_type == "Driving_Licence":
            fields["issuing_authority"] = "Ministry of Road Transport and Highways (MoRTH)"
            
            dl_match = re.search(r'\b([A-Z]{2}[- ]?\d{2}[- ]?\d{4}[- ]?\d{4,7})\b', raw_upper)
            if dl_match:
                fields["document_number"] = dl_match.group(1).replace(" ", "")

            # Expiry / Validity
            exp_match = re.search(r'(?:VALID TILL|VALIDITY|EXPIRY)[\s:]*([0-9]{2}[/-][0-9]{2}[/-][0-9]{4})', raw_upper)
            if exp_match:
                fields["expiry_date"] = exp_match.group(1)
            elif len(dates_found) > 1:
                fields["expiry_date"] = dates_found[-1]

            if len(dates_found) > 0:
                fields["issue_date"] = dates_found[0]

        # 5. ACADEMIC CERTIFICATE EXTRACTION
        elif doc_type == "Academic_Certificate":
            roll_match = re.search(r'(?:ROLL NO|REG\.?\s*NO|CERTIFICATE NO)[\s:]*([A-Z0-9\-_/]+)', raw_upper)
            if roll_match:
                fields["document_number"] = roll_match.group(1)
                fields["roll_number"] = roll_match.group(1)

            cgpa_match = re.search(r'(?:CGPA|GRADE POINT|GPA)[\s:]*([0-9]+(?:\.[0-9]+)?)', raw_upper)
            if cgpa_match:
                fields["cgpa"] = cgpa_match.group(1)

            pct_match = re.search(r'(?:PERCENTAGE|MARKS %)[\s:]*([0-9]+(?:\.[0-9]+)?)', raw_upper)
            if pct_match:
                fields["percentage"] = pct_match.group(1)

            # Institution name from top lines
            if len(lines) > 0:
                fields["institution"] = lines[0]
                fields["issuing_authority"] = lines[0]

        # Fallback Name extraction if still blank
        if not fields["name"] and len(lines) > 1:
            for l in lines[:4]:
                if len(l) > 3 and not any(kw in l.upper() for kw in ["GOVERNMENT", "DEPARTMENT", "REPUBLIC", "UNION", "CARD", "CERTIFICATE"]):
                    fields["name"] = l.strip()
                    break

        return fields
