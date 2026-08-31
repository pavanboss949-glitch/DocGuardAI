"""
PAN (Permanent Account Number) Validator for Indian Income Tax Department Documents.
Checks:
1. Regex pattern ([A-Z]{5}[0-9]{4}[A-Z])
2. 4th Character Entity Type Validation (P=Individual, C=Company, etc.)
3. 5th Character Surname / Name Cross-Validation
"""

import re
from typing import Dict, Any, Optional

class PANValidator:
    PAN_PATTERN = re.compile(r'^[A-Z]{5}[0-9]{4}[A-Z]$')

    ENTITY_TYPES = {
        'P': 'Individual (Person)',
        'C': 'Company',
        'H': 'Hindu Undivided Family (HUF)',
        'A': 'Association of Persons (AOP)',
        'B': 'Body of Individuals (BOI)',
        'G': 'Government Agency',
        'J': 'Artificial Juridical Person',
        'L': 'Local Authority',
        'F': 'Firm / Limited Liability Partnership',
        'T': 'Trust'
    }

    @classmethod
    def validate(cls, pan_str: str, applicant_name: Optional[str] = None) -> Dict[str, Any]:
        """
        Validates PAN structure and cross-checks with applicant name if provided.
        """
        if not pan_str:
            return {
                "valid": False,
                "pan": "",
                "entity_type": "Unknown",
                "surname_matched": False,
                "anomalies": ["PAN string is empty"]
            }

        pan = pan_str.strip().upper().replace(" ", "")
        anomalies = []

        if len(pan) != 10:
            anomalies.append(f"PAN must be exactly 10 characters (found {len(pan)})")
            return {
                "valid": False,
                "pan": pan,
                "entity_type": "Invalid Length",
                "surname_matched": False,
                "anomalies": anomalies
            }

        if not cls.PAN_PATTERN.match(pan):
            anomalies.append(f"PAN format invalid: '{pan}' does not match standard 5-alpha 4-digit 1-alpha structure")
            return {
                "valid": False,
                "pan": pan,
                "entity_type": "Invalid Format",
                "surname_matched": False,
                "anomalies": anomalies
            }

        entity_char = pan[3]
        entity_name = cls.ENTITY_TYPES.get(entity_char, "Unknown Entity Code")
        if entity_char not in cls.ENTITY_TYPES:
            anomalies.append(f"Invalid 4th character '{entity_char}': unrecognized entity status code")

        surname_char = pan[4]
        surname_matched = True

        if applicant_name:
            # Extract surname / last token or first token
            name_parts = [part.strip().upper() for part in applicant_name.strip().split() if part.strip()]
            if name_parts:
                # If Individual, 5th char is first letter of surname (last name)
                expected_char_individual = name_parts[-1][0] if name_parts else ''
                # For single name, compare with the first char
                expected_char_single = name_parts[0][0] if name_parts else ''

                if entity_char == 'P':
                    if surname_char != expected_char_individual and surname_char != expected_char_single:
                        surname_matched = False
                        anomalies.append(
                            f"PAN 5th character '{surname_char}' does not match applicant surname initial "
                            f"(expected '{expected_char_individual}' from '{name_parts[-1]}')"
                        )
                else:
                    # Non-individual: 5th char should match first word of entity
                    if surname_char != expected_char_single:
                        surname_matched = False
                        anomalies.append(
                            f"PAN 5th character '{surname_char}' does not match entity name initial "
                            f"(expected '{expected_char_single}' from '{name_parts[0]}')"
                        )

        is_valid = len(anomalies) == 0

        return {
            "valid": is_valid,
            "pan": pan,
            "entity_code": entity_char,
            "entity_type": entity_name,
            "surname_initial": surname_char,
            "surname_matched": surname_matched,
            "anomalies": anomalies
        }
