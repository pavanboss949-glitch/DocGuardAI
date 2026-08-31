"""
Configuration and constants for the AI-Based Document Forgery and Verification System.
Compliant with SIH specifications and data security / privacy standards.
"""

import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
ENCRYPTED_DIR = DATA_DIR / "encrypted_vault"
REPORTS_DIR = DATA_DIR / "reports"
SYNTHETIC_DIR = DATA_DIR / "synthetic_dataset"
DB_PATH = DATA_DIR / "doc_verification.db"
AUDIT_LOG_PATH = DATA_DIR / "audit_trail.log"

# Ensure required directories exist
for directory in [DATA_DIR, UPLOAD_DIR, ENCRYPTED_DIR, REPORTS_DIR, SYNTHETIC_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Cryptographic and Security Settings
# In production, this master key is loaded from an HSM or secure environment variable (e.g. AWS KMS/Vault)
AES_SECRET_KEY = os.environ.get("DOC_GUARD_AES_KEY", "SIH_SECURE_2026_AES_256_DOCUMENT_GUARD_KEY_01")[:32].encode('utf-8').ljust(32, b'0')

# Risk Scoring Thresholds
RISK_THRESHOLD_LOW = 30      # 0 to 30 = LOW RISK (Verified / Normal)
RISK_THRESHOLD_MEDIUM = 65   # 31 to 65 = MEDIUM RISK (Suspicious / Flagged)
                             # 66 to 100 = HIGH RISK (High Tampering / Mandatory Human Review)

# Supported Document Types
DOC_TYPES = [
    "Passport",
    "Visa",
    "Aadhaar",
    "PAN",
    "Driving_Licence",
    "Academic_Certificate",
    "Property_Document",
    "Contract"
]

# Legal & Compliance Disclaimer (Mandatory per SIH Specification)
MANDATORY_LEGAL_DISCLAIMER = (
    "This system provides a verification-risk assessment. "
    "Final acceptance, rejection, or legal action must be decided by an authorised human officer."
)

# User Roles
ROLES = {
    "ADMIN": "Admin",
    "OFFICER": "Verification Officer",
    "REVIEWER": "Reviewer"
}
