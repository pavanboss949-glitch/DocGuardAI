"""
FastAPI Backend REST Service for AI-Based Document Forgery Detection.
Provides enterprise APIs for document ingestion, multi-modal forensics,
official gateway simulation, risk scoring, case management, and PDF report generation.
"""

import os
import io
import uuid
import hashlib
from datetime import datetime
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, UploadFile, File, Form, Query, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from PIL import Image

from config import UPLOAD_DIR, MANDATORY_LEGAL_DISCLAIMER, ROLES
from core.classifier.doc_classifier import DocumentClassifier
from core.forensics.ela import ErrorLevelAnalysis
from core.forensics.copy_move import CopyMoveDetector
from core.forensics.noise_analysis import NoiseSplicingAnalyzer
from core.forensics.quality import ImageQualityEngine
from core.forensics.phash import PerceptualHasher
from core.ocr.ocr_engine import OCREngine
from core.ocr.field_extractor import FieldExtractor
from core.rules.mrz_engine import MRZEngine
from core.rules.verhoeff import Verhoeff
from core.rules.pan_validator import PANValidator
from core.rules.dl_validator import DrivingLicenceValidator
from core.rules.cross_validator import CrossFieldValidator
from core.qr_signature.qr_engine import QRCodeEngine
from core.qr_signature.signature_engine import SignatureEngine
from core.face.face_engine import FaceVerificationEngine
from core.risk_engine.risk_scorer import RiskEngine
from core.security.encryption import CryptoVault
from core.security.audit_logger import AuditLogger
from core.security.rbac import RBACManager
from core.gateways.mock_gateways import AuthorityGateways
from database.db_manager import DatabaseManager
from reports.pdf_generator import PDFReportGenerator
from benchmark.run_benchmark import BenchmarkRunner

app = FastAPI(
    title="AI Document Forgery Detection API",
    version="1.0.0",
    description="Smart India Hackathon (SIH) Multi-Modal Document Forensic Assessment System"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize database
DatabaseManager.initialize_db()

@app.get("/")
def root():
    return {
        "status": "ONLINE",
        "system": "AI-Based Fake/Manipulated Official Document Detection System",
        "version": "1.0.0",
        "legal_notice": MANDATORY_LEGAL_DISCLAIMER
    }

@app.post("/api/v1/verify")
async def verify_document(
    file: UploadFile = File(...),
    doc_type_hint: Optional[str] = Form("Auto-Detect"),
    applicant_name: Optional[str] = Form(""),
    user_consent: bool = Form(True),
    face_consent: bool = Form(False),
    selfie: Optional[UploadFile] = File(None),
    actor: str = Form("officer_1"),
    role: str = Form(ROLES["OFFICER"])
):
    """
    End-to-end multi-modal document verification endpoint.
    Performs quality assessment, forensics, OCR, rule validation, QR/signature checks,
    gateway simulation, risk scoring, and persistent logging.
    """
    if not user_consent:
        raise HTTPException(status_code=400, detail="User consent is legally mandatory before processing identity documents.")

    # Read uploaded file
    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    # Generate document ID and hash
    doc_id = f"DOC-{uuid.uuid4().hex[:8].upper()}"
    file_hash = hashlib.sha256(file_bytes).hexdigest()

    # Load PIL image
    try:
        pil_img = Image.open(io.BytesIO(file_bytes)).convert("RGB")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid image format: {str(e)}")

    # 1. Quality Assessment
    quality_res = ImageQualityEngine.assess_quality(pil_img)

    # 2. Forensic Analysis (ELA, Copy-Move, Noise Splicing, pHash)
    ela_img, ela_score, ela_details = ErrorLevelAnalysis.perform_ela(pil_img)
    cm_img, cm_score, cm_details = CopyMoveDetector.detect_copy_move(pil_img)
    ns_img, ns_score, ns_details = NoiseSplicingAnalyzer.analyze_noise(pil_img)
    doc_phash = PerceptualHasher.compute_phash(pil_img)

    forensic_data = {
        "ela_score": ela_score,
        "ela_details": ela_details,
        "copy_move_score": cm_score,
        "has_copy_move": cm_details.get("has_copy_move_forgery", False),
        "cloned_count": cm_details.get("cloned_patch_pairs_count", 0),
        "splicing_detected": ns_details.get("splicing_detected", False),
        "noise_details": ns_details,
        "quality_score": quality_res["quality_score"],
        "is_blurry": quality_res["is_blurry"],
        "has_glare": quality_res["has_glare"],
        "phash": doc_phash
    }

    # 3. OCR & Document Classification
    ocr_res = OCREngine.extract_text(pil_img)
    class_res = DocumentClassifier.classify(ocr_res["text"])
    
    final_doc_type = doc_type_hint if doc_type_hint and doc_type_hint != "Auto-Detect" else class_res["detected_type"]

    # 4. Key Field Extraction
    extracted_fields = FieldExtractor.extract_fields(ocr_res["text"], final_doc_type, ocr_res["lines"])
    if applicant_name and not extracted_fields.get("name"):
        extracted_fields["name"] = applicant_name

    # 5. QR Code & Digital Signature Extraction
    qr_res = QRCodeEngine.detect_and_decode(pil_img)
    sig_res = SignatureEngine.detect_signatures(pil_img, final_doc_type)

    # 6. Domain-Specific Rule & Checksum Validation
    rule_results = {"valid": True, "anomalies": []}
    
    if final_doc_type == "Passport":
        if extracted_fields.get("mrz_lines"):
            rule_results = MRZEngine.parse_mrz(extracted_fields["mrz_lines"])
        elif extracted_fields.get("document_number"):
            rule_results = {
                "valid": True,
                "document_number": extracted_fields["document_number"],
                "anomalies": []
            }
    elif final_doc_type == "Aadhaar":
        rule_results = Verhoeff.validate_aadhaar(extracted_fields.get("document_number", ""))
    elif final_doc_type == "PAN":
        rule_results = PANValidator.validate(extracted_fields.get("document_number", ""), extracted_fields.get("name"))
    elif final_doc_type == "Driving_Licence":
        rule_results = DrivingLicenceValidator.validate(extracted_fields.get("document_number", ""), expiry_date_str=extracted_fields.get("expiry_date"))

    # 7. Cross-Field Consistency
    cross_results = {"consistent": True, "anomalies": []}
    if qr_res.get("qr_present") and qr_res.get("payload_data"):
        cross_results = CrossFieldValidator.validate_ocr_vs_qr(extracted_fields, qr_res["payload_data"])
    elif final_doc_type == "Passport" and extracted_fields.get("mrz_lines"):
        cross_results = CrossFieldValidator.validate_mrz_vs_viz(rule_results, extracted_fields)

    # 8. Face Biometrics (if consent granted & selfie provided)
    selfie_img = None
    if selfie and face_consent:
        try:
            selfie_bytes = await selfie.read()
            selfie_img = Image.open(io.BytesIO(selfie_bytes)).convert("RGB")
        except Exception:
            pass

    face_results = FaceVerificationEngine.verify_face_match(
        doc_image=pil_img,
        selfie_image=selfie_img,
        user_consent=face_consent
    )

    # 9. Composite Risk Engine
    risk_data = RiskEngine.calculate_risk(
        doc_type=final_doc_type,
        forensic_results=forensic_data,
        rule_results=rule_results,
        cross_results=cross_results,
        quality_results=quality_res,
        qr_results=qr_res,
        face_results=face_results
    )

    # 10. Gateway Verification Simulation
    gateway_status = {}
    if final_doc_type == "Aadhaar" and extracted_fields.get("document_number"):
        gateway_status = AuthorityGateways.verify_uidai_ekyc(extracted_fields["document_number"], holder_consent=user_consent)
    elif final_doc_type == "PAN" and extracted_fields.get("document_number"):
        gateway_status = AuthorityGateways.verify_nsdl_pan(extracted_fields["document_number"], extracted_fields.get("name"))
    elif final_doc_type == "Driving_Licence" and extracted_fields.get("document_number"):
        gateway_status = AuthorityGateways.verify_parivahan_dl(extracted_fields["document_number"])

    # 11. Save Case & Log to Immutable Audit Trail
    consent_data = {
        "applicant_name": applicant_name or extracted_fields.get("name", "Unknown"),
        "consent_granted": user_consent,
        "face_consent": face_consent,
        "purpose": "Official Document Integrity Verification"
    }

    DatabaseManager.save_case(
        document_id=doc_id,
        filename=file.filename,
        file_hash=file_hash,
        doc_type=final_doc_type,
        risk_data=risk_data,
        forensic_data=forensic_data,
        extracted_fields=extracted_fields,
        rule_checks=rule_results,
        consent_data=consent_data
    )

    AuditLogger.log_event(
        action="DOCUMENT_VERIFIED",
        actor=actor,
        role=role,
        document_id=doc_id,
        details={
            "filename": file.filename,
            "doc_type": final_doc_type,
            "risk_score": risk_data["risk_score"],
            "risk_level": risk_data["risk_level"]
        }
    )

    return {
        "document_id": doc_id,
        "filename": file.filename,
        "document_type": final_doc_type,
        "type_detection_confidence": class_res.get("confidence", 90.0),
        "risk_assessment": risk_data,
        "forensics": forensic_data,
        "extracted_fields": extracted_fields,
        "rule_validation": rule_results,
        "cross_consistency": cross_results,
        "qr_and_signature": {
            "qr": qr_res,
            "signature": sig_res
        },
        "biometrics": face_results,
        "authority_gateway": gateway_status,
        "legal_notice": MANDATORY_LEGAL_DISCLAIMER
    }

@app.post("/api/v1/officer-decision")
def record_officer_decision(
    document_id: str = Form(...),
    decision: str = Form(...),  # APPROVED, REJECTED, REQUEST_REVIEW
    officer_name: str = Form("Officer"),
    notes: Optional[str] = Form(""),
    actor: str = Form("officer_1"),
    role: str = Form(ROLES["OFFICER"])
):
    """Allows an authorized officer to record final decision on a case."""
    if not RBACManager.has_permission(role, "officer_decision"):
        raise HTTPException(status_code=403, detail="Unauthorized: Role lacks decision permission.")

    updated = DatabaseManager.update_officer_decision(
        document_id=document_id,
        decision=decision,
        officer_name=officer_name,
        notes=notes or ""
    )

    if not updated:
        raise HTTPException(status_code=404, detail="Case document_id not found.")

    AuditLogger.log_event(
        action="OFFICER_DECISION_RECORDED",
        actor=actor,
        role=role,
        document_id=document_id,
        details={
            "decision": decision,
            "officer_name": officer_name,
            "notes": notes
        }
    )

    return {"status": "SUCCESS", "document_id": document_id, "decision": decision}

@app.get("/api/v1/cases")
def list_cases(search: str = "", risk_filter: str = "ALL", limit: int = 50):
    return DatabaseManager.list_cases(search=search, risk_filter=risk_filter, limit=limit)

@app.get("/api/v1/cases/{case_id}")
def get_case_details(case_id: str):
    case = DatabaseManager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    return case

@app.get("/api/v1/cases/{case_id}/report")
def export_pdf_report(case_id: str):
    case = DatabaseManager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")

    pdf_path = PDFReportGenerator.generate_report(case_id, case)
    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=f"Forensic_Report_{case_id}.pdf"
    )

@app.get("/api/v1/audit-logs")
def get_audit_logs(limit: int = 100):
    return AuditLogger.read_audit_logs(limit=limit)

@app.post("/api/v1/benchmark")
def run_benchmark():
    csv_path = BenchmarkRunner.run_benchmark()
    return {"status": "SUCCESS", "csv_path": csv_path}
