"""
Explainable Composite Risk Scoring Engine (XAI).
Aggregates multi-modal evidence across:
- Visual Forensics (ELA, Copy-Move, Splicing, Font Alignment, Metadata/EXIF)
- Rule & Checksum Engine (MRZ, Verhoeff, PAN, DL)
- Cross-Field Consistency (MRZ vs VIZ, OCR vs QR)
- Quality & Image Clarity (Blur, Glare, Resolution)
- QR & Digital Signatures
- Biometric Face Match (when consented)
Produces transparent 0-100 risk score and plain-English explainable evidence.
"""

from typing import Dict, Any, List

class RiskEngine:

    @classmethod
    def calculate_risk(
        cls,
        doc_type: str,
        forensic_results: Dict[str, Any],
        rule_results: Dict[str, Any],
        cross_results: Dict[str, Any],
        quality_results: Dict[str, Any],
        qr_results: Dict[str, Any],
        face_results: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Calculates composite risk score and generates structured explainability breakdown.
        """
        risk_score = 0.0
        reasons = []
        positive_signals = []
        breakdown = {}

        # 1. VISUAL FORENSICS COMPONENT (Max 35 points)
        forensic_risk = 0.0
        ela_score = forensic_results.get("ela_score", 0.0)
        has_copy_move = forensic_results.get("has_copy_move", False)
        has_splicing = forensic_results.get("splicing_detected", False)
        has_editor_meta = forensic_results.get("has_suspicious_software_trace", False)
        has_font_tamper = forensic_results.get("font_tampering_detected", False)

        if ela_score > 50.0:
            pts = min(20.0, (ela_score - 40.0) * 0.4)
            forensic_risk += pts
            reasons.append(f"Visual tampering detected: Error Level Analysis shows high compression variance ({ela_score:.1f})")
        else:
            positive_signals.append("Uniform compression levels detected across document (No ELA tampering)")

        if has_copy_move:
            forensic_risk += 15.0
            reasons.append(f"Cloned element forgery: Duplicated patch clusters found ({forensic_results.get('cloned_count', 0)} pairs)")
        else:
            positive_signals.append("No copy-move or cloned seal/signature patterns found")

        if has_splicing:
            forensic_risk += 10.0
            reasons.append("High-frequency edge splicing / artificial insertion detected in noise residue")

        if has_editor_meta:
            forensic_risk += 10.0
            detected_sw = forensic_results.get("detected_software", "Photo Editor")
            reasons.append(f"Metadata forensic trace: Document generated or modified using '{detected_sw}'")

        if has_font_tamper:
            forensic_risk += 8.0
            reasons.append("Optical font inconsistency: Discontinuous baseline alignment / stroke width detected")

        forensic_risk = min(35.0, forensic_risk)
        breakdown["visual_forensics_risk"] = round(forensic_risk, 1)
        risk_score += forensic_risk

        # 2. RULE & CHECKSUM COMPONENT (Max 30 points)
        rule_risk = 0.0
        checksum_valid = rule_results.get("valid", True)
        rule_anomalies = rule_results.get("anomalies", [])

        if not checksum_valid or len(rule_anomalies) > 0:
            rule_risk += 25.0
            for anom in rule_anomalies:
                reasons.append(f"Rule validation failure: {anom}")
        else:
            if doc_type == "Passport":
                positive_signals.append("All ICAO Doc 9303 MRZ 7-3-1 check digits passed")
            elif doc_type == "Aadhaar":
                positive_signals.append("Aadhaar 12-digit Verhoeff D5 mathematical checksum valid")
            elif doc_type == "PAN":
                positive_signals.append("PAN structure and entity classification format valid")
            elif doc_type == "Driving_Licence":
                positive_signals.append("Driving Licence state code and sequence format valid")
            else:
                positive_signals.append("Document structural and formatting rules passed")

        breakdown["rule_checksum_risk"] = round(rule_risk, 1)
        risk_score += rule_risk

        # 3. CROSS-FIELD CONSISTENCY COMPONENT (Max 20 points)
        cross_risk = 0.0
        cross_consistent = cross_results.get("consistent", True)
        cross_anomalies = cross_results.get("anomalies", [])

        if not cross_consistent or len(cross_anomalies) > 0:
            cross_risk += 20.0
            for anom in cross_anomalies:
                reasons.append(f"Cross-consistency mismatch: {anom}")
        else:
            positive_signals.append("Cross-field consistency verified across printed text, dates, and zones")

        breakdown["cross_consistency_risk"] = round(cross_risk, 1)
        risk_score += cross_risk

        # 4. QR & DIGITAL SIGNATURE (Max 10 points)
        qr_risk = 0.0
        if qr_results.get("qr_present", False):
            positive_signals.append(f"Valid QR code decoded ({qr_results.get('payload_type', 'Generic')})")
        else:
            # If document type normally requires QR (Aadhaar), flag minor warning
            if doc_type == "Aadhaar":
                qr_risk += 10.0
                reasons.append("Missing UIDAI Secure QR code on Aadhaar document")

        breakdown["qr_signature_risk"] = round(qr_risk, 1)
        risk_score += qr_risk

        # 5. IMAGE QUALITY COMPONENT (Max 10 points)
        quality_risk = 0.0
        is_blurry = quality_results.get("is_blurry", False)
        has_glare = quality_results.get("has_glare", False)

        if is_blurry:
            quality_risk += 6.0
            reasons.append("Degraded image quality: document is blurry, which may obscure tampering")
        if has_glare:
            quality_risk += 4.0
            reasons.append("Severe glare / overexposure detected on document surface")
        if not is_blurry and not has_glare:
            positive_signals.append("High image clarity and contrast")

        breakdown["image_quality_risk"] = round(quality_risk, 1)
        risk_score += quality_risk

        # 6. BIOMETRIC FACE MATCH (Max 10 points)
        face_risk = 0.0
        if face_results.get("consent_granted", False):
            if face_results.get("face_verified") is False:
                face_risk += 10.0
                reasons.append(f"Biometric mismatch: selfie does not match document portrait ({face_results.get('similarity_score', 0)}%)")
            elif face_results.get("face_verified") is True:
                positive_signals.append(f"Biometric face match verified ({face_results.get('similarity_score', 0)}% similarity)")

        breakdown["biometric_face_risk"] = round(face_risk, 1)
        risk_score += face_risk

        # Normalize total risk score (0 to 100)
        risk_score = max(0.0, min(100.0, round(risk_score, 1)))

        # Assign Risk Level
        if risk_score <= 30.0:
            risk_level = "LOW"
            recommendation = "RECOMMEND_APPROVAL"
        elif risk_score <= 65.0:
            risk_level = "MEDIUM"
            recommendation = "FLAGGED_FOR_OFFICER_REVIEW"
        else:
            risk_level = "HIGH"
            recommendation = "MANDATORY_HUMAN_REVIEW_HIGH_RISK"

        return {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "recommendation": recommendation,
            "risk_breakdown": breakdown,
            "reasons": reasons,
            "positive_signals": positive_signals,
            "requires_human_review": risk_level in ["MEDIUM", "HIGH"],
            "legal_notice": (
                "This system provides a verification-risk assessment. "
                "Final acceptance, rejection, or legal action must be decided by an authorised human officer."
            )
        }
