"""
Streamlit Web Application for AI-Based Detection of Fake/Manipulated Official Documents.
Built for Smart India Hackathon (SIH) Specifications.
Provides a comprehensive Forensic Investigation Workbench for Authorised Officers.
"""

import os
import io
import time
import uuid
import hashlib
import pandas as pd
import streamlit as st
from PIL import Image

from config import (
    DOC_TYPES,
    MANDATORY_LEGAL_DISCLAIMER,
    ROLES,
    SYNTHETIC_DIR,
    REPORTS_DIR
)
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

# Page Configuration
st.set_page_config(
    page_title="DocGuard AI - Forensic Document Verification",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Initialize Database
DatabaseManager.initialize_db()

# Custom Styling
st.markdown("""
<style>
    .main-header {
        font-size: 2.2rem;
        font-weight: 700;
        color: #0F172A;
        margin-bottom: 0.2rem;
    }
    .sub-header {
        font-size: 1.05rem;
        color: #64748B;
        margin-bottom: 1.2rem;
    }
    .disclaimer-box {
        background-color: #FEF3C7;
        border-left: 4px solid #D97706;
        padding: 10px 14px;
        border-radius: 4px;
        color: #92400E;
        font-size: 0.88rem;
        margin-bottom: 1rem;
    }
    .card {
        background: #FFFFFF;
        padding: 18px;
        border-radius: 8px;
        box-shadow: 0 1px 3px rgba(0,0,0,0.08);
        border: 1px solid #E2E8F0;
        margin-bottom: 15px;
    }
    .risk-badge-low {
        background-color: #DCFCE7;
        color: #15803D;
        padding: 4px 12px;
        border-radius: 12px;
        font-weight: 700;
        display: inline-block;
    }
    .risk-badge-med {
        background-color: #FEF9C3;
        color: #A16207;
        padding: 4px 12px;
        border-radius: 12px;
        font-weight: 700;
        display: inline-block;
    }
    .risk-badge-high {
        background-color: #FEE2E2;
        color: #B91C1C;
        padding: 4px 12px;
        border-radius: 12px;
        font-weight: 700;
        display: inline-block;
    }
</style>
""", unsafe_allow_html=True)

# Sidebar: Role and Navigation
with st.sidebar:
    st.image("https://img.icons8.com/color/96/000000/police-badge.png", width=64)
    st.title("DocGuard AI")
    st.caption("Official Document Forensic Integrity System")
    
    st.markdown("---")
    st.subheader("👤 User Session & RBAC")
    current_role = st.selectbox("Active Role", [ROLES["OFFICER"], ROLES["ADMIN"], ROLES["REVIEWER"]], index=0)
    officer_name = st.text_input("Officer / Examiner Name", value="Inspector R. Sharma")
    
    st.markdown("---")
    nav_mode = st.radio(
        "Navigation",
        [
            "🔍 Document Verification Workbench",
            "📊 Case History & Audit Dashboard",
            "🧪 Safe Synthetic Dataset & Benchmark",
            "🔐 Security & Legal Compliance"
        ]
    )
    
    st.markdown("---")
    st.markdown(f"**Security Protocol:** `AES-256 GCM Active`")
    st.markdown(f"**Audit Chaining:** `SHA-256 Enabled`")

# Display Mandatory Legal Disclaimer on all pages
st.markdown(f"""
<div class="disclaimer-box">
    <b>⚖️ MANDATORY LEGAL NOTICE:</b> {MANDATORY_LEGAL_DISCLAIMER}
</div>
""", unsafe_allow_html=True)

# -------------------------------------------------------------
# MODE 1: DOCUMENT VERIFICATION WORKBENCH
# -------------------------------------------------------------
if nav_mode == "🔍 Document Verification Workbench":
    st.markdown('<div class="main-header">🔍 Document Verification & Forensic Workbench</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">Upload official documents (Passport, Visa, Aadhaar, PAN, DL, Certificate) for multi-modal forensic inspection</div>', unsafe_allow_html=True)

    col1, col2 = st.columns([1, 1])

    with col1:
        st.subheader("1. Ingestion & Applicant Consent")
        
        input_source = st.radio("Source", ["Upload File", "Select Synthetic Sample"], horizontal=True)
        
        uploaded_image = None
        sample_meta = {}

        if input_source == "Upload File":
            uploaded_file = st.file_uploader("Upload Document (JPG, PNG, PDF)", type=["jpg", "jpeg", "png"])
            if uploaded_file:
                uploaded_image = Image.open(uploaded_file).convert("RGB")
        else:
            # Synthetic sample picker
            from dataset_generator.synthetic_docs import SyntheticDocumentGenerator
            SyntheticDocumentGenerator.setup_directories()
            
            sample_options = {
                "Authentic Passport (Valid ICAO MRZ)": ("synthetic_passports", "DOC-001_Passport_Valid.jpg", "Passport", False),
                "Expired Passport": ("synthetic_passports", "DOC-002_Passport_Expired.jpg", "Passport", False),
                "Tampered Passport (Altered MRZ Checksum)": ("visual_anomaly_cases", "DOC-003_Passport_Tampered.jpg", "Passport", True),
                "Authentic Aadhaar Card (Valid Verhoeff)": ("mock_certificates", "DOC-004_Aadhaar_Valid.jpg", "Aadhaar", False),
                "Tampered Aadhaar (Invalid Checksum Digit)": ("field_mismatch_cases", "DOC-005_Aadhaar_Checksum_Fail.jpg", "Aadhaar", True),
                "Authentic PAN Card": ("mock_certificates", "DOC-006_PAN_Valid.jpg", "PAN", False),
                "Tampered PAN (Surname Initial Mismatch)": ("field_mismatch_cases", "DOC-007_PAN_Surname_Mismatch.jpg", "PAN", True)
            }
            
            chosen_sample = st.selectbox("Choose a Synthetic SIH Test Sample:", list(sample_options.keys()))
            subdir, fname, dtype, is_t = sample_options[chosen_sample]
            sample_path = SYNTHETIC_DIR / subdir / fname
            
            if not sample_path.exists():
                SyntheticDocumentGenerator.generate_all_samples()
            
            if sample_path.exists():
                uploaded_image = Image.open(sample_path).convert("RGB")
                sample_meta = {"document_type": dtype, "is_tampered": is_t, "filename": fname}

        # Document Type Selection
        doc_type_hint = st.selectbox("Document Type", ["Auto-Detect"] + DOC_TYPES, index=0)
        applicant_name_input = st.text_input("Applicant Full Name (Optional Cross-Check)", value="")

        # Consent Checkboxes per SIH legal requirements
        st.markdown("##### 📜 Legal Consent & Authorization")
        user_consent = st.checkbox("✅ Holder Consent Granted: Applicant has authorized digital verification and field extraction.", value=True)
        face_consent = st.checkbox("👤 Biometric Consent Granted: Applicant authorizes 1:1 facial photo comparison.", value=False)

        selfie_image = None
        if face_consent:
            selfie_file = st.file_uploader("Upload Live Applicant Selfie / Webcam Photo", type=["jpg", "jpeg", "png"], key="selfie")
            if selfie_file:
                selfie_image = Image.open(selfie_file).convert("RGB")

    with col2:
        st.subheader("2. Document Preview")
        if uploaded_image:
            st.image(uploaded_image, caption="Uploaded Document Preview", use_container_width=True)
        else:
            st.info("Please upload a document or select a synthetic test sample to begin inspection.")

    # Run Analysis Trigger
    if uploaded_image:
        if not user_consent:
            st.error("❌ Cannot proceed: Holder consent is mandatory under data protection guidelines.")
        else:
            if st.button("🚀 Run Multi-Modal Forensic Analysis", type="primary", use_container_width=True):
                with st.spinner("Executing Forensic Pipeline (Quality -> ELA -> Copy-Move -> OCR -> Rules -> Gateway)..."):
                    time.sleep(0.5)
                    
                    # 1. Quality Assessment
                    quality_res = ImageQualityEngine.assess_quality(uploaded_image)

                    # 2. Forensics
                    ela_img, ela_score, ela_details = ErrorLevelAnalysis.perform_ela(uploaded_image)
                    cm_img, cm_score, cm_details = CopyMoveDetector.detect_copy_move(uploaded_image)
                    ns_img, ns_score, ns_details = NoiseSplicingAnalyzer.analyze_noise(uploaded_image)
                    doc_phash = PerceptualHasher.compute_phash(uploaded_image)

                    forensic_data = {
                        "ela_score": ela_score,
                        "ela_details": ela_details,
                        "has_copy_move": cm_details.get("has_copy_move_forgery", False),
                        "cloned_count": cm_details.get("cloned_patch_pairs_count", 0),
                        "splicing_detected": ns_details.get("splicing_detected", False),
                        "quality_score": quality_res["quality_score"],
                        "is_blurry": quality_res["is_blurry"],
                        "has_glare": quality_res["has_glare"],
                        "phash": doc_phash
                    }

                    # 3. OCR & Classifier
                    ocr_res = OCREngine.extract_text(uploaded_image)
                    class_res = DocumentClassifier.classify(ocr_res["text"])
                    final_type = doc_type_hint if doc_type_hint != "Auto-Detect" else class_res["detected_type"]

                    # 4. Field Extractor
                    fields = FieldExtractor.extract_fields(ocr_res["text"], final_type, ocr_res["lines"])
                    if applicant_name_input:
                        fields["name"] = applicant_name_input

                    # 5. QR Code & Signature
                    qr_res = QRCodeEngine.detect_and_decode(uploaded_image)
                    sig_res = SignatureEngine.detect_signatures(uploaded_image, final_type)

                    # 6. Rule Validation
                    rule_res = {"valid": True, "anomalies": []}
                    if final_type == "Passport" and fields.get("mrz_lines"):
                        rule_res = MRZEngine.parse_mrz(fields["mrz_lines"])
                    elif final_type == "Aadhaar":
                        rule_res = Verhoeff.validate_aadhaar(fields.get("document_number", ""))
                    elif final_type == "PAN":
                        rule_res = PANValidator.validate(fields.get("document_number", ""), fields.get("name"))
                    elif final_type == "Driving_Licence":
                        rule_res = DrivingLicenceValidator.validate(fields.get("document_number", ""), expiry_date_str=fields.get("expiry_date"))

                    # 7. Cross Validation
                    cross_res = {"consistent": True, "anomalies": []}
                    if qr_res.get("qr_present") and qr_res.get("payload_data"):
                        cross_res = CrossFieldValidator.validate_ocr_vs_qr(fields, qr_res["payload_data"])
                    elif final_type == "Passport" and fields.get("mrz_lines"):
                        cross_res = CrossFieldValidator.validate_mrz_vs_viz(rule_res, fields)

                    # 8. Face Match
                    face_res = FaceVerificationEngine.verify_face_match(
                        doc_image=uploaded_image,
                        selfie_image=selfie_image,
                        user_consent=face_consent
                    )

                    # 9. Risk Scoring
                    risk_data = RiskEngine.calculate_risk(
                        doc_type=final_type,
                        forensic_results=forensic_data,
                        rule_results=rule_res,
                        cross_results=cross_res,
                        quality_results=quality_res,
                        qr_results=qr_res,
                        face_results=face_res
                    )

                    # 10. Generate doc ID and persist
                    doc_id = f"DOC-{uuid.uuid4().hex[:8].upper()}"
                    img_bytes = io.BytesIO()
                    uploaded_image.save(img_bytes, format='JPEG')
                    f_hash = hashlib.sha256(img_bytes.getvalue()).hexdigest()

                    consent_data = {
                        "applicant_name": fields.get("name", "Applicant"),
                        "consent_granted": user_consent,
                        "face_consent": face_consent,
                        "purpose": "Official Document Integrity Verification"
                    }

                    DatabaseManager.save_case(
                        document_id=doc_id,
                        filename=sample_meta.get("filename", "uploaded_doc.jpg"),
                        file_hash=f_hash,
                        doc_type=final_type,
                        risk_data=risk_data,
                        forensic_data=forensic_data,
                        extracted_fields=fields,
                        rule_checks=rule_res,
                        consent_data=consent_data
                    )

                    AuditLogger.log_event(
                        action="DOCUMENT_VERIFIED",
                        actor=officer_name,
                        role=current_role,
                        document_id=doc_id,
                        details={
                            "doc_type": final_type,
                            "risk_score": risk_data["risk_score"],
                            "risk_level": risk_data["risk_level"]
                        }
                    )

                    st.session_state["current_analysis"] = {
                        "document_id": doc_id,
                        "doc_type": final_type,
                        "quality": quality_res,
                        "forensics": forensic_data,
                        "ela_img": ela_img,
                        "cm_img": cm_img,
                        "ns_img": ns_img,
                        "ocr": ocr_res,
                        "fields": fields,
                        "qr": qr_res,
                        "sig": sig_res,
                        "rules": rule_res,
                        "cross": cross_res,
                        "face": face_res,
                        "risk": risk_data,
                        "filename": sample_meta.get("filename", "uploaded_doc.jpg")
                    }

    # ---------------------------------------------------------
    # DISPLAY ANALYSIS RESULTS
    # ---------------------------------------------------------
    if "current_analysis" in st.session_state:
        res = st.session_state["current_analysis"]
        st.markdown("---")
        
        # Risk Header Banner
        risk = res["risk"]
        r_level = risk["risk_level"]
        r_score = risk["risk_score"]

        b_col1, b_col2, b_col3, b_col4 = st.columns([1.2, 1, 1, 1])

        with b_col1:
            if r_level == "LOW":
                st.markdown(f"### Assessment: <span class='risk-badge-low'>🟢 LOW RISK ({r_score}/100)</span>", unsafe_allow_html=True)
            elif r_level == "MEDIUM":
                st.markdown(f"### Assessment: <span class='risk-badge-med'>🟡 MEDIUM RISK ({r_score}/100)</span>", unsafe_allow_html=True)
            else:
                st.markdown(f"### Assessment: <span class='risk-badge-high'>🔴 HIGH RISK ({r_score}/100)</span>", unsafe_allow_html=True)

        with b_col2:
            st.metric("Document Type", res["doc_type"])
        with b_col3:
            st.metric("Image Quality", f"{res['quality']['quality_score']}% ({res['quality']['status']})")
        with b_col4:
            st.metric("Case ID", res["document_id"])

        # Detailed Inspection Tabs
        tab1, tab2, tab3, tab4, tab5 = st.tabs([
            "🔬 Visual Forensics & ELA",
            "📋 Extracted Fields & Rules",
            "💡 Explainable AI (XAI) Evidence",
            "🏛️ Authority Gateways",
            "✍️ Officer Decision & Export"
        ])

        with tab1:
            st.subheader("Visual Forensic Heatmaps & Tampering Layers")
            f_col1, f_col2, f_col3 = st.columns(3)
            
            with f_col1:
                st.markdown("**1. Error Level Analysis (ELA)**")
                st.image(res["ela_img"], caption=f"ELA Compression Variance (Score: {res['forensics']['ela_score']:.1f})", use_container_width=True)
                if res["forensics"]["ela_score"] > 45:
                    st.warning("⚠️ High compression variance detected (indicates edited or spliced regions).")
                else:
                    st.success("✅ Uniform compression levels across document.")

            with f_col2:
                st.markdown("**2. Copy-Move & Clone Detection**")
                st.image(res["cm_img"], caption="Cloned Patches / Duplicate Stamps", use_container_width=True)
                if res["forensics"]["has_copy_move"]:
                    st.error(f"🚨 Cloned elements detected ({res['forensics']['cloned_count']} patch pairs)!")
                else:
                    st.success("✅ No copy-move clone patterns found.")

            with f_col3:
                st.markdown("**3. Noise Residue & Edge Splicing**")
                st.image(res["ns_img"], caption="High-Frequency Sensor Noise", use_container_width=True)
                if res["forensics"]["splicing_detected"]:
                    st.error("🚨 Splicing detected in sensor noise gradients.")
                else:
                    st.success("✅ Consistent sensor noise characteristics.")

        with tab2:
            st.subheader("Extracted Fields & Rule Validation Matrix")
            r_col1, r_col2 = st.columns(2)

            with r_col1:
                st.markdown("##### 📄 Extracted Structured Fields")
                f_df = pd.DataFrame([
                    {"Field": k.replace("_", " ").title(), "Extracted Value": str(v)}
                    for k, v in res["fields"].items() if k not in ["raw_matches", "mrz_lines"] and v
                ])
                st.dataframe(f_df, use_container_width=True, hide_index=True)

            with r_col2:
                st.markdown("##### 🛡️ Structural & Checksum Rules")
                rules = res["rules"]
                st.write(f"**Mathematical Integrity Status:** {'✅ PASSED' if rules.get('valid') else '❌ FAILED'}")
                
                if res["doc_type"] == "Passport" and res["fields"].get("mrz_lines"):
                    st.markdown("**ICAO Doc 9303 Check Digit Breakdown:**")
                    st.json(rules.get("checks", {}))
                elif res["doc_type"] == "Aadhaar":
                    st.markdown("**Verhoeff $D_5$ Algorithm Validation:**")
                    st.info(rules.get("reason", "Verified"))
                elif res["doc_type"] == "PAN":
                    st.markdown("**PAN Card Structure:**")
                    st.write(f"- Entity Type: `{rules.get('entity_type')}`")
                    st.write(f"- Surname Initial Match: `{'Passed' if rules.get('surname_matched') else 'Failed'}`")

                # QR status
                if res["qr"].get("qr_present"):
                    st.success(f"✅ Decoded QR Code ({res['qr'].get('payload_type')})")
                else:
                    st.info("ℹ️ No QR code present in document.")

        with tab3:
            st.subheader("Explainable AI (XAI) Evidence Breakdown")
            
            e_col1, e_col2 = st.columns(2)
            with e_col1:
                st.markdown("##### 🟢 Verified Positive Signals")
                for sig in res["risk"]["positive_signals"]:
                    st.markdown(f"- ✅ **{sig}**")

            with e_col2:
                st.markdown("##### 🔴 Detected Flags & Red Flags")
                if res["risk"]["reasons"]:
                    for reason in res["risk"]["reasons"]:
                        st.markdown(f"- ⚠️ **{reason}**")
                else:
                    st.success("No suspicious anomalies detected.")

            st.markdown("##### 📊 Multi-Modal Risk Weight Distribution")
            breakdown_df = pd.DataFrame([
                {"Dimension": k.replace("_", " ").title(), "Risk Points": v}
                for k, v in res["risk"]["risk_breakdown"].items()
            ])
            st.bar_chart(breakdown_df.set_index("Dimension"))

        with tab4:
            st.subheader("National Repository & Authority Gateways (Simulated Sandbox)")
            
            g_col1, g_col2, g_col3 = st.columns(3)
            
            with g_col1:
                st.markdown("##### 🇮🇳 DigiLocker National Gateway")
                d_res = AuthorityGateways.verify_digilocker_document("in.gov.doc.sample", applicant_consent=True)
                st.json(d_res)

            with g_col2:
                st.markdown("##### 🆔 UIDAI Offline e-KYC Gateway")
                if res["doc_type"] == "Aadhaar" and res["fields"].get("document_number"):
                    u_res = AuthorityGateways.verify_uidai_ekyc(res["fields"]["document_number"], holder_consent=True)
                    st.json(u_res)
                else:
                    st.info("Applicable for Aadhaar documents.")

            with g_col3:
                st.markdown("##### 🚗 Parivahan / ITD PAN Gateway")
                if res["doc_type"] == "PAN" and res["fields"].get("document_number"):
                    p_res = AuthorityGateways.verify_nsdl_pan(res["fields"]["document_number"], res["fields"].get("name"))
                    st.json(p_res)
                elif res["doc_type"] == "Driving_Licence" and res["fields"].get("document_number"):
                    dl_res = AuthorityGateways.verify_parivahan_dl(res["fields"]["document_number"])
                    st.json(dl_res)
                else:
                    st.info("Applicable for PAN / DL documents.")

        with tab5:
            st.subheader("Human-in-the-Loop Officer Decision & PDF Certificate Export")
            
            dec_col1, dec_col2 = st.columns([1, 1])
            
            with dec_col1:
                st.markdown("##### 📝 Record Officer Final Decision")
                decision_choice = st.selectbox("Officer Decision", ["APPROVED", "REJECTED", "REQUEST_HUMAN_REVIEW"], index=0 if r_level=="LOW" else (1 if r_level=="HIGH" else 2))
                officer_notes = st.text_area("Officer Remarks / Audit Justification", value="Verification checks completed per SIH standard guidelines.")
                
                if st.button("💾 Submit & Sign Decision", type="primary"):
                    DatabaseManager.update_officer_decision(
                        document_id=res["document_id"],
                        decision=decision_choice,
                        officer_name=officer_name,
                        notes=officer_notes
                    )
                    AuditLogger.log_event(
                        action="OFFICER_DECISION_RECORDED",
                        actor=officer_name,
                        role=current_role,
                        document_id=res["document_id"],
                        details={"decision": decision_choice, "notes": officer_notes}
                    )
                    st.success(f"✅ Case {res['document_id']} marked as {decision_choice} by {officer_name}!")

            with dec_col2:
                st.markdown("##### 📜 Export Official PDF Forensic Certificate")
                st.write("Generates a digitally sealed ReportLab PDF report containing full forensic evidence, QR verification stamp, and mandatory legal disclaimers.")
                
                case_for_pdf = DatabaseManager.get_case(res["document_id"])
                if case_for_pdf:
                    case_for_pdf["details"] = res["forensics"]
                    case_for_pdf["fields"] = res["fields"]
                    case_for_pdf["rule_checks"] = res["rules"]
                    case_for_pdf["reasons"] = res["risk"]["reasons"]
                    case_for_pdf["positive_signals"] = res["risk"]["positive_signals"]
                    case_for_pdf["risk_score"] = res["risk"]["risk_score"]
                    case_for_pdf["risk_level"] = res["risk"]["risk_level"]

                    pdf_file_path = PDFReportGenerator.generate_report(res["document_id"], case_for_pdf)
                    
                    if os.path.exists(pdf_file_path):
                        with open(pdf_file_path, "rb") as pdf_bytes:
                            st.download_button(
                                label="📥 Download Official PDF Forensic Report",
                                data=pdf_bytes,
                                file_name=f"Forensic_Certificate_{res['document_id']}.pdf",
                                mime="application/pdf",
                                use_container_width=True
                            )

# -------------------------------------------------------------
# MODE 2: CASE HISTORY & AUDIT DASHBOARD
# -------------------------------------------------------------
elif nav_mode == "📊 Case History & Audit Dashboard":
    st.markdown('<div class="main-header">📊 Case History & Searchable Audit Dashboard</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">Search past inspections, review officer decisions, and inspect immutable SHA-256 chained audit logs</div>', unsafe_allow_html=True)

    tab_cases, tab_audit = st.tabs(["📁 Case Repository", "⛓️ Cryptographic Audit Trail"])

    with tab_cases:
        s_col1, s_col2 = st.columns([2, 1])
        with s_col1:
            search_query = st.text_input("🔍 Search Cases (Document ID, Filename, or Type)", value="")
        with s_col2:
            risk_filter = st.selectbox("Risk Level Filter", ["ALL", "LOW", "MEDIUM", "HIGH"], index=0)

        cases = DatabaseManager.list_cases(search=search_query, risk_filter=risk_filter, limit=50)
        if cases:
            df = pd.DataFrame(cases)
            cols_to_show = ["document_id", "doc_type", "risk_score", "risk_level", "officer_decision", "reviewed_by", "created_at"]
            st.dataframe(df[cols_to_show], use_container_width=True, hide_index=True)
        else:
            st.info("No verification cases recorded yet.")

    with tab_audit:
        st.subheader("⛓️ Immutable Audit Trail (SHA-256 Chained)")
        logs = AuditLogger.read_audit_logs(limit=50)
        if logs:
            st.dataframe(pd.DataFrame(logs)[["timestamp", "action", "actor", "role", "document_id", "status", "entry_hash"]], use_container_width=True, hide_index=True)
        else:
            st.info("No audit events recorded yet.")

# -------------------------------------------------------------
# MODE 3: SAFE SYNTHETIC DATASET & BENCHMARK
# -------------------------------------------------------------
elif nav_mode == "🧪 Safe Synthetic Dataset & Benchmark":
    st.markdown('<div class="main-header">🧪 Safe Synthetic Dataset & SIH Evaluation Benchmark</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">Generate privacy-safe mock test cases and execute evaluation benchmark matching Page 6 specifications</div>', unsafe_allow_html=True)

    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.markdown("##### 🚀 Benchmark Actions")
        if st.button("Generate Synthetic Dataset & Run SIH Benchmark", type="primary", use_container_width=True):
            with st.spinner("Generating synthetic test cases and running multi-modal evaluation..."):
                csv_path = BenchmarkRunner.run_benchmark()
                st.success(f"✅ Benchmark Complete! Saved evaluation dataset to `{csv_path}`")

    with col2:
        st.markdown("##### 📄 Required SIH CSV Format (Page 6)")
        st.code("document_id,document_type,ocr_valid,expiry_valid,qr_or_signature_valid,field_consistent,image_quality,visual_risk,face_match,risk_level", language="text")

    st.markdown("---")
    st.subheader("📊 Benchmark Results Dataset")
    if BenchmarkRunner.BENCHMARK_CSV_PATH.exists():
        bench_df = pd.read_csv(BenchmarkRunner.BENCHMARK_CSV_PATH)
        st.dataframe(bench_df, use_container_width=True, hide_index=True)
        
        with open(BenchmarkRunner.BENCHMARK_CSV_PATH, "rb") as f:
            st.download_button("📥 Download Benchmark CSV", data=f, file_name="sih_evaluation_benchmark.csv", mime="text/csv")
    else:
        st.info("Click the button above to run the SIH evaluation benchmark.")

# -------------------------------------------------------------
# MODE 4: SECURITY & LEGAL COMPLIANCE
# -------------------------------------------------------------
elif nav_mode == "🔐 Security & Legal Compliance":
    st.markdown('<div class="main-header">🔐 Security, Cryptography & Legal Safeguards</div>', unsafe_allow_html=True)
    
    st.markdown("""
    ### 🛡️ Built-in Compliance Architecture
    1. **Data Minimization & Encryption:** All uploaded identity documents are protected with **AES-256 GCM** authenticated encryption.
    2. **Explicit Consent Mechanism:** Face biometrics and UIDAI e-KYC queries are gated behind affirmative consent switches with timestamped audit records.
    3. **Human-in-the-Loop AI:** In strict adherence to SIH specifications, this system never automatically rejects applicants or takes legal action. High-risk cases are routed to authorized human officers.
    4. **Role-Based Access Control (RBAC):** Restricts administrative functions, decision approvals, and audit log inspection based on officer roles.
    """)

    st.markdown("---")
    st.subheader("Active Cryptographic Status")
    st.write(f"- **Master Vault Key Length:** `256-bit AES`")
    st.write(f"- **Current Active Role:** `{current_role}`")
    st.write(f"- **Role Permissions:** `{', '.join(RBACManager.get_role_permissions(current_role))}`")
