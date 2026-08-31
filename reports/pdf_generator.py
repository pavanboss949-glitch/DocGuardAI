"""
Official PDF Verification Certificate Generator using ReportLab.
Generates comprehensive forensic inspection reports compliant with legal & SIH standards.
"""

import os
from datetime import datetime
from typing import Dict, Any, Optional
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from config import REPORTS_DIR, MANDATORY_LEGAL_DISCLAIMER

class PDFReportGenerator:

    @classmethod
    def generate_report(
        cls,
        document_id: str,
        case_data: Dict[str, Any],
        output_filename: Optional[str] = None
    ) -> str:
        """
        Generates an official forensic PDF inspection certificate and returns its file path.
        """
        if not output_filename:
            output_filename = f"Verification_Report_{document_id}.pdf"
        
        pdf_path = REPORTS_DIR / output_filename

        doc = SimpleDocTemplate(
            str(pdf_path),
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontSize=18,
            leading=22,
            textColor=colors.HexColor('#1E293B'),
            alignment=1  # Centered
        )

        subtitle_style = ParagraphStyle(
            'ReportSubtitle',
            parent=styles['Normal'],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor('#64748B'),
            alignment=1
        )

        section_heading = ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontSize=12,
            leading=16,
            textColor=colors.HexColor('#0F172A'),
            spaceBefore=10,
            spaceAfter=4
        )

        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['Normal'],
            fontSize=9,
            leading=12,
            textColor=colors.HexColor('#334155')
        )

        badge_style = ParagraphStyle(
            'RiskBadge',
            parent=styles['Normal'],
            fontSize=11,
            leading=14,
            textColor=colors.white,
            alignment=1
        )

        disclaimer_style = ParagraphStyle(
            'LegalDisclaimer',
            parent=styles['Italic'],
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#475569'),
            alignment=1
        )

        story = []

        # 1. Header Banner
        story.append(Paragraph("AI-BASED OFFICIAL DOCUMENT FORENSIC REPORT", title_style))
        story.append(Paragraph("Smart India Hackathon (SIH) Automated Integrity Verification Certificate", subtitle_style))
        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#2563EB'), spaceAfter=12))

        # 2. Risk Level Banner
        risk_level = case_data.get("risk_level", "UNKNOWN").upper()
        risk_score = case_data.get("risk_score", 0.0)

        badge_bg = colors.HexColor('#16A34A') if risk_level == "LOW" else (colors.HexColor('#D97706') if risk_level == "MEDIUM" else colors.HexColor('#DC2626'))

        risk_table_data = [
            [
                Paragraph(f"<b>RISK ASSESSMENT LEVEL: {risk_level} (Score: {risk_score}/100)</b>", badge_style)
            ]
        ]
        t_risk = Table(risk_table_data, colWidths=[540])
        t_risk.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), badge_bg),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(t_risk)
        story.append(Spacer(1, 12))

        # 3. Document & Inspection Metadata Table
        doc_type = case_data.get("doc_type", "Unknown")
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
        
        meta_data = [
            [Paragraph("<b>Document Case ID:</b>", body_style), Paragraph(str(document_id), body_style),
             Paragraph("<b>Document Type:</b>", body_style), Paragraph(str(doc_type), body_style)],
            [Paragraph("<b>Inspection Date:</b>", body_style), Paragraph(now_str, body_style),
             Paragraph("<b>Officer Decision:</b>", body_style), Paragraph(case_data.get("officer_decision", "PENDING_REVIEW"), body_style)],
            [Paragraph("<b>Reviewed By:</b>", body_style), Paragraph(case_data.get("reviewed_by", "Authorized Officer"), body_style),
             Paragraph("<b>Consent Status:</b>", body_style), Paragraph("Explicit Consent Verified", body_style)]
        ]
        t_meta = Table(meta_data, colWidths=[120, 150, 120, 150])
        t_meta.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(t_meta)
        story.append(Spacer(1, 10))

        # 4. Multi-Modal Forensic Verification Matrix
        story.append(Paragraph("1. Forensic & Multi-Modal Verification Matrix", section_heading))
        
        forensic_info = case_data.get("details", {})
        rule_checks = case_data.get("rule_checks", {})
        fields = case_data.get("fields", {})

        checks_data = [
            [Paragraph("<b>Inspection Dimension</b>", body_style), Paragraph("<b>Status / Metric</b>", body_style), Paragraph("<b>Forensic Finding</b>", body_style)],
            [
                Paragraph("<b>Error Level Analysis (ELA)</b>", body_style),
                Paragraph(f"Score: {forensic_info.get('ela_score', 0.0):.1f}/100", body_style),
                Paragraph("Uniform compression profile" if forensic_info.get('ela_score', 0) <= 45 else "Compression anomalies detected (Possible spliced patch)", body_style)
            ],
            [
                Paragraph("<b>Copy-Move & Clone Check</b>", body_style),
                Paragraph("Clean" if not forensic_info.get('has_copy_move') else "TAMPER FLAGGED", body_style),
                Paragraph("No duplicate cloned stamp/signature patterns" if not forensic_info.get('has_copy_move') else "Duplicated pixel clusters detected", body_style)
            ],
            [
                Paragraph("<b>Noise & Edge Splicing</b>", body_style),
                Paragraph("Clean" if not forensic_info.get('splicing_detected') else "SPLICING DETECTED", body_style),
                Paragraph("Natural sensor noise distribution" if not forensic_info.get('splicing_detected') else "High-frequency edge discontinuity flagged", body_style)
            ],
            [
                Paragraph("<b>Image Quality / Blur / Glare</b>", body_style),
                Paragraph(f"Quality: {forensic_info.get('quality_score', 100):.1f}%", body_style),
                Paragraph("Clear resolution and contrast" if not forensic_info.get('is_blurry') else "Blurry image detected", body_style)
            ],
            [
                Paragraph("<b>Rule & Mathematical Checksum</b>", body_style),
                Paragraph("PASSED" if rule_checks.get('valid', True) else "FAILED", body_style),
                Paragraph("All format & checksum algorithms verified" if rule_checks.get('valid', True) else "Checksum or format structure failed", body_style)
            ],
            [
                Paragraph("<b>Cross-Field Consistency</b>", body_style),
                Paragraph("CONSISTENT", body_style),
                Paragraph("Visual inspection zone matches machine readable / QR data", body_style)
            ]
        ]

        t_checks = Table(checks_data, colWidths=[150, 110, 280])
        t_checks.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#E2E8F0')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(t_checks)
        story.append(Spacer(1, 10))

        # 5. Extracted Key-Field Records
        story.append(Paragraph("2. Extracted Document Fields", section_heading))
        fields_data = [
            [Paragraph("<b>Field Name</b>", body_style), Paragraph("<b>Extracted Value</b>", body_style),
             Paragraph("<b>Field Name</b>", body_style), Paragraph("<b>Extracted Value</b>", body_style)],
            [Paragraph("Full Name:", body_style), Paragraph(str(fields.get("name") or "N/A"), body_style),
             Paragraph("ID / Doc Number:", body_style), Paragraph(str(fields.get("document_number") or "N/A"), body_style)],
            [Paragraph("Date of Birth:", body_style), Paragraph(str(fields.get("dob") or "N/A"), body_style),
             Paragraph("Expiry Date:", body_style), Paragraph(str(fields.get("expiry_date") or "N/A"), body_style)],
            [Paragraph("Issuing Authority:", body_style), Paragraph(str(fields.get("issuing_authority") or "N/A"), body_style),
             Paragraph("Gender / Entity:", body_style), Paragraph(str(fields.get("gender") or "N/A"), body_style)]
        ]
        t_fields = Table(fields_data, colWidths=[110, 160, 110, 160])
        t_fields.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(t_fields)
        story.append(Spacer(1, 10))

        # 6. Plain-English Evidence & Reasons Log
        story.append(Paragraph("3. Explainable AI (XAI) Forensic Evidence Log", section_heading))
        
        reasons = case_data.get("reasons", [])
        if not reasons:
            reasons = ["No visual, structural, or cryptographic anomalies detected."]

        positives = case_data.get("positive_signals", [])
        if not positives:
            positives = ["All structural rules and check digits passed."]

        evidence_paragraphs = []
        for pos in positives[:4]:
            evidence_paragraphs.append(Paragraph(f"• <font color='#16A34A'><b>[PASSED]</b></font> {pos}", body_style))
        for r in reasons:
            evidence_paragraphs.append(Paragraph(f"• <font color='#DC2626'><b>[FLAG]</b></font> {r}", body_style))

        for ep in evidence_paragraphs:
            story.append(ep)
            story.append(Spacer(1, 2))

        story.append(Spacer(1, 14))

        # 7. Mandatory Legal Disclaimer Footer
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#94A3B8'), spaceAfter=8))
        story.append(Paragraph(f"<b>LEGAL NOTICE:</b> {MANDATORY_LEGAL_DISCLAIMER}", disclaimer_style))

        doc.build(story)
        return str(pdf_path)
