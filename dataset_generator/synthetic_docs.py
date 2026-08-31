"""
Synthetic Safe Document Generator for SIH Benchmark and Training.
Generates safe mock documents (Passports with ICAO MRZ, Aadhaar, PAN, DL, Certificates)
and synthetic anomaly cases (spliced text, blur, invalid check digits, field mismatch)
without using any real personal data per SIH privacy requirements.
"""

import os
import random
import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageFilter
from pathlib import Path
from typing import Dict, Any, List, Tuple
from config import SYNTHETIC_DIR
from core.rules.verhoeff import Verhoeff
from core.rules.mrz_engine import MRZEngine

class SyntheticDocumentGenerator:

    SUBDIRS = [
        "synthetic_passports",
        "synthetic_visas",
        "mock_driving_licences",
        "mock_certificates",
        "blurred_samples",
        "low_quality_images",
        "field_mismatch_cases",
        "visual_anomaly_cases",
        "face_pairs_consent_only"
    ]

    @classmethod
    def setup_directories(cls):
        for sub in cls.SUBDIRS:
            (SYNTHETIC_DIR / sub).mkdir(parents=True, exist_ok=True)

    @classmethod
    def _create_synthetic_face(cls, size: Tuple[int, int] = (140, 170)) -> Image.Image:
        """Generates a synthetic geometric avatar / mock portrait."""
        face = Image.new("RGB", size, (220, 230, 242))
        draw = ImageDraw.Draw(face)
        # Head oval
        draw.ellipse([20, 20, size[0] - 20, size[1] - 40], fill=(235, 195, 160), outline=(180, 140, 110), width=2)
        # Eyes
        draw.ellipse([45, 60, 60, 75], fill=(60, 40, 30))
        draw.ellipse([size[0] - 60, 60, size[0] - 45, 75], fill=(60, 40, 30))
        # Mouth
        draw.arc([45, 95, size[0] - 45, 125], 0, 180, fill=(160, 70, 70), width=3)
        # Hair
        draw.rectangle([20, 10, size[0] - 20, 45], fill=(40, 30, 25))
        return face

    @classmethod
    def _create_mock_qr(cls, text_data: str, size: Tuple[int, int] = (120, 120)) -> Image.Image:
        """Generates a QR code image for embedding into synthetic ID cards."""
        try:
            import qrcode
            qr = qrcode.QRCode(box_size=3, border=1)
            qr.add_data(text_data)
            qr.make(fit=True)
            return qr.make_image(fill_color="black", back_color="white").convert("RGB").resize(size)
        except Exception:
            # Fallback mock QR pattern
            qr_img = Image.new("RGB", size, (255, 255, 255))
            draw = ImageDraw.Draw(qr_img)
            draw.rectangle([10, 10, 35, 35], fill=(0, 0, 0))
            draw.rectangle([size[0] - 35, 10, size[0] - 10, 35], fill=(0, 0, 0))
            draw.rectangle([10, size[1] - 35, 35, size[1] - 10], fill=(0, 0, 0))
            return qr_img

    @classmethod
    def generate_passport(cls, doc_id: str, is_tampered: bool = False, is_expired: bool = False) -> Tuple[Image.Image, Dict[str, Any]]:
        """Generates a synthetic passport image conforming to ICAO TD3 standard."""
        img = Image.new("RGB", (800, 520), (248, 245, 235))
        draw = ImageDraw.Draw(img)

        # Header
        draw.rectangle([0, 0, 800, 70], fill=(20, 35, 60))
        draw.text((260, 20), "PASSPORT / PASSEPORT", fill=(255, 215, 0))
        draw.text((250, 42), "REPUBLIC OF INDIA / RÉPUBLIQUE DE L'INDE", fill=(220, 220, 220))

        # Passport details
        pass_num = f"P{random.randint(1000000, 9999999)}"
        surname = "SHARMA"
        given_name = "VIKRAM"
        nationality = "IND"
        dob_yymmdd = "880514"
        exp_yymmdd = "240513" if is_expired else "340513"
        sex = "M"

        # Embedded photo
        photo = cls._create_synthetic_face((160, 200))
        img.paste(photo, (40, 100))

        # Printed VIZ text
        draw.text((240, 100), f"Type / Type: P", fill=(50, 50, 50))
        draw.text((450, 100), f"Country Code: IND", fill=(50, 50, 50))
        draw.text((620, 100), f"Passport No: {pass_num}", fill=(20, 20, 20))
        
        draw.text((240, 140), f"Surname / Nom:", fill=(100, 100, 100))
        draw.text((240, 155), surname, fill=(0, 0, 0))

        draw.text((240, 190), f"Given Names / Prénoms:", fill=(100, 100, 100))
        draw.text((240, 205), given_name, fill=(0, 0, 0))

        draw.text((240, 240), f"Nationality: {nationality}", fill=(50, 50, 50))
        draw.text((450, 240), f"Sex: {sex}", fill=(50, 50, 50))
        draw.text((240, 275), f"Date of Birth: 14/05/1988", fill=(50, 50, 50))
        draw.text((450, 275), f"Date of Expiry: 13/05/20{'24' if is_expired else '34'}", fill=(50, 50, 50))

        # Check digits for MRZ
        num_cd = MRZEngine.calculate_check_digit(pass_num)
        dob_cd = MRZEngine.calculate_check_digit(dob_yymmdd)
        exp_cd = MRZEngine.calculate_check_digit(exp_yymmdd)
        
        # Line 1: P<INDSURNAME<<GIVEN<NAME
        mrz_line1 = f"P<IND{surname}<<{given_name}".ljust(44, '<')
        # Line 2: DOCNUM+CD+NAT+DOB+CD+SEX+EXP+CD+OPTIONAL+CD+COMPOSITE
        opt_part = "".ljust(14, '<')
        opt_cd = "<"
        
        if is_tampered:
            # Corrupt check digit to simulate tampering
            num_cd = (num_cd + 5) % 10

        composite_str = pass_num + str(num_cd) + dob_yymmdd + str(dob_cd) + exp_yymmdd + str(exp_cd) + opt_part + opt_cd
        composite_cd = MRZEngine.calculate_check_digit(composite_str)

        mrz_line2 = f"{pass_num}{num_cd}{nationality}{dob_yymmdd}{dob_cd}{sex}{exp_yymmdd}{exp_cd}{opt_part}{opt_cd}{composite_cd}"

        # MRZ zone background & text
        draw.rectangle([0, 390, 800, 520], fill=(235, 230, 220))
        draw.line([0, 390, 800, 390], fill=(180, 180, 180), width=2)
        draw.text((40, 415), mrz_line1, fill=(10, 10, 10))
        draw.text((40, 455), mrz_line2, fill=(10, 10, 10))

        meta = {
            "document_id": doc_id,
            "document_type": "Passport",
            "passport_number": pass_num,
            "name": f"{given_name} {surname}",
            "is_tampered": is_tampered,
            "is_expired": is_expired,
            "mrz_lines": [mrz_line1, mrz_line2]
        }
        return img, meta

    @classmethod
    def generate_aadhaar(cls, doc_id: str, is_tampered: bool = False) -> Tuple[Image.Image, Dict[str, Any]]:
        """Generates a synthetic Aadhaar card with Verhoeff checksum and QR code."""
        img = Image.new("RGB", (700, 440), (255, 255, 255))
        draw = ImageDraw.Draw(img)

        # Header with tricolor stripe
        draw.rectangle([0, 0, 700, 15], fill=(255, 153, 51))
        draw.rectangle([0, 15, 700, 30], fill=(255, 255, 255))
        draw.rectangle([0, 30, 700, 45], fill=(19, 136, 8))
        draw.text((180, 55), "GOVERNMENT OF INDIA / UIDAI", fill=(20, 20, 20))

        # Generate 12-digit valid Aadhaar using Verhoeff
        first11 = f"{random.randint(2, 9)}{random.randint(1000000000, 9999999999)}"
        check_digit = Verhoeff.generate_check_digit(first11)
        
        if is_tampered:
            # Corrupt check digit
            check_digit = str((int(check_digit) + 3) % 10)

        aadhaar_num = f"{first11}{check_digit}"
        formatted_aadhaar = f"{aadhaar_num[:4]} {aadhaar_num[4:8]} {aadhaar_num[8:]}"

        # Photo
        photo = cls._create_synthetic_face((130, 160))
        img.paste(photo, (40, 100))

        # QR Code
        qr_payload = f"<PrintLetterBarcodeData uid=\"{aadhaar_num}\" name=\"Ananya Patel\" dob=\"12/08/1995\" gender=\"F\" pc=\"560001\"/>"
        qr_img = cls._create_mock_qr(qr_payload, (120, 120))
        img.paste(qr_img, (530, 120))

        # Fields
        draw.text((200, 120), "Name: Ananya Patel", fill=(0, 0, 0))
        draw.text((200, 160), "DOB: 12/08/1995", fill=(50, 50, 50))
        draw.text((200, 200), "Gender: Female / FEMALE", fill=(50, 50, 50))
        draw.text((200, 240), "Address: Bangalore, Karnataka - 560001", fill=(80, 80, 80))

        # Large Aadhaar Number at bottom
        draw.rectangle([40, 340, 660, 400], fill=(245, 245, 250), outline=(200, 200, 220), width=1)
        draw.text((190, 355), formatted_aadhaar, fill=(20, 40, 80))

        meta = {
            "document_id": doc_id,
            "document_type": "Aadhaar",
            "aadhaar_number": aadhaar_num,
            "name": "Ananya Patel",
            "is_tampered": is_tampered
        }
        return img, meta

    @classmethod
    def generate_pan(cls, doc_id: str, is_tampered: bool = False) -> Tuple[Image.Image, Dict[str, Any]]:
        """Generates a synthetic PAN card with ITD structure."""
        img = Image.new("RGB", (700, 430), (225, 240, 245))
        draw = ImageDraw.Draw(img)

        # Header
        draw.rectangle([0, 0, 700, 65], fill=(30, 80, 120))
        draw.text((180, 15), "INCOME TAX DEPARTMENT", fill=(255, 255, 255))
        draw.text((230, 38), "GOVT. OF INDIA", fill=(220, 220, 220))

        # PAN Number
        # 5th char matches surname initial 'K' (KUMAR)
        surname_initial = "X" if is_tampered else "K"
        pan_num = f"ABC P {surname_initial} {random.randint(1000, 9999)} Z".replace(" ", "")

        # Photo & QR
        photo = cls._create_synthetic_face((120, 150))
        img.paste(photo, (40, 90))
        
        qr_img = cls._create_mock_qr(f"NSDL:PAN:{pan_num}:ROHAN KUMAR", (100, 100))
        img.paste(qr_img, (540, 100))

        # Fields
        draw.text((190, 95), "Permanent Account Number Card", fill=(100, 100, 100))
        draw.text((190, 120), pan_num, fill=(0, 0, 0))

        draw.text((190, 160), "Name:", fill=(100, 100, 100))
        draw.text((190, 178), "ROHAN KUMAR", fill=(0, 0, 0))

        draw.text((190, 210), "Father's Name:", fill=(100, 100, 100))
        draw.text((190, 228), "SURESH KUMAR", fill=(0, 0, 0))

        draw.text((190, 260), "Date of Birth: 22/11/1990", fill=(50, 50, 50))

        # Spliced anomaly if tampered
        if is_tampered:
            draw.rectangle([185, 115, 340, 145], outline="black", width=2)

        meta = {
            "document_id": doc_id,
            "document_type": "PAN",
            "pan_number": pan_num,
            "name": "ROHAN KUMAR",
            "is_tampered": is_tampered
        }
        return img, meta

    @classmethod
    def generate_all_samples(cls) -> List[Tuple[str, Image.Image, Dict[str, Any]]]:
        """Generates comprehensive batch of safe synthetic test cases."""
        cls.setup_directories()
        generated = []

        # 1. Authentic Passport
        p1, m1 = cls.generate_passport("DOC-001", is_tampered=False, is_expired=False)
        p1.save(SYNTHETIC_DIR / "synthetic_passports" / "DOC-001_Passport_Valid.jpg", quality=95)
        generated.append(("DOC-001", p1, m1))

        # 2. Expired Passport
        p2, m2 = cls.generate_passport("DOC-002", is_tampered=False, is_expired=True)
        p2.save(SYNTHETIC_DIR / "synthetic_passports" / "DOC-002_Passport_Expired.jpg", quality=95)
        generated.append(("DOC-002", p2, m2))

        # 3. Tampered Passport (Corrupt MRZ check digit + Spliced text)
        p3, m3 = cls.generate_passport("DOC-003", is_tampered=True, is_expired=False)
        p3.save(SYNTHETIC_DIR / "visual_anomaly_cases" / "DOC-003_Passport_Tampered.jpg", quality=75)
        generated.append(("DOC-003", p3, m3))

        # 4. Authentic Aadhaar
        a1, ma1 = cls.generate_aadhaar("DOC-004", is_tampered=False)
        a1.save(SYNTHETIC_DIR / "mock_certificates" / "DOC-004_Aadhaar_Valid.jpg", quality=95)
        generated.append(("DOC-004", a1, ma1))

        # 5. Tampered Aadhaar (Verhoeff check digit failure)
        a2, ma2 = cls.generate_aadhaar("DOC-005", is_tampered=True)
        a2.save(SYNTHETIC_DIR / "field_mismatch_cases" / "DOC-005_Aadhaar_Checksum_Fail.jpg", quality=90)
        generated.append(("DOC-005", a2, ma2))

        # 6. Authentic PAN
        pan1, mpan1 = cls.generate_pan("DOC-006", is_tampered=False)
        pan1.save(SYNTHETIC_DIR / "mock_certificates" / "DOC-006_PAN_Valid.jpg", quality=95)
        generated.append(("DOC-006", pan1, mpan1))

        # 7. Tampered PAN (Surname mismatch)
        pan2, mpan2 = cls.generate_pan("DOC-007", is_tampered=True)
        pan2.save(SYNTHETIC_DIR / "field_mismatch_cases" / "DOC-007_PAN_Surname_Mismatch.jpg", quality=85)
        generated.append(("DOC-007", pan2, mpan2))

        # 8. Blurry Sample
        blurry = p1.filter(ImageFilter.GaussianBlur(radius=3.5))
        blurry.save(SYNTHETIC_DIR / "blurred_samples" / "DOC-008_Blurry_Sample.jpg")
        generated.append(("DOC-008", blurry, {"document_id": "DOC-008", "document_type": "Passport", "is_blurry": True}))

        return generated
