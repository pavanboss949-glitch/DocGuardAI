"""
QR Code & Barcode Detection and Payload Decoder Engine.
Supports:
- UIDAI Secure QR / e-KYC Offline XML/JSON
- DigiLocker Issued Document QR Codes
- Generic Barcodes / QR Payload Extraction
"""

import json
import re
import numpy as np
from PIL import Image
from typing import Dict, Any, Optional

try:
    import cv2
    OPENCV_AVAILABLE = True
except ImportError:
    OPENCV_AVAILABLE = False

try:
    from pyzbar.pyzbar import decode as pyzbar_decode
    PYZBAR_AVAILABLE = True
except ImportError:
    PYZBAR_AVAILABLE = False

class QRCodeEngine:

    @classmethod
    def detect_and_decode(cls, pil_image: Image.Image) -> Dict[str, Any]:
        """
        Locates and decodes any QR code or 2D barcode present in the document image.
        """
        np_img = np.asarray(pil_image.convert('RGB'))
        decoded_text = ""
        qr_bbox = []
        qr_found = False

        # Try pyzbar first
        if PYZBAR_AVAILABLE:
            try:
                results = pyzbar_decode(np_img)
                if results:
                    decoded_text = results[0].data.decode('utf-8', errors='ignore')
                    rect = results[0].rect
                    qr_bbox = [rect.left, rect.top, rect.width, rect.height]
                    qr_found = True
            except Exception:
                pass

        # Try OpenCV QRCodeDetector if pyzbar did not find anything
        if not qr_found and OPENCV_AVAILABLE:
            try:
                detector = cv2.QRCodeDetector()
                data, points, _ = detector.detectAndDecode(np_img)
                if data:
                    decoded_text = data
                    qr_found = True
                    if points is not None and len(points) > 0:
                        pts = points[0]
                        min_x, min_y = int(np.min(pts[:, 0])), int(np.min(pts[:, 1]))
                        max_x, max_y = int(np.max(pts[:, 0])), int(np.max(pts[:, 1]))
                        qr_bbox = [min_x, min_y, max_x - min_x, max_y - min_y]
            except Exception:
                pass

        # Parse extracted payload
        parsed_payload = cls._parse_payload(decoded_text) if qr_found else {}

        return {
            "qr_present": qr_found,
            "raw_payload": decoded_text,
            "bbox": qr_bbox,
            "payload_data": parsed_payload,
            "is_digitally_signed": parsed_payload.get("is_signed", False),
            "payload_type": parsed_payload.get("payload_type", "UNKNOWN" if not qr_found else "GENERIC_TEXT")
        }

    @classmethod
    def _parse_payload(cls, raw_data: str) -> Dict[str, Any]:
        """
        Parses payload data for Aadhaar Secure QR or DigiLocker JSON/XML formats.
        """
        if not raw_data:
            return {}

        result = {
            "name": "",
            "document_number": "",
            "dob": "",
            "gender": "",
            "pincode": "",
            "is_signed": False,
            "payload_type": "GENERIC_TEXT"
        }

        # Check if JSON
        try:
            js = json.loads(raw_data)
            result["payload_type"] = "DIGILOCKER_JSON"
            result["name"] = js.get("name") or js.get("applicant_name", "")
            result["document_number"] = js.get("doc_no") or js.get("id_number", "")
            result["dob"] = js.get("dob", "")
            result["gender"] = js.get("gender", "")
            result["is_signed"] = bool(js.get("signature") or js.get("signed"))
            return result
        except Exception:
            pass

        # Check if XML (e.g. UIDAI Secure QR XML string)
        if "<PrintLetterBarcodeData" in raw_data or "uid=" in raw_data:
            result["payload_type"] = "UIDAI_SECURE_QR"
            result["is_signed"] = True

            uid_match = re.search(r'uid="([^"]+)"', raw_data)
            if uid_match:
                result["document_number"] = uid_match.group(1)

            name_match = re.search(r'name="([^"]+)"', raw_data)
            if name_match:
                result["name"] = name_match.group(1)

            dob_match = re.search(r'dob="([^"]+)"', raw_data) or re.search(r'yob="([^"]+)"', raw_data)
            if dob_match:
                result["dob"] = dob_match.group(1)

            gender_match = re.search(r'gender="([^"]+)"', raw_data)
            if gender_match:
                result["gender"] = gender_match.group(1)

            pc_match = re.search(r'pc="([^"]+)"', raw_data)
            if pc_match:
                result["pincode"] = pc_match.group(1)

            return result

        # Check if URL / Verification Link
        if raw_data.startswith("http://") or raw_data.startswith("https://"):
            result["payload_type"] = "VERIFICATION_URL"
            result["url"] = raw_data
            return result

        return result
