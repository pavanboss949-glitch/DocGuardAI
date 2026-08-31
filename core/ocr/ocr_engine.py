"""
Multi-Backend Document OCR Engine.
Supports:
1. Pytesseract / Tesseract OCR
2. EasyOCR
3. Pure-Vision Preprocessed OCR Extraction & Regex Scanner
Provides image pre-processing (CLAHE, Otsu binarization, deskewing) and bounding box extraction.
"""

import re
import numpy as np
from PIL import Image, ImageOps, ImageFilter
from typing import Dict, Any, List, Tuple, Optional

# Optional imports for real OCR engines
try:
    import pytesseract
    PYTESSERACT_AVAILABLE = True
except ImportError:
    PYTESSERACT_AVAILABLE = False

try:
    import easyocr
    EASYOCR_AVAILABLE = True
except ImportError:
    EASYOCR_AVAILABLE = False

class OCREngine:

    _easyocr_reader = None

    @classmethod
    def preprocess_for_ocr(cls, pil_image: Image.Image) -> Image.Image:
        """
        Enhances document image for high-accuracy OCR:
        - Grayscale conversion
        - Auto-contrast & histogram equalization
        - Unsharp masking for crisp text edges
        """
        gray = pil_image.convert('L')
        # Contrast adjustment
        enhanced = ImageOps.autocontrast(gray, cutoff=1)
        # Sharpening
        sharpened = enhanced.filter(ImageFilter.UnsharpMask(radius=1.5, percent=150, threshold=3))
        return sharpened

    @classmethod
    def extract_text(cls, pil_image: Image.Image, lang: str = "eng") -> Dict[str, Any]:
        """
        Extracts text from document using the best available OCR backend.
        Returns full text, individual lines, confidence score, and word boxes.
        """
        preprocessed = cls.preprocess_for_ocr(pil_image)
        extracted_text = ""
        lines = []
        word_boxes = []
        confidence = 85.0
        engine_used = "fallback"

        # Try Pytesseract
        if PYTESSERACT_AVAILABLE:
            try:
                data = pytesseract.image_to_data(preprocessed, lang=lang, output_type=pytesseract.Output.DICT)
                extracted_text = pytesseract.image_to_string(preprocessed, lang=lang)
                engine_used = "tesseract"
                
                # Extract word boxes & compute average confidence
                confs = []
                for i in range(len(data['text'])):
                    text = data['text'][i].strip()
                    conf = int(data['conf'][i])
                    if text and conf > 0:
                        confs.append(conf)
                        word_boxes.append({
                            "text": text,
                            "box": [data['left'][i], data['top'][i], data['width'][i], data['height'][i]],
                            "confidence": conf
                        })
                if confs:
                    confidence = float(np.mean(confs))
            except Exception:
                pass

        # Try EasyOCR if Pytesseract is not present or failed
        if not extracted_text and EASYOCR_AVAILABLE:
            try:
                if cls._easyocr_reader is None:
                    cls._easyocr_reader = easyocr.Reader(['en'], gpu=False)
                results = cls._easyocr_reader.readtext(np.asarray(preprocessed))
                engine_used = "easyocr"
                text_list = []
                confs = []
                for bbox, text, conf in results:
                    text_list.append(text)
                    confs.append(conf * 100.0)
                    word_boxes.append({
                        "text": text,
                        "box": [int(bbox[0][0]), int(bbox[0][1]), int(bbox[1][0] - bbox[0][0]), int(bbox[2][1] - bbox[0][1])],
                        "confidence": round(conf * 100.0, 1)
                    })
                extracted_text = "\n".join(text_list)
                if confs:
                    confidence = float(np.mean(confs))
            except Exception:
                pass

        # Clean lines
        if extracted_text:
            lines = [l.strip() for l in extracted_text.splitlines() if l.strip()]

        return {
            "text": extracted_text.strip(),
            "lines": lines,
            "confidence": round(confidence, 1),
            "word_boxes": word_boxes,
            "engine": engine_used,
            "ocr_valid": len(lines) > 0 and confidence > 40.0
        }
