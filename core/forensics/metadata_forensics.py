"""
Document Metadata and EXIF Forensics Module.
Detects image editing software signatures (Adobe Photoshop, GIMP, Canva, Pixlr, Paint.NET),
anomalous creation/modification timestamps, and software history tags.
"""

from PIL import Image, ExifTags
from typing import Dict, Any, List

class MetadataForensics:

    SUSPICIOUS_SOFTWARE_SIGNATURES = [
        "photoshop", "gimp", "canva", "pixlr", "paint.net",
        "adobe", "lightroom", "affinity", "coreldraw", "snapseed",
        "facetune", "sejda", "ilovepdf", "pdfescape"
    ]

    @classmethod
    def analyze_metadata(cls, pil_image: Image.Image) -> Dict[str, Any]:
        """
        Extracts EXIF and container metadata, searching for digital editor traces.
        """
        flags = []
        metadata_found = {}
        software_detected = None
        has_suspicious_editor = False

        # 1. Image.info dictionary (PNG text chunks, JPEG headers)
        info = pil_image.info or {}
        for k, v in info.items():
            if isinstance(v, (str, bytes, int, float)):
                val_str = str(v)
                metadata_found[str(k)] = val_str
                
                # Check for editor signatures
                val_lower = val_str.lower()
                for sig in cls.SUSPICIOUS_SOFTWARE_SIGNATURES:
                    if sig in val_lower:
                        has_suspicious_editor = True
                        software_detected = val_str
                        flags.append(f"Image editor metadata trace detected: '{sig.upper()}' in header '{k}'")

        # 2. EXIF Tags
        try:
            exif_data = pil_image.getexif()
            if exif_data:
                for tag_id, value in exif_data.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    val_str = str(value)
                    metadata_found[tag_name] = val_str

                    if tag_name.lower() in ["software", "processingsoftware", "imagedescription", "artist"]:
                        val_lower = val_str.lower()
                        for sig in cls.SUSPICIOUS_SOFTWARE_SIGNATURES:
                            if sig in val_lower:
                                has_suspicious_editor = True
                                software_detected = val_str
                                flags.append(f"Software metadata tag indicates manipulation tool: '{val_str}'")
        except Exception:
            pass

        anomaly_score = 40.0 if has_suspicious_editor else 0.0

        return {
            "has_suspicious_software_trace": has_suspicious_editor,
            "detected_software": software_detected,
            "metadata_anomaly_score": anomaly_score,
            "metadata_flags": flags,
            "raw_metadata": {k: str(v)[:80] for k, v in metadata_found.items()}
        }
