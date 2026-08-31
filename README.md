# 🛡️ DocGuard AI: AI-Based Detection of Fake & Manipulated Official Documents

> **Smart India Hackathon (SIH) Forensic Verification & Tamper Detection System**  
> An enterprise-grade, multi-modal AI platform designed to detect visual tampering, digital forgeries, checksum/MRZ violations, and field inconsistencies across Indian and international official documents.

---

## 🏛️ System Architecture

```
                          +------------------------------------------+
                          |        Document Upload / Scanner         |
                          |      (JPG, PNG, PDF with Consent)        |
                          +--------------------+---------------------+
                                               |
                                               v
                          +--------------------+---------------------+
                          |   Quality & Preprocessing Pipeline       |
                          | (Blur, Glare, pHash Duplicate, Metadata) |
                          +--------------------+---------------------+
                                               |
                                               v
                          +--------------------+---------------------+
                          |    Document Classifier & Router          |
                          | (Passport/Visa/Aadhaar/PAN/DL/Cert/etc.) |
                          +--------------------+---------------------+
                                               |
                      +------------------------+------------------------+
                      |                        |                        |
                      v                        v                        v
         +------------+-----------+  +---------+----------+  +----------+----------+
         | Visual Forensics & ELA |  |    OCR & Field     |  | QR Code, Barcode &  |
         | - Error Level Analysis |  |     Extraction     |  |  Digital Signature  |
         | - Copy-Move Detection  |  | - Visual Zone (VIZ)|  | - UIDAI / DigiLocker |
         | - Edge / Noise Splicing|  | - MRZ Extraction   |  | - QR Payload Cross-  |
         | - Font Inconsistency   |  | - Table / Clauses  |  |   verification       |
         +------------+-----------+  +---------+----------+  +----------+----------+
                      |                        |                        |
                      +------------------------+------------------------+
                                               |
                                               v
                          +--------------------+---------------------+
                          |     Rule & Checksum Engine (XAI)         |
                          | - ICAO Doc 9303 MRZ Checksums            |
                          | - Aadhaar Verhoeff D5 Checksum           |
                          | - PAN Structure & Surname Matrix         |
                          | - Driving Licence State/Year Rules       |
                          | - Expiry & Cross-Field Consistency Check |
                          +--------------------+---------------------+
                                               |
                                               v
                          +--------------------+---------------------+
                          | Face Extraction & Matching (Consent-only)|
                          +--------------------+---------------------+
                                               |
                                               v
                          +--------------------+---------------------+
                          |     Composite Risk Scoring & XAI         |
                          |  [LOW RISK | MEDIUM RISK | HIGH RISK]    |
                          |    With Full Explainability Matrix       |
                          +--------------------+---------------------+
                                               |
                                               v
                          +--------------------+---------------------+
                          |   Officer Dashboard & Human-in-the-Loop  |
                          |   - Forensic Heatmaps & Diff Overlays    |
                          |   - Approve / Reject / Request Review    |
                          |   - Immutable Audit Log & PDF Report     |
                          +------------------------------------------+
```

---

## 🚀 Key Modules & Capabilities

### 1. Visual Forensics & Tampering Engine (`core/forensics/`)
- **Error Level Analysis (ELA)**: Resaves at calibrated JPEG quality levels and generates thermal difference heatmaps to uncover spliced text, pasted numbers, and altered photos.
- **Copy-Move & Clone Detection**: Identifies duplicated stamps, forged seal strokes, and repeated digits within the same document using feature-block matching and spatial clustering.
- **Noise Residue & Edge Splicing**: High-frequency gradient analysis detecting artificial digital pastes and mismatched sensor noise profiles.
- **Image Quality Scoring**: Laplacian blur variance estimation, specular glare detection, and resolution verification.
- **Perceptual Hashing (pHash)**: 64-bit DCT perceptual fingerprinting to detect duplicate or rotated uploads.

### 2. Document Classifier & OCR Pipeline (`core/classifier/` & `core/ocr/`)
- **Automated Classification**: Detects 8 distinct document types:
  1. *Passport* (ICAO TD3 standard)
  2. *Visa* (ICAO TD1/TD2 standard)
  3. *Aadhaar Card* (UIDAI standard)
  4. *PAN Card* (Income Tax Dept standard)
  5. *Driving Licence* (MoRTH / Parivahan standard)
  6. *Academic Certificate / Marksheet*
  7. *Property Document / Deed*
  8. *Legal Contract / Agreement*
- **Structured Field Extraction**: Extracts Visual Inspection Zone (VIZ) fields, dates, names, ID numbers, and MRZ lines with regex and spatial parsing.

### 3. Checksum & Domain-Specific Rule Engine (`core/rules/`)
- **ICAO Doc 9303 MRZ Engine**: Checksum validation with repeating [7, 3, 1] weights over Passport Number, DOB, Expiry Date, and Composite Check Digit.
- **Aadhaar Verhoeff Algorithm**: Mathematical check digit validation using dihedral $D_5$ group multiplication and permutation matrices.
- **PAN Card Validator**: Structure regex `[A-Z]{5}[0-9]{4}[A-Z]`, 4th letter entity validation, and 5th letter cross-matching with applicant surname initial.
- **Driving Licence Validator**: State/UT code format validation against India ISO codes, issue year sanity, and validity duration.
- **Cross-Field Consistency**: Cross-verifies MRZ vs printed visual text, and printed text vs decoded QR payload.

### 4. QR Code & Digital Signature Engine (`core/qr_signature/`)
- Locates and decodes UIDAI Secure QR XML/JSON and DigiLocker payloads.
- Compares QR payload against OCR printed text to catch forgeries where visual text was edited but the QR code remained untouched.

### 5. Consent-Gated Biometric Face Verification (`core/face/`)
- Automatically detects and crops the applicant portrait from identity documents.
- Performs 1:1 biometric comparison with an applicant live selfie / webcam photo using cosine similarity **strictly when explicit user consent is granted**.

### 6. Explainable AI (XAI) Composite Risk Engine (`core/risk_engine/`)
- Generates a composite risk score (0 to 100) across 6 weighted dimensions:
  - 🟢 **LOW RISK (0 - 30)**: Verified / High Confidence
  - 🟡 **MEDIUM RISK (31 - 65)**: Flagged for Verification Officer Attention
  - 🔴 **HIGH RISK (66 - 100)**: Mandatory Human Review Required
- Provides transparent bulleted evidence logs detailing all positive validation checks and flagged red flags.

### 7. Security, Cryptography & Audit Trail (`core/security/` & `database/`)
- **AES-256 GCM** authenticated encryption for document storage.
- **Role-Based Access Control (RBAC)**: `Admin`, `Verification Officer`, `Reviewer`.
- **Immutable SHA-256 Chained Audit Trail**: Logs all uploads, forensic checks, officer decisions, and PDF exports.
- **Mandatory Legal Disclaimer**:
  > *"This system provides a verification-risk assessment. Final acceptance, rejection, or legal action must be decided by an authorised human officer."*

---

## 🖥️ How to Run the Application

### 1. Launch Interactive Streamlit Forensic Dashboard
```bash
python -m streamlit run app.py
```
Open your browser at `http://localhost:8501`.

### 2. Launch FastAPI REST Backend Server
```bash
python -m uvicorn api:app --host 0.0.0.0 --port 8000 --reload
```
Interactive Swagger API documentation will be available at `http://localhost:8000/docs`.

### 3. Run Automated SIH Evaluation Benchmark (Page 6 Format)
```bash
python -c "from benchmark.run_benchmark import BenchmarkRunner; print('CSV:', BenchmarkRunner.run_benchmark())"
```
The output CSV conforming to Page 6 specification is generated at `data/sih_evaluation_benchmark.csv`.

### 4. Run Unit Test Suite
```bash
python -m unittest discover tests
```

---

## 📊 Standard SIH Benchmark Schema

| Column Name | Description | Example Values |
|---|---|---|
| `document_id` | Unique ID of document | `DOC-001` |
| `document_type` | Detected/assigned type | `Passport`, `Aadhaar`, `PAN`, `Driving_Licence` |
| `ocr_valid` | OCR text readability | `yes`, `no` |
| `expiry_valid` | Expiration check | `yes`, `no` |
| `qr_or_signature_valid`| QR/Signature validity | `yes`, `invalid`, `not_checked` |
| `field_consistent` | Cross-field match | `yes`, `no` |
| `image_quality` | Visual clarity | `good`, `fair`, `poor` |
| `visual_risk` | Tampering risk level | `low`, `medium`, `high` |
| `face_match` | Biometric match | `yes`, `no`, `not_checked` |
| `risk_level` | Final assessment tier | `LOW`, `MEDIUM`, `HIGH` |

---

## 📜 Legal & Ethical Compliance Note
In strict accordance with the Smart India Hackathon guidelines and identity data privacy regulations:
1. No real government identity documents are collected or redistributed. Safe synthetic generators are provided.
2. The AI does not automatically reject applicants or make definitive legal declarations. Final decisions remain strictly in the hands of authorized human officers.
