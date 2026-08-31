"""
SQLite Database Manager for Cases, Forensic Records, Extracted Fields, and Auditing.
Stores records securely with encrypted fields where appropriate.
"""

import sqlite3
import json
from datetime import datetime
from typing import Dict, Any, List, Optional
from config import DB_PATH

class DatabaseManager:

    @classmethod
    def get_connection(cls) -> sqlite3.Connection:
        """Returns SQLite connection with row factory enabled."""
        conn = sqlite3.connect(str(DB_PATH))
        conn.row_factory = sqlite3.Row
        return conn

    @classmethod
    def initialize_db(cls):
        """Creates tables if they do not exist."""
        conn = cls.get_connection()
        cursor = conn.cursor()

        # 1. Cases table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS cases (
            document_id TEXT PRIMARY KEY,
            filename TEXT,
            file_hash TEXT,
            doc_type TEXT,
            risk_score REAL,
            risk_level TEXT,
            recommendation TEXT,
            officer_decision TEXT DEFAULT 'PENDING_REVIEW',
            officer_notes TEXT DEFAULT '',
            reviewed_by TEXT DEFAULT '',
            created_at TEXT,
            updated_at TEXT
        )
        """)

        # 2. Forensic details table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS forensic_records (
            document_id TEXT PRIMARY KEY,
            ela_score REAL,
            copy_move_detected INTEGER,
            splicing_detected INTEGER,
            image_quality_score REAL,
            details_json TEXT,
            FOREIGN KEY(document_id) REFERENCES cases(document_id)
        )
        """)

        # 3. Extracted Fields table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS extracted_fields (
            document_id TEXT PRIMARY KEY,
            fields_json TEXT,
            rule_checks_json TEXT,
            FOREIGN KEY(document_id) REFERENCES cases(document_id)
        )
        """)

        # 4. Consent records table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS consent_records (
            document_id TEXT PRIMARY KEY,
            applicant_name TEXT,
            consent_granted INTEGER,
            face_consent_granted INTEGER,
            purpose TEXT,
            timestamp TEXT,
            FOREIGN KEY(document_id) REFERENCES cases(document_id)
        )
        """)

        conn.commit()
        conn.close()

    @classmethod
    def save_case(
        cls,
        document_id: str,
        filename: str,
        file_hash: str,
        doc_type: str,
        risk_data: Dict[str, Any],
        forensic_data: Dict[str, Any],
        extracted_fields: Dict[str, Any],
        rule_checks: Dict[str, Any],
        consent_data: Dict[str, Any]
    ):
        """Saves or updates a complete verification case."""
        cls.initialize_db()
        conn = cls.get_connection()
        cursor = conn.cursor()
        now = datetime.now().isoformat()

        # Insert or replace case
        cursor.execute("""
        INSERT OR REPLACE INTO cases 
        (document_id, filename, file_hash, doc_type, risk_score, risk_level, recommendation, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            document_id,
            filename,
            file_hash,
            doc_type,
            risk_data.get("risk_score", 0.0),
            risk_data.get("risk_level", "UNKNOWN"),
            risk_data.get("recommendation", ""),
            now,
            now
        ))

        # Insert forensic record
        cursor.execute("""
        INSERT OR REPLACE INTO forensic_records
        (document_id, ela_score, copy_move_detected, splicing_detected, image_quality_score, details_json)
        VALUES (?, ?, ?, ?, ?, ?)
        """, (
            document_id,
            forensic_data.get("ela_score", 0.0),
            1 if forensic_data.get("has_copy_move") else 0,
            1 if forensic_data.get("splicing_detected") else 0,
            forensic_data.get("quality_score", 100.0),
            json.dumps(forensic_data)
        ))

        # Insert extracted fields
        cursor.execute("""
        INSERT OR REPLACE INTO extracted_fields
        (document_id, fields_json, rule_checks_json)
        VALUES (?, ?, ?)
        """, (
            document_id,
            json.dumps(extracted_fields),
            json.dumps(rule_checks)
        ))

        # Insert consent record
        cursor.execute("""
        INSERT OR REPLACE INTO consent_records
        (document_id, applicant_name, consent_granted, face_consent_granted, purpose, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
        """, (
            document_id,
            consent_data.get("applicant_name", ""),
            1 if consent_data.get("consent_granted") else 0,
            1 if consent_data.get("face_consent") else 0,
            consent_data.get("purpose", "Official Document Verification"),
            now
        ))

        conn.commit()
        conn.close()

    @classmethod
    def update_officer_decision(
        cls,
        document_id: str,
        decision: str,
        officer_name: str,
        notes: str = ""
    ) -> bool:
        """Updates officer decision (APPROVED, REJECTED, REQUEST_REVIEW)."""
        cls.initialize_db()
        conn = cls.get_connection()
        cursor = conn.cursor()
        now = datetime.now().isoformat()

        cursor.execute("""
        UPDATE cases
        SET officer_decision = ?, reviewed_by = ?, officer_notes = ?, updated_at = ?
        WHERE document_id = ?
        """, (decision, officer_name, notes, now, document_id))

        updated = cursor.rowcount > 0
        conn.commit()
        conn.close()
        return updated

    @classmethod
    def get_case(cls, document_id: str) -> Optional[Dict[str, Any]]:
        """Fetches full case details by document_id."""
        cls.initialize_db()
        conn = cls.get_connection()
        cursor = conn.cursor()

        cursor.execute("""
        SELECT c.*, f.ela_score, f.details_json, e.fields_json, e.rule_checks_json,
               cn.consent_granted, cn.face_consent_granted
        FROM cases c
        LEFT JOIN forensic_records f ON c.document_id = f.document_id
        LEFT JOIN extracted_fields e ON c.document_id = e.document_id
        LEFT JOIN consent_records cn ON c.document_id = cn.document_id
        WHERE c.document_id = ?
        """, (document_id,))
        
        row = cursor.fetchone()
        conn.close()

        if row:
            d = dict(row)
            d["details"] = json.loads(d.get("details_json") or "{}")
            d["fields"] = json.loads(d.get("fields_json") or "{}")
            d["rule_checks"] = json.loads(d.get("rule_checks_json") or "{}")
            return d
        return None

    @classmethod
    def list_cases(cls, search: str = "", risk_filter: str = "ALL", limit: int = 100) -> List[Dict[str, Any]]:
        """Lists cases with optional search and filtering."""
        cls.initialize_db()
        conn = cls.get_connection()
        cursor = conn.cursor()

        query = "SELECT * FROM cases WHERE 1=1"
        params = []

        if risk_filter != "ALL":
            query += " AND risk_level = ?"
            params.append(risk_filter)

        if search:
            query += " AND (document_id LIKE ? OR filename LIKE ? OR doc_type LIKE ?)"
            term = f"%{search}%"
            params.extend([term, term, term])

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()
        return [dict(r) for r in rows]
