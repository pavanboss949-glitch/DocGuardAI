"""
Immutable Audit Trail Logger with Cryptographic Chaining.
Records every document upload, forensic inspection, officer decision, and report export.
"""

import json
import hashlib
from datetime import datetime
from typing import Dict, Any, List, Optional
from config import AUDIT_LOG_PATH

class AuditLogger:
    
    _last_hash = "0" * 64

    @classmethod
    def log_event(
        cls,
        action: str,
        actor: str,
        role: str,
        document_id: str,
        details: Dict[str, Any],
        status: str = "SUCCESS"
    ) -> Dict[str, Any]:
        """
        Appends an event to the audit trail with SHA-256 integrity hash chaining.
        """
        timestamp = datetime.now().isoformat()
        
        event_payload = {
            "timestamp": timestamp,
            "action": action,
            "actor": actor,
            "role": role,
            "document_id": document_id,
            "status": status,
            "details": details,
            "prev_hash": cls._last_hash
        }

        # Calculate current entry hash
        serialized = json.dumps(event_payload, sort_keys=True)
        entry_hash = hashlib.sha256(serialized.encode('utf-8')).hexdigest()
        event_payload["entry_hash"] = entry_hash
        cls._last_hash = entry_hash

        # Write to log file
        try:
            with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(event_payload) + "\n")
        except Exception:
            pass

        return event_payload

    @classmethod
    def read_audit_logs(cls, limit: int = 100) -> List[Dict[str, Any]]:
        """Reads recent audit logs in reverse chronological order."""
        if not AUDIT_LOG_PATH.exists():
            return []
        
        logs = []
        try:
            with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        logs.append(json.loads(line.strip()))
        except Exception:
            pass

        return list(reversed(logs))[:limit]
