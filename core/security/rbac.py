"""
Role-Based Access Control (RBAC) Engine.
Roles:
1. Admin: Full configuration, user management, audit review, data purge.
2. Verification Officer: Perform document analysis, verify claims, review flags, Approve/Reject.
3. Reviewer: Read-only access to view cases, audit logs, and export PDF reports.
"""

from typing import Dict, List, Set
from config import ROLES

class RBACManager:

    PERMISSIONS: Dict[str, Set[str]] = {
        ROLES["ADMIN"]: {
            "upload_document",
            "perform_forensics",
            "view_risk_assessment",
            "officer_decision",
            "export_pdf_report",
            "view_audit_logs",
            "purge_data",
            "manage_users"
        },
        ROLES["OFFICER"]: {
            "upload_document",
            "perform_forensics",
            "view_risk_assessment",
            "officer_decision",
            "export_pdf_report",
            "view_audit_logs"
        },
        ROLES["REVIEWER"]: {
            "view_risk_assessment",
            "export_pdf_report",
            "view_audit_logs"
        }
    }

    @classmethod
    def has_permission(cls, role: str, permission: str) -> bool:
        """Checks if a user role is permitted to perform the specified action."""
        allowed = cls.PERMISSIONS.get(role, set())
        return permission in allowed

    @classmethod
    def get_role_permissions(cls, role: str) -> List[str]:
        """Returns sorted list of permissions for a role."""
        return sorted(list(cls.PERMISSIONS.get(role, set())))
