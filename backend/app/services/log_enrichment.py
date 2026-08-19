import re
from typing import Tuple, Optional


class LogEnrichmentService:
    """Data cleaning, status normalization, action normalization, and event taxonomy categorization."""

    @staticmethod
    def clean_string(val: Optional[str]) -> Optional[str]:
        """Trim whitespace and convert empty/blank strings to None."""
        if val is None:
            return None
        cleaned = str(val).strip()
        return cleaned if cleaned != "" else None

    @staticmethod
    def clean_status(val: Optional[str]) -> str:
        """Normalize status variations into controlled 'success' or 'failure' values."""
        if val is None:
            return "unknown"
        val_clean = str(val).strip().lower()

        if val_clean in {"success", "successful", "succeeded", "ok", "allowed", "allow", "200", "0", "true"}:
            return "success"
        if val_clean in {"failed", "failure", "fail", "false", "denied", "deny", "blocked", "error", "401", "403", "1"}:
            return "failure"
        if val_clean in {"pending", "processing"}:
            return "pending"
        return val_clean

    @staticmethod
    def normalize_action(action: Optional[str], event_type: Optional[str], message: Optional[str]) -> str:
        """Standardize action strings into clean snake_case keywords."""
        candidate = action or event_type or message or "unknown"
        candidate_str = str(candidate).strip().lower()

        # Regex replacements for common spacing/hyphen patterns
        candidate_str = re.sub(r"[\s\-\.]+", "_", candidate_str)

        # Keyword mapping
        if "login" in candidate_str or "signin" in candidate_str or "auth" in candidate_str:
            return "login"
        if "logout" in candidate_str or "signout" in candidate_str:
            return "logout"
        if "password_change" in candidate_str or "change_password" in candidate_str or "pwd_change" in candidate_str:
            return "password_change"
        if "grant" in candidate_str or "add_role" in candidate_str or "assign" in candidate_str:
            return "privilege_grant"
        if "revoke" in candidate_str or "remove_role" in candidate_str:
            return "privilege_revoke"
        if "create" in candidate_str or "add_user" in candidate_str or "account_creation" in candidate_str:
            return "create_user"
        if "delete" in candidate_str or "remove_user" in candidate_str:
            return "delete_user"
        if "read" in candidate_str or "access" in candidate_str or "open" in candidate_str:
            return "read"
        if "download" in candidate_str:
            return "download"
        if "write" in candidate_str or "modify" in candidate_str or "update" in candidate_str:
            return "write"
        if "connect" in candidate_str or "allow" in candidate_str or "traffic" in candidate_str:
            return "connect"

        return candidate_str[:100]

    @staticmethod
    def categorize_event(
        event_type: Optional[str],
        action: Optional[str],
        message: Optional[str],
        source: Optional[str],
        normalized_status: str,
    ) -> Tuple[str, str]:
        """
        Categorize security event into taxonomy category and subcategory.
        Returns: (event_category, event_subcategory)
        Categories: authentication, authorization, network, file_access, process, account_management, system, configuration, unknown
        """
        text = f"{event_type or ''} {action or ''} {message or ''} {source or ''}".lower()

        # 1. Authentication
        if any(k in text for k in ["login", "logout", "auth", "sign_in", "sign_out", "password_change", "credential", "sshd", "mfa"]):
            cat = "authentication"
            if "logout" in text or "signout" in text:
                sub = "logout"
            elif "password" in text:
                sub = "password_change"
            elif normalized_status == "failure" or "fail" in text:
                sub = "login_failure"
            elif normalized_status == "success" or "success" in text:
                sub = "login_success"
            else:
                sub = "login"
            return cat, sub

        # 2. Account Management
        if any(k in text for k in ["create_user", "user_created", "account_creation", "account_creation", "user_deleted", "account_locked"]):
            cat = "account_management"
            if "create" in text:
                sub = "user_created"
            elif "delete" in text or "remove" in text:
                sub = "user_deleted"
            elif "lock" in text:
                sub = "account_locked"
            else:
                sub = "account_creation"
            return cat, sub

        # 3. Authorization
        if any(k in text for k in ["privilege", "role", "grant", "revoke", "permission", "group_modify", "escalation"]):
            cat = "authorization"
            if "revoke" in text or "remove" in text:
                sub = "privilege_revoke"
            elif "permission" in text or "group" in text:
                sub = "permission_change"
            else:
                sub = "privilege_grant"
            return cat, sub

        # 4. File Access
        if any(k in text for k in ["file", "document", "read", "download", "archive", "pdf", "zip", "write", "delete_file"]):
            cat = "file_access"
            if "download" in text:
                sub = "download"
            elif "delete" in text or "remove" in text:
                sub = "delete"
            elif "write" in text or "modify" in text:
                sub = "write"
            else:
                sub = "read"
            return cat, sub

        # 5. Network
        if any(k in text for k in ["network", "connection", "firewall", "port", "dns", "proxy", "traffic", "tls", "outbound", "inbound"]):
            cat = "network"
            if "firewall" in text or "fw" in text:
                sub = "firewall"
            elif "dns" in text:
                sub = "dns"
            elif "port" in text:
                sub = "port_activity"
            else:
                sub = "connection"
            return cat, sub

        # 6. Process
        if any(k in text for k in ["process", "exec", "spawn", "cmd", "task"]):
            cat = "process"
            if "stop" in text or "kill" in text:
                sub = "stopped"
            else:
                sub = "started"
            return cat, sub

        # 7. System
        if any(k in text for k in ["system", "syslog", "audit", "kernel", "boot", "service"]):
            cat = "system"
            return cat, "audit"

        # 8. Configuration
        if any(k in text for k in ["config", "setting", "policy"]):
            cat = "configuration"
            return cat, "policy_change"

        return "unknown", "general"
