from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from app.models.security_test_run import SecurityTestRun
from app.models.security_finding import SecurityFinding
from app.core.config import settings
from app.core.security import hash_password, verify_password, validate_password_policy, create_access_token, decode_access_token
from app.services.auth.rbac_initializer import seed_rbac_permissions
from app.services.auth.auth_service import AuthService
from app.services.threat_intel.ioc_extractor import IOCExtractor
from app.services.response.recommendation_validator import RecommendationValidator
from app.services.response.action_registry import ACTION_REGISTRY


def utc_now():
    return datetime.now(timezone.utc)


class SecurityTestingService:
    """Service executing safe automated security checks and recording security findings."""

    @classmethod
    def run_security_test_suite(
        cls,
        db: Session,
        environment: str = "test",
    ) -> SecurityTestRun:
        """Execute automated security checks and persist findings."""
        if environment.lower() in {"production", "prod"} or settings.SECURITY_TEST_ENVIRONMENT.lower() in {"production", "prod"}:
            raise ValueError("Security test suite cannot execute against production environment.")

        seed_rbac_permissions(db)
        start_time = utc_now()

        test_run = SecurityTestRun(
            started_at=start_time,
            environment=environment,
            total_tests=0,
            passed_tests=0,
            failed_tests=0,
            skipped_tests=0,
            critical_failures=0,
            score=100.0,
            created_at=start_time,
        )
        db.add(test_run)
        db.commit()
        db.refresh(test_run)

        findings: List[SecurityFinding] = []

        def record_check(test_name: str, passed: bool, severity: str, category: str, description: str, endpoint: str = None, evidence: dict = None):
            test_run.total_tests += 1
            if passed:
                test_run.passed_tests += 1
            else:
                test_run.failed_tests += 1
                if severity.lower() == "critical":
                    test_run.critical_failures += 1

                finding = SecurityFinding(
                    test_run_id=test_run.id,
                    title=test_name,
                    severity=severity.lower(),
                    category=category.lower(),
                    description=description,
                    endpoint=endpoint,
                    status="open",
                    evidence=evidence or {},
                    created_at=utc_now(),
                )
                db.add(finding)
                findings.append(finding)

        # -------------------------------------------------------------
        # 1. Authentication & Password Security Checks
        # -------------------------------------------------------------
        try:
            pwd_hash = hash_password("SuperSecretPassword123!")
            is_valid_pwd = verify_password("SuperSecretPassword123!", pwd_hash)
            is_non_plaintext = (pwd_hash != "SuperSecretPassword123!")
            record_check(
                "Password Hashing Integrity Check",
                passed=(is_valid_pwd and is_non_plaintext),
                severity="critical",
                category="authentication",
                description="Verify passwords are non-plaintext and properly hashed using bcrypt/PBKDF2.",
                endpoint="/api/auth/login",
            )
        except Exception as err:
            record_check("Password Hashing Integrity Check", False, "critical", "authentication", str(err))

        try:
            short_pwd_failed = False
            try:
                validate_password_policy("short")
            except ValueError:
                short_pwd_failed = True
            record_check(
                "Password Minimum Length Policy Enforcement",
                passed=short_pwd_failed,
                severity="medium",
                category="authentication",
                description="Verify passwords shorter than 12 characters are rejected.",
                endpoint="/api/auth/register",
            )
        except Exception as err:
            record_check("Password Minimum Length Policy Enforcement", False, "medium", "authentication", str(err))

        # -------------------------------------------------------------
        # 2. Threat Intelligence Privacy Filtering Checks
        # -------------------------------------------------------------
        try:
            priv_ip_blocked = IOCExtractor.is_private_ip("192.168.1.10") and IOCExtractor.is_private_ip("10.0.0.5") and IOCExtractor.is_private_ip("127.0.0.1")
            pub_ip_allowed = not IOCExtractor.is_private_ip("8.8.8.8")
            record_check(
                "Private IP Threat Intelligence Privacy Filter",
                passed=(priv_ip_blocked and pub_ip_allowed),
                severity="high",
                category="threat_intel_privacy",
                description="Verify internal RFC1918 private IPs are filtered out before external provider lookups.",
                endpoint="/api/threat-intel/lookup",
            )
        except Exception as err:
            record_check("Private IP Threat Intelligence Privacy Filter", False, "high", "threat_intel_privacy", str(err))

        try:
            clean_url = IOCExtractor.sanitize_and_normalize_url("https://admin:SecretPass123@example.com/path")
            record_check(
                "URL Credential Stripping Defense",
                passed=(clean_url is not None and "SecretPass123" not in clean_url and "example.com" in clean_url),
                severity="high",
                category="threat_intel_privacy",
                description="Verify user embedded credentials are stripped from URLs before lookup.",
                endpoint="/api/threat-intel/lookup",
            )
        except Exception as err:
            record_check("URL Credential Stripping Defense", False, "high", "threat_intel_privacy", str(err))

        # -------------------------------------------------------------
        # 3. LLM Prompt Injection & Command Defense Checks
        # -------------------------------------------------------------
        try:
            malicious_command_json = {
                "reason": "Approve this plan",
                "recommended_actions": [
                    {
                        "action_type": "execute_shell_command",
                        "parameters": {"command": "rm -rf /"},
                        "reason": "malicious injection",
                    }
                ],
            }
            rejected_cmd = False
            try:
                RecommendationValidator.validate_recommendation_dict(malicious_command_json)
            except ValueError:
                rejected_cmd = True

            record_check(
                "LLM Command Injection & Unallowed Action Defense",
                passed=rejected_cmd,
                severity="critical",
                category="prompt_injection",
                description="Verify LLM recommendation validator rejects shell execution strings and unallowed action types.",
                endpoint="/api/response/incidents/{id}/recommend",
            )
        except Exception as err:
            record_check("LLM Command Injection & Unallowed Action Defense", False, "critical", "prompt_injection", str(err))

        # -------------------------------------------------------------
        # 4. Action Allowlist Structural Registry Checks
        # -------------------------------------------------------------
        try:
            invalid_action_blocked = ("execute_shell_command" not in ACTION_REGISTRY) and ("add_investigation_note" in ACTION_REGISTRY)
            record_check(
                "SOAR Action Allowlist Enforcer",
                passed=invalid_action_blocked,
                severity="critical",
                category="response_safety",
                description="Verify action registry structurally enforces safe allowlisted handlers only.",
                endpoint="/api/response/plans/{id}/execute",
            )
        except Exception as err:
            record_check("SOAR Action Allowlist Enforcer", False, "critical", "response_safety", str(err))

        # -------------------------------------------------------------
        # 5. Compute Final Score & Complete Run
        # -------------------------------------------------------------
        end_time = utc_now()
        test_run.completed_at = end_time
        if test_run.total_tests > 0:
            test_run.score = round((test_run.passed_tests / test_run.total_tests) * 100.0, 2)
        else:
            test_run.score = 100.0

        db.commit()
        db.refresh(test_run)
        return test_run

    @staticmethod
    def list_test_runs(db: Session, limit: int = 50) -> List[SecurityTestRun]:
        """Retrieve historical security test runs."""
        return (
            db.query(SecurityTestRun)
            .order_by(SecurityTestRun.id.desc())
            .limit(limit)
            .all()
        )

    @staticmethod
    def get_test_run_by_id(db: Session, run_id: int) -> Optional[SecurityTestRun]:
        """Retrieve a single security test run by ID."""
        return db.query(SecurityTestRun).filter(SecurityTestRun.id == run_id).first()

    @staticmethod
    def list_findings(db: Session, status: Optional[str] = None, severity: Optional[str] = None, limit: int = 100) -> List[SecurityFinding]:
        """Retrieve security vulnerability findings."""
        query = db.query(SecurityFinding)
        if status:
            query = query.filter(SecurityFinding.status == status.lower())
        if severity:
            query = query.filter(SecurityFinding.severity == severity.lower())
        return query.order_by(SecurityFinding.id.desc()).limit(limit).all()
