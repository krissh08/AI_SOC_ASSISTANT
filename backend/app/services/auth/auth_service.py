from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session
from datetime import datetime, timezone, timedelta

from app.models.user import User
from app.models.role import Role
from app.models.auth_audit_log import AuthenticationAuditLog
from app.core.config import settings
from app.core.security import (
    hash_password,
    verify_password,
    validate_password_policy,
    create_access_token,
    utc_now,
)
from app.services.auth.rbac_initializer import seed_rbac_permissions


class AuthService:
    """Authentication, JWT Token Management, Account Lockout & RBAC Authorization Service."""

    @classmethod
    def register_user(
        cls,
        db: Session,
        username: str,
        email: str,
        password: str,
        full_name: Optional[str] = None,
        role_name: str = "viewer",
    ) -> User:
        """Register a new user account with default 'viewer' role."""
        seed_rbac_permissions(db)

        # 1. Validate Password Policy
        validate_password_policy(password)

        # 2. Check Username & Email Uniqueness
        clean_user = username.strip().lower()
        clean_email = email.strip().lower()

        if db.query(User).filter(User.username == clean_user).first():
            raise ValueError(f"Username '{username}' is already registered.")
        if db.query(User).filter(User.email == clean_email).first():
            raise ValueError(f"Email '{email}' is already registered.")

        # 3. Fetch Role
        role = db.query(Role).filter(Role.name == role_name.lower()).first()
        if not role:
            role = db.query(Role).filter(Role.name == "viewer").first()

        # 4. Hash Password & Create User
        pwd_hash = hash_password(password)
        user = User(
            username=clean_user,
            email=clean_email,
            password_hash=pwd_hash,
            full_name=full_name.strip() if full_name else None,
            role_id=role.id,
            is_active=True,
            is_verified=True,
            failed_login_attempts=0,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        # Log Registration Audit Event
        cls.record_audit_log(
            db,
            user_id=user.id,
            event_type="user_registered",
            success=True,
            metadata={"assigned_role": role.name},
        )
        return user

    @classmethod
    def authenticate_user(
        cls,
        db: Session,
        username_or_email: str,
        password: str,
        source_ip: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> User:
        """Authenticate user credentials, check lockout status, and record audit logs."""
        seed_rbac_permissions(db)
        now = utc_now()
        clean_input = username_or_email.strip().lower()

        user = (
            db.query(User)
            .filter((User.username == clean_input) | (User.email == clean_input))
            .first()
        )

        if not user:
            # Record audit log without revealing non-existence
            cls.record_audit_log(
                db,
                user_id=None,
                event_type="login_failure",
                success=False,
                source_ip=source_ip,
                user_agent=user_agent,
                metadata={"reason": "invalid_credentials", "input": clean_input},
            )
            raise ValueError("Invalid username or password.")

        if not user.is_active:
            cls.record_audit_log(
                db,
                user_id=user.id,
                event_type="login_failure",
                success=False,
                source_ip=source_ip,
                user_agent=user_agent,
                metadata={"reason": "account_disabled"},
            )
            raise ValueError("Account is disabled. Please contact an administrator.")

        # Check Account Lockout
        if user.locked_until:
            l_until = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
            if now < l_until:
                cls.record_audit_log(
                    db,
                    user_id=user.id,
                    event_type="login_failure",
                    success=False,
                    source_ip=source_ip,
                    user_agent=user_agent,
                    metadata={"reason": "account_locked"},
                )
                raise ValueError("Account is temporarily locked due to excessive failed attempts. Please try again later.")
            else:
                # Lockout period expired -> clear lockout
                user.locked_until = None
                user.failed_login_attempts = 0
                db.commit()

        # Verify Password
        if not verify_password(password, user.password_hash):
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= settings.AUTH_MAX_FAILED_LOGIN_ATTEMPTS:
                user.locked_until = now + timedelta(minutes=settings.AUTH_LOCKOUT_MINUTES)
                cls.record_audit_log(
                    db,
                    user_id=user.id,
                    event_type="account_locked",
                    success=False,
                    source_ip=source_ip,
                    user_agent=user_agent,
                    metadata={"failed_attempts": user.failed_login_attempts},
                )
            db.commit()

            cls.record_audit_log(
                db,
                user_id=user.id,
                event_type="login_failure",
                success=False,
                source_ip=source_ip,
                user_agent=user_agent,
                metadata={"failed_attempts": user.failed_login_attempts},
            )
            raise ValueError("Invalid username or password.")

        # Successful Login -> Reset Failure Counter
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = now
        db.commit()

        cls.record_audit_log(
            db,
            user_id=user.id,
            event_type="login_success",
            success=True,
            source_ip=source_ip,
            user_agent=user_agent,
            metadata={"role": user.role.name},
        )
        return user

    @classmethod
    def create_user_token(cls, user: User) -> str:
        """Create signed JWT access token containing sub, role, and permissions claims."""
        perms = [p.name for p in user.role.permissions] if user.role and user.role.permissions else []
        token_data = {
            "sub": user.username,
            "user_id": user.id,
            "role": user.role.name if user.role else "viewer",
            "permissions": perms,
        }
        return create_access_token(token_data)

    @classmethod
    def get_user_permissions(cls, user: User) -> List[str]:
        """Extract permission strings for a user account."""
        if user and user.role and user.role.permissions:
            return [p.name for p in user.role.permissions]
        return []

    @classmethod
    def update_user_role(cls, db: Session, target_user: User, new_role_name: str, actor: User) -> User:
        """Update a user's assigned role with Last Admin protection."""
        new_role = db.query(Role).filter(Role.name == new_role_name.lower()).first()
        if not new_role:
            raise ValueError(f"Role '{new_role_name}' does not exist.")

        # Last Admin Safeguard: If target user is admin and being demoted
        if target_user.role.name == "admin" and new_role.name != "admin":
            active_admins = (
                db.query(User)
                .join(Role)
                .filter(Role.name == "admin")
                .filter(User.is_active == True)
                .count()
            )
            if active_admins <= 1:
                raise ValueError("Cannot demote the final active administrator account.")

        old_role = target_user.role.name
        target_user.role_id = new_role.id
        target_user.updated_at = utc_now()
        db.commit()
        db.refresh(target_user)

        cls.record_audit_log(
            db,
            user_id=actor.id,
            event_type="role_changed",
            success=True,
            metadata={
                "target_user_id": target_user.id,
                "target_username": target_user.username,
                "old_role": old_role,
                "new_role": new_role.name,
            },
        )
        return target_user

    @classmethod
    def update_user_status(cls, db: Session, target_user: User, is_active: bool, actor: User) -> User:
        """Activate or deactivate user account with Last Admin protection."""
        if target_user.is_active == is_active:
            return target_user

        # Last Admin Safeguard: If target user is admin and being deactivated
        if target_user.role.name == "admin" and not is_active:
            active_admins = (
                db.query(User)
                .join(Role)
                .filter(Role.name == "admin")
                .filter(User.is_active == True)
                .count()
            )
            if active_admins <= 1:
                raise ValueError("Cannot deactivate the final active administrator account.")

        target_user.is_active = is_active
        target_user.updated_at = utc_now()
        db.commit()
        db.refresh(target_user)

        event_type = "account_enabled" if is_active else "account_disabled"
        cls.record_audit_log(
            db,
            user_id=actor.id,
            event_type=event_type,
            success=True,
            metadata={
                "target_user_id": target_user.id,
                "target_username": target_user.username,
                "is_active": is_active,
            },
        )
        return target_user

    @staticmethod
    def record_audit_log(
        db: Session,
        user_id: Optional[int],
        event_type: str,
        success: bool = True,
        source_ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        metadata: Dict[str, Any] = None,
    ) -> AuthenticationAuditLog:
        """Record an append-only authentication and authorization audit log entry."""
        log = AuthenticationAuditLog(
            user_id=user_id,
            event_type=event_type,
            success=success,
            source_ip=source_ip,
            user_agent=user_agent,
            log_metadata=metadata or {},
            created_at=utc_now(),
        )
        db.add(log)
        db.commit()
        db.refresh(log)
        return log
