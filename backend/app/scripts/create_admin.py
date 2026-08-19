import sys
import os
from sqlalchemy.orm import Session

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from app.core.database import SessionLocal
from app.models.user import User
from app.models.role import Role
from app.services.auth.rbac_initializer import seed_rbac_permissions
from app.services.auth.auth_service import AuthService


def main():
    """CLI script to seed initial admin user account safely."""
    db: Session = SessionLocal()
    try:
        seed_rbac_permissions(db)

        admin_role = db.query(Role).filter(Role.name == "admin").first()
        if not admin_role:
            print("[!] Failed to seed admin role.")
            sys.exit(1)

        existing_admin = db.query(User).filter(User.username == "admin").first()
        if existing_admin:
            print("[+] Admin user 'admin' already exists.")
            return

        admin_user = AuthService.register_user(
            db=db,
            username="admin",
            email="admin@soc.local",
            password="AdminPassword123!",
            full_name="SOC Platform Administrator",
            role_name="admin",
        )
        print(f"[+] Initial Admin user '{admin_user.username}' created successfully.")
    except Exception as err:
        print(f"[!] Error creating admin user: {err}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
