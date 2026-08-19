import os
import sys

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))

from sqlalchemy.orm import Session
from app.core.database import SessionLocal, Base, engine
from app.models.user import User
from app.models.role import Role
from app.core.security import hash_password
from app.services.auth.rbac_initializer import seed_rbac_permissions


def seed_admin_and_demo_data():
    """Ensure default admin user and demo accounts exist in local database."""
    print("=" * 65)
    print("  AI SOC ASSISTANT — SEED DEMO ACCOUNTS")
    print("=" * 65)

    db: Session = SessionLocal()
    try:
        Base.metadata.create_all(bind=engine)
        seed_rbac_permissions(db)

        admin_role = db.query(Role).filter(Role.name == "admin").first()
        analyst_role = db.query(Role).filter(Role.name == "analyst").first()

        # Seed Admin User: admin / Admin123!
        admin_user = db.query(User).filter(User.username == "admin").first()
        if not admin_user:
            admin_user = User(
                username="admin",
                email="admin@soc.local",
                password_hash=hash_password("Admin123!"),
                role_id=admin_role.id,
                is_active=True,
            )
            db.add(admin_user)
            print("  [+] Created default Admin user: 'admin' (Password: 'Admin123!')")
        else:
            print("  [+] Default Admin user 'admin' already exists.")

        # Seed Analyst User: analyst / Analyst123!
        analyst_user = db.query(User).filter(User.username == "analyst").first()
        if not analyst_user:
            analyst_user = User(
                username="analyst",
                email="analyst@soc.local",
                password_hash=hash_password("Analyst123!"),
                role_id=analyst_role.id,
                is_active=True,
            )
            db.add(analyst_user)
            print("  [+] Created default Analyst user: 'analyst' (Password: 'Analyst123!')")

        db.commit()
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    seed_admin_and_demo_data()
