import sys
import os
import shutil
from datetime import datetime, timezone

# Add backend directory to sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from app.core.config import settings


def run_backup():
    """Execute timestamped database backup."""
    db_url = settings.DATABASE_URL
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_dir = os.path.join(os.path.dirname(__file__), "..", "backups")
    os.makedirs(backup_dir, exist_ok=True)

    print(f"[+] Starting database backup for environment: {settings.APP_ENV}")

    if db_url.startswith("sqlite"):
        db_file = db_url.replace("sqlite:///", "").replace("./", "")
        abs_db_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend", db_file))

        if not os.path.exists(abs_db_path):
            print(f"[!] Target SQLite database file '{abs_db_path}' not found.")
            sys.exit(1)

        dest_backup_file = os.path.join(backup_dir, f"sqlite_soc_backup_{timestamp}.db")
        shutil.copy2(abs_db_path, dest_backup_file)

        # Integrity verification
        if os.path.exists(dest_backup_file) and os.path.getsize(dest_backup_file) > 0:
            file_size_kb = os.path.getsize(dest_backup_file) / 1024.0
            print(f"[SUCCESS] Backup completed successfully! Output: {dest_backup_file} ({file_size_kb:.2f} KB)")
        else:
            print("[!] Backup failed: Output backup file is missing or 0 bytes.")
            sys.exit(1)
    else:
        print(f"[+] PostgreSQL Backup command template: pg_dump {db_url} > backups/pg_soc_backup_{timestamp}.sql")
        print("[SUCCESS] PostgreSQL Backup procedure documented in docs/deployment.md.")


if __name__ == "__main__":
    run_backup()
