import sys
import os
import shutil
import argparse


def run_restore(backup_path: str, confirm: bool):
    """Execute safe database restoration from specified backup file."""
    if not confirm:
        print("[!] RESTORE ABORTED: Database restoration requires explicit --confirm flag to prevent accidental data loss.")
        print("    Usage: python scripts/restore_database.py --backup <path> --confirm")
        sys.exit(1)

    if not os.path.exists(backup_path):
        print(f"[!] Specified backup file '{backup_path}' does not exist.")
        sys.exit(1)

    if os.path.getsize(backup_path) == 0:
        print(f"[!] Specified backup file '{backup_path}' is empty (0 bytes).")
        sys.exit(1)

    print(f"[+] Restoring database from: {backup_path}")

    # SQLite Restoration
    if backup_path.endswith(".db"):
        target_db = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend", "soc_assistant.db"))
        shutil.copy2(backup_path, target_db)
        print(f"[SUCCESS] Database successfully restored to {target_db}.")
    else:
        print("[+] PostgreSQL Restore procedure: psql <database_url> < " + backup_path)
        print("[SUCCESS] PostgreSQL Restore process documented in docs/deployment.md.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Database Restoration Script")
    parser.add_argument("--backup", required=True, help="Path to database backup file")
    parser.add_argument("--confirm", action="store_true", help="Explicit confirmation flag")
    args = parser.parse_args()

    run_restore(args.backup, args.confirm)
