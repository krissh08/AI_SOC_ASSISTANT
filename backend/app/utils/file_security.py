import os
import re
from typing import Tuple

# Maximum allowed upload file size: 10 MB
MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024

# Allowed security log file extensions
ALLOWED_EXTENSIONS = {".csv", ".json", ".txt", ".log"}

# Dangerous executable or code file extensions
DANGEROUS_EXTENSIONS = {
    ".exe", ".sh", ".bat", ".cmd", ".ps1", ".vbs", ".py", ".js", ".html", ".php",
    ".dll", ".so", ".elf", ".scr", ".jar", ".sys", ".drv"
}


def sanitize_filename(filename: str) -> str:
    """Sanitize uploaded filename to prevent directory traversal and invalid chars."""
    if not filename:
        return "unnamed_log_file"

    # Remove path components
    basename = os.path.basename(filename)

    # Keep letters, numbers, hyphens, underscores, dots
    cleaned = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", basename)

    # Limit filename length
    if len(cleaned) > 200:
        cleaned = cleaned[-200:]

    return cleaned or "unnamed_log_file"


def validate_file_security(filename: str, file_size: int) -> Tuple[bool, str, str]:
    """
    Validate file upload constraints: extension, dangerous extensions, and file size.
    Returns: (is_valid, error_message, detected_format)
    """
    if file_size <= 0:
        return False, "Uploaded file is empty (0 bytes).", ""

    if file_size > MAX_FILE_SIZE_BYTES:
        max_mb = MAX_FILE_SIZE_BYTES // (1024 * 1024)
        return False, f"File size ({file_size / (1024*1024):.2f} MB) exceeds maximum allowed limit of {max_mb} MB.", ""

    clean_name = sanitize_filename(filename)
    _, ext = os.path.splitext(clean_name.lower())

    if ext in DANGEROUS_EXTENSIONS:
        return False, f"Security Error: Executable or script file extension '{ext}' is forbidden.", ""

    if ext not in ALLOWED_EXTENSIONS:
        return False, f"Unsupported file format '{ext}'. Allowed extensions: {', '.join(sorted(ALLOWED_EXTENSIONS))}.", ""

    format_name = ext.lstrip(".")
    if format_name == "log":
        format_name = "txt"

    return True, "", format_name
