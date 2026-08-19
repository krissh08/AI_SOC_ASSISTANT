import logging
import json
import sys
from datetime import datetime, timezone
from typing import Dict, Any


class StructuredJSONFormatter(logging.Formatter):
    """Structured JSON Log Formatter for production observability and log ingestion."""

    SENSITIVE_KEYS = {"password", "password_hash", "jwt", "secret", "token", "authorization", "api_key"}

    def sanitize(self, data: Any) -> Any:
        """Sanitize sensitive keys recursively."""
        if isinstance(data, dict):
            clean = {}
            for k, v in data.items():
                if any(s in k.lower() for s in self.SENSITIVE_KEYS):
                    clean[k] = "***REDACTED***"
                else:
                    clean[k] = self.sanitize(v)
            return clean
        elif isinstance(data, list):
            return [self.sanitize(i) for i in data]
        return data

    def format(self, record: logging.LogRecord) -> str:
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Include request metadata if present in log record
        for attr in ("request_id", "user_id", "endpoint", "method", "duration_ms", "status_code"):
            if hasattr(record, attr):
                log_entry[attr] = getattr(record, attr)

        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)

        sanitized_entry = self.sanitize(log_entry)
        return json.dumps(sanitized_entry)


def setup_logging(log_level: str = "INFO"):
    """Configure root logger to output structured JSON format."""
    root_logger = logging.getLogger()
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)
    root_logger.setLevel(numeric_level)

    # Clear existing handlers
    root_logger.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredJSONFormatter())
    root_logger.addHandler(handler)

    return root_logger
