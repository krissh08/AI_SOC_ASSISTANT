import csv
import json
import io
import re
from typing import List, Dict, Any, Tuple
from app.services.log_normalizer import LogNormalizer


# Regex patterns for common plain-text security logs
TEXT_LOG_PATTERNS = [
    # Format: 2026-08-09 10:30:12 Failed login for user rahul from 192.168.1.20
    re.compile(
        r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<status>Failed|Successful|Success)\s+"
        r"(?P<event_type>[a-zA-Z0-9_\-\s]+?)\s+for\s+user\s+"
        r"(?P<username>[a-zA-Z0-9_\-\.\@]+)\s+from\s+"
        r"(?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})",
        re.IGNORECASE,
    ),
    # Syslog Format: Aug 9 10:30:12 server01 sshd: Failed password for admin from 192.168.1.50
    re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<hostname>[a-zA-Z0-9_\-\.]+)\s+"
        r"(?P<source>[a-zA-Z0-9_\-\.\[\]]+):\s+"
        r"(?P<message>.*)",
        re.IGNORECASE,
    ),
    # Generic Timestamp + Message: 2026-08-09T10:30:12Z [INFO] User rahul logged in from 192.168.1.20
    re.compile(
        r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
        r"(?:\[(?P<status>[A-Z]+)\]\s+)?"
        r"(?P<message>.*)",
        re.IGNORECASE,
    ),
]


class LogParser:
    """Service for parsing raw content strings/bytes in CSV, JSON, or Plain-text formats."""

    @staticmethod
    def parse_json(content: str) -> List[Dict[str, Any]]:
        """Parse JSON single object or JSON array into list of dictionaries."""
        content_str = content.strip()
        if not content_str:
            raise ValueError("Uploaded JSON file is empty.")

        try:
            data = json.loads(content_str)
        except json.JSONDecodeError as err:
            raise ValueError(f"Invalid JSON content: {err.msg} at line {err.lineno} column {err.colno}.")

        if isinstance(data, dict):
            return [data]
        elif isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        else:
            raise ValueError("JSON file must contain an object or an array of objects.")

    @staticmethod
    def parse_csv(content: str) -> List[Dict[str, Any]]:
        """Parse CSV string into a list of row dictionaries."""
        content_str = content.strip()
        if not content_str:
            raise ValueError("Uploaded CSV file is empty.")

        try:
            # Use StringIO for csv reader
            f = io.StringIO(content_str)
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                raise ValueError("CSV file missing header row.")

            records = []
            for row in reader:
                # Filter out empty entries
                clean_row = {k.strip(): (v.strip() if v else None) for k, v in row.items() if k}
                if any(v is not None for v in clean_row.values()):
                    records.append(clean_row)

            return records
        except Exception as err:
            if isinstance(err, ValueError):
                raise err
            raise ValueError(f"Error parsing CSV file: {str(err)}")

    @staticmethod
    def parse_text(content: str) -> List[Dict[str, Any]]:
        """Parse plain-text security log lines into structured dictionaries."""
        lines = content.splitlines()
        records = []

        for line_num, line in enumerate(lines, start=1):
            raw_line = line.strip()
            if not raw_line:
                continue

            parsed_data = LogParser._parse_single_text_line(raw_line)
            records.append(parsed_data)

        return records

    @staticmethod
    def _parse_single_text_line(line: str) -> Dict[str, Any]:
        """Parse a single text log line using regex patterns or fallback to raw_log line."""
        for pattern in TEXT_LOG_PATTERNS:
            match = pattern.match(line)
            if match:
                data = match.groupdict()
                data["raw_log"] = line
                # Secondary extraction for IP or user if inside message
                if "message" in data and data["message"]:
                    msg = data["message"]
                    # Extract IP if not matched
                    if "source_ip" not in data or not data["source_ip"]:
                        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", msg)
                        if ip_match:
                            data["source_ip"] = ip_match.group(0)
                    # Extract user if not matched
                    if "username" not in data or not data["username"]:
                        user_match = re.search(r"\buser\s+([a-zA-Z0-9_\-\.\@]+)", msg, re.IGNORECASE)
                        if user_match:
                            data["username"] = user_match.group(1)
                return data

        # Unrecognized format fallback — preserve raw line
        return {
            "message": line,
            "raw_log": line,
            "event_type": "raw_text_event",
            "parsing_status": "unstructured",
        }
