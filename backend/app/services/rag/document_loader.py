import hashlib
import json
import os
from typing import Dict, Any, Tuple, Optional, List

ALLOWED_EXTENSIONS = {".txt", ".md", ".json", ".pdf"}
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


class DocumentLoader:
    """Service handling document validation, SHA-256 content hashing, and text extraction for TXT, MD, JSON, and PDF files."""

    @staticmethod
    def compute_hash(content_bytes: bytes) -> str:
        """Compute SHA-256 hash string for content bytes."""
        return hashlib.sha256(content_bytes).hexdigest()

    @staticmethod
    def validate_file(filename: str, file_bytes: bytes) -> Tuple[str, str]:
        """Validate filename extension and size limits.

        Returns:
            Tuple of (clean_filename, extension).
        """
        if not filename or "." not in filename:
            raise ValueError("Invalid filename. File must have a valid extension (.txt, .md, .json, .pdf).")

        ext = os.path.splitext(filename)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise ValueError(f"Unsupported file extension '{ext}'. Allowed extensions: {sorted(list(ALLOWED_EXTENSIONS))}.")

        if len(file_bytes) > MAX_FILE_SIZE:
            raise ValueError(f"File size ({len(file_bytes)} bytes) exceeds maximum allowed limit of {MAX_FILE_SIZE} bytes (10MB).")

        if len(file_bytes) == 0:
            raise ValueError("File content cannot be empty.")

        return os.path.basename(filename), ext

    @staticmethod
    def extract_text_pages(file_bytes: bytes, extension: str) -> List[Dict[str, Any]]:
        """Extract text content and page/section metadata based on file extension.

        Returns:
            List of page objects: [{"page": 1, "text": "..."}, ...]
        """
        ext = extension.lower()
        pages: List[Dict[str, Any]] = []

        if ext in {".txt", ".md"}:
            try:
                text = file_bytes.decode("utf-8", errors="replace").strip()
            except Exception as err:
                raise ValueError(f"Failed to decode text file: {str(err)}")

            if not text:
                raise ValueError("Decoded document text is empty.")

            pages.append({"page": 1, "text": text})

        elif ext == ".json":
            try:
                data = json.loads(file_bytes.decode("utf-8", errors="replace"))
                if isinstance(data, dict):
                    text = json.dumps(data, indent=2)
                elif isinstance(data, list):
                    text = "\n".join([json.dumps(item) for item in data])
                else:
                    text = str(data)
                pages.append({"page": 1, "text": text})
            except Exception as err:
                raise ValueError(f"Invalid JSON document: {str(err)}")

        elif ext == ".pdf":
            try:
                import pypdf
                import io

                reader = pypdf.PdfReader(io.BytesIO(file_bytes))
                if len(reader.pages) == 0:
                    raise ValueError("PDF document has 0 pages.")

                for idx, page_obj in enumerate(reader.pages):
                    page_text = (page_obj.extract_text() or "").strip()
                    if page_text:
                        pages.append({"page": idx + 1, "text": page_text})

                if not pages:
                    raise ValueError("PDF document contains no extractable text (scanned image or empty PDF).")
            except ImportError:
                # Fallback if pypdf is not installed: attempt string extraction
                raw_text = file_bytes.decode("latin1", errors="replace")
                clean_lines = [line for line in raw_text.splitlines() if any(c.isalnum() for c in line)]
                extracted = "\n".join(clean_lines).strip()
                if not extracted or len(extracted) < 10:
                    raise ValueError("Failed to extract readable text from PDF document.")
                pages.append({"page": 1, "text": extracted})
            except Exception as err:
                raise ValueError(f"PDF text extraction failed: {str(err)}")

        return pages
