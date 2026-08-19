import html
import re
from typing import Dict, Any, List, Set


class EvidenceService:
    """Service providing evidence validation, target entity verification, and HTML output sanitization."""

    @classmethod
    def sanitize_ai_text(cls, text: str) -> str:
        """Escape HTML tags and dangerous script elements in AI output to prevent XSS."""
        if not text:
            return ""

        # Remove script tags and inline handlers
        cleaned = re.sub(r"<script.*?>.*?</script>", "", text, flags=re.DOTALL | re.IGNORECASE)
        cleaned = re.sub(r"on\w+\s*=", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"javascript\s*:", "", cleaned, flags=re.IGNORECASE)

        # Standard HTML escape
        return html.escape(cleaned)

    @classmethod
    def validate_target_entities(cls, target_value: str, context_package: Dict[str, Any]) -> bool:
        """Verify that a target entity (IP, hostname, username) exists in the context package."""
        if not target_value:
            return False

        clean_target = str(target_value).strip().lower()

        # Collect all valid entity values in context
        valid_entities: Set[str] = set()

        for ev in context_package.get("events", []):
            if ev.get("source_ip"):
                valid_entities.add(str(ev["source_ip"]).strip().lower())
            if ev.get("destination_ip"):
                valid_entities.add(str(ev["destination_ip"]).strip().lower())
            if ev.get("username"):
                valid_entities.add(str(ev["username"]).strip().lower())
            if ev.get("hostname"):
                valid_entities.add(str(ev["hostname"]).strip().lower())

        for al in context_package.get("alerts", []):
            if al.get("source_ip"):
                valid_entities.add(str(al["source_ip"]).strip().lower())
            if al.get("username"):
                valid_entities.add(str(al["username"]).strip().lower())
            if al.get("hostname"):
                valid_entities.add(str(al["hostname"]).strip().lower())

        inc = context_package.get("incident", {})
        if inc.get("source_ip"):
            valid_entities.add(str(inc["source_ip"]).strip().lower())
        if inc.get("username"):
            valid_entities.add(str(inc["username"]).strip().lower())
        if inc.get("hostname"):
            valid_entities.add(str(inc["hostname"]).strip().lower())

        return clean_target in valid_entities

    @classmethod
    def validate_rag_sources(cls, cited_sources: List[Dict[str, Any]], valid_rag_docs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Validate AI cited RAG document references against actually retrieved RAG context chunks."""
        valid_doc_ids = {str(d.get("doc_id") or d.get("document_id")) for d in valid_rag_docs if (d.get("doc_id") or d.get("document_id"))}
        validated: List[Dict[str, Any]] = []

        for source in cited_sources:
            doc_id = str(source.get("document_id") or source.get("doc_id") or "")
            if doc_id and doc_id in valid_doc_ids:
                validated.append({
                    "document_id": doc_id,
                    "section": cls.sanitize_ai_text(source.get("section") or "General Policy"),
                })

        return validated
