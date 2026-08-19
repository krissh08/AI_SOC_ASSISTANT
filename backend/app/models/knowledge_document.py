from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class KnowledgeDocument(Base):
    """Model representing an ingested trusted security document (MITRE ATT&CK, NIST, OWASP, etc.)."""

    __tablename__ = "knowledge_documents"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)

    source_name = Column(String(100), nullable=False, index=True)  # MITRE, NIST, OWASP, CIS, Internal
    source_url = Column(String(500), nullable=True)
    document_type = Column(String(50), nullable=False, index=True)  # mitre_attack, nist, owasp, cis, vendor_documentation, internal_reference
    version = Column(String(50), nullable=True, default="1.0")

    content_hash = Column(String(64), nullable=False, unique=True, index=True)  # SHA-256 for duplicate detection
    status = Column(String(20), nullable=False, default="active", index=True)  # active, inactive, failed

    doc_metadata = Column(JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    chunks = relationship("KnowledgeChunk", backref="document", cascade="all, delete-orphan")

    def __repr__(self):
        return (
            f"<KnowledgeDocument(id={self.id}, title='{self.title}', source='{self.source_name}', "
            f"type='{self.document_type}', status='{self.status}')>"
        )
