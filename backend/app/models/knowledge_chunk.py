from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, ForeignKey
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class KnowledgeChunk(Base):
    """Model representing a text chunk from a KnowledgeDocument with vector embedding and metadata."""

    __tablename__ = "knowledge_chunks"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    document_id = Column(Integer, ForeignKey("knowledge_documents.id", ondelete="CASCADE"), nullable=False, index=True)

    chunk_index = Column(Integer, nullable=False)
    content = Column(Text, nullable=False)
    content_hash = Column(String(64), nullable=False, unique=True, index=True)  # SHA-256 for chunk deduplication
    token_count = Column(Integer, nullable=False, default=0)

    chunk_metadata = Column(JSON, nullable=False, default=dict)  # page, section, section_heading
    embedding = Column(JSON, nullable=False)  # List of floats (384 dims) for vector search

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    def __repr__(self):
        return (
            f"<KnowledgeChunk(id={self.id}, document_id={self.document_id}, index={self.chunk_index}, "
            f"tokens={self.token_count})>"
        )
