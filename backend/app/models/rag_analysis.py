from sqlalchemy import Column, Integer, String, Text, Float, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class RAGAnalysis(Base):
    """Model representing an evidence-grounded security analysis augmented with retrieved Knowledge Base documents."""

    __tablename__ = "rag_analyses"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)

    query = Column(Text, nullable=False)
    retrieval_count = Column(Integer, nullable=False, default=0)
    retrieved_chunks = Column(JSON, nullable=False, default=list)  # IDs and metadata of retrieved chunks

    model_provider = Column(String(50), nullable=False)
    model_name = Column(String(100), nullable=False)
    prompt_version = Column(String(30), nullable=False, default="SOC_RAG_ANALYST_V1")

    status = Column(String(20), nullable=False, default="pending", index=True)  # pending, processing, completed, failed

    summary = Column(Text, nullable=True)
    incident_assessment = Column(Text, nullable=True)

    relevant_security_concepts = Column(JSON, nullable=True, default=list)
    attack_techniques = Column(JSON, nullable=True, default=list)
    key_evidence = Column(JSON, nullable=True, default=list)
    knowledge_references = Column(JSON, nullable=True, default=list)
    uncertainties = Column(JSON, nullable=True, default=list)
    recommended_investigation = Column(JSON, nullable=True, default=list)

    confidence = Column(Float, nullable=True)
    error_message = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    incident = relationship("SecurityIncident", backref="rag_analyses")

    def __repr__(self):
        return (
            f"<RAGAnalysis(id={self.id}, incident_id={self.incident_id}, status='{self.status}', "
            f"retrieved_count={self.retrieval_count})>"
        )
