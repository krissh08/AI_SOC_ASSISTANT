from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class KnowledgeDocumentCreate(BaseModel):
    """Payload for registering or uploading a KnowledgeDocument."""

    title: str = Field(..., min_length=1, description="Title of knowledge document")
    description: Optional[str] = Field(None, description="Document summary or scope")
    source_name: str = Field(..., description="MITRE, NIST, OWASP, CIS, Vendor, Internal")
    source_url: Optional[str] = Field(None, description="Reference URL")
    document_type: str = Field("mitre_attack", description="mitre_attack, nist, owasp, cis, vendor_documentation, internal_reference")
    version: Optional[str] = Field("1.0", description="Document version string")


class KnowledgeDocumentResponse(BaseModel):
    """API response schema for a KnowledgeDocument."""

    id: int
    title: str
    description: Optional[str] = None
    source_name: str
    source_url: Optional[str] = None
    document_type: str
    version: Optional[str] = None
    content_hash: str
    status: str
    doc_metadata: Dict[str, Any] = Field(default_factory=dict)
    chunks_count: Optional[int] = Field(0, description="Total chunks ingested for this document")
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class KnowledgeChunkResponse(BaseModel):
    """API response schema for a KnowledgeChunk."""

    id: int
    document_id: int
    chunk_index: int
    content: str
    token_count: int
    chunk_metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class KnowledgeSearchQuery(BaseModel):
    """Query payload for vector knowledge base search debugging."""

    query: str = Field(..., min_length=1, description="Search query string")
    top_k: Optional[int] = Field(5, ge=1, le=50, description="Max result count")
    document_type: Optional[str] = Field(None, description="Filter by document_type")
    source_name: Optional[str] = Field(None, description="Filter by source_name")
    min_similarity: Optional[float] = Field(0.50, ge=0.0, le=1.0, description="Minimum vector similarity threshold")


class SearchResultChunk(BaseModel):
    """Single vector similarity search result item."""

    chunk_id: int
    document_id: int
    document_title: str
    source_name: str
    document_type: str
    similarity: float
    content: str
    page: Optional[int] = None
    section: Optional[str] = None
    source_url: Optional[str] = None


class SecurityConceptItem(BaseModel):
    """Relevant security concept mapping from retrieved knowledge."""

    concept: str = Field(..., description="Name of security concept")
    explanation: str = Field(..., description="Relevance and explanation")
    source_chunk_id: Optional[int] = Field(None, description="Referenced KnowledgeChunk ID")


class AttackTechniqueItem(BaseModel):
    """MITRE ATT&CK or security technique mapping."""

    technique_id: Optional[str] = Field(None, description="Technique ID (e.g. T1078, T1110)")
    name: str = Field(..., description="Technique name")
    relevance: str = Field("contextual", description="observed, likely, contextual")
    description: str = Field(..., description="Technique description and context")


class KnowledgeReferenceItem(BaseModel):
    """Verifiable reference link to retrieved KnowledgeChunk."""

    title: str = Field(..., description="Document or section title")
    source: str = Field(..., description="Source framework, e.g. MITRE ATT&CK")
    url: Optional[str] = Field(None, description="Reference URL")
    chunk_id: int = Field(..., description="Referenced chunk ID")
    page: Optional[int] = Field(None, description="Source page number")


class RAGAnalyzeRequest(BaseModel):
    """Request payload to trigger RAG security analysis for an incident."""

    query: Optional[str] = Field(None, description="Custom query override")
    top_k: Optional[int] = Field(5, ge=1, le=20, description="Number of knowledge chunks to retrieve")


class RAGAnalysisResponse(BaseModel):
    """API response schema for a RAGAnalysis record."""

    id: int
    incident_id: int
    query: str
    retrieval_count: int
    retrieved_chunks: List[Dict[str, Any]] = Field(default_factory=list)
    model_provider: str
    model_name: str
    prompt_version: str
    status: str
    summary: Optional[str] = None
    incident_assessment: Optional[str] = None
    relevant_security_concepts: List[SecurityConceptItem] = Field(default_factory=list)
    attack_techniques: List[AttackTechniqueItem] = Field(default_factory=list)
    key_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    knowledge_references: List[KnowledgeReferenceItem] = Field(default_factory=list)
    uncertainties: List[str] = Field(default_factory=list)
    recommended_investigation: List[str] = Field(default_factory=list)
    confidence: Optional[float] = None
    error_message: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
