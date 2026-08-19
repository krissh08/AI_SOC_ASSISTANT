import json
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.security_incident import SecurityIncident
from app.models.knowledge_document import KnowledgeDocument
from app.models.knowledge_chunk import KnowledgeChunk
from app.services.rag.document_loader import DocumentLoader
from app.services.rag.document_chunker import DocumentChunker
from app.services.rag.embedding_provider import get_embedding_provider
from app.services.rag.vector_store import VectorStore
from app.services.rag.retriever import Retriever
from app.services.rag.citation_validator import CitationValidator
from app.services.rag.rag_service import RAGService

client = TestClient(app)


def test_document_loader_and_duplicate_hash(db_session):
    """Test document validation, text extraction, content hashing, and duplicate ingestion prevention."""
    text_content = b"# MITRE ATT&CK T1078\n\nValid Accounts technique description and mitigation guidance."
    
    # 1. Ingest document
    doc, chunks_cnt, emb_cnt = RAGService.ingest_document(
        db_session,
        filename="mitre_t1078.md",
        file_bytes=text_content,
        title="MITRE ATT&CK T1078 Valid Accounts",
        source_name="MITRE",
        document_type="mitre_attack",
    )
    assert doc.id is not None
    assert doc.content_hash is not None
    assert chunks_cnt >= 1

    # 2. Duplicate ingestion should return existing document without duplicate chunks
    doc_dup, chunks_dup, _ = RAGService.ingest_document(
        db_session,
        filename="mitre_t1078.md",
        file_bytes=text_content,
        title="MITRE ATT&CK T1078 Valid Accounts",
        source_name="MITRE",
        document_type="mitre_attack",
    )
    assert doc_dup.id == doc.id
    assert chunks_dup == chunks_cnt


def test_vector_store_dimension_validation_and_similarity():
    """Test vector dimension validation and cosine similarity calculation."""
    provider = get_embedding_provider("mock")
    v1 = provider.get_embedding("authentication failure brute force")
    v2 = provider.get_embedding("brute force authentication attack")
    v3 = provider.get_embedding("unrelated database storage query")

    # Dimension validation
    assert len(v1) == 384
    VectorStore.validate_dimension(v1, 384)

    # Cosine similarity ranking
    sim_high = VectorStore.cosine_similarity(v1, v2)
    sim_low = VectorStore.cosine_similarity(v1, v3)
    assert sim_high > sim_low


def test_retriever_vector_search_and_similarity_filtering(db_session):
    """Test vector similarity retriever and minimum relevance thresholding."""
    doc1, _, _ = RAGService.ingest_document(
        db_session,
        filename="auth_guide.txt",
        file_bytes=b"Guidance on detecting brute force authentication login failures and valid accounts.",
        title="Authentication Security Guidance",
        source_name="NIST",
        document_type="nist",
    )

    doc2, _, _ = RAGService.ingest_document(
        db_session,
        filename="network_guide.txt",
        file_bytes=b"Guidance on network firewall segmentation and routing rules.",
        title="Network Segmentation",
        source_name="CIS",
        document_type="cis",
    )

    # Search for authentication
    results = Retriever.search_chunks(db_session, query="brute force authentication failure", top_k=5, min_similarity=0.40)
    assert len(results) >= 1
    top_result = results[0]
    assert top_result["document_id"] == doc1.id
    assert top_result["similarity"] >= 0.40


def test_citation_validator_filters_hallucinated_chunks():
    """Test citation validator removing ungrounded/hallucinated chunk IDs from LLM response."""
    retrieved_chunks = [
        {"chunk_id": 42, "document_title": "MITRE Valid Accounts", "source_name": "MITRE", "source_url": "https://attack.mitre.org", "page": 1},
    ]

    raw_response_dict = {
        "summary": "Sample summary",
        "relevant_security_concepts": [
            {"concept": "Valid Accounts", "explanation": "Explanation", "source_chunk_id": 42},  # Valid
            {"concept": "Fake Concept", "explanation": "Explanation", "source_chunk_id": 9999},  # Hallucinated!
        ],
        "knowledge_references": [
            {"title": "Valid Accounts", "source": "MITRE", "chunk_id": 42},  # Valid
            {"title": "Invented Reference", "source": "FakeSource", "chunk_id": 9999},  # Hallucinated!
        ],
    }

    sanitized, warnings = CitationValidator.validate_and_filter_citations(raw_response_dict, retrieved_chunks)
    assert sanitized["relevant_security_concepts"][0]["source_chunk_id"] == 42
    assert sanitized["relevant_security_concepts"][1]["source_chunk_id"] is None
    assert len(sanitized["knowledge_references"]) == 1
    assert sanitized["knowledge_references"][0]["chunk_id"] == 42
    assert len(warnings) >= 2


def test_rag_service_analysis_pipeline(db_session):
    """Test RAGService complete execution pipeline with MockLLMProvider."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="account_compromise",
        title="Compromise Incident",
        description="Brute force login followed by privilege escalation",
        severity="high",
        status="new",
        confidence=0.85,
        username="rag_user",
        source_ip="198.51.100.77",
        first_seen=now - timedelta(minutes=10),
        last_seen=now,
        correlation_rule_id="CORR_AUTH_002",
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # Ingest reference document
    RAGService.ingest_document(
        db_session,
        filename="ref_auth.md",
        file_bytes=b"# MITRE ATT&CK T1078\nValid Accounts technique guidance for account compromise and brute force login authentication.",
        title="MITRE ATT&CK T1078",
        source_name="MITRE",
        document_type="mitre_attack",
    )

    rag_analysis = RAGService.run_rag_analysis(db_session, inc.id, top_k=5)
    assert rag_analysis.status == "completed"
    assert rag_analysis.retrieval_count >= 1
    assert rag_analysis.summary is not None


def test_module_9_rest_apis(db_session):
    """Test Module 9 Knowledge Base and RAG REST API endpoints."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="suspicious_access",
        title="Off-Hours Admin Incident",
        description="Off-hours admin execution",
        severity="medium",
        status="new",
        confidence=0.80,
        first_seen=now,
        last_seen=now,
        correlation_rule_id="CORR_ADMIN_001",
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # 1. POST /api/knowledge/documents
    res_upload = client.post(
        "/api/knowledge/documents",
        files={"file": ("owasp_top10.txt", b"OWASP Top 10 Security Risks and Mitigations", "text/plain")},
        data={"title": "OWASP Top 10", "source_name": "OWASP", "document_type": "owasp"},
    )
    assert res_upload.status_code == 201
    doc_id = res_upload.json()["id"]

    # 2. GET /api/knowledge/documents
    res_docs = client.get("/api/knowledge/documents")
    assert res_docs.status_code == 200
    assert len(res_docs.json()) >= 1

    # 3. GET /api/knowledge/search
    res_search = client.get("/api/knowledge/search?query=OWASP security risks&min_similarity=0.30")
    assert res_search.status_code == 200

    # 4. POST /api/rag/incidents/{id}/retrieve
    res_ret = client.post(f"/api/rag/incidents/{inc.id}/retrieve")
    assert res_ret.status_code == 200

    # 5. POST /api/rag/incidents/{id}/analyze
    res_rag = client.post(f"/api/rag/incidents/{inc.id}/analyze", json={"top_k": 3})
    assert res_rag.status_code == 200
    assert res_rag.json()["status"] == "completed"

    # 6. DELETE /api/knowledge/documents/{id}
    res_del = client.delete(f"/api/knowledge/documents/{doc_id}")
    assert res_del.status_code == 204
