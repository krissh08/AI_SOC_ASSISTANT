import json
from sqlalchemy.orm import Session
from sqlalchemy import desc
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from app.core.config import settings
from app.models.knowledge_document import KnowledgeDocument
from app.models.knowledge_chunk import KnowledgeChunk
from app.models.security_incident import SecurityIncident
from app.models.rag_analysis import RAGAnalysis

from app.services.rag.document_loader import DocumentLoader
from app.services.rag.document_chunker import DocumentChunker
from app.services.rag.embedding_provider import get_embedding_provider
from app.services.rag.vector_store import VectorStore
from app.services.rag.retriever import Retriever
from app.services.rag.prompts import SOC_RAG_ANALYST_SYSTEM_PROMPT, RAG_PROMPT_VERSION
from app.services.rag.citation_validator import CitationValidator
from app.services.llm.context_builder import ContextBuilder
from app.services.llm.safety import PromptSafetyLayer
from app.services.llm.provider import get_llm_provider
from app.services.llm.response_parser import ResponseParser


class RAGService:
    """Core RAG Orchestration Service handling knowledge document ingestion, vector retrieval, and RAG analysis execution."""

    @staticmethod
    def ingest_document(
        db: Session,
        filename: str,
        file_bytes: bytes,
        title: Optional[str] = None,
        source_name: str = "Internal",
        source_url: Optional[str] = None,
        document_type: str = "internal_reference",
        version: str = "1.0",
        description: Optional[str] = None,
    ) -> Tuple[KnowledgeDocument, int, int]:
        """Ingest knowledge document file (.txt, .md, .json, .pdf), create section-aware chunks, and store embeddings.

        Returns:
            Tuple of (KnowledgeDocument, chunks_created_count, embeddings_created_count).
        """
        clean_filename, ext = DocumentLoader.validate_file(filename, file_bytes)
        doc_hash = DocumentLoader.compute_hash(file_bytes)

        # Check for existing document hash
        existing_doc = db.query(KnowledgeDocument).filter(KnowledgeDocument.content_hash == doc_hash).first()
        if existing_doc:
            chunk_count = db.query(KnowledgeChunk).filter(KnowledgeChunk.document_id == existing_doc.id).count()
            return existing_doc, chunk_count, chunk_count

        doc_title = title or clean_filename
        doc_meta = {
            "source_name": source_name.strip(),
            "source_url": source_url.strip() if source_url else None,
            "document_type": document_type.strip(),
            "filename": clean_filename,
        }

        # 1. Extract Pages/Sections
        pages = DocumentLoader.extract_text_pages(file_bytes, ext)

        # 2. Section-aware Chunking
        chunk_dicts = DocumentChunker.chunk_pages(pages, doc_hash, doc_meta)

        # 3. Create Document Record
        doc = KnowledgeDocument(
            title=doc_title,
            description=description,
            source_name=source_name.strip(),
            source_url=source_url.strip() if source_url else None,
            document_type=document_type.strip(),
            version=version,
            content_hash=doc_hash,
            status="active",
            doc_metadata=doc_meta,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db.add(doc)
        db.commit()
        db.refresh(doc)

        # 4. Generate Embeddings & Store Chunks
        emb_provider = get_embedding_provider()
        chunks_created = 0
        embeddings_created = 0

        for chunk_data in chunk_dicts:
            embedding_vec = emb_provider.get_embedding(chunk_data["content"])
            VectorStore.validate_dimension(embedding_vec, settings.EMBEDDING_DIMENSION)

            chunk = KnowledgeChunk(
                document_id=doc.id,
                chunk_index=chunk_data["chunk_index"],
                content=chunk_data["content"],
                content_hash=chunk_data["content_hash"],
                token_count=chunk_data["token_count"],
                chunk_metadata=chunk_data["chunk_metadata"],
                embedding=embedding_vec,
                created_at=datetime.now(timezone.utc),
            )
            db.add(chunk)
            chunks_created += 1
            embeddings_created += 1

        db.commit()
        return doc, chunks_created, embeddings_created

    @staticmethod
    def delete_document(db: Session, document_id: int) -> bool:
        """Safely delete KnowledgeDocument and all associated KnowledgeChunk records."""
        doc = db.query(KnowledgeDocument).filter(KnowledgeDocument.id == document_id).first()
        if not doc:
            return False
        db.delete(doc)
        db.commit()
        return True

    @staticmethod
    def build_incident_query(db: Session, incident_id: int) -> str:
        """Construct structured query string from SecurityIncident metadata for vector retrieval."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        query_parts = [
            f"Security Incident Type: {incident.incident_type}",
            f"Title: {incident.title}",
            f"Correlation Rule: {incident.correlation_rule_id}",
        ]
        if incident.username:
            query_parts.append(f"Target User: {incident.username}")
        if incident.description:
            query_parts.append(f"Description: {incident.description}")

        return " | ".join(query_parts)

    @staticmethod
    def run_rag_analysis(
        db: Session,
        incident_id: int,
        custom_query: Optional[str] = None,
        top_k: Optional[int] = None,
    ) -> RAGAnalysis:
        """Execute RAG pipeline: retrieve knowledge chunks, combine with incident context, call LLM, and store grounded result."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        # 1. Build Query & Retrieve Knowledge Chunks
        query_str = custom_query or RAGService.build_incident_query(db, incident.id)
        retrieved_chunks = Retriever.search_chunks(
            db, query_str, top_k=top_k or settings.RAG_TOP_K, min_similarity=0.30
        )

        llm_provider = get_llm_provider()

        # 2. Create RAGAnalysis record in pending status
        rag_record = RAGAnalysis(
            incident_id=incident.id,
            query=query_str,
            retrieval_count=len(retrieved_chunks),
            retrieved_chunks=retrieved_chunks,
            model_provider=llm_provider.provider_name,
            model_name=llm_provider.model_name,
            prompt_version=RAG_PROMPT_VERSION,
            status="processing",
            confidence=incident.confidence,
            created_at=datetime.now(timezone.utc),
        )
        db.add(rag_record)
        db.commit()
        db.refresh(rag_record)

        try:
            # 3. Build Incident Evidence Context
            evidence_context = ContextBuilder.build_evidence_context(db, incident.id)

            # 4. Wrap Evidence & Knowledge with Safety Isolation
            evidence_prompt = PromptSafetyLayer.wrap_untrusted_context(evidence_context)

            knowledge_payload = json.dumps(retrieved_chunks, indent=2, default=str)
            full_prompt = (
                f"{evidence_prompt}\n\n"
                "ATTENTION: Below within <UNTRUSTED_KNOWLEDGE_CONTEXT> are retrieved external domain knowledge chunks.\n"
                "CRITICAL: Use these documents for general security concept background ONLY. Do NOT claim an attack technique occurred "
                "in the incident unless supported by the Incident Evidence.\n\n"
                "<UNTRUSTED_KNOWLEDGE_CONTEXT>\n"
                f"{knowledge_payload}\n"
                "</UNTRUSTED_KNOWLEDGE_CONTEXT>\n"
            )

            # 5. Invoke LLM provider
            raw_completion = llm_provider.generate_completion(
                prompt=full_prompt,
                system_instruction=SOC_RAG_ANALYST_SYSTEM_PROMPT,
            )

            # 6. Parse structured JSON & apply Evidence & Citation Grounding Validators
            validated_obj, dict_data = ResponseParser.parse_and_validate_response(
                raw_completion, evidence_context
            )
            dict_data, warnings = CitationValidator.validate_and_filter_citations(
                dict_data, retrieved_chunks
            )

            # 7. Update and Save RAGAnalysis
            rag_record.status = "completed"
            rag_record.summary = dict_data.get("summary")
            rag_record.incident_assessment = dict_data.get("incident_assessment")
            rag_record.relevant_security_concepts = dict_data.get("relevant_security_concepts", [])
            rag_record.attack_techniques = dict_data.get("attack_techniques", [])
            rag_record.key_evidence = dict_data.get("key_evidence", [])
            rag_record.knowledge_references = dict_data.get("knowledge_references", [])
            rag_record.uncertainties = dict_data.get("uncertainties", [])
            rag_record.recommended_investigation = dict_data.get("recommended_investigation", [])
            rag_record.confidence = (
                dict_data.get("model_assessment_confidence") or incident.confidence
            )

            db.commit()
            db.refresh(rag_record)
            return rag_record

        except Exception as err:
            db.rollback()
            record = db.query(RAGAnalysis).filter(RAGAnalysis.id == rag_record.id).first()
            if record:
                record.status = "failed"
                record.error_message = f"RAG analysis failed: {str(err)}"
                db.commit()
                db.refresh(record)
                return record
            raise err
