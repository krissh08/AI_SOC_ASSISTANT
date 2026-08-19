from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional

from app.core.config import settings
from app.models.knowledge_chunk import KnowledgeChunk
from app.models.knowledge_document import KnowledgeDocument
from app.services.rag.embedding_provider import get_embedding_provider
from app.services.rag.vector_store import VectorStore


class Retriever:
    """Hybrid vector similarity + keyword matching retriever for KnowledgeChunk search."""

    @staticmethod
    def search_chunks(
        db: Session,
        query: str,
        top_k: Optional[int] = None,
        min_similarity: Optional[float] = None,
        document_type: Optional[str] = None,
        source_name: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve most relevant KnowledgeChunk records for query string.

        Args:
            db: SQLAlchemy session.
            query: Input search text string.
            top_k: Max items to return. Defaults to settings.RAG_TOP_K.
            min_similarity: Threshold score. Defaults to settings.RAG_MIN_SIMILARITY.
            document_type: Optional filter.
            source_name: Optional filter.

        Returns:
            List of result dicts sorted by similarity score descending.
        """
        clean_query = query.strip()
        if not clean_query:
            return []

        limit_k = top_k or settings.RAG_TOP_K
        min_sim = min_similarity if min_similarity is not None else settings.RAG_MIN_SIMILARITY

        # 1. Generate query embedding
        provider = get_embedding_provider()
        query_vec = provider.get_embedding(clean_query)

        # 2. Query KnowledgeChunk records with document join filters
        db_query = db.query(KnowledgeChunk).join(KnowledgeDocument)
        if document_type:
            db_query = db_query.filter(KnowledgeDocument.document_type == document_type.strip())
        if source_name:
            db_query = db_query.filter(KnowledgeDocument.source_name == source_name.strip())

        all_chunks = db_query.all()
        if not all_chunks:
            return []

        # Extract keywords for hybrid keyword boost
        keywords = [kw.lower() for kw in clean_query.split() if len(kw) >= 3]

        results = []
        for chunk in all_chunks:
            if not chunk.embedding:
                continue

            # Calculate base vector similarity
            sim = VectorStore.cosine_similarity(query_vec, chunk.embedding)

            # Hybrid keyword match boost (+0.10 for exact keyword presence)
            chunk_content_lower = chunk.content.lower()
            keyword_matches = sum(1 for kw in keywords if kw in chunk_content_lower)
            if keyword_matches > 0:
                sim = min(1.0, sim + (0.05 * keyword_matches))

            # Filter by minimum relevance threshold
            if sim >= min_sim:
                doc = chunk.document
                results.append({
                    "chunk_id": chunk.id,
                    "document_id": doc.id,
                    "document_title": doc.title,
                    "source_name": doc.source_name,
                    "document_type": doc.document_type,
                    "similarity": round(sim, 4),
                    "content": chunk.content,
                    "page": chunk.chunk_metadata.get("page", 1),
                    "section": chunk.chunk_metadata.get("section", "General"),
                    "source_url": doc.source_url,
                })

        # Sort by similarity score descending
        results.sort(key=lambda x: x["similarity"], reverse=True)

        return results[:limit_k]
