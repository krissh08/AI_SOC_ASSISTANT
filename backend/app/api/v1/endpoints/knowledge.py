from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.models.knowledge_document import KnowledgeDocument
from app.models.knowledge_chunk import KnowledgeChunk
from app.schemas.rag_knowledge import (
    KnowledgeDocumentResponse,
    KnowledgeChunkResponse,
    SearchResultChunk,
)
from app.services.rag.rag_service import RAGService
from app.services.rag.retriever import Retriever

router = APIRouter()


@router.post("/documents", response_model=KnowledgeDocumentResponse, status_code=status.HTTP_201_CREATED)
async def upload_knowledge_document(
    file: UploadFile = File(...),
    title: Optional[str] = Form(None),
    source_name: str = Form("Internal"),
    source_url: Optional[str] = Form(None),
    document_type: str = Form("internal_reference"),
    version: Optional[str] = Form("1.0"),
    description: Optional[str] = Form(None),
    db: Session = Depends(get_db),
):
    """Upload and ingest a security knowledge document (.txt, .md, .json, .pdf)."""
    file_bytes = await file.read()
    filename = file.filename or "document.txt"

    try:
        doc, chunks_cnt, _ = RAGService.ingest_document(
            db,
            filename=filename,
            file_bytes=file_bytes,
            title=title,
            source_name=source_name,
            source_url=source_url,
            document_type=document_type,
            version=version or "1.0",
            description=description,
        )
        return KnowledgeDocumentResponse(
            id=doc.id,
            title=doc.title,
            description=doc.description,
            source_name=doc.source_name,
            source_url=doc.source_url,
            document_type=doc.document_type,
            version=doc.version,
            content_hash=doc.content_hash,
            status=doc.status,
            doc_metadata=doc.doc_metadata,
            chunks_count=chunks_cnt,
            created_at=doc.created_at,
            updated_at=doc.updated_at,
        )
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"Document ingestion failed: {str(err)}")


@router.get("/documents", response_model=List[KnowledgeDocumentResponse])
def list_knowledge_documents(
    source_name: Optional[str] = Query(None, description="Filter by source_name"),
    document_type: Optional[str] = Query(None, description="Filter by document_type"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status"),
    db: Session = Depends(get_db),
):
    """List ingested knowledge base documents."""
    query = db.query(KnowledgeDocument)
    if source_name:
        query = query.filter(KnowledgeDocument.source_name == source_name.strip())
    if document_type:
        query = query.filter(KnowledgeDocument.document_type == document_type.strip())
    if status_filter:
        query = query.filter(KnowledgeDocument.status == status_filter.strip())

    docs = query.order_by(KnowledgeDocument.created_at.desc()).all()
    res = []
    for doc in docs:
        c_cnt = db.query(KnowledgeChunk).filter(KnowledgeChunk.document_id == doc.id).count()
        res.append(
            KnowledgeDocumentResponse(
                id=doc.id,
                title=doc.title,
                description=doc.description,
                source_name=doc.source_name,
                source_url=doc.source_url,
                document_type=doc.document_type,
                version=doc.version,
                content_hash=doc.content_hash,
                status=doc.status,
                doc_metadata=doc.doc_metadata,
                chunks_count=c_cnt,
                created_at=doc.created_at,
                updated_at=doc.updated_at,
            )
        )
    return res


@router.get("/documents/{document_id}", response_model=KnowledgeDocumentResponse)
def get_knowledge_document_by_id(
    document_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve details for a single KnowledgeDocument by ID."""
    doc = db.query(KnowledgeDocument).filter(KnowledgeDocument.id == document_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail=f"Knowledge document with ID {document_id} was not found.")
    c_cnt = db.query(KnowledgeChunk).filter(KnowledgeChunk.document_id == doc.id).count()
    return KnowledgeDocumentResponse(
        id=doc.id,
        title=doc.title,
        description=doc.description,
        source_name=doc.source_name,
        source_url=doc.source_url,
        document_type=doc.document_type,
        version=doc.version,
        content_hash=doc.content_hash,
        status=doc.status,
        doc_metadata=doc.doc_metadata,
        chunks_count=c_cnt,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


@router.delete("/documents/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_knowledge_document(
    document_id: int,
    db: Session = Depends(get_db),
):
    """Delete a KnowledgeDocument and all associated chunks."""
    deleted = RAGService.delete_document(db, document_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Knowledge document with ID {document_id} was not found.")
    return None


@router.get("/search", response_model=List[SearchResultChunk])
def search_knowledge_base(
    query: str = Query(..., min_length=1, description="Search query string"),
    top_k: int = Query(5, ge=1, le=50, description="Max results"),
    document_type: Optional[str] = Query(None, description="Filter by document_type"),
    source_name: Optional[str] = Query(None, description="Filter by source_name"),
    min_similarity: float = Query(0.50, ge=0.0, le=1.0, description="Minimum similarity score"),
    db: Session = Depends(get_db),
):
    """Vector similarity search debugger endpoint over KnowledgeChunks."""
    results = Retriever.search_chunks(
        db,
        query=query,
        top_k=top_k,
        min_similarity=min_similarity,
        document_type=document_type,
        source_name=source_name,
    )
    return [SearchResultChunk(**r) for r in results]
