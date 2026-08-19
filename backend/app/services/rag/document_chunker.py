import hashlib
import re
from typing import List, Dict, Any, Optional
from app.core.config import settings


class DocumentChunker:
    """Service providing section-aware text chunking with token count estimation, overlap, and content hashing."""

    @staticmethod
    def compute_chunk_hash(doc_hash: str, chunk_index: int, content: str) -> str:
        """Generate deterministic SHA-256 hash string for a chunk."""
        seed = f"{doc_hash}:{chunk_index}:{content.strip()}"
        return hashlib.sha256(seed.encode("utf-8")).hexdigest()

    @staticmethod
    def estimate_tokens(text: str) -> int:
        """Estimate token count for text string (~4 characters per token)."""
        words = len(text.split())
        chars = len(text)
        return max(words, chars // 4)

    @classmethod
    def chunk_pages(
        cls,
        pages: List[Dict[str, Any]],
        doc_hash: str,
        doc_metadata: Dict[str, Any],
        chunk_size: Optional[int] = None,
        chunk_overlap: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Chunk list of page objects into deterministic section-aware chunks.

        Returns:
            List of chunk dicts ready for DB insertion.
        """
        max_size = chunk_size or settings.RAG_CHUNK_SIZE
        overlap = chunk_overlap or settings.RAG_CHUNK_OVERLAP

        chunks: List[Dict[str, Any]] = []
        global_chunk_idx = 0

        for page_obj in pages:
            page_num = page_obj.get("page", 1)
            text = page_obj.get("text", "").strip()
            if not text:
                continue

            # Split text by section headings (# Heading) or paragraphs (\n\n)
            paragraphs = re.split(r"(\n#{1,4}\s+.*?\n|\n\n+)", text)

            current_section = doc_metadata.get("title", "Main Section")
            current_buffer = ""

            for part in paragraphs:
                part_str = part.strip()
                if not part_str:
                    continue

                # Check if paragraph is a section heading
                if re.match(r"^#{1,4}\s+", part_str):
                    current_section = re.sub(r"^#{1,4}\s+", "", part_str).strip()

                if len(current_buffer) + len(part_str) > max_size * 4 and current_buffer:
                    # Buffer full — emit chunk
                    chunk_text = current_buffer.strip()
                    c_hash = cls.compute_chunk_hash(doc_hash, global_chunk_idx, chunk_text)
                    chunks.append({
                        "chunk_index": global_chunk_idx,
                        "content": chunk_text,
                        "content_hash": c_hash,
                        "token_count": cls.estimate_tokens(chunk_text),
                        "chunk_metadata": {
                            "page": page_num,
                            "section": current_section,
                            "source_name": doc_metadata.get("source_name", "Unknown"),
                            "source_url": doc_metadata.get("source_url"),
                            "document_type": doc_metadata.get("document_type", "internal_reference"),
                        },
                    })
                    global_chunk_idx += 1

                    # Retain overlap text
                    overlap_chars = overlap * 4
                    current_buffer = current_buffer[-overlap_chars:] + "\n\n" + part_str
                else:
                    if current_buffer:
                        current_buffer += "\n\n" + part_str
                    else:
                        current_buffer = part_str

            # Emit remaining buffer for page
            if current_buffer.strip():
                chunk_text = current_buffer.strip()
                c_hash = cls.compute_chunk_hash(doc_hash, global_chunk_idx, chunk_text)
                chunks.append({
                    "chunk_index": global_chunk_idx,
                    "content": chunk_text,
                    "content_hash": c_hash,
                    "token_count": cls.estimate_tokens(chunk_text),
                    "chunk_metadata": {
                        "page": page_num,
                        "section": current_section,
                        "source_name": doc_metadata.get("source_name", "Unknown"),
                        "source_url": doc_metadata.get("source_url"),
                        "document_type": doc_metadata.get("document_type", "internal_reference"),
                    },
                })
                global_chunk_idx += 1

        return chunks
