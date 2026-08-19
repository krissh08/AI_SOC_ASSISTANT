from typing import Dict, Any, List, Set, Tuple


class CitationValidator:
    """Validator ensuring every knowledge reference cited in LLM output corresponds to a chunk present in the retrieved result set."""

    @staticmethod
    def validate_and_filter_citations(
        dict_data: Dict[str, Any],
        retrieved_chunks: List[Dict[str, Any]],
    ) -> Tuple[Dict[str, Any], List[str]]:
        """Inspect and validate chunk citations in security concepts and knowledge references.

        Args:
            dict_data: Dictionary parsed from LLM structured JSON response.
            retrieved_chunks: List of retrieved chunk dicts passed to the LLM.

        Returns:
            Tuple of (sanitized dict_data, list of rejection warnings).
        """
        valid_chunk_ids: Set[int] = {c["chunk_id"] for c in retrieved_chunks if "chunk_id" in c}
        chunk_map = {c["chunk_id"]: c for c in retrieved_chunks if "chunk_id" in c}

        warnings: List[str] = []

        # 1. Validate Security Concepts
        for concept in dict_data.get("relevant_security_concepts", []):
            chunk_id = concept.get("source_chunk_id")
            if chunk_id is not None and chunk_id not in valid_chunk_ids:
                warnings.append(f"Rejected hallucinated source_chunk_id {chunk_id} in security concept '{concept.get('concept')}'.")
                concept["source_chunk_id"] = None

        # 2. Validate Knowledge References
        valid_refs = []
        for ref in dict_data.get("knowledge_references", []):
            chunk_id = ref.get("chunk_id")
            if chunk_id is not None and chunk_id in valid_chunk_ids:
                # Enrich with authoritative source metadata from stored chunk
                stored_chunk = chunk_map[chunk_id]
                ref["title"] = ref.get("title") or stored_chunk.get("document_title")
                ref["source"] = ref.get("source") or stored_chunk.get("source_name")
                ref["url"] = ref.get("url") or stored_chunk.get("source_url")
                ref["page"] = ref.get("page") or stored_chunk.get("page")
                valid_refs.append(ref)
            else:
                warnings.append(f"Omitted reference with ungrounded/hallucinated chunk_id {chunk_id}.")

        dict_data["knowledge_references"] = valid_refs
        return dict_data, warnings
