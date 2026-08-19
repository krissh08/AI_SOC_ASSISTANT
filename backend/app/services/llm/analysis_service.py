from sqlalchemy.orm import Session
from sqlalchemy import desc
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from app.models.security_incident import SecurityIncident
from app.models.llm_analysis import LLMAnalysis
from app.services.llm.context_builder import ContextBuilder
from app.services.llm.safety import PromptSafetyLayer
from app.services.llm.prompts import SOC_ANALYST_SYSTEM_PROMPT, PROMPT_VERSION
from app.services.llm.provider import get_llm_provider
from app.services.llm.response_parser import ResponseParser


class LLMAnalysisService:
    """Service orchestrating evidence context building, safety isolation, LLM execution, response validation, and persistence."""

    @staticmethod
    def run_analysis(
        db: Session,
        incident_id: int,
        analysis_type: str = "security_analysis",
        provider_name: Optional[str] = None,
    ) -> LLMAnalysis:
        """Execute LLM security analysis pipeline for a SecurityIncident."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        # Instantiate provider
        provider = get_llm_provider(provider_name)

        # 1. Create LLMAnalysis record in pending status
        analysis_record = LLMAnalysis(
            incident_id=incident.id,
            analysis_type=analysis_type,
            model_provider=provider.provider_name,
            model_name=provider.model_name,
            prompt_version=PROMPT_VERSION,
            status="processing",
            confidence=incident.confidence,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db.add(analysis_record)
        db.commit()
        db.refresh(analysis_record)

        try:
            # 2. Build structured evidence context
            context_package = ContextBuilder.build_evidence_context(db, incident.id)

            # 3. Apply prompt safety layer
            user_prompt = PromptSafetyLayer.wrap_untrusted_context(context_package)

            # 4. Invoke LLM provider
            raw_completion = provider.generate_completion(
                prompt=user_prompt,
                system_instruction=SOC_ANALYST_SYSTEM_PROMPT,
            )

            # 5. Parse and validate structured output (with evidence grounding checks)
            validated_obj, dict_data = ResponseParser.parse_and_validate_response(
                raw_completion, context_package
            )

            # 6. Save completed analysis
            analysis_record.status = "completed"
            analysis_record.summary = validated_obj.summary
            analysis_record.incident_assessment = validated_obj.incident_assessment
            analysis_record.attack_sequence = dict_data.get("attack_sequence", [])
            analysis_record.key_evidence = dict_data.get("key_evidence", [])
            analysis_record.uncertainties = validated_obj.uncertainties
            analysis_record.recommended_investigation = validated_obj.recommended_investigation
            analysis_record.confidence = (
                validated_obj.model_assessment_confidence or incident.confidence
            )
            analysis_record.raw_response = raw_completion
            analysis_record.updated_at = datetime.now(timezone.utc)

            db.commit()
            db.refresh(analysis_record)
            return analysis_record

        except Exception as err:
            # Handle failure safely
            db.rollback()
            record = db.query(LLMAnalysis).filter(LLMAnalysis.id == analysis_record.id).first()
            if record:
                record.status = "failed"
                record.error_message = f"LLM analysis failed: {str(err)}"
                record.updated_at = datetime.now(timezone.utc)
                db.commit()
                db.refresh(record)
                return record
            raise err

    @staticmethod
    def get_analysis_by_id(db: Session, analysis_id: int) -> Optional[LLMAnalysis]:
        """Retrieve LLMAnalysis record by ID."""
        return db.query(LLMAnalysis).filter(LLMAnalysis.id == analysis_id).first()

    @staticmethod
    def list_analyses_for_incident(db: Session, incident_id: int) -> List[LLMAnalysis]:
        """Retrieve history of LLMAnalysis records for an incident ordered latest first."""
        return (
            db.query(LLMAnalysis)
            .filter(LLMAnalysis.incident_id == incident_id)
            .order_by(desc(LLMAnalysis.created_at))
            .all()
        )
