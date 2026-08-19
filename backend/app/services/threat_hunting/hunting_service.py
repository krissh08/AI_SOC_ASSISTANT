import csv
import io
import json
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.models.saved_hunt import SavedHunt
from app.models.investigation_session import InvestigationSession
from app.models.investigation_evidence import InvestigationEvidence
from app.models.user import User
from app.services.investigation.investigation_service import InvestigationService


def utc_now():
    return datetime.now(timezone.utc)


class HuntingService:
    """Service managing saved hunts, investigation sessions, evidence attachments, and exports."""

    # -------------------------------------------------------------
    # 1. Saved Hunts Management
    # -------------------------------------------------------------
    @staticmethod
    def create_saved_hunt(
        db: Session,
        name: str,
        query_definition: Dict[str, Any],
        description: Optional[str] = None,
        is_public: bool = True,
        actor: Optional[User] = None,
    ) -> SavedHunt:
        """Create a new saved threat hunt query."""
        hunt = SavedHunt(
            name=name.strip(),
            description=description.strip() if description else None,
            query_definition=query_definition,
            created_by_user_id=actor.id if actor else None,
            is_public=is_public,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        db.add(hunt)
        db.commit()
        db.refresh(hunt)
        return hunt

    @staticmethod
    def list_saved_hunts(db: Session, actor: Optional[User] = None, limit: int = 100) -> List[SavedHunt]:
        """List saved hunts accessible to actor."""
        query = db.query(SavedHunt)
        if actor and actor.role and actor.role.name != "admin":
            query = query.filter(
                (SavedHunt.is_public == True) | (SavedHunt.created_by_user_id == actor.id)
            )
        return query.order_by(SavedHunt.updated_at.desc()).limit(limit).all()

    @staticmethod
    def get_saved_hunt(db: Session, hunt_id: int) -> Optional[SavedHunt]:
        """Get saved hunt by ID."""
        return db.query(SavedHunt).filter(SavedHunt.id == hunt_id).first()

    @staticmethod
    def delete_saved_hunt(db: Session, hunt: SavedHunt) -> None:
        """Delete saved hunt query."""
        db.delete(hunt)
        db.commit()

    # -------------------------------------------------------------
    # 2. Investigation Sessions Management
    # -------------------------------------------------------------
    @staticmethod
    def create_investigation_session(
        db: Session,
        title: str,
        query_definition: Dict[str, Any],
        description: Optional[str] = None,
        actor: Optional[User] = None,
    ) -> InvestigationSession:
        """Create a new threat hunting investigation session."""
        session = InvestigationSession(
            title=title.strip(),
            description=description.strip() if description else None,
            created_by_user_id=actor.id if actor else None,
            status="active",
            query_definition=query_definition,
            notes=[],
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        db.add(session)
        db.commit()
        db.refresh(session)
        return session

    @staticmethod
    def list_investigations(db: Session, actor: Optional[User] = None, limit: int = 100) -> List[InvestigationSession]:
        """List investigation sessions."""
        query = db.query(InvestigationSession)
        if actor and actor.role and actor.role.name != "admin":
            query = query.filter(InvestigationSession.created_by_user_id == actor.id)
        return query.order_by(InvestigationSession.updated_at.desc()).limit(limit).all()

    @staticmethod
    def get_investigation(db: Session, session_id: int) -> Optional[InvestigationSession]:
        """Get investigation session by ID."""
        return db.query(InvestigationSession).filter(InvestigationSession.id == session_id).first()

    @staticmethod
    def add_investigation_note(
        db: Session,
        session: InvestigationSession,
        note_text: str,
        actor: Optional[User] = None,
    ) -> InvestigationSession:
        """Add sanitized note to investigation session."""
        notes = list(session.notes or [])
        new_note = {
            "id": len(notes) + 1,
            "text": note_text.strip(),
            "created_at": utc_now().isoformat(),
            "username": actor.username if actor else "system",
        }
        notes.append(new_note)
        session.notes = notes
        session.updated_at = utc_now()
        db.commit()
        db.refresh(session)
        return session

    @staticmethod
    def add_investigation_evidence(
        db: Session,
        session_id: int,
        evidence_type: str,
        reference_id: str,
        description: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor: Optional[User] = None,
    ) -> InvestigationEvidence:
        """Link evidence item to investigation session."""
        evidence = InvestigationEvidence(
            investigation_id=session_id,
            evidence_type=evidence_type.strip().lower(),
            reference_id=str(reference_id).strip(),
            description=description.strip() if description else None,
            created_by_user_id=actor.id if actor else None,
            evidence_metadata=metadata or {},
            created_at=utc_now(),
        )
        db.add(evidence)
        db.commit()
        db.refresh(evidence)
        return evidence

    # -------------------------------------------------------------
    # 3. Export & Incident Conversion
    # -------------------------------------------------------------
    @staticmethod
    def export_hunt_results(events: List[Dict[str, Any]], export_format: str = "csv") -> str:
        """Export hunt results to CSV or JSON format string."""
        if export_format.lower() == "json":
            return json.dumps(events, indent=2)

        # CSV Export
        output = io.StringIO()
        fieldnames = [
            "id", "timestamp", "source_type", "event_category", "event_subcategory",
            "normalized_action", "normalized_status", "severity", "username",
            "source_ip", "destination_ip", "hostname", "is_failed_event", "is_anomaly"
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for e in events:
            writer.writerow(e)
        return output.getvalue()
