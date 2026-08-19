from sqlalchemy.orm import Session
from sqlalchemy import and_, desc
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.services.rule_registry import rule_registry
from app.services.rules.base_rule import DetectionResult


class DetectionEngine:
    """Core deterministic detection engine executing rules against ProcessedSecurityEvents and creating/deduplicating SecurityAlerts."""

    @staticmethod
    def run_detection(
        db: Session,
        events: Optional[List[ProcessedSecurityEvent]] = None,
        rule_id: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 1000,
    ) -> Dict[str, Any]:
        """Execute detection rules against processed events."""
        # Query processed events if not provided
        if events is None:
            query = db.query(ProcessedSecurityEvent).filter(
                ProcessedSecurityEvent.processing_status == "processed"
            )
            if start_time:
                query = query.filter(ProcessedSecurityEvent.timestamp >= start_time)
            if end_time:
                query = query.filter(ProcessedSecurityEvent.timestamp <= end_time)

            events = query.order_by(desc(ProcessedSecurityEvent.timestamp)).limit(limit).all()

        # Select rules to execute
        if rule_id:
            target_rule = rule_registry.get_rule(rule_id)
            rules_to_run = [target_rule] if target_rule and target_rule.enabled else []
        else:
            rules_to_run = rule_registry.get_enabled_rules()

        events_analyzed = len(events)
        rules_executed = len(rules_to_run)
        alerts_created = 0
        alerts_updated = 0

        for rule in rules_to_run:
            detection_results = rule.evaluate(events)

            for res in detection_results:
                created, updated = DetectionEngine._persist_or_deduplicate_alert(db, res)
                if created:
                    alerts_created += 1
                if updated:
                    alerts_updated += 1

        return {
            "success": True,
            "rules_executed": rules_executed,
            "events_analyzed": events_analyzed,
            "alerts_created": alerts_created,
            "alerts_updated": alerts_updated,
        }

    @staticmethod
    def _persist_or_deduplicate_alert(db: Session, res: DetectionResult) -> tuple[bool, bool]:
        """
        Deduplicate detection against existing active alerts (status in new, acknowledged, investigating).
        Returns: (created: bool, updated: bool)
        """
        active_statuses = ["new", "acknowledged", "investigating"]

        query = (
            db.query(SecurityAlert)
            .filter(
                and_(
                    SecurityAlert.rule_id == res.rule_id,
                    SecurityAlert.status.in_(active_statuses),
                )
            )
        )

        if res.username:
            query = query.filter(SecurityAlert.username == res.username)
        else:
            query = query.filter(SecurityAlert.username.is_(None))

        if res.source_ip:
            query = query.filter(SecurityAlert.source_ip == res.source_ip)
        else:
            query = query.filter(SecurityAlert.source_ip.is_(None))

        existing_alert = query.order_by(desc(SecurityAlert.last_seen)).first()

        # Fetch matching ProcessedSecurityEvent ORM objects for relationship linking
        linked_events = (
            db.query(ProcessedSecurityEvent)
            .filter(ProcessedSecurityEvent.id.in_(res.event_ids))
            .all()
        ) if res.event_ids else []

        if existing_alert:
            # Update existing active alert
            existing_alert.last_seen = max(existing_alert.last_seen, res.last_seen)

            # Link new event IDs without duplicate links
            existing_event_ids = {e.id for e in existing_alert.events}
            new_events_added = 0
            for ev in linked_events:
                if ev.id not in existing_event_ids:
                    existing_alert.events.append(ev)
                    new_events_added += 1

            existing_alert.event_count += new_events_added
            existing_alert.evidence.update(res.evidence)
            existing_alert.updated_at = datetime.now(timezone.utc)

            db.commit()
            return False, True

        # Create new SecurityAlert
        new_alert = SecurityAlert(
            rule_id=res.rule_id,
            rule_name=res.rule_name,
            alert_type=res.alert_type,
            severity=res.severity,
            priority=res.priority,
            status="new",
            title=res.title,
            description=res.description,
            username=res.username,
            source_ip=res.source_ip,
            hostname=res.hostname,
            first_seen=res.first_seen,
            last_seen=res.last_seen,
            event_count=res.event_count,
            confidence=res.confidence,
            evidence=res.evidence,
            alert_metadata={},
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )

        for ev in linked_events:
            new_alert.events.append(ev)

        db.add(new_alert)
        db.commit()
        db.refresh(new_alert)
        return True, False
