import time
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime
from sqlalchemy.orm import Session
from sqlalchemy import or_

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_log import SecurityLog


class QueryEngine:
    """Server-side parameterized database query engine for threat hunting."""

    MAX_LIMIT = 1000
    DEFAULT_LIMIT = 100

    @classmethod
    def execute_hunt_query(
        cls,
        db: Session,
        params: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], int, float]:
        """Execute parameterized hunt search against ProcessedSecurityEvent."""
        start_time_benchmark = time.time()

        limit = min(int(params.get("limit") or cls.DEFAULT_LIMIT), cls.MAX_LIMIT)
        offset = int(params.get("offset") or 0)

        query = db.query(ProcessedSecurityEvent)

        # 1. Time range filter
        if params.get("start_time"):
            start_dt = params["start_time"] if isinstance(params["start_time"], datetime) else datetime.fromisoformat(str(params["start_time"]).replace("Z", "+00:00"))
            query = query.filter(ProcessedSecurityEvent.timestamp >= start_dt)

        if params.get("end_time"):
            end_dt = params["end_time"] if isinstance(params["end_time"], datetime) else datetime.fromisoformat(str(params["end_time"]).replace("Z", "+00:00"))
            query = query.filter(ProcessedSecurityEvent.timestamp <= end_dt)

        # 2. Entity filters
        if params.get("username"):
            query = query.filter(ProcessedSecurityEvent.username.ilike(f"%{params['username'].strip()}%"))

        if params.get("source_ip"):
            query = query.filter(ProcessedSecurityEvent.source_ip == params["source_ip"].strip())

        if params.get("destination_ip"):
            query = query.filter(ProcessedSecurityEvent.destination_ip == params["destination_ip"].strip())

        if params.get("hostname"):
            query = query.filter(ProcessedSecurityEvent.hostname.ilike(f"%{params['hostname'].strip()}%"))

        # 3. Event classification filters
        if params.get("event_category"):
            query = query.filter(ProcessedSecurityEvent.event_category == params["event_category"].strip().lower())

        if params.get("event_subcategory"):
            query = query.filter(ProcessedSecurityEvent.event_subcategory == params["event_subcategory"].strip().lower())

        if params.get("normalized_action"):
            query = query.filter(ProcessedSecurityEvent.normalized_action == params["normalized_action"].strip().lower())

        if params.get("normalized_status"):
            query = query.filter(ProcessedSecurityEvent.normalized_status == params["normalized_status"].strip().lower())

        # 4. Status boolean flag filters
        if params.get("is_failed_event") is True:
            query = query.filter(ProcessedSecurityEvent.normalized_status == "failure")

        total_count = query.count()

        events = (
            query.order_by(ProcessedSecurityEvent.timestamp.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )

        execution_time_ms = round((time.time() - start_time_benchmark) * 1000.0, 2)
        event_dicts = [cls._event_to_dict(e) for e in events]
        return event_dicts, total_count, execution_time_ms

    @staticmethod
    def _event_to_dict(event: ProcessedSecurityEvent) -> Dict[str, Any]:
        """Convert ProcessedSecurityEvent model to search result dictionary."""
        features = event.features or {}
        raw_text = event.security_log.raw_log if event.security_log else ""

        return {
            "id": event.id,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "source_type": event.source or "unknown",
            "event_category": event.event_category,
            "event_subcategory": event.event_subcategory,
            "normalized_action": event.normalized_action,
            "normalized_status": event.normalized_status,
            "severity": features.get("severity", "medium" if event.normalized_status == "failure" else "low"),
            "username": event.username,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "hostname": event.hostname,
            "process_name": features.get("process_name"),
            "is_failed_event": event.normalized_status == "failure" or bool(features.get("is_failed_event")),
            "is_privileged_action": bool(features.get("is_privileged_action")),
            "is_anomaly": bool(features.get("is_anomaly")),
            "anomaly_score": features.get("anomaly_score", 0.0),
            "raw_log": raw_text,
        }
