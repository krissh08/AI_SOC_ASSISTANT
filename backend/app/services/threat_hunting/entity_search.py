from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import or_, func

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.models.threat_indicator import ThreatIndicator


class EntitySearchEngine:
    """Engine executing entity investigations and multi-entity pivoting across security data."""

    @classmethod
    def search_entities(cls, db: Session, query_str: str, entity_type: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        """Search matching entities (IP, Username, Hostname, Indicator) across processed events."""
        clean_q = query_str.strip()
        results: List[Dict[str, Any]] = []

        if not entity_type or entity_type.lower() == "ip":
            ip_matches = (
                db.query(ProcessedSecurityEvent.source_ip, func.count(ProcessedSecurityEvent.id))
                .filter(ProcessedSecurityEvent.source_ip.ilike(f"%{clean_q}%"))
                .group_by(ProcessedSecurityEvent.source_ip)
                .limit(limit)
                .all()
            )
            for ip, cnt in ip_matches:
                if ip:
                    results.append({"entity_type": "ip", "value": ip, "event_count": cnt})

        if not entity_type or entity_type.lower() == "username":
            user_matches = (
                db.query(ProcessedSecurityEvent.username, func.count(ProcessedSecurityEvent.id))
                .filter(ProcessedSecurityEvent.username.ilike(f"%{clean_q}%"))
                .group_by(ProcessedSecurityEvent.username)
                .limit(limit)
                .all()
            )
            for user, cnt in user_matches:
                if user:
                    results.append({"entity_type": "username", "value": user, "event_count": cnt})

        if not entity_type or entity_type.lower() == "hostname":
            host_matches = (
                db.query(ProcessedSecurityEvent.hostname, func.count(ProcessedSecurityEvent.id))
                .filter(ProcessedSecurityEvent.hostname.ilike(f"%{clean_q}%"))
                .group_by(ProcessedSecurityEvent.hostname)
                .limit(limit)
                .all()
            )
            for host, cnt in host_matches:
                if host:
                    results.append({"entity_type": "hostname", "value": host, "event_count": cnt})

        return results[:limit]

    @classmethod
    def investigate_entity(cls, db: Session, entity_type: str, entity_value: str) -> Dict[str, Any]:
        """Perform deep entity investigation and calculate activity metrics & pivot relationships."""
        etype = entity_type.strip().lower()
        eval_clean = entity_value.strip()

        # Base query for events
        q = db.query(ProcessedSecurityEvent)
        if etype == "ip":
            q = q.filter(or_(ProcessedSecurityEvent.source_ip == eval_clean, ProcessedSecurityEvent.destination_ip == eval_clean))
        elif etype == "username":
            q = q.filter(ProcessedSecurityEvent.username == eval_clean)
        elif etype == "hostname":
            q = q.filter(ProcessedSecurityEvent.hostname == eval_clean)
        elif etype == "indicator":
            q = q.filter(
                or_(
                    ProcessedSecurityEvent.source_ip == eval_clean,
                    ProcessedSecurityEvent.destination_ip == eval_clean,
                    ProcessedSecurityEvent.username == eval_clean,
                    ProcessedSecurityEvent.hostname == eval_clean,
                )
            )

        events = q.order_by(ProcessedSecurityEvent.timestamp.asc()).all()
        total_events = len(events)

        first_seen = events[0].timestamp.isoformat() if events and events[0].timestamp else None
        last_seen = events[-1].timestamp.isoformat() if events and events[-1].timestamp else None

        failed_events = sum(1 for e in events if e.normalized_status == "failure")
        successful_events = total_events - failed_events
        privileged_actions = sum(1 for e in events if (e.features or {}).get("is_privileged_action"))

        # Related Users, Hosts, IPs
        related_users = list({e.username for e in events if e.username})
        related_hosts = list({e.hostname for e in events if e.hostname})
        related_ips = list({e.source_ip for e in events if e.source_ip} | {e.destination_ip for e in events if e.destination_ip})

        # Related Alerts
        alert_q = db.query(SecurityAlert)
        if etype == "ip":
            alert_q = alert_q.filter(SecurityAlert.source_ip == eval_clean)
        elif etype == "username":
            alert_q = alert_q.filter(SecurityAlert.username == eval_clean)
        elif etype == "hostname":
            alert_q = alert_q.filter(SecurityAlert.hostname == eval_clean)

        alerts = alert_q.all()
        alert_count = len(alerts)

        # Related Incidents
        incidents = (
            db.query(SecurityIncident)
            .filter(SecurityIncident.description.ilike(f"%{eval_clean}%"))
            .all()
        )
        incident_count = len(incidents)

        # Threat Intelligence Indicator Lookup
        ti_matches = []
        ti_obj = db.query(ThreatIndicator).filter(ThreatIndicator.normalized_value == eval_clean).first()
        if ti_obj:
            ti_matches.append({
                "type": ti_obj.indicator_type,
                "value": ti_obj.indicator_value,
                "threat_score": ti_obj.confidence,
                "reputation": ti_obj.reputation,
                "verdict": ti_obj.reputation,
            })

        return {
            "entity_type": etype,
            "entity_value": eval_clean,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "event_count": total_events,
            "failed_events": failed_events,
            "successful_events": successful_events,
            "privileged_actions": privileged_actions,
            "alert_count": alert_count,
            "incident_count": incident_count,
            "anomalies_count": sum(1 for e in events if (e.features or {}).get("is_anomaly")),
            "threat_intelligence_matches": ti_matches,
            "related_users": related_users[:20],
            "related_hosts": related_hosts[:20],
            "related_ips": related_ips[:20],
        }
