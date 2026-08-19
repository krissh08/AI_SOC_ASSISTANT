from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.security_incident import SecurityIncident
from app.services.correlation.correlation_registry import correlation_registry
from app.services.correlation.base_rule import CorrelationResult


class CorrelationEngine:
    """Core correlation engine combining events, alerts, and ML anomalies into SecurityIncident records."""

    @staticmethod
    def run_correlation(
        db: Session,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 1000,
        target_rule_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute correlation rules against processed events, security alerts, and ML anomaly results."""

        # 1. Fetch relevant evidence
        ev_query = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.processing_status == "processed")
        alert_query = db.query(SecurityAlert)
        anom_query = db.query(MLAnomalyResult)

        if start_time:
            ev_query = ev_query.filter(ProcessedSecurityEvent.timestamp >= start_time)
            alert_query = alert_query.filter(SecurityAlert.first_seen >= start_time)
            anom_query = anom_query.filter(MLAnomalyResult.created_at >= start_time)

        if end_time:
            ev_query = ev_query.filter(ProcessedSecurityEvent.timestamp <= end_time)
            alert_query = alert_query.filter(SecurityAlert.last_seen <= end_time)
            anom_query = anom_query.filter(MLAnomalyResult.created_at <= end_time)

        events = ev_query.order_by(desc(ProcessedSecurityEvent.timestamp)).limit(limit).all()
        alerts = alert_query.order_by(desc(SecurityAlert.last_seen)).limit(limit).all()
        anomalies = anom_query.order_by(desc(MLAnomalyResult.created_at)).limit(limit).all()

        # 2. Select rules to execute
        if target_rule_id:
            rule = correlation_registry.get_rule(target_rule_id)
            rules = [rule] if rule else []
        else:
            rules = correlation_registry.list_rules()

        rules_executed = len(rules)
        incidents_created = 0
        incidents_updated = 0

        # 3. Evaluate rules
        for rule in rules:
            if not rule.enabled:
                continue

            results: List[CorrelationResult] = rule.evaluate(events, alerts, anomalies)

            for res in results:
                # Fingerprint strategy: correlation_rule_id + username + source_ip + date_hour_bucket
                time_bucket = res.first_seen.strftime("%Y%m%d%H") if res.first_seen else "bucket"
                user_str = res.username or "none"
                ip_str = res.source_ip or "none"
                fingerprint = f"{res.correlation_rule_id}:{user_str}:{ip_str}:{time_bucket}"

                # Query existing incident with matching correlation_rule_id, username, source_ip within time window
                existing = (
                    db.query(SecurityIncident)
                    .filter(
                        SecurityIncident.correlation_rule_id == res.correlation_rule_id,
                        SecurityIncident.username == res.username,
                        SecurityIncident.source_ip == res.source_ip,
                        SecurityIncident.first_seen <= res.last_seen,
                        SecurityIncident.last_seen >= res.first_seen,
                    )
                    .first()
                )

                linked_events = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.id.in_(res.event_ids)).all() if res.event_ids else []
                linked_alerts = db.query(SecurityAlert).filter(SecurityAlert.id.in_(res.alert_ids)).all() if res.alert_ids else []
                linked_anomalies = db.query(MLAnomalyResult).filter(MLAnomalyResult.id.in_(res.anomaly_ids)).all() if res.anomaly_ids else []

                if existing:
                    # Update existing incident
                    existing.last_seen = max(existing.last_seen, res.last_seen)
                    existing.event_count = len(set([e.id for e in existing.events] + res.event_ids))
                    existing.alert_count = len(set([a.id for a in existing.alerts] + res.alert_ids))
                    existing.anomaly_count = len(set([a.id for a in existing.anomalies] + res.anomaly_ids))
                    existing.evidence.update(res.evidence)
                    existing.evidence["fingerprint"] = fingerprint

                    for ev_obj in linked_events:
                        if ev_obj not in existing.events:
                            existing.events.append(ev_obj)
                    for al_obj in linked_alerts:
                        if al_obj not in existing.alerts:
                            existing.alerts.append(al_obj)
                    for an_obj in linked_anomalies:
                        if an_obj not in existing.anomalies:
                            existing.anomalies.append(an_obj)

                    incidents_updated += 1
                else:
                    # Create new incident
                    res.evidence["fingerprint"] = fingerprint
                    incident = SecurityIncident(
                        incident_type=res.incident_type,
                        title=res.title,
                        description=res.description,
                        severity=res.severity,
                        status="new",
                        confidence=res.confidence,
                        username=res.username,
                        source_ip=res.source_ip,
                        hostname=res.hostname,
                        first_seen=res.first_seen,
                        last_seen=res.last_seen,
                        event_count=len(linked_events),
                        alert_count=len(linked_alerts),
                        anomaly_count=len(linked_anomalies),
                        evidence=res.evidence,
                        correlation_rule_id=res.correlation_rule_id,
                        created_at=datetime.now(timezone.utc),
                        updated_at=datetime.now(timezone.utc),
                    )
                    incident.events = linked_events
                    incident.alerts = linked_alerts
                    incident.anomalies = linked_anomalies

                    db.add(incident)
                    incidents_created += 1

        db.commit()

        return {
            "success": True,
            "events_analyzed": len(events),
            "alerts_analyzed": len(alerts),
            "anomalies_analyzed": len(anomalies),
            "rules_executed": rules_executed,
            "incidents_created": incidents_created,
            "incidents_updated": incidents_updated,
        }
