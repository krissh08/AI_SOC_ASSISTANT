from typing import List, Dict, Set
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.services.correlation.base_rule import BaseCorrelationRule, CorrelationResult

MULTI_STAGE_WINDOW_MINUTES = 30


class MultiStageActivityRule(BaseCorrelationRule):
    """
    CORR_MULTI_001: Multi-Stage Suspicious Activity
    Correlates complex attack sequences exhibiting 3 or more distinct operational stages within 30 minutes.
    Example stages: Auth Failure/Anomaly -> Login Success -> Privilege Escalation -> High File Activity
    Correlation Key: username or source_ip
    """

    correlation_rule_id = "CORR_MULTI_001"
    name = "Multi-Stage Suspicious Activity"
    incident_type = "multi_stage_security_event"
    severity = "critical"
    trigger_sequence = "Auth Anomaly / Failure -> Login Success -> Privilege Change -> Sensitive Data Action (3+ stages in 30m)"
    window_minutes = MULTI_STAGE_WINDOW_MINUTES
    description = "Correlates multi-stage security event sequences progressing through authentication, privilege acquisition, and data access phases."

    def evaluate(
        self,
        events: List[ProcessedSecurityEvent],
        alerts: List[SecurityAlert],
        anomalies: List[MLAnomalyResult],
    ) -> List[CorrelationResult]:
        results: List[CorrelationResult] = []

        # Group events by user/IP
        events_by_user: Dict[str, List[ProcessedSecurityEvent]] = {}
        for ev in events:
            key = ev.username or ev.source_ip
            if key:
                events_by_user.setdefault(key, []).append(ev)

        for key_identity, ev_list in events_by_user.items():
            ev_list.sort(key=lambda x: x.timestamp or datetime.now(timezone.utc))
            if len(ev_list) < 3:
                continue

            for start_idx, start_ev in enumerate(ev_list):
                start_time = start_ev.timestamp or datetime.now(timezone.utc)
                win_end = start_time + timedelta(minutes=self.window_minutes)

                window_evs = [
                    e for e in ev_list[start_idx:]
                    if (e.timestamp or datetime.now(timezone.utc)) <= win_end
                ]

                # Classify stages present in window_evs
                stages: Set[str] = set()
                stage_ev_ids: List[int] = []

                for e in window_evs:
                    e_feat = e.features or {}
                    # Stage 1: Auth Failure or Anomaly
                    if e.normalized_status == "failure" or e_feat.get("is_failed_event") is True:
                        stages.add("Stage 1: Authentication Failure")
                        stage_ev_ids.append(e.id)
                    # Stage 2: Login Success
                    elif e.event_category == "authentication" and e.normalized_status == "success":
                        stages.add("Stage 2: Successful Login")
                        stage_ev_ids.append(e.id)
                    # Stage 3: Privilege Escalation / Grant
                    elif e.event_category == "authorization" or e_feat.get("is_privileged_action") is True or e.normalized_action in {"privilege_grant", "grant_role"}:
                        stages.add("Stage 3: Privilege Change")
                        stage_ev_ids.append(e.id)
                    # Stage 4: File Activity / Sensitive Operation
                    elif e.event_category == "file_access" or e_feat.get("is_file_operation") is True:
                        stages.add("Stage 4: File Activity")
                        stage_ev_ids.append(e.id)

                # Check linked alerts & ML anomalies in window
                user_alerts = [
                    a for a in alerts
                    if (a.username == key_identity or a.source_ip == key_identity)
                    and a.first_seen >= start_time and a.first_seen <= win_end
                ]
                for a in user_alerts:
                    stages.add(f"Alert Signal: {a.rule_id}")

                user_anomalies = []
                for anom in anomalies:
                    ev = anom.processed_event
                    if ev and (ev.username == key_identity or ev.source_ip == key_identity):
                        ev_time = ev.timestamp or datetime.now(timezone.utc)
                        if ev_time >= start_time and ev_time <= win_end:
                            user_anomalies.append(anom)
                            stages.add("ML Signal: Behavioral Anomaly")

                if len(stages) >= 3:
                    end_time = max([e.timestamp for e in window_evs if e.timestamp] + [start_time])
                    user = window_evs[0].username or key_identity
                    src_ip = window_evs[0].source_ip

                    result = CorrelationResult(
                        correlation_rule_id=self.correlation_rule_id,
                        name=self.name,
                        incident_type=self.incident_type,
                        severity=self.severity,
                        title=f"Multi-Stage Security Event for '{user}' ({len(stages)} Stages)",
                        description=(
                            f"Critical multi-stage security sequence detected for identity '{key_identity}'. "
                            f"A sequence spanning {len(stages)} distinct stages ({', '.join(sorted(stages))}) "
                            f"was observed within a {self.window_minutes}-minute time window."
                        ),
                        confidence=0.98,
                        username=user,
                        source_ip=src_ip,
                        hostname=window_evs[0].hostname,
                        first_seen=start_time,
                        last_seen=end_time,
                        event_ids=list(set(stage_ev_ids)),
                        alert_ids=[a.id for a in user_alerts],
                        anomaly_ids=[a.id for a in user_anomalies],
                        evidence={
                            "identity": key_identity,
                            "distinct_stages_count": len(stages),
                            "stages_observed": sorted(list(stages)),
                            "events_in_sequence": len(window_evs),
                            "time_window_minutes": self.window_minutes,
                        },
                    )
                    results.append(result)
                    break

        return results
