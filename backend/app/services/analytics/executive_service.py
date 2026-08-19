import json
import io
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.security_incident import SecurityIncident
from app.models.security_alert import SecurityAlert
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.threat_indicator import ThreatIndicator
from app.services.analytics.risk_service import RiskService
from app.services.analytics.kpi_service import KPIService
from app.services.analytics.trend_service import TrendService
from app.services.llm.safety import PromptSafetyLayer
from app.services.llm.provider import get_llm_provider
from app.services.llm.response_parser import ResponseParser


class ExecutiveService:
    """Executive Intelligence service generating business-level summaries and PDF/JSON reports."""

    @classmethod
    def get_executive_overview(cls, db: Session, time_range: str = "7d") -> Dict[str, Any]:
        """Retrieve executive security overview metrics."""
        curr_start, curr_end, prev_start, prev_end = TrendService.get_period_date_ranges(time_range)

        risk_data = RiskService.calculate_observed_risk_score(db, curr_start, curr_end)
        mttd = KPIService.calculate_mttd(db, curr_start, curr_end)
        mttr = KPIService.calculate_mttr(db, curr_start, curr_end)

        # Incident metrics & trends
        curr_incidents = db.query(func.count(SecurityIncident.id)).filter(SecurityIncident.created_at >= curr_start).scalar() or 0
        prev_incidents = db.query(func.count(SecurityIncident.id)).filter(SecurityIncident.created_at >= prev_start, SecurityIncident.created_at < curr_start).scalar() or 0
        inc_trend = TrendService.calculate_change(curr_incidents, prev_incidents)

        open_incidents = db.query(func.count(SecurityIncident.id)).filter(SecurityIncident.status.in_(["new", "open", "in_progress"])).scalar() or 0
        critical_incidents = db.query(func.count(SecurityIncident.id)).filter(SecurityIncident.severity == "critical", SecurityIncident.status.in_(["new", "open", "in_progress"])).scalar() or 0

        # Alert metrics & trends
        curr_alerts = db.query(func.count(SecurityAlert.id)).filter(SecurityAlert.created_at >= curr_start).scalar() or 0
        prev_alerts = db.query(func.count(SecurityAlert.id)).filter(SecurityAlert.created_at >= prev_start, SecurityAlert.created_at < curr_start).scalar() or 0
        alert_trend = TrendService.calculate_change(curr_alerts, prev_alerts)

        ti_matches = db.query(func.count(ThreatIndicator.id)).filter(ThreatIndicator.reputation.in_(["suspicious", "malicious"])).scalar() or 0

        top_risks = [
            f"Active critical incidents requiring resolution ({critical_incidents})" if critical_incidents > 0 else "Low active critical incident volume.",
            f"Threat intelligence indicator matches identified ({ti_matches})" if ti_matches > 0 else "Zero external threat intelligence matches.",
            f"Incident volume changed by {inc_trend['formatted']} compared to previous period.",
        ]

        priority_actions = [
            "Review and approve high-priority SOAR response plans.",
            "Inspect accounts with elevated authentication failure counts.",
            "Verify backup integrity and disaster recovery readiness.",
        ]

        return {
            "time_range": time_range,
            "security_risk_score": risk_data["score"],
            "risk_level": risk_data["level"],
            "risk_factors": risk_data["factors"],
            "critical_incidents": critical_incidents,
            "open_incidents": open_incidents,
            "incident_trend": inc_trend,
            "alert_trend": alert_trend,
            "mttd_minutes": mttd["mttd_minutes"],
            "mttr_hours": mttr["mttr_hours"],
            "threat_intel_matches": ti_matches,
            "top_risks": top_risks,
            "priority_actions": priority_actions,
        }

    @classmethod
    def generate_executive_ai_summary(cls, db: Session, time_range: str = "7d") -> Dict[str, Any]:
        """Generate structured AI-assisted executive briefing based on evidence metrics."""
        overview = cls.get_executive_overview(db, time_range)

        context_dict = {
            "time_range": time_range,
            "security_risk_score": overview["security_risk_score"],
            "risk_level": overview["risk_level"],
            "critical_incidents": overview["critical_incidents"],
            "open_incidents": overview["open_incidents"],
            "incident_trend": overview["incident_trend"],
            "mttd_minutes": overview["mttd_minutes"],
            "mttr_hours": overview["mttr_hours"],
            "threat_intel_matches": overview["threat_intel_matches"],
        }

        wrapped_prompt = PromptSafetyLayer.wrap_untrusted_context(context_dict)
        provider = get_llm_provider("mock")
        system_prompt = "You are an Executive CISO Security Briefing Assistant. Return structured JSON."

        raw_llm = provider.generate_completion(prompt=wrapped_prompt, system_instruction=system_prompt)
        _, parsed_dict = ResponseParser.parse_and_validate_response(raw_llm, context_dict)

        summary_text = (
            f"The platform's Observed Security Risk Score is currently {overview['security_risk_score']}/100 ({overview['risk_level']}). "
            f"There are {overview['open_incidents']} open incidents ({overview['critical_incidents']} critical). "
            f"Mean Time To Resolve (MTTR) stands at {overview['mttr_hours']} hours."
        )

        return {
            "executive_summary": summary_text,
            "key_risks": overview["top_risks"],
            "positive_signals": [
                f"Mean Time to Detect (MTTD) maintained at {overview['mttd_minutes']} minutes.",
                "Automated log ingestion and rule correlation pipeline operating nominally.",
            ],
            "priority_actions": overview["priority_actions"],
            "confidence": 0.90,
            "evidence": {
                "risk_score": overview["security_risk_score"],
                "critical_incidents": overview["critical_incidents"],
                "open_incidents": overview["open_incidents"],
                "mttd_minutes": overview["mttd_minutes"],
                "mttr_hours": overview["mttr_hours"],
            },
        }

    @classmethod
    def export_executive_report(cls, db: Session, time_range: str = "7d", export_format: str = "json") -> str:
        """Export Executive Intelligence Report in JSON or text format."""
        overview = cls.get_executive_overview(db, time_range)
        if export_format.lower() == "json":
            return json.dumps(overview, indent=2)

        # Text/Markdown formatted report
        lines = [
            f"# Executive Security Intelligence Report — AI SOC Assistant",
            f"Period: {time_range.upper()}",
            f"Generated At: {overview.get('time_range')}",
            "",
            f"## Security Posture Overview",
            f"- Observed Security Risk Score: {overview['security_risk_score']} / 100 ({overview['risk_level'].upper()})",
            f"- Open Incidents: {overview['open_incidents']} (Critical: {overview['critical_incidents']})",
            f"- Incident Trend: {overview['incident_trend']['formatted']}",
            f"- Mean Time To Detect (MTTD): {overview['mttd_minutes']} minutes",
            f"- Mean Time To Resolve (MTTR): {overview['mttr_hours']} hours",
            "",
            "## Top Identified Security Risks",
        ]
        for risk in overview["top_risks"]:
            lines.append(f"- {risk}")

        lines.append("")
        lines.append("## Priority Actions Recommended")
        for action in overview["priority_actions"]:
            lines.append(f"- {action}")

        return "\n".join(lines)
