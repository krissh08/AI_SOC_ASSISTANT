from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from datetime import datetime

from app.models.threat_indicator import ThreatIndicator
from app.models.threat_intel_observation import ThreatIntelObservation
from app.models.threat_intel_enrichment import ThreatIntelEnrichment


class ThreatIntelAnalytics:
    """Service providing threat intelligence repository metrics and top indicator rankings."""

    @staticmethod
    def get_threat_intel_analytics(db: Session, start_dt: datetime, end_dt: datetime) -> Dict[str, Any]:
        """Aggregate threat indicators by reputation and provider distribution."""
        indicators = (
            db.query(ThreatIndicator)
            .filter(ThreatIndicator.created_at >= start_dt)
            .filter(ThreatIndicator.created_at <= end_dt)
            .all()
        )
        total = len(indicators)

        rep_counts = {"malicious": 0, "suspicious": 0, "unknown": 0, "benign": 0}
        for ind in indicators:
            rep = (ind.reputation or "unknown").lower()
            if rep in rep_counts:
                rep_counts[rep] += 1
            else:
                rep_counts["unknown"] += 1

        obs_counts = (
            db.query(ThreatIntelObservation.external_reference, func.count(ThreatIntelObservation.id))
            .filter(ThreatIntelObservation.created_at >= start_dt)
            .filter(ThreatIntelObservation.created_at <= end_dt)
            .group_by(ThreatIntelObservation.external_reference)
            .all()
        )
        prov_dist: Dict[str, int] = {"MockThreatIntel": total}
        for ref, cnt in obs_counts:
            if ref and "mock" in ref.lower():
                prov_dist["MockThreatIntel"] = prov_dist.get("MockThreatIntel", 0) + cnt
            elif ref:
                prov_dist["ExternalProvider"] = prov_dist.get("ExternalProvider", 0) + cnt

        top_matched = ThreatIntelAnalytics.get_top_indicators(db, start_dt, end_dt, limit=5)

        return {
            "total_indicators": total,
            "malicious": rep_counts["malicious"],
            "suspicious": rep_counts["suspicious"],
            "unknown": rep_counts["unknown"],
            "benign": rep_counts["benign"],
            "provider_distribution": prov_dist,
            "top_matched_indicators": top_matched,
        }

    @staticmethod
    def get_top_indicators(db: Session, start_dt: datetime, end_dt: datetime, limit: int = 10) -> List[Dict[str, Any]]:
        """Return top matched threat indicators ranked by incident enrichment frequency."""
        enr_counts = (
            db.query(ThreatIntelEnrichment.indicator_id, func.count(ThreatIntelEnrichment.id))
            .filter(ThreatIntelEnrichment.created_at >= start_dt)
            .filter(ThreatIntelEnrichment.created_at <= end_dt)
            .group_by(ThreatIntelEnrichment.indicator_id)
            .order_by(desc(func.count(ThreatIntelEnrichment.id)))
            .limit(limit)
            .all()
        )

        results = []
        for ind_id, match_cnt in enr_counts:
            ind = db.query(ThreatIndicator).filter(ThreatIndicator.id == ind_id).first()
            if not ind:
                continue

            inc_cnt = (
                db.query(ThreatIntelEnrichment.incident_id)
                .filter(ThreatIntelEnrichment.indicator_id == ind_id)
                .distinct()
                .count()
            )

            results.append({
                "indicator_value": ind.indicator_value,
                "indicator_type": ind.indicator_type,
                "match_count": match_cnt,
                "reputation": ind.reputation,
                "incident_count": inc_cnt,
            })

        # Fallback if enrichments table has no records yet
        if not results:
            top_inds = (
                db.query(ThreatIndicator)
                .order_by(desc(ThreatIndicator.confidence))
                .limit(limit)
                .all()
            )
            for ind in top_inds:
                results.append({
                    "indicator_value": ind.indicator_value,
                    "indicator_type": ind.indicator_type,
                    "match_count": ind.source_count or 1,
                    "reputation": ind.reputation,
                    "incident_count": 0,
                })

        return results
