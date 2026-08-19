from sqlalchemy.orm import Session
from sqlalchemy import desc, func
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple

from app.core.config import settings
from app.models.threat_intel_source import ThreatIntelSource
from app.models.threat_indicator import ThreatIndicator
from app.models.threat_intel_observation import ThreatIntelObservation
from app.models.threat_intel_enrichment import ThreatIntelEnrichment
from app.models.security_incident import SecurityIncident
from app.models.processed_security_event import ProcessedSecurityEvent

from app.services.threat_intel.ioc_extractor import IOCExtractor
from app.services.threat_intel.provider_registry import get_threat_intel_provider


def utc_now():
    return datetime.now(timezone.utc)


class ThreatIntelEnrichmentService:
    """Core Threat Intelligence service handling IOC lookup, database caching, reputation score aggregation, and incident enrichment."""

    @staticmethod
    def get_or_create_source(db: Session, provider_type: str = "mock") -> ThreatIntelSource:
        """Retrieve or register ThreatIntelSource record."""
        provider = get_threat_intel_provider(provider_type)
        src = db.query(ThreatIntelSource).filter(ThreatIntelSource.provider_type == provider.provider_type).first()
        if not src:
            src = ThreatIntelSource(
                name=provider.provider_name,
                provider_type=provider.provider_type,
                base_url="https://api.threat-intel.local",
                enabled=True,
                priority=10,
                configuration={},
                created_at=utc_now(),
                updated_at=utc_now(),
            )
            db.add(src)
            db.commit()
            db.refresh(src)
        return src

    @staticmethod
    def aggregate_reputation(observations: List[ThreatIntelObservation]) -> Tuple[str, float]:
        """Calculate deterministic aggregated reputation tier and confidence score across multiple provider observations.

        Returns:
            Tuple of (reputation, aggregated_confidence).
        """
        if not observations:
            return "unknown", 0.0

        has_malicious = False
        has_suspicious = False
        all_benign = True
        max_conf = 0.0

        for obs in observations:
            rep = (obs.source_reputation or "").lower()
            conf = obs.source_confidence or 0.0
            if conf > max_conf:
                max_conf = conf

            if rep == "malicious":
                has_malicious = True
                all_benign = False
            elif rep == "suspicious":
                has_suspicious = True
                all_benign = False
            elif rep != "benign":
                all_benign = False

        if has_malicious:
            return "malicious", round(max_conf, 2)
        if has_suspicious:
            return "suspicious", round(max_conf, 2)
        if all_benign:
            return "benign", round(max_conf, 2)

        return "unknown", 0.0

    @classmethod
    def lookup_single_indicator(
        cls,
        db: Session,
        indicator_type: str,
        indicator_value: str,
        force_refresh: bool = False,
    ) -> Tuple[ThreatIndicator, bool, bool, str]:
        """Perform lookup for a single indicator string with deduplication, privacy filtering, and caching TTL.

        Returns:
            Tuple of (ThreatIndicator, is_private_or_internal, is_cached, message).
        """
        clean_val = indicator_value.strip()
        norm_type = indicator_type.strip().lower()

        # 1. Privacy filtering: Validate and check for private IP or internal domain
        is_private = False
        norm_val = clean_val.lower()

        if norm_type in {"ipv4", "ipv6"}:
            ip_t, norm_ip, is_priv = IOCExtractor.validate_and_normalize_ip(clean_val)
            if not norm_ip:
                raise ValueError(f"Invalid {norm_type} address string '{clean_val}'.")
            norm_val = norm_ip
            norm_type = ip_t
            is_private = is_priv
        elif norm_type == "domain":
            norm_d, is_int = IOCExtractor.validate_and_normalize_domain(clean_val)
            if not norm_d:
                raise ValueError(f"Invalid domain name string '{clean_val}'.")
            norm_val = norm_d
            is_private = is_int
        elif norm_type == "url":
            sanitized = IOCExtractor.sanitize_and_normalize_url(clean_val)
            if not sanitized:
                raise ValueError(f"Invalid URL string '{clean_val}'.")
            norm_val = sanitized
        elif norm_type in {"sha256", "sha1", "md5"}:
            h_t, norm_h = IOCExtractor.validate_and_normalize_hash(clean_val)
            if not norm_h:
                raise ValueError(f"Invalid {norm_type.upper()} hash string '{clean_val}'.")
            norm_val = norm_h
            norm_type = h_t

        # 2. Check DB for existing ThreatIndicator
        indicator = db.query(ThreatIndicator).filter(ThreatIndicator.normalized_value == norm_val).first()
        now = utc_now()

        if not indicator:
            indicator = ThreatIndicator(
                indicator_type=norm_type,
                indicator_value=clean_val,
                normalized_value=norm_val,
                first_seen=now,
                last_seen=now,
                source_count=0,
                confidence=0.0,
                reputation="unknown",
                status="active",
                tags=[],
                indicator_metadata={"is_private": is_private},
                created_at=now,
                updated_at=now,
            )
            db.add(indicator)
            db.commit()
            db.refresh(indicator)
        else:
            indicator.last_seen = now

        # 3. Handle Private/Internal Indicators (Skipped from external API lookups)
        if is_private:
            indicator.reputation = "benign" if norm_type in {"ipv4", "ipv6"} else "unknown"
            indicator.confidence = 0.90 if norm_type in {"ipv4", "ipv6"} else 0.0
            indicator.status = "active"
            db.commit()
            db.refresh(indicator)
            return indicator, True, False, "Private IP or internal domain skipped from external lookup."

        # 4. Check Caching TTL
        ttl_seconds = settings.THREAT_INTEL_CACHE_TTL_SECONDS or 3600
        cache_cutoff = now - timedelta(seconds=ttl_seconds)

        latest_obs = (
            db.query(ThreatIntelObservation)
            .filter(ThreatIntelObservation.indicator_id == indicator.id)
            .filter(ThreatIntelObservation.created_at >= cache_cutoff)
            .order_by(desc(ThreatIntelObservation.created_at))
            .first()
        )

        if latest_obs and not force_refresh:
            return indicator, False, True, "Threat intelligence observation served from database cache."

        # 5. External Provider Lookup
        provider = get_threat_intel_provider()
        source = cls.get_or_create_source(db, provider.provider_type)

        res = provider.lookup_indicator(norm_type, norm_val)

        # Store observation
        obs = ThreatIntelObservation(
            indicator_id=indicator.id,
            source_id=source.id,
            external_reference=res.get("external_reference"),
            source_confidence=res.get("source_confidence", 0.0),
            source_reputation=res.get("source_reputation", "unknown"),
            raw_metadata=res.get("raw_metadata", {}),
            observed_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            created_at=now,
        )
        db.add(obs)

        # Update indicator aggregate reputation
        all_obs = db.query(ThreatIntelObservation).filter(ThreatIntelObservation.indicator_id == indicator.id).all()
        all_obs.append(obs)
        agg_rep, agg_conf = cls.aggregate_reputation(all_obs)

        indicator.reputation = agg_rep
        indicator.confidence = agg_conf
        indicator.source_count = len({o.source_id for o in all_obs})
        indicator.updated_at = now

        db.commit()
        db.refresh(indicator)

        return indicator, False, False, f"Indicator looked up via provider '{provider.provider_name}'."

    @classmethod
    def enrich_incident(cls, db: Session, incident_id: int, force_refresh: bool = False) -> Dict[str, Any]:
        """Extract IOCs from an incident's security events and link threat intelligence enrichments."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        events = incident.events or []
        extracted_iocs: List[Dict[str, Any]] = []

        for ev in events:
            raw_log_val = ""
            if hasattr(ev, "security_log") and ev.security_log and hasattr(ev.security_log, "raw_log"):
                raw_log_val = ev.security_log.raw_log
            elif hasattr(ev, "features") and isinstance(ev.features, dict):
                raw_log_val = ev.features.get("raw_log", "")

            ev_dict = {
                "source_ip": ev.source_ip,
                "destination_ip": ev.destination_ip,
                "hostname": ev.hostname,
                "raw_log": raw_log_val,
                "event_id": ev.id,
            }
            ev_iocs = IOCExtractor.extract_iocs_from_event(ev_dict)
            for i in ev_iocs:
                i["event_id"] = ev.id
            extracted_iocs.extend(ev_iocs)

        looked_up_cnt = 0
        cached_cnt = 0
        threat_matches_cnt = 0
        enrichment_records: List[ThreatIntelEnrichment] = []

        for ioc in extracted_iocs:
            ind, is_priv, is_cached, _ = cls.lookup_single_indicator(
                db, ioc["type"], ioc["value"], force_refresh=force_refresh
            )
            looked_up_cnt += 1
            if is_cached:
                cached_cnt += 1

            if ind.reputation in {"suspicious", "malicious"}:
                threat_matches_cnt += 1

            # Determine relevance
            if ind.reputation == "malicious":
                rel = "high" if ioc["field"] in {"source_ip", "destination_ip"} else "critical"
            elif ind.reputation == "suspicious":
                rel = "supporting"
            else:
                rel = "contextual"

            # Check if enrichment link already exists
            existing_enr = (
                db.query(ThreatIntelEnrichment)
                .filter(ThreatIntelEnrichment.incident_id == incident.id)
                .filter(ThreatIntelEnrichment.indicator_id == ind.id)
                .first()
            )

            if not existing_enr:
                latest_obs = (
                    db.query(ThreatIntelObservation)
                    .filter(ThreatIntelObservation.indicator_id == ind.id)
                    .order_by(desc(ThreatIntelObservation.created_at))
                    .first()
                )
                summary_text = (
                    f"Indicator '{ind.normalized_value}' ({ind.indicator_type.upper()}) is classified as "
                    f"{ind.reputation.upper()} (Confidence: {round(ind.confidence * 100)}%)."
                )

                enr = ThreatIntelEnrichment(
                    incident_id=incident.id,
                    processed_event_id=ioc.get("event_id"),
                    indicator_id=ind.id,
                    observation_id=latest_obs.id if latest_obs else None,
                    relevance=rel,
                    matched_field=ioc["field"],
                    summary=summary_text,
                    created_at=utc_now(),
                )
                db.add(enr)
                enrichment_records.append(enr)
            else:
                enrichment_records.append(existing_enr)

        db.commit()

        return {
            "success": True,
            "incident_id": incident.id,
            "indicators_extracted": len(extracted_iocs),
            "indicators_looked_up": looked_up_cnt,
            "cached_results": cached_cnt,
            "threat_matches": threat_matches_cnt,
            "enrichments": [
                {
                    "id": e.id,
                    "incident_id": e.incident_id,
                    "processed_event_id": e.processed_event_id,
                    "indicator_id": e.indicator_id,
                    "indicator_value": e.indicator.normalized_value,
                    "indicator_type": e.indicator.indicator_type,
                    "reputation": e.indicator.reputation,
                    "relevance": e.relevance,
                    "matched_field": e.matched_field,
                    "summary": e.summary,
                    "created_at": e.created_at,
                }
                for e in enrichment_records
            ],
        }

    @staticmethod
    def get_statistics(db: Session) -> Dict[str, Any]:
        """Aggregate summary metrics across indicators, reputations, and enriched incidents."""
        total_ind = db.query(ThreatIndicator).count()
        active_ind = db.query(ThreatIndicator).filter(ThreatIndicator.status == "active").count()
        mal_cnt = db.query(ThreatIndicator).filter(ThreatIndicator.reputation == "malicious").count()
        susp_cnt = db.query(ThreatIndicator).filter(ThreatIndicator.reputation == "suspicious").count()
        unk_cnt = db.query(ThreatIndicator).filter(ThreatIndicator.reputation == "unknown").count()
        ben_cnt = db.query(ThreatIndicator).filter(ThreatIndicator.reputation == "benign").count()

        enriched_incidents_cnt = db.query(func.count(func.distinct(ThreatIntelEnrichment.incident_id))).scalar() or 0

        return {
            "total_indicators": total_ind,
            "active_indicators": active_ind,
            "malicious": mal_cnt,
            "suspicious": susp_cnt,
            "unknown": unk_cnt,
            "benign": ben_cnt,
            "enriched_incidents": enriched_incidents_cnt,
        }
