from fastapi import APIRouter, Depends, HTTPException, Query, Body, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.models.threat_indicator import ThreatIndicator
from app.models.threat_intel_observation import ThreatIntelObservation
from app.models.threat_intel_enrichment import ThreatIntelEnrichment
from app.schemas.threat_intel import (
    IndicatorLookupRequest,
    IndicatorLookupResponse,
    ThreatIndicatorResponse,
    ThreatIntelObservationResponse,
    IncidentEnrichmentRequest,
    IncidentEnrichmentResponse,
    ThreatIntelEnrichmentResponse,
    ThreatIntelStatisticsResponse,
)
from app.services.threat_intel.enrichment_service import ThreatIntelEnrichmentService

router = APIRouter()


@router.post("/lookup", response_model=IndicatorLookupResponse, status_code=status.HTTP_200_OK)
def lookup_single_indicator(
    payload: IndicatorLookupRequest,
    force_refresh: bool = Query(False, description="Bypass cache and force provider lookup"),
    db: Session = Depends(get_db),
):
    """Perform threat intelligence lookup for a single IOC string."""
    try:
        ind, is_priv, is_cached, msg = ThreatIntelEnrichmentService.lookup_single_indicator(
            db,
            indicator_type=payload.indicator_type,
            indicator_value=payload.indicator_value,
            force_refresh=force_refresh,
        )

        obs_list = db.query(ThreatIntelObservation).filter(ThreatIntelObservation.indicator_id == ind.id).all()
        obs_res = []
        for o in obs_list:
            obs_res.append(
                ThreatIntelObservationResponse(
                    id=o.id,
                    indicator_id=o.indicator_id,
                    source_id=o.source_id,
                    source_name=o.source.name if o.source else "Unknown",
                    external_reference=o.external_reference,
                    source_confidence=o.source_confidence,
                    source_reputation=o.source_reputation,
                    raw_metadata=o.raw_metadata,
                    observed_at=o.observed_at,
                    expires_at=o.expires_at,
                    created_at=o.created_at,
                )
            )

        ind_res = ThreatIndicatorResponse(
            id=ind.id,
            indicator_type=ind.indicator_type,
            indicator_value=ind.indicator_value,
            normalized_value=ind.normalized_value,
            first_seen=ind.first_seen,
            last_seen=ind.last_seen,
            source_count=ind.source_count,
            confidence=ind.confidence,
            reputation=ind.reputation,
            status=ind.status,
            tags=ind.tags or [],
            metadata=ind.indicator_metadata or {},
            observations=obs_res,
            created_at=ind.created_at,
            updated_at=ind.updated_at,
        )

        return IndicatorLookupResponse(
            indicator=ind_res,
            is_private_or_internal=is_priv,
            is_cached=is_cached,
            message=msg,
        )
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"Indicator lookup failed: {str(err)}")


@router.post("/incidents/{incident_id}/enrich", response_model=IncidentEnrichmentResponse, status_code=status.HTTP_200_OK)
def enrich_incident_threat_intel(
    incident_id: int,
    payload: Optional[IncidentEnrichmentRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Extract IOCs from an incident's security events and link threat intelligence enrichments."""
    req = payload or IncidentEnrichmentRequest()
    try:
        result = ThreatIntelEnrichmentService.enrich_incident(
            db, incident_id=incident_id, force_refresh=req.force_refresh
        )
        return result
    except ValueError as err:
        raise HTTPException(status_code=404, detail=str(err))
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"Incident enrichment failed: {str(err)}")


@router.get("/incidents/{incident_id}", response_model=List[ThreatIntelEnrichmentResponse])
def get_incident_threat_intel_enrichments(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve threat intelligence enrichments associated with a security incident."""
    enrichments = (
        db.query(ThreatIntelEnrichment)
        .filter(ThreatIntelEnrichment.incident_id == incident_id)
        .order_by(ThreatIntelEnrichment.created_at.desc())
        .all()
    )
    res = []
    for e in enrichments:
        ind = e.indicator
        res.append(
            ThreatIntelEnrichmentResponse(
                id=e.id,
                incident_id=e.incident_id,
                processed_event_id=e.processed_event_id,
                indicator_id=e.indicator_id,
                indicator_value=ind.normalized_value if ind else "unknown",
                indicator_type=ind.indicator_type if ind else "unknown",
                reputation=ind.reputation if ind else "unknown",
                relevance=e.relevance,
                matched_field=e.matched_field,
                summary=e.summary,
                created_at=e.created_at,
            )
        )
    return res


@router.get("/indicators", response_model=List[ThreatIndicatorResponse])
def list_threat_indicators(
    indicator_type: Optional[str] = Query(None, description="Filter by indicator_type"),
    reputation: Optional[str] = Query(None, description="Filter by reputation (benign, suspicious, malicious)"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status (active, inactive)"),
    db: Session = Depends(get_db),
):
    """List registered ThreatIndicators."""
    query = db.query(ThreatIndicator)
    if indicator_type:
        query = query.filter(ThreatIndicator.indicator_type == indicator_type.strip().lower())
    if reputation:
        query = query.filter(ThreatIndicator.reputation == reputation.strip().lower())
    if status_filter:
        query = query.filter(ThreatIndicator.status == status_filter.strip().lower())

    indicators = query.order_by(ThreatIndicator.last_seen.desc()).all()
    res = []
    for ind in indicators:
        obs_res = [
            ThreatIntelObservationResponse(
                id=o.id,
                indicator_id=o.indicator_id,
                source_id=o.source_id,
                source_name=o.source.name if o.source else "Unknown",
                external_reference=o.external_reference,
                source_confidence=o.source_confidence,
                source_reputation=o.source_reputation,
                raw_metadata=o.raw_metadata,
                observed_at=o.observed_at,
                expires_at=o.expires_at,
                created_at=o.created_at,
            )
            for o in ind.observations
        ]
        res.append(
            ThreatIndicatorResponse(
                id=ind.id,
                indicator_type=ind.indicator_type,
                indicator_value=ind.indicator_value,
                normalized_value=ind.normalized_value,
                first_seen=ind.first_seen,
                last_seen=ind.last_seen,
                source_count=ind.source_count,
                confidence=ind.confidence,
                reputation=ind.reputation,
                status=ind.status,
                tags=ind.tags or [],
                metadata=ind.indicator_metadata or {},
                observations=obs_res,
                created_at=ind.created_at,
                updated_at=ind.updated_at,
            )
        )
    return res


@router.get("/indicators/{indicator_id}", response_model=ThreatIndicatorResponse)
def get_threat_indicator_by_id(
    indicator_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve details for a single ThreatIndicator by ID."""
    ind = db.query(ThreatIndicator).filter(ThreatIndicator.id == indicator_id).first()
    if not ind:
        raise HTTPException(status_code=404, detail=f"Threat indicator with ID {indicator_id} was not found.")

    obs_res = [
        ThreatIntelObservationResponse(
            id=o.id,
            indicator_id=o.indicator_id,
            source_id=o.source_id,
            source_name=o.source.name if o.source else "Unknown",
            external_reference=o.external_reference,
            source_confidence=o.source_confidence,
            source_reputation=o.source_reputation,
            raw_metadata=o.raw_metadata,
            observed_at=o.observed_at,
            expires_at=o.expires_at,
            created_at=o.created_at,
        )
        for o in ind.observations
    ]
    return ThreatIndicatorResponse(
        id=ind.id,
        indicator_type=ind.indicator_type,
        indicator_value=ind.indicator_value,
        normalized_value=ind.normalized_value,
        first_seen=ind.first_seen,
        last_seen=ind.last_seen,
        source_count=ind.source_count,
        confidence=ind.confidence,
        reputation=ind.reputation,
        status=ind.status,
        tags=ind.tags or [],
        metadata=ind.indicator_metadata or {},
        observations=obs_res,
        created_at=ind.created_at,
        updated_at=ind.updated_at,
    )


@router.get("/statistics", response_model=ThreatIntelStatisticsResponse)
def get_threat_intel_statistics(
    db: Session = Depends(get_db),
):
    """Retrieve aggregate summary statistics for Threat Intelligence repository."""
    return ThreatIntelEnrichmentService.get_statistics(db)
