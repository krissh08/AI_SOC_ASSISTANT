import pytest
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.security_log import SecurityLog
from app.models.security_incident import SecurityIncident
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.threat_indicator import ThreatIndicator
from app.models.threat_intel_observation import ThreatIntelObservation
from app.models.threat_intel_enrichment import ThreatIntelEnrichment
from app.services.threat_intel.ioc_extractor import IOCExtractor
from app.services.threat_intel.enrichment_service import ThreatIntelEnrichmentService
from app.services.llm.context_builder import ContextBuilder

client = TestClient(app)


def test_ioc_extraction_and_privacy_filtering():
    """Test IOC extraction, hash normalization, URL credential stripping, and private IP privacy checks."""
    # 1. Private IP checks
    assert IOCExtractor.is_private_ip("192.168.1.10") is True
    assert IOCExtractor.is_private_ip("10.0.0.1") is True
    assert IOCExtractor.is_private_ip("127.0.0.1") is True
    assert IOCExtractor.is_private_ip("185.220.101.5") is False  # Public

    # 2. Domain normalization and internal rejection
    norm_dom, is_int = IOCExtractor.validate_and_normalize_domain("EXAMPLE.com.")
    assert norm_dom == "example.com"
    assert is_int is False

    local_dom, local_int = IOCExtractor.validate_and_normalize_domain("server01.local")
    assert local_dom == "server01.local"
    assert local_int is True

    # 3. URL Credential Stripping
    sanitized_url = IOCExtractor.sanitize_and_normalize_url("https://admin:secret123@malicious-domain.com/phish")
    assert sanitized_url == "https://malicious-domain.com/phish"
    assert "secret123" not in sanitized_url

    # 4. Hash Validation
    h_type, norm_sha256 = IOCExtractor.validate_and_normalize_hash("E99A18C428338A730422BDA6E07D0F8CE31B39A992370D3714510B1447B59623")
    assert h_type == "sha256"
    assert norm_sha256 == "e99a18c428338a730422bda6e07d0f8ce31b39a992370d3714510b1447b59623"


def test_single_indicator_lookup_and_caching(db_session):
    """Test indicator lookup, mock provider observation generation, and caching TTL."""
    # 1. Lookup public IP
    ind1, is_priv, is_cached, msg = ThreatIntelEnrichmentService.lookup_single_indicator(
        db_session, "ipv4", "185.220.101.5"
    )
    assert ind1.id is not None
    assert is_priv is False
    assert is_cached is False
    assert ind1.reputation == "malicious"

    # 2. Second lookup within TTL should serve cached result
    ind2, _, is_cached2, msg2 = ThreatIntelEnrichmentService.lookup_single_indicator(
        db_session, "ipv4", "185.220.101.5"
    )
    assert ind2.id == ind1.id
    assert is_cached2 is True
    assert "cache" in msg2.lower()

    # 3. Lookup private IP should skip external lookup and set is_private = True
    ind_priv, is_priv3, _, _ = ThreatIntelEnrichmentService.lookup_single_indicator(
        db_session, "ipv4", "192.168.1.100"
    )
    assert is_priv3 is True
    assert ind_priv.reputation in {"benign", "unknown"}


def test_reputation_aggregation_logic():
    """Test deterministic reputation score aggregation."""
    now = datetime.now(timezone.utc)
    obs1 = ThreatIntelObservation(source_reputation="suspicious", source_confidence=0.70, observed_at=now, created_at=now)
    obs2 = ThreatIntelObservation(source_reputation="malicious", source_confidence=0.90, observed_at=now, created_at=now)
    obs3 = ThreatIntelObservation(source_reputation="benign", source_confidence=0.95, observed_at=now, created_at=now)

    agg_rep, agg_conf = ThreatIntelEnrichmentService.aggregate_reputation([obs1, obs2, obs3])
    assert agg_rep == "malicious"
    assert agg_conf == 0.95

    agg_rep2, _ = ThreatIntelEnrichmentService.aggregate_reputation([obs1, obs3])
    assert agg_rep2 == "suspicious"


def test_incident_enrichment_and_llm_context(db_session):
    """Test enriching an incident with extracted IOCs and verifying LLM context builder integration."""
    now = datetime.now(timezone.utc)
    s_log = SecurityLog(
        raw_log="Connecting to https://bad-domain.com/malware.exe",
        source="firewall",
        created_at=now,
    )
    db_session.add(s_log)
    db_session.commit()

    ev = ProcessedSecurityEvent(
        security_log_id=s_log.id,
        source_ip="185.220.101.77",  # Public malicious IP
        destination_ip="10.0.0.5",  # Private IP
        hostname="workstation01",
        timestamp=now,
        event_category="network",
        normalized_action="CONNECT",
        normalized_status="SUCCESS",
        features={"raw_log": "Connecting to https://bad-domain.com/malware.exe"},
        created_at=now,
    )
    db_session.add(ev)
    db_session.commit()

    inc = SecurityIncident(
        incident_type="suspicious_outbound",
        title="Outbound C2 Connection Incident",
        description="Suspicious connection to bad-domain.com",
        severity="high",
        status="new",
        confidence=0.85,
        source_ip="185.220.101.77",
        first_seen=now,
        last_seen=now,
        correlation_rule_id="CORR_NET_001",
        events=[ev],
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # Enrich Incident
    res = ThreatIntelEnrichmentService.enrich_incident(db_session, inc.id)
    assert res["success"] is True
    assert res["indicators_extracted"] >= 2
    assert len(res["enrichments"]) >= 1

    # Verify LLM Context Builder includes threat intelligence
    context = ContextBuilder.build_evidence_context(db_session, inc.id)
    assert "threat_intelligence" in context
    assert len(context["threat_intelligence"]) >= 1


def test_module_10_rest_apis(db_session):
    """Test Module 10 Threat Intelligence REST API endpoints."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="malware_execution",
        title="Malware Incident",
        description="Execution of unverified binary",
        severity="critical",
        status="new",
        confidence=0.90,
        source_ip="185.220.101.15",
        first_seen=now,
        last_seen=now,
        correlation_rule_id="CORR_MAL_001",
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # 1. POST /api/threat-intel/lookup
    res_lookup = client.post("/api/threat-intel/lookup", json={"indicator_type": "ipv4", "indicator_value": "185.220.101.15"})
    assert res_lookup.status_code == 200
    assert res_lookup.json()["indicator"]["reputation"] == "malicious"

    # 2. POST /api/threat-intel/incidents/{id}/enrich
    res_enr = client.post(f"/api/threat-intel/incidents/{inc.id}/enrich", json={"force_refresh": True})
    assert res_enr.status_code == 200
    assert res_enr.json()["success"] is True

    # 3. GET /api/threat-intel/incidents/{id}
    res_inc_ti = client.get(f"/api/threat-intel/incidents/{inc.id}")
    assert res_inc_ti.status_code == 200

    # 4. GET /api/threat-intel/indicators
    res_inds = client.get("/api/threat-intel/indicators")
    assert res_inds.status_code == 200
    assert len(res_inds.json()) >= 1

    # 5. GET /api/threat-intel/statistics
    res_stats = client.get("/api/threat-intel/statistics")
    assert res_stats.status_code == 200
    assert res_stats.json()["total_indicators"] >= 1
