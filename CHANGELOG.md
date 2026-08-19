# Changelog

All notable changes to the **AI SOC Assistant** platform will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-08-12

### Added
- **Module 1**: Project Foundation & FastAPI Architecture with PostgreSQL + SQLAlchemy ORM, Alembic migrations, and Docker infrastructure.
- **Module 2**: Security Log Ingestion Engine supporting Syslog RFC 5424, Windows Event XML, Linux Auditd, JSON, and CSV log parsing.
- **Module 3**: Log Processing & Preparation Engine with normalization, feature extraction, deduplication, and category tagging.
- **Module 4**: Rule-Based Threat Detection Engine powered by deterministic detection rules and Sigma rule compatibility.
- **Module 5**: ML Behavioral Anomaly Detection Engine using Isolation Forest unsupervised scoring.
- **Module 6**: Security Event Correlation Engine grouping events into correlated `SecurityIncident` records.
- **Module 7**: Incident Management & Investigation Workspace with cases, notes, evidence attachments, and timeline audit logs.
- **Module 8**: LLM-Powered Security Analysis Engine with prompt injection defenses and structured AI analysis.
- **Module 9**: Security Knowledge Base & RAG Engine with document chunking, vector embeddings, and contextual retrieval.
- **Module 10**: Threat Intelligence & IOC Enrichment Engine with RFC1918 private IP filtering, URL credential stripping, and VirusTotal/OTX mock lookup caching.
- **Module 11**: AI-Assisted Incident Response & SOAR Engine with allowlisted actions, human-in-the-loop approval, and command injection defenses.
- **Module 12**: SOC Dashboard, Analytics & Security Reporting Engine with MTTD, MTTR, FP-Rate metrics, detection funnel, and frozen report snapshots.
- **Module 13**: Authentication, RBAC & Platform Security Engine with bcrypt hashing, JWT tokens, account lockout, and role permissions.
- **Module 14**: Automated Security Testing & Adversarial Validation Suite with security findings repository and Security Testing Console (`/security-testing`).
- **Module 15**: Production Hardening, Containerization & Observability Engine with Docker Compose, health probes (`/api/health/live`, `/api/health/ready`), structured JSON logging (`X-Request-ID`), and Prometheus metrics (`/metrics`).
- **Module 17**: Threat Hunting & Security Investigation Workspace with structured entity query builder, entity pivot search, saved hunt queries, and investigation sessions.
- **Module 18**: Advanced SOC Analytics & Executive Security Intelligence Engine with Observed Security Risk Score calculation, detection funnel analytics, and Executive Overview dashboard.
- **Module 19**: Advanced AI Security Intelligence & Automated SOC Assistance with AI Alert Triage, MITRE ATT&CK stage classification, evidence-grounded attack narrative timeline, risk factor explanations, dangerous action filtering, and analyst feedback logging.
- **Module 20**: Final Integration, End-to-End Validation & Portfolio Release with system status health endpoints (`/api/system/status`), 15-stage synthetic attack scenario validation (`e2e_test.py`), database backup/restore verification, interactive demo script, and complete portfolio documentation suite.
