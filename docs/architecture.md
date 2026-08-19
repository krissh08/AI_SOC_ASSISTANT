# Platform Architecture & Data Flow — AI SOC Assistant

## End-to-End System Architecture

```text
                                USER (Browser)
                                      │
                                      ▼
                        React + Vite + Tailwind Frontend
                                      │
                                      ▼
                             FastAPI Service Engine
                                      │
               ┌──────────────────────┴──────────────────────┐
               │         Authentication & RBAC Middleware    │
               └──────────────────────┬──────────────────────┘
                                      │
   ┌──────────────────────────────────┴──────────────────────────────────┐
   │                       SOC Processing Pipeline                        │
   │                                                                     │
   │ Raw Security Logs ──► Processing & Normalization ──► Feature Builder │
   │                                                              │      │
   │ ┌───────────────────────────┬────────────────────────────────┘      │
   │ ▼                           ▼                                       │
   │ Detection Engine     ML Isolation Forest                            │
   │ (Rule Matching)      (Anomaly Scoring)                              │
   │ └─────────┬─────────────────┴────────────────────────────────┐      │
   │           ▼                                                  ▼      │
   │    Security Alerts ────────► Correlation Engine ◄────── Threat Intel │
   │                                     │                        Enrich │
   │                                     ▼                               │
   │                             Security Incidents                      │
   └─────────────────────────────────────┬───────────────────────────────┘
                                         │
               ┌─────────────────────────┴─────────────────────────┐
               │               AI Security Intelligence            │
               │                                                   │
               │  Alert Triage ──► Attack Narrative ──► Risk Expl. │
               │                       │                           │
               │                       ▼                           │
               │              SOAR Recommendation                  │
               └─────────────────────────┬─────────────────────────┘
                                         │
                                         ▼
                            Human Analyst Review & Approval
                                         │
                                         ▼
                            SOAR Action Execution Engine
                                         │
               ┌─────────────────────────┴─────────────────────────┐
               │                  Persistence & Audit               │
               │                                                   │
               │ PostgreSQL Database    Append-Only Audit Trail   │
               └───────────────────────────────────────────────────┘
```

## Data Flow Lifecycle

1. **Ingestion & Normalization**: Security logs (Syslog, Auth, Firewall, CloudTrail) ingested via `/api/logs/ingest` and normalized into `ProcessedSecurityEvent` records with extracted features (IPs, users, categories, actions).
2. **Threat Detection & ML Scoring**: Rules evaluate incoming events for signature patterns while an Isolation Forest ML model scores behavioral anomalies (0.0 to 1.0).
3. **Correlation & Incident Creation**: Correlation rules group related alerts, events, and ML anomalies into cohesive `SecurityIncident` records.
4. **Threat Intelligence Enrichment**: Known indicators (IPs, hashes, domains) are checked against internal reputation tables and external feeds with private IP privacy masking.
5. **AI Intelligence Analysis**: Prompt-isolated LLM services analyze alerts and incidents to generate triage classifications, ATT&CK stage tags, attack narratives, and factor risk explanations.
6. **Controlled Response Orchestration (SOAR)**: AI generates structured mitigation proposals requiring analyst approval before execution. Execution logs are appended to immutable audit tables.
