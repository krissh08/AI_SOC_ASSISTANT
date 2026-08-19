# API Reference — AI SOC Assistant (v1.0.0)

Base URL: `/api/v1` (with `/api` fallback aliases)

---

## 1. System & Observability Endpoints

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | None | Liveness health check. |
| `GET` | `/system/status` | Public | None | Detailed system component health status. |
| `GET` | `/version` | Public | None | Single source of truth version info (`1.0.0`). |
| `GET` | `/metrics` | Public | None | Prometheus operational metrics exposition. |

---

## 2. Authentication & User Management

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/auth/register` | Public | Open/Admin | Register new SOC user. |
| `POST` | `/auth/login` | Public | None | User login returning OAuth2 JWT token. |
| `GET` | `/users/me` | Bearer | Authenticated | Retrieve current user profile and permissions. |
| `GET` | `/roles` | Bearer | `system.manage` | List RBAC roles and permission mappings. |

---

## 3. Log Ingestion & Processing

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/logs/ingest` | Bearer | `logs.ingest` | Ingest raw security logs. |
| `POST` | `/processing/execute` | Bearer | `processing.execute` | Normalize and extract features from pending logs. |
| `GET` | `/processing/events` | Bearer | `logs.read` | Query normalized security events. |

---

## 4. Threat Detection & ML Anomaly Engine

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/detection/run` | Bearer | `alerts.manage` | Run rule-based threat detection engine. |
| `GET` | `/alerts` | Bearer | `alerts.read` | Query security alerts. |
| `POST` | `/ml/train` | Bearer | `system.manage` | Train Isolation Forest ML anomaly model. |
| `POST` | `/ml/detect` | Bearer | `alerts.manage` | Execute batch ML anomaly detection. |

---

## 5. Event Correlation & Incident Management

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/correlation/run` | Bearer | `incidents.investigate` | Run event correlation engine. |
| `GET` | `/incidents` | Bearer | `incidents.read` | List security incidents with filters. |
| `GET` | `/incidents/{id}` | Bearer | `incidents.read` | Get detailed incident payload with timeline. |
| `PATCH` | `/incidents/{id}/status` | Bearer | `incidents.update` | Update incident lifecycle status. |

---

## 6. AI Security Intelligence & Assistance

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/ai/triage/alert/{id}` | Bearer | `ai_intelligence.analyze` | Automated AI Alert Triage & Priority Comparison. |
| `POST` | `/ai/intelligence/incident/{id}` | Bearer | `ai_intelligence.analyze` | Executive/Technical Summary & ATT&CK Stage. |
| `POST` | `/ai/narrative/incident/{id}` | Bearer | `ai_intelligence.analyze` | Chronological Evidence-Grounded Attack Narrative. |
| `GET` | `/ai/risk/explanation/{id}` | Bearer | `ai_intelligence.read` | Observed Security Risk Score Factors Explanation. |
| `POST` | `/ai/recommendations/incident/{id}`| Bearer | `ai_intelligence.analyze` | SOAR Recommendations with Target Verification. |
| `POST` | `/ai/feedback` | Bearer | `ai_intelligence.feedback` | Submit Analyst Rating (helpful/not_helpful/incorrect). |
| `GET` | `/ai/history` | Bearer | `ai_intelligence.history` | Access Historical AI Intelligence Records. |

---

## 7. Threat Hunting Workspace

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/threat-hunting/query` | Bearer | `threat_hunting.execute` | Execute structured entity hunt query. |
| `GET` | `/threat-hunting/investigate/{entity_type}/{value}` | Bearer | `threat_hunting.execute` | Deep multi-table entity pivot. |

---

## 8. Advanced Analytics & Executive Intelligence

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/analytics/overview` | Bearer | `analytics.read` | SOC operational KPIs, trends, and detection funnel. |
| `GET` | `/analytics/risk` | Bearer | `analytics.read` | Observed Security Risk Score calculation. |
| `GET` | `/analytics/executive` | Bearer | `executive.read` | Executive security overview metrics. |

---

## 9. Response Architecture & SOAR

| Method | Endpoint | Auth | Permission | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/response/actions` | Bearer | `response.read` | List allowlisted response actions. |
| `POST` | `/response/plan/create` | Bearer | `response.recommend` | Create manual or AI response plan. |
| `POST` | `/response/plan/{id}/approve` | Bearer | `response.approve` | Approve response plan for execution. |
| `POST` | `/response/plan/{id}/execute` | Bearer | `response.execute` | Execute approved response plan. |
| `GET` | `/response/audit-logs` | Bearer | `response.read` | View immutable audit trail. |
