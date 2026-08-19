# Technical Project Overview — AI SOC Assistant (v1.0.0)

## Problem Statement

Modern Security Operations Centers (SOCs) are overwhelmed by millions of daily security logs, high alert noise, disjointed investigative tools, and a shortage of experienced Tier-2/Tier-3 security analysts. Traditional SIEMs generate static alerts without automated behavioral context, risk prioritization, or guided containment recommendations.

## Solution

The **AI SOC Assistant** is a production-grade, AI-assisted security operations platform designed to augment security analysts throughout the complete detection, investigation, analytics, and response lifecycle. 

By combining rule-based threat detection, machine learning Isolation Forest anomaly scoring, event correlation, threat intelligence enrichment, RAG security knowledge retrieval, and prompt-isolated LLM security analysis, the system transforms raw log streams into prioritized, explainable Security Incidents with human-approved SOAR mitigation plans.

---

## Technical Architecture & Core Stack

- **Frontend**: React 18, Vite 5, Tailwind CSS, Lucide Icons, Axios.
- **Backend Service Engine**: FastAPI, Python 3.14, Pydantic v2, SQLAlchemy 2.0.
- **Database & Persistence**: PostgreSQL / SQLite, Alembic migrations.
- **Machine Learning**: Scikit-Learn Isolation Forest, Pandas, NumPy, Joblib.
- **AI & LLM Infrastructure**: Provider abstraction supporting Google Gemini API and mock offline LLMs, RAG vector retrieval, structured response parser.
- **Observability**: Prometheus client metrics, structured JSON logging, health probes (`/health`, `/health/live`, `/health/ready`, `/system/status`).
- **Containerization & CI/CD**: Docker, Docker Compose, Nginx, GitHub Actions (`ci.yml`, `release.yml`).

---

## Key Differentiators

1. **Human-in-the-Loop AI Operator Model**: The LLM serves strictly as decision-support. Dangerous actions (`delete_database`, `wipe_disk`) are hard-rejected. All SOAR containment proposals require explicit analyst approval.
2. **Context-Grounded Telemetry**: AI outputs reference verified event IDs, source IPs, and hostnames present in the investigation package.
3. **Enterprise Defense-in-Depth**: RBAC authorization, prompt injection isolation, parameterized queries, and immutable append-only audit trails ensure platform security.
