# AI SOC Assistant

An enterprise-ready, AI-assisted Security Operations Center (SOC) platform designed to empower security analysts to detect, investigate, correlate, and respond to suspicious activity and threat events in real time.

---

## Current Status

```text
Module 1 — Project Foundation & Architecture | Status: Completed
Module 2 — Security Log Ingestion           | Status: Completed
Module 3 — Log Processing & Preparation      | Status: Completed
Module 4 — Rule-Based Threat Detection      | Status: Completed
Module 5 — ML Anomaly Detection Engine      | Status: Completed
Module 6 — Security Event Correlation Engine| Status: Completed
Module 7 — Incident Management & Workflow   | Status: Completed
Module 8 — LLM-Powered Security Analysis    | Status: Completed
Module 9 — Security Knowledge Base & RAG    | Status: Completed
Module 10 — Threat Intelligence & IOC Engine| Status: Completed
Module 11 — Response Architecture & SOAR    | Status: Completed
Module 12 — SOC Dashboard & Analytics Engine| Status: Completed
Module 13 — Auth, RBAC & Platform Security  | Status: Completed
Module 14 — Automated Security Testing Suite| Status: Completed
Module 15 — Production Hardening & Deploy   | Status: Completed
Module 16 — CI/CD, Quality Gates & Release  | Status: Completed
Module 17 — Threat Hunting & Investigation  | Status: Completed
Module 18 — Advanced Analytics & Executive  | Status: Completed
Module 19 — Advanced AI Security Intel      | Status: Completed
Module 20 — Final Integration & Release     | Status: Completed
```

Module 1 establishes the core application architecture, FastAPI backend service layer, React + Vite + Tailwind CSS frontend interface, PostgreSQL + SQLAlchemy database infrastructure, Alembic migrations, environment configuration, Docker support, and test suite.

---

## Planned Modules Roadmap

1. **Project Foundation & Architecture** *(Completed)*
2. **Security Log Ingestion**
3. **Log Processing & Normalization**
4. **Rule-Based Threat Detection**
5. **Machine-Learning Anomaly Detection**
6. **Security Event Correlation**
7. **Incident Management**
8. **LLM-Powered Security Analysis**
9. **RAG-Based Cybersecurity Knowledge Retrieval**
10. **Defensive Recommendations**
11. **AI-Generated Incident Reports**
12. **SOC Dashboard UI**
13. **Authentication & Authorization**
14. **Testing & Security Auditing**
15. **Containerized Deployment**
16. **Final System Integration**

---

## Architecture Overview

```text
frontend/ (React + Vite + Tailwind CSS)
   ↓  HTTP REST
backend/  (FastAPI + Pydantic)
   ↓  SQLAlchemy / Alembic
database  (PostgreSQL)
```

For complete technical design details and future AI pipeline diagrams, see [`docs/architecture.md`](docs/architecture.md).

---

## Getting Started

### Prerequisites

* Python 3.11+
* Node.js 18+ & npm
* PostgreSQL (optional if using local SQLite/Docker)
* Docker & Docker Compose (optional)

---

### Backend Setup

1. Navigate to the backend directory:
   ```bash
   cd backend
   ```

2. Create and activate a Python virtual environment:
   ```bash
   # Windows (PowerShell)
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1

   # Linux/macOS
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Configure environment variables:
   ```bash
   # Copy template to .env
   cp .env.example .env
   ```

5. Run database migrations (when PostgreSQL is active):
   ```bash
   alembic upgrade head
   ```

6. Start the backend Uvicorn server:
   ```bash
   uvicorn app.main:app --reload --port 8000
   ```

   The backend will be available at `http://localhost:8000`.
   API Documentation: `http://localhost:8000/docs`

---

### Frontend Setup

1. Navigate to the frontend directory:
   ```bash
   cd frontend
   ```

2. Install dependencies:
   ```bash
   npm install
   ```

3. Configure environment variables:
   ```bash
   cp .env.example .env
   ```

4. Start the Vite development server:
   ```bash
   npm run dev
   ```

   The frontend will be available at `http://localhost:5173`.

---

### Running with Docker Compose

To launch the backend, frontend, and PostgreSQL database simultaneously in Docker:

```bash
docker-compose up --build
```

---

### Running Backend Tests

Run the test suite using pytest:

```bash
cd backend
pytest
```

---

## License

MIT License.
