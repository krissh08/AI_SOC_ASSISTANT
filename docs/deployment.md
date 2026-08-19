# Production Deployment Guide — AI SOC Assistant

This document outlines the production deployment procedure, containerization setup, configuration guardrails, database migrations, and disaster recovery strategy for the **AI SOC Assistant** platform.

---

## 1. System Architecture Overview

```text
                    ┌──────────────────┐
                    │   Web Browser    │
                    └────────┬─────────┘
                             │
                             ▼
                    ┌──────────────────┐
                    │ Reverse Proxy    │
                    │ Nginx (Port 80)  │
                    └────────┬─────────┘
                             │
              ┌──────────────┴──────────────┐
              ▼                             ▼
       ┌──────────────┐             ┌──────────────┐
       │ React/Vite   │             │ FastAPI      │
       │ Frontend     │             │ Backend      │
       └──────────────┘             └──────┬───────┘
                                           │
                         ┌─────────────────┼─────────────────┐
                         ▼                 ▼                 ▼
                  ┌────────────┐    ┌────────────┐    ┌────────────┐
                  │ PostgreSQL │    │ LLM / RAG  │    │ Threat Intel│
                  │ Database   │    │ Providers  │    │ Providers   │
                  └────────────┘    └────────────┘    └────────────┘
```

---

## 2. Prerequisites & Environment Setup

### Prerequisites
- Docker Engine v24+ & Docker Compose v2.20+
- Python 3.11+ (for local CLI/migration scripts)
- PostgreSQL 16+ (when deploying outside containerized compose)

### Configuration Steps
1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. Generate a secure, high-entropy 64-character hex string for `JWT_SECRET_KEY`:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
3. Set `APP_ENV=production` and `DEBUG=false` in `.env`.

---

## 3. Containerized Deployment (Docker Compose)

Launch the full stack using Docker Compose:

```bash
# Build production images
docker compose build

# Start services in background
docker compose up -d

# Verify service status and health checks
docker compose ps
```

Services declared:
- `postgres`: PostgreSQL 16 database with persistent volume `postgres_data`.
- `backend`: FastAPI backend running as non-root user `socuser`.
- `frontend`: Multi-stage build static assets served via Nginx.

---

## 4. Database Migrations & Initial Setup

Database migrations run automatically using Alembic. To execute schema migrations manually:

```bash
cd backend
alembic upgrade head
```

Create initial administrator account:
```bash
python -m app.scripts.create_admin
```

---

## 5. Health Probes & Monitoring

The platform exposes standard Liveness and Readiness probes:

- **Liveness Probe**: `GET /api/health/live`
  - Verifies the FastAPI application process is alive.
- **Readiness Probe**: `GET /api/health/ready`
  - Verifies PostgreSQL database connectivity and core dependency readiness.
- **Prometheus Operational Metrics**: `GET /metrics`
  - Exposes request counts, latency histograms, error rates, and SOC business counters.

---

## 6. Database Backup & Disaster Recovery

### Automated Backup Script
Run the timestamped backup utility:
```bash
python scripts/backup_database.py
```
Output backups are verified and saved to `backups/`.

### PostgreSQL Manual Backup (Production)
```bash
docker exec -t soc_postgres pg_dump -U soc_user -d ai_soc_db > backups/pg_soc_backup_$(date +%Y%m%d_%H%M%S).sql
```

### Database Restoration
Restoration requires explicit operator confirmation to prevent accidental data loss:
```bash
python scripts/restore_database.py --backup backups/<backup_file>.db --confirm
```

---

## 7. Rollback Strategy

In the event of a deployment failure:
1. Revert to the previous application container image version:
   ```bash
   docker compose pull backend:<previous_tag>
   docker compose up -d backend
   ```
2. Run readiness probe verification:
   ```bash
   curl -f http://localhost:8000/api/health/ready
   ```
