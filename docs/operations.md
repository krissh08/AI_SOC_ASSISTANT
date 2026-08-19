# Operations Runbook — AI SOC Assistant

This operations runbook outlines standard operating procedures, troubleshooting workflows, and safe remediation steps for common operational scenarios.

---

## 1. Backend Service Unavailable (`503 Service Unavailable` / Connection Refused)

### Symptoms
- Frontend displays "API Connection Failed" error banner.
- Liveness probe `GET /api/health/live` fails or times out.

### Diagnostic Steps
1. Inspect container process state:
   ```bash
   docker compose ps backend
   ```
2. Check backend container logs for startup errors:
   ```bash
   docker compose logs --tail=100 backend
   ```

### Safe Remediation
- If backend crashed due to configuration check failure (e.g. default JWT secret in production mode), update `.env` with a valid high-entropy key and restart:
  ```bash
  docker compose restart backend
  ```

---

## 2. Database Connection Failure

### Symptoms
- Readiness probe `GET /api/health/ready` returns `503 Service Unavailable`.
- Backend logs report `OperationalError: could not connect to server`.

### Diagnostic Steps
1. Verify PostgreSQL container status:
   ```bash
   docker compose ps postgres
   ```
2. Test database readiness probe:
   ```bash
   docker exec -it soc_postgres pg_isready -U soc_user -d ai_soc_db
   ```

### Safe Remediation
- Restart PostgreSQL container:
  ```bash
  docker compose restart postgres
  ```
- Backend will automatically reconnect upon database availability.

---

## 3. External LLM Provider Unavailability

### Symptoms
- LLM analysis buttons display "LLM Service Unavailable" notice.
- Rest of platform (Ingestion, Alerts, Incidents, Threat Intel, RBAC) operates normally.

### Diagnostic Steps
1. Check backend structured logs for LLM timeout or provider HTTP 5xx responses:
   ```bash
   docker compose logs backend | grep "LLM"
   ```

### Safe Remediation
- Circuit-breaker design ensures non-LLM operations remain 100% operational.
- Switch `LLM_PROVIDER=mock` in `.env` if third-party provider experiences prolonged outage.

---

## 4. Spike in Failed Login Attempts (Brute-Force Attack)

### Symptoms
- Alert counter for `soc_auth_failures_total` increases rapidly in `/metrics`.
- User accounts trigger temporary 15-minute lockouts.

### Diagnostic Steps
1. Inspect authentication audit logs:
   ```bash
   docker compose logs backend | grep "login_failure"
   ```

### Safe Remediation
- Rate limiting middleware blocks repeated brute-force login attempts.
- Account lockout automatically expires after 15 minutes. Administrator can manually activate user accounts via `/users`.

---

## 5. Deployment Smoke Test Verification

Execute deployment smoke test to verify system integrity post-deployment:

```bash
python scripts/smoke_test.py
```
