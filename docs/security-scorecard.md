# Security Scorecard — AI SOC Assistant (v1.0.0)

| Security Domain | Status | Validation Strategy | Key Controls Implemented |
| :--- | :---: | :--- | :--- |
| **Authentication** | **PASS** | Automated Pytest (`test_auth_rbac.py`) | Passlib bcrypt password hashing, JWT Bearer tokens with configurable expiry (`JWT_EXPIRE_MINUTES`). |
| **Authorization & RBAC** | **PASS** | Role Matrix Verification | Strict permission checks (`require_permission`) across 4 roles (`viewer`, `analyst`, `senior_analyst`, `admin`). |
| **Input Validation** | **PASS** | Pydantic Schema Validation | Strict type constraints, bounds checking, string trimming, and regex format enforcement. |
| **SQL Injection Defense** | **PASS** | ORM Parameterization | 100% SQLAlchemy ORM parameterized queries; raw string interpolation prohibited. |
| **File Upload Security** | **PASS** | MIME & Extension Check | File extension allowlisting, size limits (10MB default), random UUID renaming, and anti-path-traversal checks. |
| **Prompt Injection Protection** | **PASS** | Context Wrapping & Isolation | Wraps all untrusted security context in `<UNTRUSTED_SECURITY_CONTEXT>` tags; system prompt instructions prioritized. |
| **LLM Output Validation** | **PASS** | Response Parser Engine | `ResponseParser` schema validation, JSON parsing, entity reference cross-verification, and HTML output sanitization. |
| **Secret Management** | **PASS** | Environment Isolation | Centralized `Pydantic` `BaseSettings` (`config.py`); secrets loaded via environment or `.env` (excluded from git). |
| **Dependency Security** | **PASS** | `pip-audit` & `npm audit` | Automated dependency vulnerability scans in CI pipeline (`ci.yml`). |
| **Container Security** | **PASS** | Docker Hardening | Multi-stage minimal builds, non-root user execution (`socuser`), read-only root filesystems where applicable. |
| **Logging & Auditability** | **PASS** | Immutable Audit Logs | Immutable append-only `ResponseAuditLog` and `AuthAuditLog` tables recording user ID, action, timestamp, and details. |
| **Backup / Restore** | **PASS** | Automated Scripts | Verified backup (`backup_database.py`) and restore (`restore_database.py`) with integrity verification. |
| **CI/CD Security** | **PASS** | Quality Gates Pipeline | GitHub Actions workflow enforcing Ruff linting, Pytest, security checks, Docker builds, and deployment smoke tests. |
