# Release Candidate Checklist — AI SOC Assistant

Use this checklist prior to tagging and publishing a new platform release candidate.

---

## Pre-Release Verification Steps

- [ ] **1. Single Source Version File**
  - Verify root `VERSION` file contains the target version string (e.g. `1.0.0`).
  - Verify `GET /api/version` returns matching version string.

- [ ] **2. Changelog Updated**
  - Verify `CHANGELOG.md` includes all notable features, security enhancements, and fixes under the release section.

- [ ] **3. Full Backend Pytest Suite**
  - Run `pytest` locally. Verify 100% tests pass.

- [ ] **4. Security Test Suite**
  - Run `pytest backend/tests/security`. Verify 100% security tests pass.

- [ ] **5. Static Analysis & Linting**
  - Run `ruff check backend/app`. Verify zero errors.

- [ ] **6. Dependency Security Audit**
  - Run `pip-audit` for backend dependencies.
  - Run `npm audit --audit-level=high` for frontend dependencies.

- [ ] **7. Secret Scanning**
  - Verify no API keys, JWT secrets, or private tokens are committed.

- [ ] **8. Frontend Production Build**
  - Run `npm run build` in `frontend/`. Verify build completes cleanly.

- [ ] **9. Docker Container Build & Smoke Test**
  - Run `docker compose build`.
  - Run `docker compose up -d`.
  - Run `python scripts/smoke_test.py`. Verify 5/5 probes pass.

- [ ] **10. Release Tagging**
  - Create and push signed Git tag matching `VERSION` file (e.g. `git tag -a v1.0.0 -m "Release v1.0.0"`).
  - Verify GitHub Release workflow (`release.yml`) executes successfully.
