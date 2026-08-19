# CI/CD & Automated Quality Gates Architecture — AI SOC Assistant

This document describes the continuous integration, continuous delivery, security quality gates, and release management pipeline for the **AI SOC Assistant** platform.

---

## 1. CI/CD Architecture

```text
Developer Change (Push / PR)
          ↓
       CI Pipeline (.github/workflows/ci.yml)
          ↓
 ┌────────┼─────────┬──────────────┐
 ↓        ↓         ↓              ↓
Ruff    Pytest   Security       Frontend
Lint   Suite    Test Suite      Build
 └────────┼─────────┴──────────────┘
          ↓
   Docker Container Build (.github/workflows/build.yml)
          ↓
  Deployment Smoke Testing (scripts/smoke_test.py)
          ↓
  Release Candidate (.github/workflows/release.yml)
          ↓
   Versioned Release (v1.0.0)
```

---

## 2. GitHub Actions Workflows

| Workflow File | Trigger | Purpose & Quality Gates |
| :--- | :--- | :--- |
| `.github/workflows/ci.yml` | `push`, `pull_request` (`main`, `develop`) | Python 3.11 setup, Ruff static code analysis, `pytest --cov=app`, Frontend build (`npm run build`). |
| `.github/workflows/security.yml` | `push`, `pull_request` (`main`, `develop`) | Security test suite (`pytest backend/tests/security`), `pip-audit`, `npm audit`, Gitleaks secret scanning. |
| `.github/workflows/build.yml` | `push`, `pull_request` (`main`, `develop`) | Docker backend & frontend image builds, Docker Compose execution, deployment smoke test (`scripts/smoke_test.py`). |
| `.github/workflows/release.yml` | Tag push (`v*`) | Verifies git tag matches `VERSION` file, runs full regression, packages distribution archive, generates GitHub Release. |

---

## 3. Mandatory Quality Gates

Every pull request and release candidate must satisfy all mandatory quality gates:

1. **Backend Test Gate**: 100% of Pytest unit and integration tests must pass.
2. **Security Test Gate**: 100% of security & adversarial tests (`backend/tests/security/`) must pass.
3. **Static Analysis Gate**: `ruff check backend/app` must pass with zero blocking errors.
4. **Secret Scanning Gate**: `gitleaks` scan must pass with zero leaked credentials or API keys.
5. **Frontend Build Gate**: `npm run build` must complete without errors.
6. **Container Build Gate**: Docker image builds for backend and frontend must succeed.
7. **Deployment Smoke Test Gate**: `python scripts/smoke_test.py` must pass 5/5 probes (`/api/health`, `/api/health/live`, `/api/health/ready`, `/metrics`, `/`).

---

## 4. Single Source of Truth Versioning

- The canonical release version is maintained in the root `VERSION` file (e.g. `1.0.0`).
- Backend settings (`app.core.config`), API responses (`GET /api/version`), Docker metadata, and Git release tags derive from `VERSION`.
- Release tags MUST follow semantic versioning syntax: `v1.0.0`, `v1.0.1`, `v1.1.0`.

---

## 5. Recommended Branch Protection Rules

To enforce delivery quality in GitHub:
1. Enable **Branch Protection** on `main` and `develop`.
2. Require **Pull Request Reviews** before merging.
3. Require **Status Checks to Pass**:
   - `Backend Lint, Static Analysis & Pytest Suite`
   - `Frontend Build & Asset Verification`
   - `Automated Security & Adversarial Test Suite`
   - `Docker Container Build & Deployment Smoke Validation`
4. Prevent direct pushes to `main`.
