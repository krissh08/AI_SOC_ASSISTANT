# AI SOC Assistant — Backend Service

FastAPI-powered REST API backend service for the AI SOC Assistant platform.

## Features (Module 1)
- FastAPI ASGI web application with Uvicorn server runner.
- Environment configuration via Pydantic `BaseSettings`.
- Database engine, session management, and Base ORM model powered by SQLAlchemy 2.0.
- Database migration management configured via Alembic.
- Health check endpoints (`/` and `/health`).
- Pytest test suite with FastAPI TestClient.

## Setup & Running

1. Activate virtual environment:
   ```bash
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1 # Windows
   # or source .venv/bin/activate # Linux/macOS
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Run environment file setup:
   ```bash
   cp .env.example .env
   ```

4. Launch Uvicorn development server:
   ```bash
   uvicorn app.main:app --reload --port 8000
   ```

5. Run test suite:
   ```bash
   pytest
   ```
