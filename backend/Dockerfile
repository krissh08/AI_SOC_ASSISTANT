# Multi-Stage Production Dockerfile for AI SOC Assistant Backend Service
FROM python:3.11-slim as base

# Prevent Python from writing pyc files and enable unbuffered output
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install system runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency requirements
COPY requirements.txt .

# Install Python packages
RUN pip install --no-cache-dir -r requirements.txt

# Create non-root system user
RUN useradd -m -u 10001 socuser && \
    chown -R socuser:socuser /app

# Copy application source code
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini .

# Switch to non-root user
USER socuser

# Expose backend port
EXPOSE 8000

# Health Check Probe
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/api/health/live || exit 1

# Production startup command
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4"]
