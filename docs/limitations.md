# Technical Limitations — AI SOC Assistant (v1.0.0)

This document outlines the operational and architectural limitations of the AI SOC Assistant platform.

---

### 1. Probabilistic AI & LLM Intelligence
- **Probabilistic Nature**: LLM outputs (summaries, ATT&CK stage classifications, narratives) are probabilistic predictions generated based on pattern context. They provide decision support for human analysts and should be reviewed prior to high-stakes decision-making.
- **Provider Availability**: AI capabilities depend on the availability and latency of the configured LLM provider backend (Mock provider for local offline operation, Google Gemini API for cloud deployments).

### 2. Threat Intelligence Feed Dynamics
- **Cache Freshness**: Threat intelligence indicator lookups rely on local database caching (`ThreatIndicator` records) and external provider integrations. Offline mode relies exclusively on pre-seeded indicators.
- **Privacy Controls**: Public IP lookups are scrubbed for private RFC 1918 addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) to prevent internal network structure exposure to external APIs.

### 3. Machine Learning Anomaly Detection
- **Feature Windowing**: ML Isolation Forest anomaly scores are calculated over rolling behavioral windows (5-minute, 1-hour). Sudden bursts of legitimate administrative maintenance may register as temporary behavioral anomalies.
- **Training Data Minimums**: Baseline Isolation Forest model fitting requires at least 50 historical event samples for optimal contamination baseline estimation.

### 4. Risk Scoring Model
- **Observed Heuristic**: The Observed Security Risk Score (0–100) represents a heuristic combination of active incident severities, alert volumes, and threat intelligence matches. It reflects relative operational risk exposure rather than a mathematical compromise probability.

### 5. Controlled Response & SOAR Execution
- **Mandatory Human-in-the-Loop Approval**: To prevent unintentional infrastructure disruption, all automated response actions require explicit analyst approval. Unapproved action plans expire automatically after a configurable window (`SOAR_AUTO_EXPIRATION_HOURS=24`).
- **Sandboxed Execution Default**: In default local/test configurations, response actions run in sandboxed dry-run mode to ensure safe evaluation without external network device side effects.
