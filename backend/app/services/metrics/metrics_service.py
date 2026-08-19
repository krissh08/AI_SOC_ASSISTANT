import time
from typing import Dict, Any
from collections import defaultdict


class MetricsCollector:
    """In-memory operational metrics collector producing Prometheus-compatible exposition format."""

    def __init__(self):
        self.http_requests_total = defaultdict(int)
        self.http_errors_total = defaultdict(int)
        self.http_request_duration_seconds = defaultdict(float)

        self.soc_logs_ingested_total = 0
        self.soc_processing_events_total = 0
        self.soc_alerts_generated_total = 0
        self.soc_incidents_created_total = 0
        self.soc_ml_anomalies_total = 0
        self.soc_threat_intel_matches_total = 0
        self.soc_response_actions_total = 0
        self.soc_response_actions_failed_total = 0
        self.soc_auth_failures_total = 0

    def record_http_request(self, method: str, endpoint: str, status_code: int, duration_sec: float):
        """Record HTTP request metric."""
        key = f'method="{method}",endpoint="{endpoint}",status="{status_code}"'
        self.http_requests_total[key] += 1
        self.http_request_duration_seconds[key] += duration_sec

        if status_code >= 400:
            err_key = f'endpoint="{endpoint}",status="{status_code}"'
            self.http_errors_total[err_key] += 1

    def generate_prometheus_metrics(self) -> str:
        """Format metrics into Prometheus plain text exposition standard."""
        lines = []

        # 1. HTTP Requests Total
        lines.append("# HELP http_requests_total Total number of HTTP requests processed")
        lines.append("# TYPE http_requests_total counter")
        for key, count in self.http_requests_total.items():
            lines.append(f"http_requests_total{{{key}}} {count}")

        # 2. HTTP Errors Total
        lines.append("# HELP http_errors_total Total number of HTTP error responses")
        lines.append("# TYPE http_errors_total counter")
        for key, count in self.http_errors_total.items():
            lines.append(f"http_errors_total{{{key}}} {count}")

        # 3. HTTP Request Latency
        lines.append("# HELP http_request_duration_seconds Total HTTP request duration in seconds")
        lines.append("# TYPE http_request_duration_seconds counter")
        for key, dur in self.http_request_duration_seconds.items():
            lines.append(f"http_request_duration_seconds{{{key}}} {dur:.4f}")

        # 4. SOC Business Metrics
        lines.append("# HELP soc_logs_ingested_total Total raw security logs ingested")
        lines.append("# TYPE soc_logs_ingested_total counter")
        lines.append(f"soc_logs_ingested_total {self.soc_logs_ingested_total}")

        lines.append("# HELP soc_alerts_generated_total Total security alerts generated")
        lines.append("# TYPE soc_alerts_generated_total counter")
        lines.append(f"soc_alerts_generated_total {self.soc_alerts_generated_total}")

        lines.append("# HELP soc_incidents_created_total Total security incidents correlated")
        lines.append("# TYPE soc_incidents_created_total counter")
        lines.append(f"soc_incidents_created_total {self.soc_incidents_created_total}")

        lines.append("# HELP soc_ml_anomalies_total Total ML anomalies detected")
        lines.append("# TYPE soc_ml_anomalies_total counter")
        lines.append(f"soc_ml_anomalies_total {self.soc_ml_anomalies_total}")

        lines.append("# HELP soc_threat_intel_matches_total Total threat intelligence matches")
        lines.append("# TYPE soc_threat_intel_matches_total counter")
        lines.append(f"soc_threat_intel_matches_total {self.soc_threat_intel_matches_total}")

        lines.append("# HELP soc_response_actions_total Total SOAR response actions executed")
        lines.append("# TYPE soc_response_actions_total counter")
        lines.append(f"soc_response_actions_total {self.soc_response_actions_total}")

        lines.append("# HELP soc_auth_failures_total Total failed authentication attempts")
        lines.append("# TYPE soc_auth_failures_total counter")
        lines.append(f"soc_auth_failures_total {self.soc_auth_failures_total}")

        return "\n".join(lines) + "\n"


metrics_collector = MetricsCollector()
