"""HTTP client for SentinelBank Plotly Dash -> FastAPI backend communication (v3)."""
from __future__ import annotations

import os
from typing import Any

import requests

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


class SentinelAPIClient:
    """Resilient wrapper over FastAPI /api/v1/* endpoints."""

    def __init__(self, base_url: str = API_BASE_URL, timeout: float = 12.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            r = requests.get(f"{self.base_url}{path}", params=params, timeout=self.timeout)
            r.raise_for_status()
            return r.json()
        except Exception as exc:
            return {"_error": str(exc)}

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            r = requests.post(f"{self.base_url}{path}", json=payload, timeout=self.timeout)
            r.raise_for_status()
            return r.json()
        except Exception as exc:
            return {"_error": str(exc)}

    def health(self) -> dict[str, Any]:
        return self._get("/api/v1/health")

    def system_status(self) -> dict[str, Any]:
        return self._get("/api/v1/system-status")

    def overview(self) -> dict[str, Any]:
        return self._get("/api/v1/overview")

    def models(self, domain: str | None = None) -> list[dict[str, Any]]:
        res = self._get("/api/v1/models", params={"domain": domain} if domain else None)
        return res.get("models", [])

    def metrics(self, domain: str | None = None) -> list[dict[str, Any]]:
        res = self._get("/api/v1/metrics", params={"domain": domain} if domain else None)
        return res.get("metrics", [])

    def analytics(self, domain: str) -> dict[str, Any]:
        return self._get(f"/api/v1/analytics/{domain}")

    def score_distribution(self, domain: str, task_name: str | None = None, bins: int = 30) -> dict[str, Any]:
        params: dict[str, Any] = {"bins": bins}
        if task_name:
            params["task_name"] = task_name
        return self._get(f"/api/v1/score-distribution/{domain}", params=params)

    def alerts(self, domain: str | None = None, result_type: str | None = None, search: str | None = None, limit: int = 150) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if domain and domain != "ALL":
            params["domain"] = domain
        if result_type and result_type != "ALL":
            params["result_type"] = result_type
        if search:
            params["search"] = search
        return self._get("/api/v1/alerts", params=params).get("alerts", [])

    def missed_detections(self, domain: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if domain and domain != "ALL":
            params["domain"] = domain
        return self._get("/api/v1/missed-detections", params=params).get("missed_detections", [])

    def predictions(self, domain: str, task_name: str | None = None, result_type: str | None = None, search: str | None = None, limit: int = 150) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if task_name and task_name != "ALL":
            params["task_name"] = task_name
        if result_type and result_type != "ALL":
            params["result_type"] = result_type
        if search:
            params["search"] = search
        return self._get(f"/api/v1/predictions/{domain}", params=params).get("records", [])

    def presets(self, domain: str) -> list[dict[str, Any]]:
        return self._get(f"/api/v1/presets/{domain}").get("presets", [])

    def predict_sqli(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._post("/api/v1/predict/sqli", payload)

    def predict_paysim(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._post("/api/v1/predict/paysim", payload)

    def predict_network(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._post("/api/v1/predict/network", payload)

    def daily_report(self, domain: str | None = None) -> dict[str, Any]:
        params = {"domain": domain} if (domain and domain != "ALL") else None
        return self._get("/api/v1/reports/daily", params=params)

    def actions(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if status and status != "ALL":
            params["status"] = status
        return self._get("/api/v1/actions", params=params).get("actions", [])

    def create_action(self, domain: str, ref_id: str, action: str, severity: str, note: str = "") -> dict[str, Any]:
        return self._post("/api/v1/actions/create", {
            "dataset_domain": domain, "reference_id": ref_id,
            "proposed_action": action, "severity": severity, "analyst_note": note,
        })

    def review_action(self, action_id: int, status: str, note: str = "") -> dict[str, Any]:
        return self._post(f"/api/v1/actions/{action_id}/review", {"status": status, "analyst_note": note})

    def agent_investigate(self, query: str, domain: str = "ALL", prediction_id: str | None = None) -> dict[str, Any]:
        return self._post("/api/v1/agent/investigate", {"query": query, "domain": domain, "prediction_id": prediction_id})

    def export_url(self, fmt: str) -> str:
        return f"{self.base_url}/api/v1/reports/export/{fmt}"

    def simulate_and_stop(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._post("/api/v1/incident/simulate-and-stop", payload)

    def watchdog_poll(self, last_event_id: int = 0) -> dict[str, Any]:
        return self._get("/api/v1/watchdog/poll", params={"last_event_id": int(last_event_id)})

    def watchdog_stream_tick(self, auto_block: bool = True, bias_threat: bool = True) -> dict[str, Any]:
        return self._post("/api/v1/watchdog/stream-tick", {"auto_block": auto_block, "bias_threat": bias_threat})

    def agent_chat(self, message: str, domain: str = "ALL", auto_execute: bool = True) -> dict[str, Any]:
        return self._post("/api/v1/agent/chat", {"message": message, "domain": domain, "auto_execute": auto_execute})

    def stream_status(self, since_event_id: int = 0) -> dict[str, Any]:
        return self._get("/api/v1/stream/status", params={"since_event_id": int(since_event_id)})

    def stream_start(self, interval_sec: float = 6.0, mode: str = "balanced", auto_block: bool = True) -> dict[str, Any]:
        return self._post("/api/v1/stream/start", {"interval_sec": interval_sec, "mode": mode, "auto_block": auto_block})

    def stream_stop(self) -> dict[str, Any]:
        return self._post("/api/v1/stream/stop", {})

    def stream_inject(self, domain: str = "RANDOM", force_threat: bool | None = None, auto_block: bool = True) -> dict[str, Any]:
        return self._post("/api/v1/stream/inject", {"domain": domain, "force_threat": force_threat, "auto_block": auto_block})

    def notifications_status(self) -> dict[str, Any]:
        return self._get("/api/v1/notifications/status")

    def notifications_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._post("/api/v1/notifications/config", payload)

    def notifications_test(self, channel: str = "BOTH") -> dict[str, Any]:
        return self._post("/api/v1/notifications/test", {"channel": channel})

    def notifications_logs(self, limit: int = 40) -> list[dict[str, Any]]:
        return self._get("/api/v1/notifications/logs", params={"limit": limit}).get("logs", [])
