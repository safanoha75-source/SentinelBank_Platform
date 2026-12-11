"""
Step 7 Automated Integration Tests for SentinelBank FastAPI Backend.
Run from project root:
    pytest tests/integration/test_api_step7.py -v
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


def test_health_endpoint():
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "healthy"
    assert body["total_evaluated_final_test_records"] == 100144
    assert set(body["domains_loaded"]) == {"SQLI", "FRAUD", "NETWORK"}


def test_overview_and_governance_endpoints():
    r = client.get("/api/v1/overview")
    assert r.status_code == 200
    data = r.json()
    assert data["global_volume_kpis"]["total_evaluated_records"] == 100144
    assert len(data["domain_summary"]) == 3

    r_mod = client.get("/api/v1/models")
    assert r_mod.status_code == 200
    assert len(r_mod.json()["models"]) >= 8

    r_met = client.get("/api/v1/metrics")
    assert r_met.status_code == 200
    assert len(r_met.json()["metrics"]) >= 20


def test_unified_alerts_and_missed_detections():
    r_al = client.get("/api/v1/alerts?limit=25")
    assert r_al.status_code == 200
    assert r_al.json()["count"] == 25

    r_fn = client.get("/api/v1/missed-detections?limit=50")
    assert r_fn.status_code == 200
    assert r_fn.json()["count"] == 19


def test_all_three_domain_analytics_and_distributions():
    for dom in ("sqli", "paysim", "network"):
        r = client.get(f"/api/v1/analytics/{dom}")
        assert r.status_code == 200
        assert "evaluation" in r.json()

        r_dist = client.get(f"/api/v1/score-distribution/{dom}")
        assert r_dist.status_code == 200
        assert len(r_dist.json()["bin_centers"]) > 0


def test_live_predictions_all_three_domains_without_polluting_db():
    # 1. SQLI Live Predict
    r_sqli = client.post("/api/v1/predict/sqli", json={
        "no_letter": 50, "no_digit": 8, "no_special_char": 10, "no_keyword": 7,
        "query_length": 105, "query_entropy": 4.4, "no_semicolon": 1, "no_single_quote": 4,
        "no_whitespace": 14, "no_punctuation": 6, "no_logical_operator": 3, "no_operator": 4,
        "no_or": 2, "no_comment": 2, "log_event": False,
    })
    assert r_sqli.status_code == 200
    assert r_sqli.json()["predicted_label"] in {"Normal", "Malicious"}

    # 2. PaySim Dual-Layer Live Predict (Before & After Transfer)
    r_pay = client.post("/api/v1/predict/paysim", json={
        "transaction_type": "TRANSFER", "amount": 250000.0,
        "oldbalanceOrg": 250000.0, "oldbalanceDest": 0.0,
        "newbalanceOrig": 0.0, "newbalanceDest": 0.0,
        "mode": "dual_layer", "log_event": False,
    })
    assert r_pay.status_code == 200
    pbody = r_pay.json()
    assert pbody["predicted_label"] == "Fraud"
    assert set(pbody["stages"].keys()) == {"sender_10", "pre_tx_13", "post_tx_11"}

    # 3. Network Dual-Task Live Predict
    r_net = client.post("/api/v1/predict/network", json={
        "features": {"frame_len_mean": 1400.0, "tcp_syn_sum": 95.0, "delta_time_mean": 0.0001},
        "policy": "max_f1", "log_event": False,
    })
    assert r_net.status_code == 200
    nbody = r_net.json()
    assert nbody["binary_prediction"] in {"Normal", "Attack"}
    assert len(nbody["top3_families"]) == 3


def test_daily_report_and_exports():
    assert client.get("/api/v1/reports/daily").status_code == 200
    assert client.get("/api/v1/reports/export/csv").status_code == 200
    assert client.get("/api/v1/reports/export/html").status_code == 200
