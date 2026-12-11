"""
Step 8 v6 Full-Integration Smoke Tests:
Verifies LiveTrafficStreamEngine (real randomized Fraud/SQLi/Network sampling + auto-stop),
Email/Telegram NotificationService + SQL ops.NotificationLog, Deep Project Knowledge Copilot,
and all 5 Plotly Dash Cyber-SOC Views.
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from api.main import app as fastapi_app
from dashboard.app import app as dash_app
from dashboard.pages import views as vw

client = TestClient(fastapi_app)


def test_v6_live_stream_inject_all_three_domains():
    for dom, is_bad in [("FRAUD", True), ("FRAUD", False), ("SQLI", True), ("NETWORK", True)]:
        r = client.post("/api/v1/stream/inject", json={"domain": dom, "force_threat": is_bad, "auto_block": True})
        assert r.status_code == 200
        b = r.json()
        assert b["domain"] == dom
        assert len(b["root_cause"]) > 10
        assert b["live_event_id"] > 0
        if is_bad:
            assert b["is_threat"] is True
            assert b["operation_status"] == "BLOCKED_BY_AI_AGENT"

    st = client.get("/api/v1/stream/status").json()
    assert st["total_processed"] >= 4
    assert len(st["recent_events"]) >= 4


def test_v6_notification_service_and_sql_audit_log():
    r_st = client.get("/api/v1/notifications/status")
    assert r_st.status_code == 200

    r_tst = client.post("/api/v1/notifications/test", json={"channel": "BOTH"})
    assert r_tst.status_code == 200
    assert "email" in r_tst.json() and "telegram" in r_tst.json()

    r_log = client.get("/api/v1/notifications/logs?limit=10")
    assert r_log.status_code == 200
    assert r_log.json()["count"] >= 2


def test_v6_deep_knowledge_copilot_rag_and_controls():
    r1 = client.post("/api/v1/agent/chat", json={"message": "Explain the root cause of the latest blocked threat"})
    assert r1.status_code == 200
    assert len(r1.json()["reply_text"]) > 25

    r2 = client.post("/api/v1/agent/chat", json={"message": "Explain how data leakage was prevented in SQLI and PaySim"})
    assert r2.status_code == 200
    assert len(r2.json()["knowledge_sources"]) >= 1

    r3 = client.post("/api/v1/agent/chat", json={"message": "Pause live simulation"})
    assert r3.status_code == 200
    assert r3.json()["intent"] == "stream_paused"


def test_v6_dash_views_and_live_monitor_render():
    assert dash_app.layout is not None
    st = client.get("/api/v1/stream/status").json()
    nst = client.get("/api/v1/notifications/status").json()
    nlogs = client.get("/api/v1/notifications/logs?limit=10").json()["logs"]
    al = client.get("/api/v1/alerts?limit=25").json()["alerts"]
    fn = client.get("/api/v1/missed-detections?limit=50").json()["missed_detections"]
    ag = client.post("/api/v1/agent/investigate", json={"query": "Executive briefing"}).json()

    assert vw.render_live_stream_dynamic_body(st) is not None
    assert vw.render_integrations_panel(nst, nlogs) is not None
    assert vw.render_alerts_and_agent_view(al, fn, [], [], ag, st, nst, nlogs) is not None



def test_v7_standalone_modular_packages_and_spacing():
    from agents.playbooks import PLAYBOOKS
    from agents.soc_agent import SentinelSOCAgent
    from agents.copilot import SentinelKnowledgeCopilot
    from simulator.sensor_stream import LiveTrafficStreamEngine

    assert set(PLAYBOOKS.keys()) == {"SQLI", "FRAUD", "NETWORK"}
    assert SentinelSOCAgent is not None and SentinelKnowledgeCopilot is not None
    assert LiveTrafficStreamEngine is not None

    st = client.post("/api/v1/stream/start", json={"interval_sec": 5.0, "mode": "realistic_bank", "auto_block": True}).json()
    assert st["mode"] == "realistic_bank"
    client.post("/api/v1/stream/stop")



def test_v8_zero_flicker_in_place_patch_helper():
    st = client.get("/api/v1/stream/status").json()
    u = vw.extract_live_panel_updates(st)
    assert "fig_timeline" in u and "fig_breakdown" in u and "spot_gauge" in u
    assert isinstance(u["table_rows"], list)



def test_v9_deep_forensic_copilot_timing_and_encyclopedia():
    from agents.attack_encyclopedia import ATTACK_ENCYCLOPEDIA, lookup_attack_profile

    assert len(ATTACK_ENCYCLOPEDIA) >= 17
    assert lookup_attack_profile("DDoS-UDP", "NETWORK")["title"] != ""

    r1 = client.post("/api/v1/agent/chat", json={"message": "Explain DDoS-UDP attack and what I should do"})
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["analysis_time_ms"] >= 0
    assert b1["analysis_card"] is not None
    assert len(b1["analysis_card"]["immediate_steps"]) >= 1

    # Verify zero dcc.Loading wrapper around main-content-container
    from pathlib import Path
    app_code = (Path(__file__).resolve().parents[2] / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert "dcc.Loading(" not in app_code
