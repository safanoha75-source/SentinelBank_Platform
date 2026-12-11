"""
SentinelBank — Platform Cyber Attack
Step 7 FastAPI Backend: api/main.py

Launch:
    uvicorn api.main:app --host 127.0.0.1 --port 8000 --reload
Swagger Docs:
    http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse

from api.schemas.models import (
    ActionReviewRequest,
    NetworkPredictRequest,
    PaySimPredictRequest,
    SqliPredictRequest,
)
from api.services.analytics_service import SentinelAnalyticsService
from api.services.db_service import SentinelDBService
from api.services.ml_service import SentinelMLService

app = FastAPI(
    title="SentinelBank — Platform Cyber Attack API",
    description=(
        "Enterprise multi-domain AI backend serving SQL Injection Guard (SQLI), "
        "Financial Fraud Intelligence (PaySim Pre-Tx & Post-Tx), and Network Intrusion "
        "Detection (LSNM2024 Binary & 16-Class) with SQL Server persistence."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

db_service = SentinelDBService()
ml_service = SentinelMLService()
analytics_service = SentinelAnalyticsService()


# ==============================================================================
# 1. HEALTH, OVERVIEW & GOVERNANCE
# ==============================================================================
@app.get("/api/v1/health", tags=["System"])
def get_health() -> dict[str, Any]:
    return db_service.health()


@app.get("/api/v1/overview", tags=["Unified Intelligence Center"])
def get_overview() -> dict[str, Any]:
    summary = db_service.get_domain_summary()
    total_eval = sum(int(r["EvaluatedRecords"]) for r in summary)
    total_alerts = sum(int(r["TruePositives"]) + int(r["FalsePositives"]) for r in summary)
    total_missed = sum(int(r["FalseNegatives"]) for r in summary)
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "database_backend": db_service.backend,
        "server_info": db_service.server_info,
        "global_volume_kpis": {
            "total_evaluated_records": total_eval,
            "total_unified_alerts_tp_fp": total_alerts,
            "total_missed_detections_fn": total_missed,
            "domains_active": len(summary),
        },
        "domain_summary": summary,
        "governance_manifest": analytics_service.get_governance_manifest(),
        "metric_policy_note": "Volume totals are summed across test populations; F1/Precision/Recall are never averaged across heterogeneous domains.",
    }


@app.get("/api/v1/models", tags=["Governance"])
def get_models(domain: str | None = Query(None, description="SQLI, FRAUD, or NETWORK")) -> dict[str, Any]:
    return {"models": db_service.get_model_registry(domain)}


@app.get("/api/v1/metrics", tags=["Governance"])
def get_metrics(domain: str | None = Query(None, description="SQLI, FRAUD, or NETWORK")) -> dict[str, Any]:
    return {"metrics": db_service.get_evaluation_metrics(domain)}


# ==============================================================================
# 2. UNIFIED ALERT CENTER & MISSED DETECTIONS
# ==============================================================================
@app.get("/api/v1/alerts", tags=["Unified Intelligence Center"])
def get_alerts(
    domain: str | None = Query(None),
    result_type: str | None = Query(None, description="TP or FP"),
    search: str | None = Query(None),
    limit: int = Query(200, ge=1, le=2000),
) -> dict[str, Any]:
    rows = db_service.get_unified_alerts(domain=domain, result_type=result_type, search=search, limit=limit)
    return {"count": len(rows), "alerts": rows}


@app.get("/api/v1/missed-detections", tags=["Unified Intelligence Center"])
def get_missed(
    domain: str | None = Query(None),
    limit: int = Query(200, ge=1, le=2000),
) -> dict[str, Any]:
    rows = db_service.get_missed_detections(domain=domain, limit=limit)
    return {"count": len(rows), "missed_detections": rows}


# ==============================================================================
# 3. DOMAIN ANALYTICS, EXPLORERS & SCORE DISTRIBUTIONS
# ==============================================================================
@app.get("/api/v1/analytics/{domain}", tags=["Domain Analytics"])
def get_domain_analytics(domain: str) -> dict[str, Any]:
    dom = domain.lower()
    if dom == "sqli":
        return analytics_service.get_sqli_analytics()
    if dom in ("paysim", "fraud"):
        return analytics_service.get_paysim_analytics()
    if dom in ("network", "lsnm2024"):
        return analytics_service.get_network_analytics()
    raise HTTPException(status_code=404, detail=f"Unknown domain: {domain}")


@app.get("/api/v1/predictions/{domain}", tags=["Domain Explorers"])
def get_domain_predictions(
    domain: str,
    task_name: str | None = Query(None),
    result_type: str | None = Query(None),
    search: str | None = Query(None),
    limit: int = Query(300, ge=1, le=2000),
) -> dict[str, Any]:
    dom_map = {"sqli": "SQLI", "paysim": "FRAUD", "fraud": "FRAUD", "network": "NETWORK", "lsnm2024": "NETWORK"}
    canonical = dom_map.get(domain.lower())
    if not canonical:
        raise HTTPException(status_code=404, detail=f"Unknown domain: {domain}")
    rows = db_service.get_domain_predictions(canonical, task_name=task_name, result_type=result_type, search=search, limit=limit)
    return {"domain": canonical, "count": len(rows), "records": rows}


@app.get("/api/v1/score-distribution/{domain}", tags=["Domain Analytics"])
def get_score_distribution(
    domain: str,
    task_name: str | None = Query(None),
    bins: int = Query(28, ge=10, le=80),
) -> dict[str, Any]:
    dom_map = {"sqli": ("SQLI", "Binary"), "paysim": ("FRAUD", "PostTx_Full11"), "fraud": ("FRAUD", "PostTx_Full11"),
               "network": ("NETWORK", "Multiclass"), "lsnm2024": ("NETWORK", "Multiclass")}
    pair = dom_map.get(domain.lower())
    if not pair:
        raise HTTPException(status_code=404, detail=f"Unknown domain: {domain}")
    return db_service.get_score_distribution(pair[0], task_name or pair[1], bins=bins)


@app.get("/api/v1/presets/{domain}", tags=["Live Inference"])
def get_presets(domain: str) -> dict[str, Any]:
    return {"domain": domain.upper(), "presets": analytics_service.get_presets(domain)}


# ==============================================================================
# 4. LIVE REAL-TIME INFERENCE ENDPOINTS (PERSISTED TO sec.LivePredictions)
# ==============================================================================
@app.post("/api/v1/predict/sqli", tags=["Live Inference"])
def predict_sqli(req: SqliPredictRequest) -> dict[str, Any]:
    payload = req.model_dump()
    policy = payload.pop("policy")
    log_event = payload.pop("log_event")
    res = ml_service.predict_sqli(payload, policy=policy)
    if log_event:
        res["live_event_id"] = db_service.log_live_prediction(
            domain="SQLI", task_name=res["task_name"], model_name=res["model_name"],
            model_version=res["model_version"], predicted_label=res["predicted_label"],
            risk_tier=res["risk_tier"], recommended_action=res["recommended_action"],
            score_value=res["score_value"], score_type=res["score_type"],
            threshold_used=res["threshold_used"], input_payload=payload,
        )
    return res


@app.post("/api/v1/predict/paysim", tags=["Live Inference"])
def predict_paysim(req: PaySimPredictRequest) -> dict[str, Any]:
    res = ml_service.predict_paysim(
        transaction_type=req.transaction_type,
        amount=req.amount,
        oldbalanceOrg=req.oldbalanceOrg,
        oldbalanceDest=req.oldbalanceDest,
        newbalanceOrig=req.newbalanceOrig,
        newbalanceDest=req.newbalanceDest,
        mode=req.mode,
    )
    if req.log_event:
        res["live_event_id"] = db_service.log_live_prediction(
            domain="FRAUD", task_name=res["task_name"], model_name=res["model_name"],
            model_version=res["model_version"], predicted_label=res["predicted_label"],
            risk_tier=res["risk_tier"], recommended_action=res["recommended_action"],
            score_value=res["score_value"], score_type=res["score_type"],
            threshold_used=res["threshold_used"], input_payload=req.model_dump(),
        )
    return res


@app.post("/api/v1/predict/network", tags=["Live Inference"])
def predict_network(req: NetworkPredictRequest) -> dict[str, Any]:
    res = ml_service.predict_network(req.features, policy=req.policy)
    if req.log_event:
        res["live_event_id"] = db_service.log_live_prediction(
            domain="NETWORK", task_name=res["task_name"], model_name=res["model_name"],
            model_version=res["model_version"], predicted_label=res["predicted_label"],
            risk_tier=res["risk_tier"], recommended_action=res["recommended_action"],
            score_value=res["score_value"], score_type=res["score_type"],
            threshold_used=res["threshold_used"], input_payload={"feature_keys_provided": len(req.features)},
        )
    return res


# ==============================================================================
# 5. LIVE EVENTS, ANALYST ACTION QUEUE & DAILY REPORT EXPORTS
# ==============================================================================
@app.get("/api/v1/live-events", tags=["Operations & Daily Reports"])
def get_live_events(domain: str | None = Query(None), limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    rows = db_service.get_live_predictions(domain=domain, limit=limit)
    return {"count": len(rows), "events": rows}


@app.get("/api/v1/actions", tags=["Operations & Daily Reports"])
def get_actions(status: str | None = Query(None), limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    rows = db_service.get_action_queue(status=status, limit=limit)
    return {"count": len(rows), "actions": rows}


@app.post("/api/v1/actions/{action_id}/review", tags=["Operations & Daily Reports"])
def review_action(action_id: int, req: ActionReviewRequest) -> dict[str, Any]:
    return db_service.update_action_status(action_id, req.status, req.analyst_note)


@app.get("/api/v1/reports/daily", tags=["Operations & Daily Reports"])
def get_daily_report(domain: str | None = Query(None)) -> dict[str, Any]:
    summary = db_service.get_domain_summary()
    if domain:
        summary = [r for r in summary if r["DatasetDomain"] == domain.upper()]
    live = db_service.get_live_predictions(domain=domain, limit=200)
    missed = db_service.get_missed_detections(domain=domain, limit=50)
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope_domain": domain.upper() if domain else "ALL_DOMAINS",
        "domain_summary": summary,
        "live_predictions_today": live,
        "top_missed_detections_fn": missed,
        "live_tier_breakdown": pd.Series([r["RiskTier"] for r in live]).value_counts().to_dict() if live else {},
    }


@app.get("/api/v1/reports/export/{fmt}", tags=["Operations & Daily Reports"])
def export_consolidated_report(fmt: str):
    summary = db_service.get_domain_summary()
    live = db_service.get_live_predictions(limit=500)
    if fmt.lower() == "csv":
        buf = io.StringIO()
        pd.DataFrame(summary).to_csv(buf, index=False)
        buf.seek(0)
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=sentinelbank_executive_summary.csv"},
        )
    if fmt.lower() == "html":
        html = analytics_service.build_html_report(summary, live)
        return HTMLResponse(
            content=html,
            headers={"Content-Disposition": "attachment; filename=sentinelbank_executive_report.html"},
        )
    raise HTTPException(status_code=400, detail="Supported formats: csv, html")


# ==============================================================================
# 6. SYSTEM TELEMETRY & AUTONOMOUS AI SOC AGENT (v3 UPGRADE)
# ==============================================================================
import psutil as _psutil
from api.schemas.models import AgentQueryRequest, CreateActionRequest
from agents.soc_agent import SentinelSOCAgent

soc_agent = SentinelSOCAgent(db_service, analytics_service)


@app.get("/api/v1/system-status", tags=["System"])
def get_system_status() -> dict[str, Any]:
    mem = _psutil.virtual_memory()
    disk = _psutil.disk_usage("D:\\" if __import__("os").name == "nt" else "/")
    summary = db_service.get_domain_summary()
    live = db_service.get_live_predictions(limit=500)
    actions = db_service.get_action_queue(limit=500)
    return {
        "status": "operational",
        "database_backend": db_service.backend,
        "server_info": db_service.server_info,
        "cpu_percent": round(float(_psutil.cpu_percent(interval=0.05)), 1),
        "memory_percent": round(float(mem.percent), 1),
        "memory_used_gb": round(mem.used / (1024**3), 2),
        "memory_total_gb": round(mem.total / (1024**3), 2),
        "disk_percent": round(float(disk.percent), 1),
        "models_registered": len(db_service.get_model_registry()),
        "domains_active": len(summary),
        "live_events_logged": len(live),
        "pending_actions": sum(1 for a in actions if a.get("Status") == "Proposed"),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/v1/agent/investigate", tags=["AI SOC Agent"])
def agent_investigate(req: AgentQueryRequest) -> dict[str, Any]:
    return soc_agent.investigate(query=req.query, domain=req.domain, prediction_id=req.prediction_id)


@app.post("/api/v1/actions/create", tags=["Operations & Daily Reports"])
def create_action(req: CreateActionRequest) -> dict[str, Any]:
    return db_service.create_action(
        dataset_domain=req.dataset_domain,
        reference_id=req.reference_id,
        proposed_action=req.proposed_action,
        severity=req.severity,
        analyst_note=req.analyst_note,
    )


from api.schemas.models import LiveIncidentRequest


@app.post("/api/v1/incident/simulate-and-stop", tags=["AI SOC Agent"])
def simulate_and_stop_incident(req: LiveIncidentRequest) -> dict[str, Any]:
    return soc_agent.orchestrate_live_incident(
        ml_service=ml_service,
        scenario=req.scenario,
        auto_block=req.auto_block,
        overrides=req.model_dump(),
    )

from api.schemas.models import ChatRequest, StreamTickRequest


@app.get("/api/v1/watchdog/poll", tags=["Autonomous Watchdog"])
def watchdog_poll(last_event_id: int = Query(0, ge=0)) -> dict[str, Any]:
    """Poll SQL Server sec.LivePredictions for newly arrived threats (hands-free autonomous alerting)."""
    latest_id = db_service.get_latest_live_event_id()
    if last_event_id == 0:
        return {
            "latest_event_id": latest_id,
            "new_events": [],
            "new_threats": [],
            "pending_actions": sum(1 for a in db_service.get_action_queue(limit=200) if a.get("Status") == "Proposed"),
        }
    new_events = db_service.get_live_events_since(last_event_id, limit=20)
    new_threats = [e for e in new_events if e.get("RiskTier") in {"HIGH", "CRITICAL"}]
    return {
        "latest_event_id": latest_id,
        "new_events": new_events,
        "new_threats": new_threats,
        "pending_actions": sum(1 for a in db_service.get_action_queue(limit=200) if a.get("Status") == "Proposed"),
    }


@app.post("/api/v1/watchdog/stream-tick", tags=["Autonomous Watchdog"])
def watchdog_stream_tick(req: StreamTickRequest) -> dict[str, Any]:
    """Run one hands-free autonomous live traffic tick -> real ML scoring -> automatic AI Agent block."""
    return soc_agent.autonomous_stream_tick(
        ml_service=ml_service,
        auto_block=req.auto_block,
        bias_threat=req.bias_threat,
    )


@app.post("/api/v1/agent/chat", tags=["AI SOC Agent"])
def agent_chat(req: ChatRequest) -> dict[str, Any]:
    """Interactive Talking AI SOC Copilot endpoint."""
    return knowledge_copilot.respond(
        message=req.message,
        ml_service=ml_service,
        domain=req.domain,
        auto_execute=req.auto_execute,
    )


# ==============================================================================
# 7. AUTONOMOUS LIVE STREAM ENGINE, EMAIL/TELEGRAM & DEEP KNOWLEDGE COPILOT (v6)
# ==============================================================================
from pathlib import Path as _Path
from api.schemas.models import (
    NotificationConfigRequest,
    StreamControlRequest,
    StreamInjectRequest,
    TestNotificationRequest,
)
from agents.copilot import SentinelKnowledgeCopilot
from simulator.sensor_stream import LiveTrafficStreamEngine
from api.services.notification_service import SentinelNotificationService

_API_ROOT = _Path(__file__).resolve().parents[1]
notification_service = SentinelNotificationService(db_service, _API_ROOT)
live_stream_engine = LiveTrafficStreamEngine(
    root=_API_ROOT,
    db=db_service,
    ml=ml_service,
    notifier=notification_service,
    auto_start=True,
    interval_sec=5.0,
    mode="realistic_bank",
)
knowledge_copilot = SentinelKnowledgeCopilot(
    root=_API_ROOT,
    db=db_service,
    soc_agent=soc_agent,
    stream_engine=live_stream_engine,
    notifier=notification_service,
)


@app.get("/api/v1/stream/status", tags=["Autonomous Live Engine"])
def get_stream_status(since_event_id: int = Query(0, ge=0)) -> dict[str, Any]:
    return live_stream_engine.get_status(since_event_id=since_event_id)


@app.post("/api/v1/stream/start", tags=["Autonomous Live Engine"])
def start_stream(req: StreamControlRequest) -> dict[str, Any]:
    return live_stream_engine.start(
        interval_sec=req.interval_sec,
        mode=req.mode,
        auto_block=req.auto_block,
    )


@app.post("/api/v1/stream/stop", tags=["Autonomous Live Engine"])
def stop_stream() -> dict[str, Any]:
    return live_stream_engine.stop()


@app.post("/api/v1/stream/inject", tags=["Autonomous Live Engine"])
def inject_stream_event(req: StreamInjectRequest) -> dict[str, Any]:
    return live_stream_engine.process_one_event(
        domain_choice=req.domain,
        force_threat=req.force_threat,
        auto_block=req.auto_block,
    )


@app.get("/api/v1/notifications/status", tags=["Email & Telegram Alerts"])
def get_notifications_status() -> dict[str, Any]:
    return notification_service.get_public_status()


@app.post("/api/v1/notifications/config", tags=["Email & Telegram Alerts"])
def update_notifications_config(req: NotificationConfigRequest) -> dict[str, Any]:
    return notification_service.update_config(req.model_dump())


@app.post("/api/v1/notifications/test", tags=["Email & Telegram Alerts"])
def test_notifications(req: TestNotificationRequest) -> dict[str, Any]:
    return notification_service.send_test(req.channel)


@app.get("/api/v1/notifications/logs", tags=["Email & Telegram Alerts"])
def get_notifications_logs(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    rows = db_service.get_notification_logs(limit=limit)
    return {"count": len(rows), "logs": rows}


# ==============================================================================
# STAGE 2.3: DECISION-LEVEL META-CORRELATOR ENDPOINTS (ZERO FEATURE MIXING)
# ==============================================================================
@app.get("/api/v1/correlator/status", tags=["Meta-Correlator"])
def get_correlator_status() -> dict[str, Any]:
    """Return live 60s Decision-Level Meta-Correlator state and detected Kill-Chains."""
    return live_stream_engine._get_correlator().get_summary()


@app.post("/api/v1/correlator/simulate-killchain", tags=["Meta-Correlator"])
def simulate_full_killchain() -> dict[str, Any]:
    """Trigger a 3-vector coordinated Kill-Chain (NETWORK -> SQLI -> FRAUD) on post-decision verdicts and log live to MLflow & Telegram."""
    correlator = live_stream_engine._get_correlator()
    seq = [
        {
            "incident_id": "INC-NET-KC-DEMO1",
            "domain": "NETWORK",
            "is_threat": True,
            "ml_verdict": {"predicted_label": "SYN-Flood", "risk_tier": "CRITICAL", "risk_gauge_pct": 96.4},
        },
        {
            "incident_id": "INC-SQLI-KC-DEMO2",
            "domain": "SQLI",
            "is_threat": True,
            "ml_verdict": {"predicted_label": "Malicious", "risk_tier": "CRITICAL", "risk_gauge_pct": 99.9},
        },
        {
            "incident_id": "INC-FRAUD-KC-DEMO3",
            "domain": "FRAUD",
            "is_threat": True,
            "ml_verdict": {"predicted_label": "Fraud", "risk_tier": "CRITICAL", "risk_gauge_pct": 99.8},
        },
    ]
    kc_result = None
    for idx, item in enumerate(seq):
        is_last = (idx == len(seq) - 1)
        res = correlator.ingest_verdict(item, force_emit=is_last, sync_io=is_last)
        if res is not None:
            kc_result = res
    return {
        "status": "KILL_CHAIN_CORRELATED_AND_LOGGED",
        "kill_chain": kc_result,
        "summary": correlator.get_summary(),
    }
