"""
SentinelBank - Platform Cyber Attack (v6 Enterprise Live Integration)
Real-Time End-to-End Architecture:
  - Real Python FastAPI Background Live Traffic Daemon (samples real SQLI / LSNM2024 / PaySim records)
  - Real Frozen ML Inference -> Microsoft SQL Server (sec.LivePredictions, ops.ActionQueue, ops.NotificationLog)
  - Autonomous AI SOC Agent Auto-Stop + Real Email (SMTP) & Telegram Bot Dispatch
  - Deep Full-Project Knowledge RAG + Optional Gemini LLM Talking Voice Copilot
  - Strictly Event-Driven Audio: Siren & Voice fire ONLY on brand-new real threats or active chat!
"""
from __future__ import annotations
import os

import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import dash_bootstrap_components as dbc
from dash import ClientsideFunction, Dash, Input, Output, State, ctx, dcc, html, no_update

from dashboard.components import charts as ch
from dashboard.pages import views as vw
from dashboard.services.api_client import SentinelAPIClient

api = SentinelAPIClient()

app = Dash(
    __name__,
    external_stylesheets=[dbc.themes.DARKLY],
    suppress_callback_exceptions=True,
    title="SentinelBank - Autonomous Cyber Security Control Center",
    assets_folder=str(PROJECT_ROOT / "dashboard" / "assets"),
    update_title=None,
)
server = app.server

VIEW_META = {
    "unified": {"title": "01 - CYBER SECURITY CONTROL CENTER", "sub": "Unified Three-Domain SOC Telemetry (100,144 Verified Records | Live Backend Stream Active | IsDemo = 0)"},
    "sqli":    {"title": "02 - SQL INJECTION GUARD (IDS MONITOR)", "sub": "18 Engineered Numeric Query Features | Zero-Overlap Group Split | LightGBM Champion"},
    "paysim":  {"title": "03 - FINANCIAL FRAUD DETECTION (H2O.AI STYLE)", "sub": "6.36M Chronological Stream | Dual-Layer Pre-Tx Blocking (10/13) + Post-Settlement Ledger Audit (11)"},
    "network": {"title": "04 - NETWORK INTRUSION DETECTION SYSTEM (NIDS)", "sub": "4.54M Packets -> 100-Packet Windows | Binary Gate + 16-Class Threat Family Classifier (Zero IP/MAC)"},
    "agent":   {"title": "05 - LIVE STREAM ENGINE, ALERTS, EMAIL/TELEGRAM & AI AGENT", "sub": "Autonomous Randomized Traffic -> Real Frozen ML -> SQL Server -> Auto-Stop + Email/Telegram + Voice RAG Bot"},
}

INITIAL_CHAT = [
    {
        "role": "bot",
        "alert": False,
        "time": "READY",
        "text": (
            "SentinelBank Deep Knowledge AI SOC Copilot online. I have indexed all 3 Model Cards, EDA reports, "
            "feature dictionaries, and live SQL Server tables. I stay silent during normal browsing and speak "
            "automatically ONLY when a new threat is intercepted or when you ask me a question!"
        ),
    }
]


def _make_banner(kind: str, headline: str, sub: str, badge_text: str) -> html.Div:
    if kind == "DANGER":
        return html.Div([
            html.Div([
                html.Span("ACTIVE THREAT ALERT", className="sb-pill sb-pill-danger me-2"),
                html.B(headline, style={"color": "#fff1f2", "fontSize": "0.95rem"}),
                html.Div(sub, style={"color": "#fecdd3", "fontSize": "0.8rem", "marginTop": "2px"}),
            ]),
            html.Span(badge_text, className="sb-pill sb-pill-danger"),
        ], className="sb-alert-banner-danger")
    if kind == "BLOCKED":
        return html.Div([
            html.Div([
                html.Span("AUTONOMOUS AGENT STOPPED THREAT", className="sb-pill sb-pill-ok me-2"),
                html.B(headline, style={"color": "#ecfdf5", "fontSize": "0.95rem"}),
                html.Div(sub, style={"color": "#a7f3d0", "fontSize": "0.8rem", "marginTop": "2px"}),
            ]),
            html.Span(badge_text, className="sb-pill sb-pill-ok"),
        ], className="sb-alert-banner-blocked")
    return html.Div([
        html.Div([
            html.Span("VERIFIED SAFE", className="sb-pill sb-pill-info me-2"),
            html.B(headline, style={"color": "#f0f9ff", "fontSize": "0.92rem"}),
            html.Div(sub, style={"color": "#bae6fd", "fontSize": "0.8rem", "marginTop": "2px"}),
        ]),
        html.Span(badge_text, className="sb-pill sb-pill-info"),
    ], className="sb-alert-banner-safe")


def _render_forensic_card_ui(card: dict[str, Any]) -> html.Div:
    imm = card.get("immediate_steps", [])
    inv = card.get("investigation_steps", [])
    hrd = card.get("hardening_steps", [])
    return html.Div([
        html.Div([
            html.Span(card.get("headline", "Forensic Briefing")),
            html.Span(f"Analysis: {card.get('analysis_time_ms', 0)} ms", className="sb-pill sb-pill-info"),
        ], className="sb-forensic-head"),
        html.Div([
            html.Div("Attack Mechanics", className="sb-forensic-label"),
            html.Div(f"{card.get('attack_title', '')} - {card.get('mechanism', '')}", style={"color": "#dbe4f0"}),
        ], className="sb-forensic-sec"),
        html.Div([
            html.Div("Trigger Evidence & Score", className="sb-forensic-label"),
            html.Div(card.get("evidence", ""), style={"color": "#fde68a"}),
        ], className="sb-forensic-sec"),
        html.Div([
            html.Div("AI Agent Execution (Already Completed)", className="sb-forensic-label", style={"color": "#34d399"}),
            html.Div(card.get("execution_done", ""), style={"color": "#a7f3d0", "fontWeight": "600"}),
        ], className="sb-forensic-sec"),
        html.Div([
            html.Div("Immediate Action Plan (What You Should Do Now - 0 to 5 min)", className="sb-forensic-label", style={"color": "#ff6b81"}),
            html.Ul([html.Li(s) for s in imm], className="sb-forensic-list"),
        ], className="sb-forensic-sec") if imm else html.Div(),
        html.Div([
            html.Div("Investigation & Hardening Next", className="sb-forensic-label", style={"color": "#c4b5fd"}),
            html.Ul([html.Li(s) for s in (inv + hrd)], className="sb-forensic-list"),
        ], className="sb-forensic-sec") if (inv or hrd) else html.Div(),
    ], className="sb-forensic-card")


def _render_chat_bubbles(history: list[dict[str, Any]]) -> list[html.Div]:
    items = []
    for m in (history or INITIAL_CHAT)[-24:]:
        role = m.get("role", "bot")
        is_al = bool(m.get("alert", False))
        cls = "sb-chat-bubble-user" if role == "user" else ("sb-chat-bubble-alert" if is_al else "sb-chat-bubble-bot")
        who = "ANALYST" if role == "user" else ("AI AGENT INTERCEPT" if is_al else "AI SOC COPILOT")
        body = [
            html.Div(f"{who}  |  {m.get('time', '')}", style={"fontSize": "0.66rem", "color": "#94a3b8", "fontWeight": "700", "marginBottom": "3px"}),
        ]
        if m.get("analysis_card"):
            body.append(_render_forensic_card_ui(m["analysis_card"]))
        else:
            body.append(html.Div(m.get("text", "")))
        items.append(html.Div(body, className=cls))
    return items


def build_top_navbar() -> html.Header:
    return html.Header([
        html.Div([
            html.Div([
                html.Img(
                    src="/assets/sentinelbank_icon_dark.png",
                    alt="SentinelBank Logo",
                    style={
                        "height": "42px",
                        "width": "42px",
                        "objectFit": "contain",
                        "marginRight": "11px",
                        "filter": "drop-shadow(0 0 8px rgba(0, 204, 190, 0.40))",
                    },
                ),
                html.Div([
                    html.Div([
                        html.Span("SENTINEL", style={"color": "#f8fafc", "WebkitTextFillColor": "#f8fafc"}),
                        html.Span("BANK", style={"color": "#00ccbe", "WebkitTextFillColor": "#00ccbe"}),
                    ], className="sb-brand-title", style={"background": "none", "WebkitTextFillColor": "initial"}),
                    html.Div("AI-Powered Banking Security | Live AI SOC", className="sb-brand-sub"),
                ]),
            ], className="sb-brand-block", style={"display": "flex", "flexDirection": "row", "alignItems": "center", "gap": "10px"}),

            html.Nav([
                dbc.Button("01  Control Center",    id="nav-unified", className="sb-nav-btn sb-nav-btn-active", n_clicks=0),
                dbc.Button("02  SQL Injection",     id="nav-sqli",    className="sb-nav-btn", n_clicks=0),
                dbc.Button("03  Financial Fraud",   id="nav-paysim",  className="sb-nav-btn", n_clicks=0),
                dbc.Button("04  Network Intrusion", id="nav-network", className="sb-nav-btn", n_clicks=0),
                dbc.Button("05  Live Agent & Alerts", id="nav-agent", className="sb-nav-btn sb-nav-agent", n_clicks=0),
            ], className="sb-nav-strip"),

            html.Div([
                html.Div(id="sidebar-health-box"),
                dbc.Button("Live Stream: SYNC", id="btn-top-stream-toggle", color="success", size="sm", className="fw-bold", n_clicks=0),
                dbc.Button("AI Voice Bot", id="btn-toggle-chat", color="info", size="sm", className="fw-bold", n_clicks=0),
                dbc.Button("Sound: ON", id="btn-toggle-sound", color="outline-warning", size="sm", className="fw-bold", n_clicks=0),
                dbc.Button("Stop Voice", id="btn-stop-voice", color="outline-secondary", size="sm", className="fw-bold", n_clicks=0),
                dbc.Button(
                    "MLflow Vault",
                    href="http://127.0.0.1:5000",
                    target="_blank",
                    external_link=True,
                    size="sm",
                    className="fw-bold",
                    style={"backgroundColor": "#231138", "borderColor": "#a855f7", "color": "#e9d5ff"},
                ),
                dbc.Button("Refresh", id="btn-global-refresh", color="outline-info", size="sm", className="fw-bold", n_clicks=0),
            ], className="sb-health-cluster"),
        ], className="sb-top-nav-inner"),
    ], className="sb-top-nav")


def build_voice_chatbot_drawer() -> html.Div:
    return html.Div(
        id="chat-drawer-container",
        className="sb-chat-drawer",
        style={"display": "none"},
        children=[
            html.Div([
                html.Div([
                    html.Span("AI SOC VOICE COPILOT", style={"fontWeight": "800", "color": "#00e5ff", "fontSize": "0.86rem", "letterSpacing": "0.06em"}),
                    html.Span("FULL PROJECT RAG", className="sb-pill sb-pill-ok ms-2"),
                ]),
                dbc.Button("X", id="btn-chat-close", color="link", size="sm", style={"color": "#94a3b8", "textDecoration": "none", "fontWeight": "800"}),
            ], className="sb-chat-header"),

            html.Div(id="chat-messages-box", className="sb-chat-messages", children=_render_chat_bubbles(INITIAL_CHAT)),

            html.Div([
                dbc.Button("Latest Root Cause", id="chip-what-happened", size="sm", color="outline-info", className="sb-chat-chip"),
                dbc.Button("Simulate Fraud", id="chip-sim-fraud", size="sm", color="outline-danger", className="sb-chat-chip"),
                dbc.Button("Explain PaySim", id="chip-paysim", size="sm", color="outline-warning", className="sb-chat-chip"),
                dbc.Button("Audit 19 FN", id="chip-audit-fn", size="sm", color="outline-warning", className="sb-chat-chip"),
                dbc.Button("Test Telegram/Mail", id="chip-notif", size="sm", color="outline-success", className="sb-chat-chip"),
            ], className="sb-chat-quickbar"),

            html.Div([
                dbc.InputGroup([
                    dbc.Input(id="chat-input", type="text", placeholder="Ask about any model, metric, live attack, or command...", n_submit=0),
                    dbc.Button("Mic", id="btn-chat-mic", color="outline-warning", size="sm", className="fw-bold", title="Speak command (Chrome/Edge)"),
                    dbc.Button("Send", id="btn-chat-send", color="info", size="sm", className="fw-bold"),
                ], size="sm"),
            ], className="sb-chat-footer"),
        ],
    )


app.layout = html.Div([
    # Continuous 3.5-second live sync with FastAPI's real background LiveTrafficStreamEngine
    dcc.Interval(id="interval-live-sync", interval=4000, n_intervals=0, disabled=False),

    dcc.Store(id="store-active-view", data="unified"),
    dcc.Store(id="store-refresh-tick", data=0),
    dcc.Store(id="store-sound-enabled", data=True),
    dcc.Store(id="store-chat-open", data=False),
    dcc.Store(id="store-chat-history", data=INITIAL_CHAT),
    dcc.Store(id="store-last-live-id", data=0),
    dcc.Store(id="store-stream-snapshot", data={}),
    dcc.Store(id="store-alert-signal", data={}),
    dcc.Store(id="store-voice-transcript", data={}),
    dcc.Store(id="store-active-incident", data={}),
    dcc.Store(id="store-sqli-scatter", data=[]),
    dcc.Store(id="store-net-scatter", data=[]),
    dcc.Store(id="store-sqli-presets", data=[]),
    dcc.Store(id="store-pay-presets", data=[]),
    dcc.Store(id="store-net-presets", data=[]),
    dcc.Store(id="store-last-agent-rec", data={}),
    html.Div(id="audio-status-sink", style={"display": "none"}),
    html.Div(id="mic-status-sink", style={"display": "none"}),

    build_top_navbar(),

    html.Div([
        html.Div(
            id="global-alert-banner",
            className="sb-ticker-slot",
            children=html.Div([
                html.Div([
                    html.Span("LIVE MONITOR ACTIVE", className="sb-pill sb-pill-info me-2"),
                    html.Span("Autonomous Sensor & AI Agent watching SQLI, PaySim Fraud, and Network IDS in SQL Server...", style={"color": "#cbd5e1", "fontSize": "0.84rem"}),
                ]),
                html.Span("ALL CLEAR", className="sb-pill sb-pill-ok"),
            ], className="sb-alert-banner-idle"),
        ),

        html.Div([
            html.Div([
                html.Div(id="topbar-title", children=VIEW_META["unified"]["title"], style={"fontSize": "1.14rem", "fontWeight": "800", "color": "#f8fafc", "letterSpacing": "0.04em"}),
                html.Div(id="topbar-sub", children=VIEW_META["unified"]["sub"], style={"fontSize": "0.79rem", "color": "#94a3b8"}),
            ]),
            html.Div(id="topbar-badges"),
        ], className="sb-context-bar"),

        html.Div(
            id="tabs-wrapper",
            children=dbc.Tabs(
                id="main-tabs",
                active_tab="tab-eda",
                children=[
                    dbc.Tab(label="Explore EDA",           tab_id="tab-eda"),
                    dbc.Tab(label="ML & Confusion Matrix", tab_id="tab-ml"),
                    dbc.Tab(label="Live Predict",          tab_id="tab-live"),
                    dbc.Tab(label="Daily Report",          tab_id="tab-report"),
                ],
            ),
        ),

        html.Div(id="main-content-container"),
    ], className="sb-main-full"),

    dbc.Button("AI Voice Bot", id="btn-chat-fab", className="sb-chat-fab", n_clicks=0),
    build_voice_chatbot_drawer(),
])


# ==============================================================================
# CLIENTSIDE AUDIO + VOICE + MICROPHONE ENGINE
# ==============================================================================
app.clientside_callback(
    ClientsideFunction(namespace="sentinelAudio", function_name="playSignal"),
    Output("audio-status-sink", "children"),
    Input("store-alert-signal", "data"),
    State("store-sound-enabled", "data"),
)

app.clientside_callback(
    ClientsideFunction(namespace="sentinelAudio", function_name="startMic"),
    Output("mic-status-sink", "children"),
    Input("btn-chat-mic", "n_clicks"),
    prevent_initial_call=True,
)


@app.callback(
    Output("store-sound-enabled", "data"),
    Output("btn-toggle-sound", "children"),
    Output("btn-toggle-sound", "color"),
    Input("btn-toggle-sound", "n_clicks"),
    State("store-sound-enabled", "data"),
    prevent_initial_call=True,
)
def toggle_sound(_n, enabled):
    nxt = not bool(enabled)
    return nxt, ("Sound: ON" if nxt else "Sound: MUTED"), ("outline-warning" if nxt else "outline-secondary")


@app.callback(
    Output("store-alert-signal", "data", allow_duplicate=True),
    Input("btn-stop-voice", "n_clicks"),
    prevent_initial_call=True,
)
def stop_voice_now(_n):
    return {"kind": "STOP_SPEAKING", "nonce": time.time()}


@app.callback(
    Output("store-chat-open", "data"),
    Output("chat-drawer-container", "style"),
    Output("btn-chat-fab", "style"),
    Input("btn-toggle-chat", "n_clicks"),
    Input("btn-chat-fab", "n_clicks"),
    Input("btn-chat-close", "n_clicks"),
    State("store-chat-open", "data"),
    prevent_initial_call=True,
)
def toggle_chat_drawer(_n_tog, _n_fab, _n_cls, is_open):
    if ctx.triggered_id == "btn-chat-close":
        return False, {"display": "none"}, {"display": "block"}
    if ctx.triggered_id == "btn-chat-fab":
        return True, {"display": "flex"}, {"display": "none"}
    nxt = not bool(is_open)
    return nxt, ({"display": "flex"} if nxt else {"display": "none"}), ({"display": "none"} if nxt else {"display": "block"})


# ==============================================================================
# REAL BACKEND STREAM SYNC (ZERO UNWANTED SPEECH ON NAVIGATION!)
# Fires siren + spoken root-cause analysis ONLY on brand-new intercepted threats!
# ==============================================================================
@app.callback(
    Output("store-last-live-id", "data", allow_duplicate=True),
    Output("store-stream-snapshot", "data"),
    Output("btn-top-stream-toggle", "children"),
    Output("btn-top-stream-toggle", "className"),
    Output("global-alert-banner", "children", allow_duplicate=True),
    Output("store-alert-signal", "data", allow_duplicate=True),
    Output("store-chat-history", "data", allow_duplicate=True),
    Output("chat-messages-box", "children", allow_duplicate=True),
    Input("interval-live-sync", "n_intervals"),
    State("store-last-live-id", "data"),
    State("store-chat-history", "data"),
    prevent_initial_call=True,
)
def sync_live_backend_stream(_n, last_id, chat_hist):
    st = api.stream_status(since_event_id=int(last_id or 0))
    if "_error" in st:
        return no_update, no_update, "Stream: OFFLINE", "fw-bold", no_update, no_update, no_update, no_update

    is_run = bool(st.get("running", False))
    btn_lbl = f"Live Stream: RUNNING ({st.get('total_processed', 0)})" if is_run else "Live Stream: PAUSED"
    btn_cls = "fw-bold sb-autopilot-on" if is_run else "fw-bold"
    latest_id = int(st.get("latest_event_id", 0))

    # First sync on page open: record watermark SILENTLY (zero audio / zero unsolicited speech!)
    if not last_id or int(last_id) == 0:
        return latest_id, st, btn_lbl, btn_cls, no_update, no_update, no_update, no_update

    new_threats = st.get("new_threats", [])
    if not new_threats:
        # Normal events or idle tick: update charts/counters silently with ZERO siren/speech!
        return (latest_id if latest_id > int(last_id) else no_update), st, btn_lbl, btn_cls, no_update, no_update, no_update, no_update

    # BRAND-NEW THREAT INTERCEPTED BY BACKEND DAEMON!
    ev = new_threats[-1]
    dom = ev.get("domain", "SOC")
    lbl = ev.get("predicted_label", "Threat")
    tier = ev.get("risk_tier", "CRITICAL")
    inc_id = ev.get("incident_id", "INC")
    stop_cmd = ev.get("stop_command", "Operation Blocked")
    root_c = ev.get("root_cause", "")
    act_id = ev.get("action_id")
    score = ev.get("score_value", 0)
    notif = ev.get("notifications", {})

    banner = _make_banner(
        "BLOCKED",
        f"LIVE THREAT STOPPED - {inc_id} ({dom}: {lbl}, Score={score})",
        f"Root Cause: {root_c} | Action: {stop_cmd} (SQL #{act_id}) | Mail:{notif.get('email_status')} TG:{notif.get('telegram_status')}",
        f"{tier} - BLOCKED",
    )
    voice = ev.get("spoken_alert") or f"Critical {dom} threat detected: {lbl}. Operation blocked by A I agent."
    sig = {"kind": "CRITICAL_SIREN_THEN_BLOCKED", "voice": voice, "nonce": time.time(), "force": False}

    hist = list(chat_hist or INITIAL_CHAT)
    hist.append({
        "role": "bot",
        "alert": True,
        "time": ev.get("timestamp_short", datetime.now().astimezone().strftime("%I:%M:%S %p")),
        "text": (
            f"[AUTO-INTERCEPT {inc_id}] {dom} -> {lbl} (Score={score} vs Thr={ev.get('threshold_used')}). "
            f"Root Cause: {root_c} "
            f"Action Executed: {stop_cmd} (SQL Action #{act_id})."
        ),
    })
    return latest_id, st, btn_lbl, btn_cls, banner, sig, hist[-28:], _render_chat_bubbles(hist)


# ZERO-FLICKER IN-PLACE PATCHING: Keeps all cards, graphs, and tables mounted — updates ONLY inner values/figures/data!
@app.callback(
    Output("live-kpi-state", "children"),
    Output("live-kpi-state-sub", "children"),
    Output("live-kpi-blocked", "children"),
    Output("live-kpi-normal", "children"),
    Output("live-kpi-total-sub", "children"),
    Output("live-kpi-channels", "children"),
    Output("live-spot-card", "className"),
    Output("live-spot-title", "children"),
    Output("live-spot-badge", "children"),
    Output("live-spot-badge", "className"),
    Output("live-spot-gauge", "figure"),
    Output("live-spot-payload", "children"),
    Output("live-spot-source", "children"),
    Output("live-spot-rc", "children"),
    Output("live-spot-rc", "style"),
    Output("live-spot-stamp", "children"),
    Output("live-timeline-graph", "figure"),
    Output("live-breakdown-graph", "figure"),
    Output("live-velocity-graph", "figure"),
    Output("tbl-live-stream-feed", "data"),
    Output("live-table-count-badge", "children"),
    Input("store-stream-snapshot", "data"),
    Input("live-domain-filter", "value"),
    State("store-active-view", "data"),
    prevent_initial_call=True,
)
def patch_view5_live_panel_in_place(snapshot, dom_filter, active_view):
    if active_view != "agent" or not snapshot:
        return (no_update,) * 21
    u = vw.extract_live_panel_updates(snapshot, domain_filter=dom_filter or "ALL")
    return (
        u["kpi_state"], u["kpi_state_sub"], u["kpi_blocked"], u["kpi_normal"],
        u["kpi_total_sub"], u["kpi_channels"], u["spot_card_cls"], u["spot_title"],
        u["spot_badge"], u["spot_badge_cls"], u["spot_gauge"], u["spot_payload"],
        u["spot_source"], u["spot_rc"], u["spot_rc_style"], u["spot_stamp"],
        u["fig_timeline"], u["fig_breakdown"], u["fig_velocity"], u["table_rows"], u["table_count_badge"],
    )


# Top Navbar Stream Start / Pause Button (controls REAL FastAPI background daemon)
@app.callback(
    Output("store-stream-snapshot", "data", allow_duplicate=True),
    Output("btn-top-stream-toggle", "children", allow_duplicate=True),
    Output("btn-top-stream-toggle", "className", allow_duplicate=True),
    Input("btn-top-stream-toggle", "n_clicks"),
    State("store-stream-snapshot", "data"),
    prevent_initial_call=True,
)
def toggle_top_backend_stream(_n, snap):
    currently_on = bool((snap or {}).get("running", True))
    st = api.stream_stop() if currently_on else api.stream_start(interval_sec=5.0, mode="realistic_bank", auto_block=True)
    if "_error" in st:
        return no_update, no_update, no_update
    is_run = bool(st.get("running", False))
    lbl = f"Live Stream: RUNNING ({st.get('total_processed', 0)})" if is_run else "Live Stream: PAUSED"
    cls = "fw-bold sb-autopilot-on" if is_run else "fw-bold"
    return st, lbl, cls


# View 05 Stream Control Bar (Mode, Speed, Start/Pause, Instant Inject)
@app.callback(
    Output("store-stream-snapshot", "data", allow_duplicate=True),
    Output("btn-stream-toggle", "children"),
    Output("btn-stream-toggle", "color"),
    Output("badge-stream-state", "children"),
    Output("badge-stream-state", "className"),
    Input("btn-stream-toggle", "n_clicks"),
    Input("stream-mode-dd", "value"),
    Input("stream-speed-dd", "value"),
    Input("btn-stream-inject", "n_clicks"),
    State("store-stream-snapshot", "data"),
    prevent_initial_call=True,
)
def control_backend_stream(_n_tog, mode_val, speed_val, _n_inj, snap):
    trig = ctx.triggered_id
    if trig == "btn-stream-inject":
        api.stream_inject(domain="RANDOM", force_threat=None, auto_block=True)
        st = api.stream_status()
    elif trig == "btn-stream-toggle":
        currently_on = bool((snap or {}).get("running", True))
        st = api.stream_stop() if currently_on else api.stream_start(interval_sec=float(speed_val or 5.0), mode=mode_val or "realistic_bank", auto_block=True)
    else:
        st = api.stream_start(interval_sec=float(speed_val or 5.0), mode=mode_val or "realistic_bank", auto_block=True)

    if "_error" in st:
        return no_update, no_update, no_update, no_update, no_update
    is_run = bool(st.get("running", False))
    return (
        st,
        "Pause Stream" if is_run else "Start Live Stream",
        "warning" if is_run else "success",
        "DAEMON RUNNING" if is_run else "DAEMON PAUSED",
        "sb-pill sb-pill-ok" if is_run else "sb-pill sb-pill-warn",
    )


# ==============================================================================
# REAL EMAIL (SMTP) & TELEGRAM INTEGRATION CALLBACKS
# ==============================================================================
@app.callback(
    Output("notif-cfg-feedback", "children"),
    Output("notif-logs-table-box", "children"),
    Input("btn-save-notif-cfg", "n_clicks"),
    Input("btn-test-email", "n_clicks"),
    Input("btn-test-tg", "n_clicks"),
    State("cfg-smtp-host", "value"),
    State("cfg-smtp-user", "value"),
    State("cfg-smtp-pass", "value"),
    State("cfg-email-to", "value"),
    State("cfg-tg-token", "value"),
    State("cfg-tg-chat", "value"),
    prevent_initial_call=True,
)
def handle_notifications_ui(_ns, _ne, _nt, host, user, pwd, email_to, tg_tok, tg_chat):
    trig = ctx.triggered_id
    # Always apply any filled fields first
    api.notifications_config({
        "smtp_host": host or "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_user": user or "",
        "smtp_password": pwd or "",
        "alert_email_to": email_to or "",
        "telegram_bot_token": tg_tok or "",
        "telegram_chat_id": tg_chat or "",
        "enable_email": True,
        "enable_telegram": True,
    })
    if trig == "btn-test-email":
        res = api.notifications_test("EMAIL")
        st = (res.get("email") or {}).get("status", "LOGGED")
        fb = html.Span(f"Test Email Result: {st} (Audited in SQL Server ops.NotificationLog)", className="sb-pill sb-pill-ok" if st == "SENT" else "sb-pill sb-pill-warn")
    elif trig == "btn-test-tg":
        res = api.notifications_test("TELEGRAM")
        st = (res.get("telegram") or {}).get("status", "LOGGED")
        fb = html.Span(f"Test Telegram Result: {st} (Audited in SQL Server ops.NotificationLog)", className="sb-pill sb-pill-ok" if st == "SENT" else "sb-pill sb-pill-warn")
    else:
        nst = api.notifications_status()
        fb = html.Span(
            f"Saved! Email={'ACTIVE' if nst.get('email_configured') else 'DRY-RUN'} | Telegram={'ACTIVE' if nst.get('telegram_configured') else 'DRY-RUN'}",
            className="sb-pill sb-pill-info",
        )
    logs = api.notifications_logs(limit=40)
    return fb, vw.dark_table(logs, "tbl-notif-logs-upd", page_size=6)


# ==============================================================================
# TALKING DEEP-KNOWLEDGE AI SOC VOICE COPILOT CALLBACK
# ==============================================================================
@app.callback(
    Output("store-chat-history", "data", allow_duplicate=True),
    Output("chat-messages-box", "children", allow_duplicate=True),
    Output("chat-input", "value"),
    Output("store-alert-signal", "data", allow_duplicate=True),
    Output("global-alert-banner", "children", allow_duplicate=True),
    Output("store-last-live-id", "data", allow_duplicate=True),
    Input("btn-chat-send", "n_clicks"),
    Input("chat-input", "n_submit"),
    Input("store-voice-transcript", "data"),
    Input("chip-what-happened", "n_clicks"),
    Input("chip-sim-fraud", "n_clicks"),
    Input("chip-paysim", "n_clicks"),
    Input("chip-audit-fn", "n_clicks"),
    Input("chip-notif", "n_clicks"),
    State("chat-input", "value"),
    State("store-chat-history", "data"),
    prevent_initial_call=True,
)
def handle_voice_chatbot(_ns, _nsub, voice_data, _c1, _c2, _c3, _c4, _c5, user_text, chat_hist):
    trig = ctx.triggered_id
    chip_map = {
        "chip-what-happened": "Explain the root cause of the latest blocked threat",
        "chip-sim-fraud":     "Simulate a critical fraud attack and stop it now",
        "chip-paysim":        "Explain PaySim fraud performance, hypotheses, and dual-layer architecture",
        "chip-audit-fn":      "Audit all 19 missed detections false negatives across the 3 domains",
        "chip-notif":         "Send a test notification to email and telegram",
    }
    if trig == "store-voice-transcript":
        msg = str((voice_data or {}).get("text", "")).strip()
    else:
        msg = chip_map.get(trig, (user_text or "").strip())
    if not msg:
        return no_update, no_update, no_update, no_update, no_update, no_update

    now_t = datetime.now().astimezone().strftime("%I:%M:%S %p")
    hist = list(chat_hist or INITIAL_CHAT)
    hist.append({"role": "user", "alert": False, "time": now_t, "text": msg})

    res = api.agent_chat(msg, domain="ALL", auto_execute=True)
    if "_error" in res:
        hist.append({"role": "bot", "alert": True, "time": now_t, "text": f"API Error: {res['_error']}"})
        return hist[-28:], _render_chat_bubbles(hist), "", no_update, no_update, no_update

    src_list = res.get("knowledge_sources", [])
    src_tag = f" [Sources: {', '.join(src_list[:3])}]" if src_list else ""
    is_al = res.get("intent") == "live_attack_interception" and bool((res.get("triggered_incident") or {}).get("is_threat"))
    hist.append({"role": "bot", "alert": is_al, "time": now_t, "text": res.get("reply_text", "") + src_tag, "analysis_card": res.get("analysis_card")})

    sig = {
        "kind": res.get("sound_trigger", "CHATBOT_SPEAK"),
        "voice": res.get("voice_summary", ""),
        "nonce": time.time(),
    }

    banner = no_update
    new_lid = no_update
    inc = res.get("triggered_incident")
    if inc:
        new_lid = int(inc.get("live_event_id") or 0)
        if inc.get("is_threat"):
            banner = _make_banner(
                "BLOCKED",
                f"VOICE COPILOT INTERCEPTED {inc.get('incident_id')} ({inc.get('domain')})!",
                f"Executed: {inc.get('stop_command')} | SQL Server Action #{inc.get('action_id')}",
                "VOICE AGENT STOPPED",
            )
        else:
            banner = _make_banner("SAFE", f"{inc.get('incident_id')} VERIFIED NORMAL", "Operation allowed.", "SAFE")

    return hist[-28:], _render_chat_bubbles(hist), "", sig, banner, new_lid


# ==============================================================================
# NAVIGATION & TELEMETRY CHROME
# ==============================================================================
@app.callback(
    Output("store-active-view", "data"),
    Output("nav-unified", "className"),
    Output("nav-sqli", "className"),
    Output("nav-paysim", "className"),
    Output("nav-network", "className"),
    Output("nav-agent", "className"),
    Output("tabs-wrapper", "style"),
    Input("nav-unified", "n_clicks"),
    Input("nav-sqli", "n_clicks"),
    Input("nav-paysim", "n_clicks"),
    Input("nav-network", "n_clicks"),
    Input("nav-agent", "n_clicks"),
    State("store-active-view", "data"),
)
def switch_view(n1, n2, n3, n4, n5, current_view):
    trig = ctx.triggered_id
    mapping = {
        "nav-unified": "unified", "nav-sqli": "sqli", "nav-paysim": "paysim",
        "nav-network": "network", "nav-agent": "agent",
    }
    active = mapping.get(trig, current_view or "unified")
    classes = []
    for v in ("unified", "sqli", "paysim", "network", "agent"):
        base = "sb-nav-btn sb-nav-agent" if v == "agent" else "sb-nav-btn"
        classes.append(f"{base} sb-nav-btn-active" if active == v else base)
    tab_style = {"display": "none"} if active == "agent" else {"display": "block"}
    return active, *classes, tab_style


@app.callback(
    Output("store-refresh-tick", "data"),
    Input("btn-global-refresh", "n_clicks"),
    State("store-refresh-tick", "data"),
)
def trigger_refresh(n_clicks, tick):
    return (tick or 0) + 1 if n_clicks else (tick or 0)


@app.callback(
    Output("topbar-title", "children"),
    Output("topbar-sub", "children"),
    Output("topbar-badges", "children"),
    Output("sidebar-health-box", "children"),
    Input("store-active-view", "data"),
    Input("store-refresh-tick", "data"),
    Input("store-last-live-id", "data"),
)
def update_chrome(active_view, _tick, _lid):
    meta = VIEW_META.get(active_view, VIEW_META["unified"])
    h = api.health()
    if "_error" in h:
        badges = html.Span("API OFFLINE - Start FastAPI on Port 8000", className="sb-pill sb-pill-danger")
        side = html.Span("BACKEND OFFLINE", className="sb-pill sb-pill-danger")
    else:
        backend = str(h.get("database_backend", "sqlserver")).upper()
        n_rec = int(h.get("total_evaluated_final_test_records", 0))
        n_live = int(h.get("live_predictions_logged", 0))
        badges = html.Div([
            html.Span("LIVE DAEMON: ARMED", className="sb-pill sb-pill-ok me-2"),
            html.Span(f"VERIFIED RECORDS: {n_rec:,}", className="sb-pill sb-pill-info me-2"),
            html.Span(f"LIVE SQL EVENTS: {n_live:,}", className="sb-pill sb-pill-danger"),
        ])
        side = html.Div([
            html.Span("SOC ONLINE", className="sb-pill sb-pill-ok"),
            html.Span(f" {backend}", className="sb-pill sb-pill-info ms-1"),
        ])
    return meta["title"], meta["sub"], badges, side


# ==============================================================================
# MASTER PAGE ROUTER (5 COMMAND VIEWS - ZERO UNSOLICITED SOUND ON TAB SWITCH!)
# ==============================================================================
@app.callback(
    Output("main-content-container", "children"),
    Output("store-sqli-scatter", "data"),
    Output("store-net-scatter", "data"),
    Output("store-sqli-presets", "data"),
    Output("store-pay-presets", "data"),
    Output("store-net-presets", "data"),
    Output("store-last-agent-rec", "data"),
    Input("store-active-view", "data"),
    Input("main-tabs", "active_tab"),
    Input("store-refresh-tick", "data"),
)
def render_page(view: str, tab: str, _tick: int):
    h = api.health()
    if "_error" in h:
        banner = html.Div([
            html.H5("FastAPI Backend Not Reachable at http://127.0.0.1:8000", className="text-danger fw-bold"),
            html.P(f"Connection details: {h['_error']}", className="text-muted mb-2"),
            html.Code("uvicorn api.main:app --host 127.0.0.1 --port 8000"),
        ], className="sb-card p-4")
        return banner, no_update, no_update, no_update, no_update, no_update, no_update

    sqli_sc = net_sc = sqli_pr = pay_pr = net_pr = agent_rec = no_update

    if view == "agent":
        alerts = api.alerts(limit=150)
        missed = api.missed_detections(limit=100)
        actions = api.actions(limit=100)
        live_ev = api.daily_report().get("live_predictions_today", [])
        init_resp = api.agent_investigate("Triage top critical alerts and summarize pending actions", domain="ALL")
        agent_rec = init_resp.get("recommended_action_item", {})
        st_obj = api.stream_status()
        nst = api.notifications_status()
        nlogs = api.notifications_logs(limit=40)
        return (
            vw.render_alerts_and_agent_view(alerts, missed, actions, live_ev, init_resp, st_obj, nst, nlogs),
            sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec,
        )

    if view == "unified":
        if tab == "tab-eda":
            ov = api.overview()
            st = api.system_status()
            tl = api.analytics("paysim").get("hourly_timeline", [])
            al = api.alerts(limit=25)
            return vw.render_unified_eda(ov, st, tl, al), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        if tab == "tab-ml":
            return vw.render_unified_ml(api.overview(), api.models(), api.metrics()), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        if tab == "tab-live":
            live_ev = api.daily_report().get("live_predictions_today", [])
            return vw.render_unified_live(live_ev), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        rep = api.daily_report()
        return vw.render_daily_report(
            "ALL_DOMAINS", rep, api.alerts(limit=150), api.actions(limit=100),
            api.export_url("csv"), api.export_url("html"),
        ), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec

    if view == "sqli":
        if tab == "tab-eda":
            data = api.analytics("sqli")
            sqli_sc = data.get("scatter_sample", [])
            return vw.render_sqli_eda(data), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        if tab == "tab-ml":
            return vw.render_sqli_ml(api.analytics("sqli"), api.score_distribution("sqli", "Binary")), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        if tab == "tab-live":
            sqli_pr = api.presets("sqli")
            return vw.render_sqli_live(sqli_pr), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        rep = api.daily_report("SQLI")
        return vw.render_daily_report(
            "SQLI", rep, api.alerts(domain="SQLI", limit=150), api.actions(limit=50),
            api.export_url("csv"), api.export_url("html"),
        ), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec

    if view == "paysim":
        if tab == "tab-eda":
            return vw.render_paysim_eda(api.analytics("paysim")), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        if tab == "tab-ml":
            return vw.render_paysim_ml(api.analytics("paysim"), api.score_distribution("paysim", "PostTx_Full11")), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        if tab == "tab-live":
            pay_pr = api.presets("paysim")
            return vw.render_paysim_live(pay_pr), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
        rep = api.daily_report("FRAUD")
        return vw.render_daily_report(
            "FRAUD", rep, api.alerts(domain="FRAUD", limit=150), api.actions(limit=50),
            api.export_url("csv"), api.export_url("html"),
        ), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec

    if tab == "tab-eda":
        data = api.analytics("network")
        net_sc = data.get("scatter_sample", [])
        return vw.render_network_eda(data), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
    if tab == "tab-ml":
        return vw.render_network_ml(api.analytics("network"), api.score_distribution("network", "Multiclass")), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
    if tab == "tab-live":
        net_pr = api.presets("network")
        return vw.render_network_live(net_pr), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec
    rep = api.daily_report("NETWORK")
    return vw.render_daily_report(
        "NETWORK", rep, api.alerts(domain="NETWORK", limit=150), api.actions(limit=50),
        api.export_url("csv"), api.export_url("html"),
    ), sqli_sc, net_sc, sqli_pr, pay_pr, net_pr, agent_rec


# ==============================================================================
# MANUAL OVERRIDE STUDIO, AGENT, ALERT CENTER & DOMAIN LAB CALLBACKS
# ==============================================================================
@app.callback(
    Output("inc-amt", "value"), Output("inc-old-o", "value"), Output("inc-new-o", "value"),
    Output("inc-sqli-len", "value"), Output("inc-sqli-kw", "value"), Output("inc-sqli-sq", "value"),
    Input("inc-scenario-dd", "value"), prevent_initial_call=True,
)
def sync_incident_defaults(scenario):
    if scenario in {"fraud_normal_payment", "sqli_normal_query"}:
        return 1250, 45000, 43750, 16, 1, 0
    return 250000, 250000, 0, 108, 8, 4


@app.callback(
    Output("live-incident-stage", "children"),
    Output("global-alert-banner", "children", allow_duplicate=True),
    Output("store-alert-signal", "data", allow_duplicate=True),
    Output("store-active-incident", "data"),
    Output("act-queue-table-box", "children", allow_duplicate=True),
    Output("store-last-live-id", "data", allow_duplicate=True),
    Input("btn-launch-incident", "n_clicks"),
    State("inc-scenario-dd", "value"), State("inc-mode-dd", "value"),
    State("inc-amt", "value"), State("inc-old-o", "value"), State("inc-new-o", "value"),
    State("inc-sqli-len", "value"), State("inc-sqli-kw", "value"), State("inc-sqli-sq", "value"),
    prevent_initial_call=True,
)
def launch_live_incident(_n, scenario, mode, amt, old_o, new_o, slen, skw, ssq):
    payload: dict[str, Any] = {"scenario": scenario or "fraud_account_drain", "auto_block": (mode != "manual")}
    if scenario in {"fraud_account_drain", "fraud_normal_payment"}:
        payload["custom_amount"] = float(amt) if amt is not None else None
        payload["custom_old_orig"] = float(old_o) if old_o is not None else None
        payload["custom_new_orig"] = float(new_o) if new_o is not None else None
    elif scenario in {"sqli_critical_injection", "sqli_normal_query"}:
        payload["custom_sqli_length"] = float(slen) if slen is not None else None
        payload["custom_sqli_keywords"] = float(skw) if skw is not None else None
        payload["custom_sqli_quotes"] = float(ssq) if ssq is not None else None

    res = api.simulate_and_stop(payload)
    actions = api.actions(limit=100)
    act_tbl = vw.dark_table(actions, "tbl-hitl-actions-inc", page_size=8)
    if "_error" in res:
        return html.Div(f"Error: {res['_error']}", className="sb-card text-danger"), no_update, no_update, {}, act_tbl, no_update

    op_st, dom, inc_id = res.get("operation_status"), res.get("domain", "SOC"), res.get("incident_id", "INC")
    stop_cmd, pred_lbl, eid = res.get("stop_command", ""), res.get("ml_verdict", {}).get("predicted_label", ""), int(res.get("live_event_id") or 0)
    if op_st == "BLOCKED_BY_AI_AGENT":
        banner = _make_banner("BLOCKED", f"{inc_id} ({dom}: {pred_lbl}) STOPPED BY AI SOC AGENT!", f"Executed: {stop_cmd} | SQL Action #{res.get('action_id')}", "AUTO-STOPPED")
        voice = f"Critical {dom} threat detected. Autonomous S O C agent has blocked and stopped the operation."
    elif op_st == "PENDING_ANALYST_STOP":
        banner = _make_banner("DANGER", f"URGENT ALERT {inc_id} ({dom}: {pred_lbl}) - ACTIVE ATTACK!", f"Proposed: {stop_cmd} - Click STOP & BLOCK OPERATION NOW!", "STOP REQUIRED")
        voice = f"Critical {dom} attack detected. Awaiting analyst emergency stop confirmation."
    else:
        banner = _make_banner("SAFE", f"{inc_id} ({dom}: {pred_lbl}) - VERIFIED NORMAL", "Frozen ML model confirmed benign behavior.", "ALLOWED")
        voice = ""
    sig = {"kind": res.get("sound_trigger", "SAFE_PING"), "voice": voice, "nonce": time.time()}
    return vw.render_live_incident_result(res), banner, sig, res, act_tbl, eid


@app.callback(
    Output("emergency-stop-feedback", "children"),
    Output("global-alert-banner", "children", allow_duplicate=True),
    Output("store-alert-signal", "data", allow_duplicate=True),
    Output("act-queue-table-box", "children", allow_duplicate=True),
    Input("btn-emergency-stop-now", "n_clicks"),
    State("store-active-incident", "data"),
    prevent_initial_call=True,
)
def execute_emergency_stop(_n, inc):
    act_id, inc_id, stop_cmd = (inc or {}).get("action_id"), (inc or {}).get("incident_id", "INC"), (inc or {}).get("stop_command", "BLOCK OPERATION")
    if act_id:
        api.review_action(int(act_id), "Executed", f"Analyst executed EMERGENCY STOP for {inc_id}")
    actions = api.actions(limit=100)
    fb = html.Div([html.Div(f"EMERGENCY STOP EXECUTED - {stop_cmd}", className="sb-stamp-blocked mb-1"),
                   html.Div(f"SQL Server ops.ActionQueue #{act_id} = Executed.", className="text-center", style={"fontSize": "0.8rem", "color": "#a7f3d0"})], className="sb-card")
    banner = _make_banner("BLOCKED", f"{inc_id} STOPPED BY ANALYST OVERRIDE!", f"Executed: {stop_cmd} | Action #{act_id}", "BLOCKED")
    sig = {"kind": "CONTAINED_CHIME", "voice": "Emergency stop executed. Threat contained and operation blocked.", "nonce": time.time()}
    return fb, banner, sig, vw.dark_table(actions, "tbl-hitl-actions-stop", page_size=8)


@app.callback(
    Output("agent-output-box", "children"), Output("agent-query-input", "value"), Output("store-last-agent-rec", "data", allow_duplicate=True),
    Input("btn-run-agent", "n_clicks"), Input("btn-agent-q-triage", "n_clicks"), Input("btn-agent-q-fn", "n_clicks"), Input("btn-agent-q-brief", "n_clicks"),
    State("agent-query-input", "value"), State("agent-domain-dd", "value"), State("agent-pred-id-input", "value"), prevent_initial_call=True,
)
def handle_agent_investigation(_n1, _n2, _n3, _n4, query_val, dom, pred_id):
    trig, pid = ctx.triggered_id, (pred_id or "").strip() or None
    q = (
        "Triage top critical alerts and summarize pending actions" if trig == "btn-agent-q-triage" else
        "Audit all 19 missed detections (false negatives) across domains" if trig == "btn-agent-q-fn" else
        "Generate executive three-domain threat posture briefing" if trig == "btn-agent-q-brief" else
        (query_val or "Executive threat briefing").strip()
    )
    if trig != "btn-run-agent":
        pid = None
    resp = api.agent_investigate(q, domain=dom or "ALL", prediction_id=pid)
    return vw.render_agent_response_card(resp), q, resp.get("recommended_action_item", {})


@app.callback(
    Output("agent-action-toast", "children"), Output("act-queue-table-box", "children", allow_duplicate=True),
    Input("btn-agent-queue-act", "n_clicks"), State("store-last-agent-rec", "data"), prevent_initial_call=True,
)
def queue_agent_recommendation(_n, rec):
    if not rec:
        return html.Span("Run an agent investigation first.", className="sb-pill sb-pill-warn"), no_update
    res = api.create_action(rec.get("dataset_domain", "SQLI"), rec.get("reference_id", "SOC-001"), rec.get("proposed_action", "Review Alert"), rec.get("severity", "HIGH"), "Queued by AI SOC Agent")
    actions = api.actions(limit=100)
    msg = html.Span(f"Queued Action #{res.get('action_id')} in SQL Server ops.ActionQueue", className="sb-pill sb-pill-ok") if res.get("created") else html.Span(str(res.get("reason", "Note")), className="sb-pill sb-pill-warn")
    return msg, vw.dark_table(actions, "tbl-hitl-actions-q", page_size=8)


@app.callback(
    Output("ac-table-container", "children"),
    Input("btn-ac-apply", "n_clicks"),
    State("ac-filter-domain", "value"), State("ac-filter-outcome", "value"), State("ac-filter-search", "value"), prevent_initial_call=True,
)
def filter_alert_center(_n, dom, outcome, search):
    if outcome == "FN":
        rows = api.missed_detections(domain=dom, limit=150)
        if search:
            s_low = search.strip().lower()
            rows = [r for r in rows if s_low in str(r.get("PredictionID", "")).lower() or s_low in str(r.get("ActualLabel", "")).lower()]
    else:
        rows = api.alerts(domain=dom, result_type=outcome, search=search, limit=200)
    return vw.dark_table(rows, "tbl-alert-center-filtered", page_size=12, max_cols=[
        "PredictionID", "DatasetDomain", "TaskName", "SourceRecordReference",
        "ActualLabel", "PredictedLabel", "ScoreValue", "ThresholdUsed", "ResultType", "ReviewStatus",
    ])


@app.callback(
    Output("act-review-feedback", "children"), Output("act-queue-table-box", "children"), Output("store-alert-signal", "data", allow_duplicate=True),
    Input("btn-act-approve", "n_clicks"), Input("btn-act-reject", "n_clicks"),
    State("act-id-input", "value"), State("act-note-input", "value"), prevent_initial_call=True,
)
def review_hitl_action(_n_app, _n_rej, act_id, note):
    if not act_id:
        return html.Span("Enter an ActionID from the table below first.", className="sb-pill sb-pill-warn"), no_update, no_update
    status = "Approved" if ctx.triggered_id == "btn-act-approve" else "Rejected"
    res = api.review_action(int(act_id), status, note or f"Analyst marked {status}")
    actions = api.actions(limit=100)
    if res.get("updated"):
        return html.Span(f"Action #{act_id} -> {status} in SQL Server", className="sb-pill sb-pill-ok"), vw.dark_table(actions, "tbl-hitl-actions-upd", page_size=8), {"kind": "CONTAINED_CHIME", "voice": f"Action {act_id} {status}.", "nonce": time.time()}
    return html.Span(str(res.get("reason", "Failed")), className="sb-pill sb-pill-danger"), vw.dark_table(actions, "tbl-hitl-actions-upd", page_size=8), no_update


@app.callback(Output("sqli-violin-graph", "figure"), Input("sqli-violin-feat", "value"), State("store-sqli-scatter", "data"), prevent_initial_call=True)
def update_sqli_violin(feat, scatter):
    return ch.fig_sqli_violin_compare(scatter or [], feat or "query_length")


@app.callback(Output("net-scatter-graph", "figure"), Input("net-scatter-x", "value"), Input("net-scatter-y", "value"), State("store-net-scatter", "data"), prevent_initial_call=True)
def update_net_scatter(x_col, y_col, scatter):
    return ch.fig_network_behavioral_scatter(scatter or [], x_col or "frame_len_mean", y_col or "ip_ttl_mean")


@app.callback(
    Output("uni-sim-output", "children"), Output("uni-live-feed", "children"),
    Output("store-alert-signal", "data", allow_duplicate=True), Output("global-alert-banner", "children", allow_duplicate=True),
    Output("store-last-live-id", "data", allow_duplicate=True),
    Input("btn-uni-sim", "n_clicks"), State("uni-sim-scenario", "value"), prevent_initial_call=True,
)
def run_unified_simulation(_n, scenario):
    net_presets = api.presets("network")
    def _find_net(kw: str) -> dict[str, float]:
        for p in net_presets:
            if kw.lower() in p["name"].lower():
                return p["payload"]["features"]
        return {"frame_len_mean": 120.0, "ip_ttl_mean": 64.0}
    if scenario == "all_normal":
        sqli_p = {"no_letter": 12, "no_digit": 2, "no_special_char": 0, "no_keyword": 1, "query_length": 16, "query_entropy": 3.1, "no_whitespace": 2, "policy": "max_f1", "log_event": True}
        pay_p  = {"transaction_type": "PAYMENT", "amount": 950.0, "oldbalanceOrg": 45000.0, "oldbalanceDest": 12000.0, "newbalanceOrig": 44050.0, "newbalanceDest": 12950.0, "mode": "dual_layer", "log_event": True}
        net_p  = {"features": _find_net("Normal"), "policy": "max_f1", "log_event": True}
    elif scenario == "stealth_mitm":
        sqli_p = {"no_letter": 26, "no_digit": 4, "no_special_char": 5, "no_keyword": 4, "query_length": 58, "query_entropy": 4.1, "no_single_quote": 2, "no_or": 1, "no_comment": 1, "policy": "max_f1", "log_event": True}
        pay_p  = {"transaction_type": "CASH_OUT", "amount": 185000.0, "oldbalanceOrg": 185000.0, "oldbalanceDest": 0.0, "newbalanceOrig": None, "newbalanceDest": None, "mode": "dual_layer", "log_event": True}
        net_p  = {"features": _find_net("MITM"), "policy": "max_f1", "log_event": True}
    else:
        sqli_p = {"no_letter": 48, "no_digit": 8, "no_special_char": 9, "no_keyword": 7, "query_length": 98, "query_entropy": 4.35, "no_semicolon": 1, "no_single_quote": 4, "no_percentage": 2, "no_whitespace": 14, "no_punctuation": 6, "no_logical_operator": 3, "no_operator": 4, "no_or": 2, "no_and": 1, "no_comment": 2, "no_null_value": 1, "policy": "max_f1", "log_event": True}
        pay_p  = {"transaction_type": "TRANSFER", "amount": 250000.0, "oldbalanceOrg": 250000.0, "oldbalanceDest": 0.0, "newbalanceOrig": 0.0, "newbalanceDest": 0.0, "mode": "dual_layer", "log_event": True}
        net_p  = {"features": _find_net("SYN-Flood"), "policy": "max_f1", "log_event": True}
    r_s, r_p, r_n = api.predict_sqli(sqli_p), api.predict_paysim(pay_p), api.predict_network(net_p)
    max_lid = max(int(r.get("live_event_id") or 0) for r in (r_s, r_p, r_n))
    any_high = any(r.get("risk_tier") in {"CRITICAL", "HIGH"} for r in (r_s, r_p, r_n))
    def _vc(title: str, res: dict[str, Any]) -> dbc.Col:
        tier = res.get("risk_tier", "LOW")
        pill = "sb-pill-danger" if tier in {"CRITICAL", "HIGH"} else ("sb-pill-warn" if tier == "MEDIUM" else "sb-pill-ok")
        gfig = ch.fig_h2o_danger_arc_gauge(res.get("risk_gauge_pct", 0), title, f"Verdict: {res.get('predicted_label', 'N/A')}", f"(Score={res.get('score_value', 0)})", tier)
        return dbc.Col(html.Div([
            dcc.Graph(figure=gfig, style={"height": "250px", "width": "100%"}, config={"displaylogo": False}),
            html.Div([html.Span(f"TIER: {tier}", className=f"sb-pill {pill} me-2"), html.Span(f"{res.get('latency_ms', 0)} ms", className="sb-pill sb-pill-info")], className="text-center mb-2"),
            html.Div(f"Action: {res.get('recommended_action', 'N/A')}", className="text-center fw-bold", style={"fontSize": "0.84rem"}),
        ], className="sb-card sb-card-danger" if tier in {"CRITICAL", "HIGH"} else "sb-card"), lg=4)
    sim_view = dbc.Row([_vc("SQL Injection Guard", r_s), _vc("Financial Fraud Engine", r_p), _vc("Network Intrusion IDS", r_n)], className="g-3 mb-2")
    live_ev = api.daily_report().get("live_predictions_today", [])
    sig = {"kind": "CRITICAL_SIREN_THEN_BLOCKED" if any_high else "SAFE_PING", "voice": "Coordinated multi-domain cyber attack detected and automatically stopped." if any_high else "", "nonce": time.time()}
    banner = _make_banner("BLOCKED" if any_high else "SAFE", "COORDINATED MULTI-VECTOR ATTACK STOPPED!" if any_high else "ALL 3 DOMAINS VERIFIED NORMAL", f"SQLI={r_s.get('predicted_label')} | FRAUD={r_p.get('predicted_label')} | NETWORK={r_n.get('predicted_label')}", "AUTO-STOPPED" if any_high else "ALL CLEAR")
    return sim_view, vw.dark_table(live_ev, "tbl-uni-live-upd", page_size=10), sig, banner, max_lid


@app.callback(
    Output("sqli-in-query_length", "value"), Output("sqli-in-query_entropy", "value"), Output("sqli-in-no_keyword", "value"),
    Output("sqli-in-no_single_quote", "value"), Output("sqli-in-no_special_char", "value"), Output("sqli-in-no_logical_operator", "value"),
    Output("sqli-in-no_operator", "value"), Output("sqli-in-no_comment", "value"), Output("sqli-in-no_or", "value"),
    Output("sqli-in-no_and", "value"), Output("sqli-in-no_semicolon", "value"), Output("sqli-in-no_null_value", "value"),
    Input("sqli-preset-dd", "value"), State("store-sqli-presets", "data"), prevent_initial_call=True,
)
def apply_sqli_preset(idx, presets):
    if not presets or idx is None or idx >= len(presets):
        return (no_update,) * 12
    p = presets[int(idx)]["payload"]
    return tuple(p.get(k, 0) for k in ["query_length", "query_entropy", "no_keyword", "no_single_quote", "no_special_char", "no_logical_operator", "no_operator", "no_comment", "no_or", "no_and", "no_semicolon", "no_null_value"])


@app.callback(
    Output("sqli-live-result", "children"), Output("store-alert-signal", "data", allow_duplicate=True),
    Output("global-alert-banner", "children", allow_duplicate=True), Output("store-last-live-id", "data", allow_duplicate=True),
    Input("btn-sqli-predict", "n_clicks"), State("sqli-policy-dd", "value"),
    State("sqli-in-query_length", "value"), State("sqli-in-query_entropy", "value"), State("sqli-in-no_keyword", "value"),
    State("sqli-in-no_single_quote", "value"), State("sqli-in-no_special_char", "value"), State("sqli-in-no_logical_operator", "value"),
    State("sqli-in-no_operator", "value"), State("sqli-in-no_comment", "value"), State("sqli-in-no_or", "value"),
    State("sqli-in-no_and", "value"), State("sqli-in-no_semicolon", "value"), State("sqli-in-no_null_value", "value"), prevent_initial_call=True,
)
def run_sqli_live(_n, policy, qlen, qent, kw, sq, sc, lo, op, cm, n_or, n_and, semi, nul):
    payload = {
        "query_length": float(qlen or 0), "query_entropy": float(qent or 0), "no_keyword": float(kw or 0),
        "no_single_quote": float(sq or 0), "no_special_char": float(sc or 0), "no_logical_operator": float(lo or 0),
        "no_operator": float(op or 0), "no_comment": float(cm or 0), "no_or": float(n_or or 0),
        "no_and": float(n_and or 0), "no_semicolon": float(semi or 0), "no_null_value": float(nul or 0),
        "no_letter": max(float(qlen or 10) * 0.5, 1.0), "no_digit": 4.0, "no_whitespace": max(float(qlen or 10) * 0.14, 1.0),
        "no_punctuation": float(sc or 0) * 0.6, "no_double_quote": 0.0, "no_percentage": 0.0, "policy": policy or "max_f1", "log_event": True,
    }
    res = api.predict_sqli(payload)
    if "_error" in res:
        return html.Div(f"Error: {res['_error']}", className="sb-card text-danger"), no_update, no_update, no_update
    tier, is_bad = res["risk_tier"], res["predicted_label"] == "Malicious"
    pill = "sb-pill-danger" if tier in {"CRITICAL", "HIGH"} else ("sb-pill-warn" if tier == "MEDIUM" else "sb-pill-ok")
    gfig = ch.fig_h2o_danger_arc_gauge(res["risk_gauge_pct"], "SQLi Attack Score", f"Prob={res['score_value']:.4f}", f"(Thr={res['threshold_used']})", tier)
    view = dbc.Row([
        dbc.Col(vw.chart_card(gfig, danger=is_bad), lg=5),
        dbc.Col(html.Div([
            html.Div("Live IDS Verdict & Autonomous Containment", className="sb-section-title"),
            html.H3(res["predicted_label"], className="fw-bold", style={"color": ch.DANGER_CRIMSON if is_bad else ch.EMERALD}),
            html.Div([html.Span(f"TIER: {tier}", className=f"sb-pill {pill} me-2"), html.Span(f"{res['latency_ms']} ms", className="sb-pill sb-pill-info me-2"), html.Span(f"EVENT #{res.get('live_event_id')}", className="sb-pill sb-pill-ok")], className="mb-3"),
            html.P(f"Autonomous Action: {res['recommended_action']}", className="fw-bold mb-1"),
            html.P(f"Model: {res['model_name']} ({res['model_version']}) | Policy: {policy}", className="text-muted mb-0"),
        ], className="sb-card h-100"), lg=7),
    ], className="g-3 mb-2")
    sig = {"kind": "CRITICAL_SIREN_THEN_BLOCKED" if is_bad else "SAFE_PING", "voice": "SQL Injection attack detected and automatically blocked." if is_bad else "", "nonce": time.time()}
    banner = _make_banner("BLOCKED" if is_bad else "SAFE", f"SQL INJECTION STOPPED (Prob={res['score_value']:.4f})" if is_bad else "SQL QUERY VERIFIED NORMAL", f"Action: {res['recommended_action']}", tier)
    return view, sig, banner, int(res.get("live_event_id") or 0)


@app.callback(
    Output("pay-in-type", "value"), Output("pay-in-amount", "value"), Output("pay-in-old-org", "value"),
    Output("pay-in-old-dest", "value"), Output("pay-in-new-org", "value"), Output("pay-in-new-dest", "value"),
    Input("pay-preset-dd", "value"), State("store-pay-presets", "data"), prevent_initial_call=True,
)
def apply_pay_preset(idx, presets):
    if not presets or idx is None or idx >= len(presets):
        return (no_update,) * 6
    p = presets[int(idx)]["payload"]
    return p.get("transaction_type"), p.get("amount"), p.get("oldbalanceOrg"), p.get("oldbalanceDest"), p.get("newbalanceOrig"), p.get("newbalanceDest")


@app.callback(
    Output("pay-live-result", "children"), Output("store-alert-signal", "data", allow_duplicate=True),
    Output("global-alert-banner", "children", allow_duplicate=True), Output("store-last-live-id", "data", allow_duplicate=True),
    Input("btn-pay-predict", "n_clicks"), State("pay-mode-dd", "value"), State("pay-in-type", "value"),
    State("pay-in-amount", "value"), State("pay-in-old-org", "value"), State("pay-in-old-dest", "value"),
    State("pay-in-new-org", "value"), State("pay-in-new-dest", "value"), prevent_initial_call=True,
)
def run_paysim_live(_n, mode, tx_type, amount, old_o, old_d, new_o, new_d):
    payload = {
        "transaction_type": tx_type or "TRANSFER", "amount": float(amount or 0),
        "oldbalanceOrg": float(old_o or 0), "oldbalanceDest": float(old_d or 0),
        "newbalanceOrig": None if new_o is None or new_o == "" else float(new_o),
        "newbalanceDest": None if new_d is None or new_d == "" else float(new_d),
        "mode": mode or "dual_layer", "log_event": True,
    }
    res = api.predict_paysim(payload)
    if "_error" in res:
        return html.Div(f"Error: {res['_error']}", className="sb-card text-danger"), no_update, no_update, no_update
    stage_cols = []
    for key, title in [("sender_10", "Stage 2: Inter-Bank (10)"), ("pre_tx_13", "Stage 2: Intra-Bank (13)"), ("post_tx_11", "Stage 3: Post-Audit (11)")]:
        if key in res.get("stages", {}):
            st = res["stages"][key]
            st_tier = "CRITICAL" if st["predicted_label"] == "Fraud" else "LOW"
            gfig = ch.fig_h2o_danger_arc_gauge(st["risk_gauge_pct"], title, f"Raw={st['raw_score']:.2f}", f"vs Thr {st['frozen_threshold']:.2f}", st_tier)
            stage_cols.append(dbc.Col(html.Div([
                dcc.Graph(figure=gfig, style={"height": "250px", "width": "100%"}, config={"displaylogo": False}),
                html.Div(f"Verdict: {st['predicted_label']}", className="text-center fw-bold", style={"color": ch.DANGER_CRIMSON if st["predicted_label"] == "Fraud" else ch.EMERALD}),
            ], className="sb-card sb-card-danger" if st["predicted_label"] == "Fraud" else "sb-card"), md=4))
    tier, is_fraud = res["risk_tier"], res["predicted_label"] == "Fraud"
    pill = "sb-pill-danger" if tier in {"CRITICAL", "HIGH"} else ("sb-pill-warn" if tier == "MEDIUM" else "sb-pill-ok")
    wf_fig = ch.fig_paysim_waterfall(payload["amount"], payload["oldbalanceOrg"], payload["newbalanceOrig"], payload["oldbalanceDest"], payload["newbalanceDest"])
    view = html.Div([
        html.Div([html.Span(f"FINAL: {res['predicted_label'].upper()}", className=f"sb-pill {pill} me-2"), html.Span(f"ACTION: {res['recommended_action']}", className="sb-pill sb-pill-info me-2"), html.Span(f"EVENT #{res.get('live_event_id')}", className="sb-pill sb-pill-ok")], className="sb-card py-2"),
        dbc.Row(stage_cols, className="g-3 mb-2"), vw.chart_card(wf_fig),
    ])
    sig = {"kind": "CRITICAL_SIREN_THEN_BLOCKED" if is_fraud else "SAFE_PING", "voice": "Financial fraud detected. Transfer automatically blocked and receiver account frozen." if is_fraud else "", "nonce": time.time()}
    banner = _make_banner("BLOCKED" if is_fraud else "SAFE", f"FRAUDULENT {tx_type} (${payload['amount']:,.0f}) STOPPED!" if is_fraud else f"TRANSACTION APPROVED (${payload['amount']:,.0f})", f"Action: {res['recommended_action']}", tier)
    return view, sig, banner, int(res.get("live_event_id") or 0)


@app.callback(
    Output("net-in-flen", "value"), Output("net-in-ttl", "value"), Output("net-in-syn", "value"), Output("net-in-arp", "value"),
    Input("net-preset-dd", "value"), State("store-net-presets", "data"), prevent_initial_call=True,
)
def apply_net_preset(idx, presets):
    if not presets or idx is None or idx >= len(presets):
        return (no_update,) * 4
    f = presets[int(idx)]["payload"]["features"]
    return f.get("frame_len_mean", 60.0), f.get("ip_ttl_mean", 64.0), f.get("tcp_syn_sum", 0.0), f.get("arp_request_sum", 0.0)


@app.callback(
    Output("net-live-result", "children"), Output("store-alert-signal", "data", allow_duplicate=True),
    Output("global-alert-banner", "children", allow_duplicate=True), Output("store-last-live-id", "data", allow_duplicate=True),
    Input("btn-net-predict", "n_clicks"), State("net-preset-dd", "value"), State("store-net-presets", "data"),
    State("net-policy-dd", "value"), State("net-in-flen", "value"), State("net-in-ttl", "value"),
    State("net-in-syn", "value"), State("net-in-arp", "value"), prevent_initial_call=True,
)
def run_network_live(_n, idx, presets, policy, flen, ttl, syn, arp):
    base_feats = dict(presets[int(idx)]["payload"]["features"]) if (presets and idx is not None and idx < len(presets)) else {}
    if flen is not None: base_feats["frame_len_mean"] = float(flen)
    if ttl is not None:  base_feats["ip_ttl_mean"] = float(ttl)
    if syn is not None:  base_feats["tcp_syn_sum"] = float(syn)
    if arp is not None:  base_feats["arp_request_sum"] = float(arp)
    res = api.predict_network({"features": base_feats, "policy": policy or "max_f1", "log_event": True})
    if "_error" in res:
        return html.Div(f"Error: {res['_error']}", className="sb-card text-danger"), no_update, no_update, no_update
    tier, is_att = res["risk_tier"], (res["binary_prediction"] == "Attack" or res["predicted_label"] != "Normal")
    pill = "sb-pill-danger" if tier in {"CRITICAL", "HIGH"} else ("sb-pill-warn" if tier == "MEDIUM" else "sb-pill-ok")
    gfig = ch.fig_h2o_danger_arc_gauge(res["risk_gauge_pct"], "Binary Attack Gate", f"Gate: {res['binary_prediction']}", f"(Thr={res['binary_threshold_used']})", tier)
    view = dbc.Row([
        dbc.Col(vw.chart_card(gfig, danger=is_att), lg=4),
        dbc.Col(vw.chart_card(ch.fig_network_top3_probs(res.get("top3_families", []))), lg=4),
        dbc.Col(html.Div([
            html.Div("NIDS Dual-Task SOC Verdict", className="sb-section-title"),
            html.H4(res["predicted_label"], className="fw-bold", style={"color": ch.EMERALD if not is_att else ch.DANGER_CRIMSON}),
            html.Div([html.Span(f"TIER: {tier}", className=f"sb-pill {pill} me-2"), html.Span(f"{res['latency_ms']} ms", className="sb-pill sb-pill-info")], className="mb-2"),
            html.P(f"Autonomous Action: {res['recommended_action']}", className="fw-bold mb-1", style={"fontSize": "0.86rem"}),
            html.P(f"SQL Server Event #{res.get('live_event_id')}", className="text-muted mb-0", style={"fontSize": "0.78rem"}),
        ], className="sb-card h-100"), lg=4),
    ], className="g-3 mb-2")
    sig = {"kind": "CRITICAL_SIREN_THEN_BLOCKED" if is_att else "SAFE_PING", "voice": f"Network intrusion detected. {res['predicted_label']} isolated automatically." if is_att else "", "nonce": time.time()}
    banner = _make_banner("BLOCKED" if is_att else "SAFE", f"NETWORK INTRUSION STOPPED: {res['predicted_label']}" if is_att else "NETWORK WINDOW VERIFIED NORMAL", f"Action: {res['recommended_action']}", tier)
    return view, sig, banner, int(res.get("live_event_id") or 0)




# INTERACTIVE CLICK-TO-INSPECT: Click ANY point on Live Timeline OR Spotlight button -> Deep Forensic Analysis + Opens Copilot!
@app.callback(
    Output("store-chat-open", "data", allow_duplicate=True),
    Output("chat-drawer-container", "style", allow_duplicate=True),
    Output("btn-chat-fab", "style", allow_duplicate=True),
    Output("store-chat-history", "data", allow_duplicate=True),
    Output("chat-messages-box", "children", allow_duplicate=True),
    Output("store-alert-signal", "data", allow_duplicate=True),
    Input("live-timeline-graph", "clickData"),
    Input("btn-spot-deep-analyze", "n_clicks"),
    State("store-chat-history", "data"),
    prevent_initial_call=True,
)
def inspect_live_point_in_copilot(click_data, _n_spot, chat_hist):
    trig = ctx.triggered_id
    if trig == "live-timeline-graph":
        if not click_data or not click_data.get("points"):
            return (no_update,) * 6
        pt = click_data["points"][0]
        cdata = pt.get("customdata")
        inc_ref = str(cdata[0]) if (isinstance(cdata, list) and len(cdata) > 0) else str(pt.get("x", ""))
        prompt = f"Deep forensic analysis for {inc_ref}"
    else:
        prompt = "Explain the latest attack with full root cause, execution, and immediate action plan"

    now_t = datetime.now().astimezone().strftime("%I:%M:%S %p")
    hist = list(chat_hist or INITIAL_CHAT)
    hist.append({"role": "user", "alert": False, "time": now_t, "text": prompt})
    res = api.agent_chat(prompt, domain="ALL", auto_execute=True)
    if "_error" in res:
        hist.append({"role": "bot", "alert": True, "time": now_t, "text": f"Error: {res['_error']}"})
        return True, {"display": "flex"}, {"display": "none"}, hist[-24:], _render_chat_bubbles(hist), no_update

    hist.append({
        "role": "bot",
        "alert": res.get("severity") in {"HIGH", "CRITICAL"},
        "time": now_t,
        "text": res.get("reply_text", ""),
        "analysis_card": res.get("analysis_card"),
    })
    sig = {
        "kind": "CHATBOT_SPEAK",
        "voice": res.get("voice_summary", ""),
        "nonce": time.time(),
    }
    return True, {"display": "flex"}, {"display": "none"}, hist[-24:], _render_chat_bubbles(hist), sig


if __name__ == "__main__":
    print("=" * 78)
    print("SENTINELBANK - ENTERPRISE LIVE STREAM + EMAIL/TELEGRAM + VOICE RAG COPILOT (v6)")
    print("Open in browser: http://127.0.0.1:8050")
    print("Requires FastAPI running at: http://127.0.0.1:8000")
    print("=" * 78)
    app.run(host=os.getenv("DASH_HOST", "127.0.0.1"), port=int(os.getenv("DASH_PORT", "8050")), debug=False, threaded=True)
