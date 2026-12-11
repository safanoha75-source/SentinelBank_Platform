"""
SentinelBank - Hands-Free External Live Traffic & Attack Feeder (simulate_live_traffic.py)
Purpose:
  Send realistic live banking transactions, SQL queries, and network traffic windows
  into FastAPI (http://127.0.0.1:8000) from an external terminal while the Plotly Dash
  Dashboard sits untouched on screen.

  Watch the Dashboard's Autonomous Watchdog automatically:
    1. Detect every incoming Fraud / SQLi / Network attack in SQL Server.
    2. Sound the siren & speak the voice alert aloud.
    3. Flash the top threat banner & log Autonomous Agent containment in ops.ActionQueue.

Run:
    python simulate_live_traffic.py
"""
from __future__ import annotations

import time
import requests

API_BASE = "http://127.0.0.1:8000"

EVENTS = [
    ("SAFE Retail Payment ($1,150)", "/api/v1/predict/paysim", {
        "transaction_type": "PAYMENT", "amount": 1150.0,
        "oldbalanceOrg": 52000.0, "oldbalanceDest": 14000.0,
        "newbalanceOrig": 50850.0, "newbalanceDest": 15150.0,
        "mode": "dual_layer", "log_event": True,
    }),
    ("CRITICAL Fraud Account-Drain Wire ($340,000)", "/api/v1/predict/paysim", {
        "transaction_type": "TRANSFER", "amount": 340000.0,
        "oldbalanceOrg": 340000.0, "oldbalanceDest": 0.0,
        "newbalanceOrig": 0.0, "newbalanceDest": 0.0,
        "mode": "dual_layer", "log_event": True,
    }),
    ("CRITICAL SQL Injection Attack (' OR 1=1 UNION SELECT --)", "/api/v1/predict/sqli", {
        "no_letter": 52, "no_digit": 8, "no_special_char": 11, "no_keyword": 8,
        "query_length": 118, "query_entropy": 4.42, "no_semicolon": 1, "no_single_quote": 4,
        "no_double_quote": 0, "no_percentage": 2, "no_whitespace": 16, "no_punctuation": 6,
        "no_logical_operator": 3, "no_operator": 4, "no_or": 2, "no_and": 1,
        "no_comment": 2, "no_null_value": 1, "policy": "max_f1", "log_event": True,
    }),
    ("CRITICAL Network SYN-Flood Burst (100-Packet Window)", "/api/v1/predict/network", {
        "features": {"frame_len_mean": 1380.0, "ip_ttl_mean": 128.0, "tcp_syn_sum": 96.0, "delta_time_mean": 0.0001},
        "policy": "max_f1", "log_event": True,
    }),
]


def main() -> None:
    print("=" * 78)
    print("SENTINELBANK EXTERNAL LIVE TRAFFIC FEEDER - HANDS-FREE WATCHDOG DEMO")
    print("Keep http://127.0.0.1:8050 open in your browser with Sound ON!")
    print("=" * 78)
    for idx, (label, path, payload) in enumerate(EVENTS, start=1):
        print(f"\n[{idx}/{len(EVENTS)}] Sending -> {label} ...")
        r = requests.post(f"{API_BASE}{path}", json=payload, timeout=10)
        r.raise_for_status()
        res = r.json()
        print(
            f"  [API VERDICT] Domain={res['domain']} | Label={res['predicted_label']} | "
            f"Tier={res['risk_tier']} | Score={res['score_value']} | EventID=#{res.get('live_event_id')}"
        )
        print(f"  [AI ACTION]   {res['recommended_action']}")
        if idx < len(EVENTS):
            print("  Waiting 7 seconds before next live event ...")
            time.sleep(7)
    print("\n[DONE] All external live traffic events delivered cleanly.")


if __name__ == "__main__":
    main()
