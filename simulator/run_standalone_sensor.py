"""
SentinelBank - Optional External Virtual Sensor CLI (simulator/run_standalone_sensor.py)
Use this if you want to visually demonstrate an external Python bank/firewall sensor
sending spaced-out realistic transactions/queries into FastAPI (http://127.0.0.1:8000).
"""
from __future__ import annotations

import argparse
import time
import requests

API_BASE = "http://127.0.0.1:8000"


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelBank External Virtual Sensor")
    parser.add_argument("--count", type=int, default=12, help="Number of events to send")
    parser.add_argument("--interval", type=float, default=5.0, help="Seconds between events")
    args = parser.parse_args()

    print("=" * 78)
    print(f"SENTINELBANK VIRTUAL SENSOR CLI -> {API_BASE} ({args.count} events, every {args.interval}s)")
    print("=" * 78)
    # Pause internal daemon first so only this sensor drives events cleanly
    requests.post(f"{API_BASE}/api/v1/stream/stop", timeout=5)

    for i in range(1, args.count + 1):
        # Realistic cadence: 4 normal events, then 1 critical threat
        is_threat = (i % 5 == 0)
        dom = ["FRAUD", "SQLI", "NETWORK"][(i // 5 - 1) % 3] if is_threat else "RANDOM"
        r = requests.post(
            f"{API_BASE}/api/v1/stream/inject",
            json={"domain": dom, "force_threat": is_threat, "auto_block": True},
            timeout=10,
        )
        r.raise_for_status()
        ev = r.json()
        tag = "CRITICAL -> AUTO-STOPPED" if ev["is_threat"] else "SAFE -> ALLOWED"
        print(
            f"[{i:02d}/{args.count}] {ev['timestamp_short']} | {ev['domain']:<7} | "
            f"{ev['predicted_label']:<18} | Score={ev['score_value']:<9} | {tag} | SQL #{ev['live_event_id']}"
        )
        if i < args.count:
            time.sleep(args.interval)
    print("\n[SENSOR COMPLETE] All events scored, logged in SQL Server, and intercepted.")


if __name__ == "__main__":
    main()
