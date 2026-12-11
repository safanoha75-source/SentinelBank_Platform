"""SentinelBank Decision-Level Meta-Correlator (Zero Feature Mixing).

Fuses ONLY post-decision verdicts across NETWORK, SQLI, and FRAUD over a
60-second sliding window to detect coordinated multi-vector Kill-Chains,
dispatch Telegram escalations, and log live runs to MLflow (:5000).
"""
from __future__ import annotations

import json
import os
from urllib.parse import urlparse
import socket
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parent.parent
MLFLOW_DB_URI = f"sqlite:///{(ROOT_DIR / 'mlops' / 'mlflow.db').as_posix()}"
MLFLOW_HTTP_URI = os.getenv("MLFLOW_TRACKING_URI", "http://127.0.0.1:5000").rstrip("/")
MLFLOW_EXPERIMENT_NAME = "SentinelBank_Meta_Correlator"


class DecisionLevelMetaCorrelator:
    """Thread-safe decision-level multi-vector Kill-Chain correlator."""

    def __init__(
        self,
        window_seconds: float = 60.0,
        cooldown_seconds: float = 25.0,
        notifier: Any = None,
    ) -> None:
        self.window_seconds = float(window_seconds)
        self.cooldown_seconds = float(cooldown_seconds)
        self.notifier = notifier

        self._lock = threading.Lock()
        self._window: deque[dict[str, Any]] = deque(maxlen=200)
        self._kill_chains: deque[dict[str, Any]] = deque(maxlen=50)
        self._last_sig_ts: dict[str, float] = {}
        self._kc_counter: int = 0

    @staticmethod
    def _resolve_mlflow_uri() -> str:
        """Prefer live MLflow HTTP server (:5000) to avoid SQLite write locks; fallback to sqlite."""
        try:
            parsed = urlparse(MLFLOW_HTTP_URI)
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or 5000
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.8)
                if s.connect_ex((host, port)) == 0:
                    return MLFLOW_HTTP_URI
        except Exception:
            pass
        return MLFLOW_DB_URI

    @staticmethod
    def _classify_pattern(domains: set[str]) -> tuple[str, str, float, str]:
        if {"NETWORK", "SQLI", "FRAUD"}.issubset(domains):
            return (
                "APT_FULL_KILL_CHAIN (Network -> SQLi -> Financial Fraud)",
                "CRITICAL",
                20.0,
                "LOCKDOWN PERIMETER VLAN, REVOKE DB SESSIONS & FREEZE TARGET LEDGER ACCOUNTS",
            )
        if {"NETWORK", "SQLI"}.issubset(domains):
            return (
                "PERIMETER_TO_DATABASE_BREACH (Network + SQLi)",
                "CRITICAL",
                12.0,
                "ISOLATE SOURCE VLAN & ENFORCE STRICT WAF + DB SESSION REVOCATION",
            )
        if {"SQLI", "FRAUD"}.issubset(domains):
            return (
                "DATABASE_TO_LEDGER_EXFILTRATION (SQLi + Fraud)",
                "CRITICAL",
                12.0,
                "BLOCK SQL CLIENT, FREEZE RECEIVER ACCOUNTS & AUDIT LEDGER INTEGRITY",
            )
        return (
            "NETWORK_ASSISTED_ACCOUNT_TAKEOVER (Network + Fraud)",
            "HIGH",
            12.0,
            "QUARANTINE NETWORK FLOW & HOLD OUTBOUND TRANSFERS FOR STEP-UP AUTH",
        )

    @staticmethod
    def _extract_decision_only(record: dict[str, Any]) -> dict[str, Any] | None:
        """Strictly extract ONLY post-decision fields — NEVER reads raw feature vectors."""
        domain = str(record.get("domain") or "").upper()
        if domain not in {"NETWORK", "SQLI", "FRAUD"}:
            return None

        ml_v = record.get("ml_verdict") or {}
        label = str(ml_v.get("predicted_label") or record.get("predicted_label") or "Normal")
        tier = str(ml_v.get("risk_tier") or record.get("risk_tier") or "LOW").upper()
        is_threat = bool(record.get("is_threat")) or (
            label.lower() not in {"normal", "benign", "legitimate", "safe"}
            and tier in {"CRITICAL", "HIGH", "MEDIUM"}
        )
        if not is_threat:
            return None

        gauge = ml_v.get("risk_gauge_pct")
        if gauge is None:
            sc = float(ml_v.get("score_value") or 0.0)
            gauge = min(100.0, max(0.0, sc * 100.0 if sc <= 1.0 else 95.0))
        else:
            gauge = min(100.0, max(0.0, float(gauge)))

        return {
            "ts_epoch": time.time(),
            "timestamp_local": datetime.now().astimezone().strftime("%I:%M:%S %p"),
            "incident_id": str(record.get("incident_id") or f"INC-{domain}-LIVE"),
            "domain": domain,
            "label": label,
            "risk_tier": tier,
            "risk_gauge_pct": round(gauge, 2),
        }

    def _log_to_mlflow(self, kc: dict[str, Any]) -> str:
        """Log Kill-Chain correlation run directly into MLflow Experiment #4."""
        try:
            import mlflow

            uri = self._resolve_mlflow_uri()
            mlflow.set_tracking_uri(uri)
            mlflow.set_experiment(MLFLOW_EXPERIMENT_NAME)
            run_name = f"{kc['kill_chain_id']}_{kc['vector_count']}Vector"
            with mlflow.start_run(run_name=run_name) as run:
                mlflow.set_tags({
                    "sentinelbank.engine": "DecisionLevelMetaCorrelator",
                    "sentinelbank.zero_feature_mixing": "ENFORCED",
                    "sentinelbank.severity": kc["severity"],
                    "sentinelbank.pattern": kc["pattern_name"],
                    "sentinelbank.domains": "+".join(kc["domains_involved"]),
                })
                mlflow.log_params({
                    "kill_chain_id": kc["kill_chain_id"],
                    "pattern_name": kc["pattern_name"],
                    "domains_involved": ",".join(kc["domains_involved"]),
                    "incident_ids": ",".join(kc["incident_ids"]),
                    "window_seconds_policy": str(self.window_seconds),
                    "fusion_method": "post_decision_mean_plus_synergy_boost",
                })
                mlflow.log_metrics({
                    "vector_count": float(kc["vector_count"]),
                    "composite_risk_pct": float(kc["composite_risk_pct"]),
                    "window_span_sec": float(kc["window_span_sec"]),
                    "events_in_window": float(kc["events_in_window"]),
                })
                with tempfile.TemporaryDirectory() as td:
                    p = Path(td) / f"{kc['kill_chain_id']}_evidence.json"
                    p.write_text(json.dumps(kc, indent=2), encoding="utf-8")
                    mlflow.log_artifact(str(p), artifact_path="kill_chain_forensics")
                return run.info.run_id
        except Exception as exc:
            return f"mlflow_log_error:{type(exc).__name__}:{exc}"

    def _notify_telegram(self, kc: dict[str, Any]) -> None:
        if not self.notifier or not hasattr(self.notifier, "_send_telegram_sync"):
            return
        try:
            subj = f"[SENTINELBANK KILL-CHAIN {kc['severity']}] {kc['pattern_name']} ({kc['kill_chain_id']})"
            tg_msg = (
                f"<b>SENTINELBANK MULTI-VECTOR KILL-CHAIN ({kc['severity']})</b>\n"
                f"<b>Kill-Chain ID:</b> <code>{kc['kill_chain_id']}</code> ({kc['timestamp_local']})\n"
                f"<b>Pattern:</b> <b>{kc['pattern_name']}</b>\n"
                f"<b>Vectors ({kc['vector_count']}):</b> <code>{' -> '.join(kc['domains_involved'])}</code>\n"
                f"<b>Composite Risk:</b> <code>{kc['composite_risk_pct']}%</code> (Span: <code>{kc['window_span_sec']}s</code>)\n"
                f"<b>Linked Incidents:</b> <code>{', '.join(kc['incident_ids'])}</code>\n"
                f"<b>Action:</b> {kc['recommended_action']}\n"
                f"<i>Decision-Level Fusion Only (Zero Feature Mixing) | Logged to MLflow</i>"
            )
            self.notifier._send_telegram_sync(
                kc["kill_chain_id"],
                "META_CORRELATOR",
                kc["severity"],
                subj,
                tg_msg,
            )
        except Exception:
            pass

    def ingest_verdict(
        self,
        record: dict[str, Any],
        force_emit: bool = False,
        sync_io: bool = False,
    ) -> dict[str, Any] | None:
        """Ingest one post-decision verdict and return a Kill-Chain alert if >= 2 domains correlate."""
        decision = self._extract_decision_only(record)
        if decision is None:
            return None

        now_ts = decision["ts_epoch"]
        with self._lock:
            self._window.append(decision)
            cutoff = now_ts - self.window_seconds
            while self._window and self._window[0]["ts_epoch"] < cutoff:
                self._window.popleft()

            # Keep latest event per domain in chronological order
            latest_by_domain: dict[str, dict[str, Any]] = {}
            for ev in self._window:
                latest_by_domain[ev["domain"]] = ev

            if len(latest_by_domain) < 2:
                return None

            ordered = sorted(latest_by_domain.values(), key=lambda x: x["ts_epoch"])
            domains_list = [e["domain"] for e in ordered]
            sig = "+".join(sorted(domains_list))

            if not force_emit and (now_ts - self._last_sig_ts.get(sig, 0.0)) < self.cooldown_seconds:
                return None
            self._last_sig_ts[sig] = now_ts

            pattern, severity, boost, action = self._classify_pattern(set(domains_list))
            mean_gauge = sum(e["risk_gauge_pct"] for e in ordered) / len(ordered)
            composite = min(100.0, round(mean_gauge + boost, 2))
            span_sec = round(max(0.1, ordered[-1]["ts_epoch"] - ordered[0]["ts_epoch"]), 2)

            self._kc_counter += 1
            kc_id = f"KC-{datetime.now().astimezone().strftime('%H%M%S')}-{self._kc_counter:03d}"
            kc = {
                "kill_chain_id": kc_id,
                "timestamp_local": datetime.now().astimezone().strftime("%I:%M:%S %p"),
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "pattern_name": pattern,
                "severity": severity,
                "domains_involved": domains_list,
                "vector_count": len(domains_list),
                "composite_risk_pct": composite,
                "window_span_sec": span_sec,
                "events_in_window": len(self._window),
                "incident_ids": [e["incident_id"] for e in ordered],
                "sequence_summary": " -> ".join(
                    f"{e['domain']}:{e['label']} ({e['risk_gauge_pct']}%)" for e in ordered
                ),
                "recommended_action": action,
                "zero_feature_mixing": True,
                "mlflow_experiment": MLFLOW_EXPERIMENT_NAME,
            }
            self._kill_chains.appendleft(kc)

        if sync_io:
            kc["mlflow_run_id"] = self._log_to_mlflow(kc)
            self._notify_telegram(kc)
        else:
            def _bg() -> None:
                kc["mlflow_run_id"] = self._log_to_mlflow(kc)
                self._notify_telegram(kc)
            threading.Thread(target=_bg, daemon=True).start()

        return kc

    def get_summary(self) -> dict[str, Any]:
        now_ts = time.time()
        with self._lock:
            cutoff = now_ts - self.window_seconds
            while self._window and self._window[0]["ts_epoch"] < cutoff:
                self._window.popleft()
            active_domains = sorted({e["domain"] for e in self._window})
            return {
                "engine": "DecisionLevelMetaCorrelator",
                "zero_feature_mixing": True,
                "window_seconds": self.window_seconds,
                "mlflow_experiment": MLFLOW_EXPERIMENT_NAME,
                "total_kill_chains_detected": self._kc_counter,
                "active_window_events": len(self._window),
                "active_window_domains": active_domains,
                "recent_kill_chains": list(self._kill_chains)[:10],
            }
