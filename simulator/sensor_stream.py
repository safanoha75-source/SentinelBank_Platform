"""
SentinelBank - Realistic Virtual Sensor & Traffic Simulator (simulator/sensor_stream.py)

Why this exists:
  In a production bank, live events come from three hardware/software sensors:
    1. Core Banking Payment Gateway -> PaySim Fraud Model
    2. Web Application Firewall (WAF) -> SQLI Guard Model
    3. Network Tap / Packet Sensor -> LSNM2024 100-Packet Window Model
  Because this is a local graduation environment without a live bank network,
  this Python simulator acts as the virtual sensor — feeding realistic, mostly
  NORMAL traffic (~85% safe) with spaced-out, authentic attacks (~15% threats)
  so sirens and AI Agent stops fire ONLY on real critical incidents (zero spam!).
"""
from __future__ import annotations

import os
import random
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from agents.playbooks import PLAYBOOKS
from api.services.db_service import SentinelDBService
from api.services.ml_service import SentinelMLService
from api.services.notification_service import SentinelNotificationService


class LiveTrafficStreamEngine:
    """
    Realistic virtual sensor daemon with strict threat spacing & anti-spam cooldown.
    Modes:
      - realistic_bank (Default): ~85% Normal traffic, 1 spaced-out critical attack every 4-6 normal events (~30-45s).
      - quiet_monitor           : ~92% Normal traffic, rare spaced-out attacks (~60s+ apart).
      - attack_drill            : ~45% Threats (for fast live demos), still spaced >= 14s apart so audio never overlaps.
    """

    def __init__(
        self,
        root: Path,
        db: SentinelDBService,
        ml: SentinelMLService,
        notifier: SentinelNotificationService,
        auto_start: bool = True,
        interval_sec: float = 5.0,
        mode: str = "realistic_bank",
    ) -> None:
        self.root = root
        self.db = db
        self.ml = ml
        self.notifier = notifier

        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None

        self.running: bool = False
        self.interval_sec: float = float(interval_sec)
        self.mode: str = self._normalize_mode(mode)
        self.auto_block: bool = True

        # Realistic anti-spam spacing trackers
        self._normals_since_last_threat: int = 2
        self._last_threat_monotonic: float = 0.0
        self._domain_rotation: list[str] = ["FRAUD", "SQLI", "NETWORK"]
        self._threat_domain_idx: int = 0

        self.total_processed: int = 0
        self.threats_blocked: int = 0
        self.normal_allowed: int = 0
        self.latest_event_id: int = self.db.get_latest_live_event_id()
        self.recent_events: deque[dict[str, Any]] = deque(maxlen=150)
        self.last_threat_event: dict[str, Any] | None = None

        # Pre-load compact real data pools from processed Parquet artifacts
        self._sqli_normal_pool: list[dict[str, float]] = []
        self._sqli_attack_pool: list[dict[str, float]] = []
        self._net_normal_pool: list[tuple[str, dict[str, float]]] = []
        self._net_attack_pool: list[tuple[str, dict[str, float]]] = []
        self._load_real_sampling_pools()

        env_auto = os.getenv("SENTINEL_AUTO_STREAM", "1").strip()
        if auto_start and env_auto != "0" and "PYTEST_CURRENT_TEST" not in os.environ:
            self.start(interval_sec=self.interval_sec, mode=self.mode, auto_block=True)

    @staticmethod
    def _normalize_mode(mode: str) -> str:
        alias = {
            "balanced": "realistic_bank",
            "normal_ops": "quiet_monitor",
            "attack_wave": "attack_drill",
        }
        m = alias.get(mode, mode)
        return m if m in {"realistic_bank", "quiet_monitor", "attack_drill"} else "realistic_bank"

    def _load_real_sampling_pools(self) -> None:
        # 1. Real SQLI features from sqli_clean_dataset.parquet
        sqli_pq = self.root / "data" / "processed" / "sqli" / "sqli_clean_dataset.parquet"
        if sqli_pq.is_file():
            try:
                df = pd.read_parquet(sqli_pq)
                fcols = [c for c in df.columns if c not in {"label", "feature_group_id", "source_row_id"}]
                n_df = df[df["label"] == 0]
                a_df = df[df["label"] == 1]
                if not n_df.empty:
                    self._sqli_normal_pool = n_df[fcols].sample(min(250, len(n_df)), random_state=42).astype(float).to_dict(orient="records")
                if not a_df.empty:
                    self._sqli_attack_pool = a_df[fcols].sample(min(250, len(a_df)), random_state=42).astype(float).to_dict(orient="records")
            except Exception:
                pass

        # 2. Real LSNM2024 100-packet windows (Normal + all 15 attack families)
        net_pq = self.root / "data" / "processed" / "lsnm2024" / "lsnm2024_clean_windows.parquet"
        if net_pq.is_file():
            try:
                wdf = pd.read_parquet(net_pq)
                meta = {"source_window_id", "attack_class", "is_attack", "source_capture", "block_id"}
                fcols = [c for c in wdf.columns if c not in meta]
                norm_sub = wdf[wdf["is_attack"] == 0]
                if not norm_sub.empty:
                    samp = norm_sub.sample(min(180, len(norm_sub)), random_state=42)
                    for _, row in samp.iterrows():
                        self._net_normal_pool.append(("Normal", {c: float(row[c]) if pd.notna(row[c]) else 0.0 for c in fcols}))
                att_sub = wdf[wdf["is_attack"] == 1]
                if not att_sub.empty:
                    parts = [grp.sample(min(25, len(grp)), random_state=42) for _, grp in att_sub.groupby("attack_class")]
                    balanced_att = pd.concat(parts, ignore_index=True)
                    for _, row in balanced_att.iterrows():
                        self._net_attack_pool.append((str(row["attack_class"]), {c: float(row[c]) if pd.notna(row[c]) else 0.0 for c in fcols}))
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Feature-Level Root-Cause Explanations + Short Spoken Summary
    # ------------------------------------------------------------------
    @staticmethod
    def _explain_fraud(payload: dict[str, Any], ml_res: dict[str, Any]) -> tuple[str, str]:
        amt = float(payload["amount"])
        old_o = float(payload["oldbalanceOrg"])
        new_o = payload.get("newbalanceOrig")
        old_d = float(payload["oldbalanceDest"])
        new_d = payload.get("newbalanceDest")
        tx_t  = payload["transaction_type"]
        reasons = []
        if new_o is not None and old_o > 0 and new_o == 0:
            reasons.append(f"Origin account 100% emptied (${old_o:,.0f} -> $0)")
        if amt >= old_o and old_o > 0:
            reasons.append(f"Transfer (${amt:,.0f}) drains full balance")
        if new_d is not None and abs((old_d + amt) - float(new_d)) > 1.0:
            reasons.append("Receiver ledger balance mismatch")
        if ml_res["predicted_label"] == "Fraud":
            rc = f"{tx_t} ${amt:,.0f}: " + (" | ".join(reasons) if reasons else "Anomalous balance drain.")
            spoken = f"Critical fraud alert! {tx_t} of {int(amt):,} dollars blocked by A I agent."
            return rc, spoken
        return f"Normal {tx_t} (${amt:,.0f}): Intact sender and receiver balances.", ""

    @staticmethod
    def _explain_sqli(payload: dict[str, float], ml_res: dict[str, Any]) -> tuple[str, str]:
        qlen = payload.get("query_length", 0)
        qent = payload.get("query_entropy", 0)
        qkw  = payload.get("no_keyword", 0)
        qsq  = payload.get("no_single_quote", 0)
        qcm  = payload.get("no_comment", 0)
        if ml_res["predicted_label"] == "Malicious":
            rc = f"Malicious SQL payload: length={qlen:.0f}, entropy={qent:.2f}, keywords={qkw:.0f}, quotes={qsq:.0f}, comments={qcm:.0f}."
            spoken = "Critical SQL injection detected! Malicious query dropped and session blocked by A I agent."
            return rc, spoken
        return f"Clean SQL lookup: length={qlen:.0f}, entropy={qent:.2f}, quotes={qsq:.0f}.", ""

    @staticmethod
    def _explain_network(feats: dict[str, float], ml_res: dict[str, Any]) -> tuple[str, str]:
        syn  = feats.get("tcp_syn_sum", 0)
        arp  = feats.get("arp_request_sum", 0) + feats.get("arp_reply_sum", 0)
        dprt = feats.get("unique_dst_port_w_max", 0)
        flen = feats.get("frame_len_mean", 0)
        ttl  = feats.get("ip_ttl_mean", 0)
        fam  = ml_res.get("predicted_label", "Normal")
        if fam != "Normal" or ml_res.get("binary_prediction") == "Attack":
            rc = f"100-packet window matched {fam}: frame={flen:.1f}B, TTL={ttl:.1f}, SYN={syn:.0f}/100, ARP={arp:.0f}/100, ports={dprt:.0f}."
            spoken = f"Critical network intrusion! {fam.replace('-', ' ')} isolated by A I agent."
            return rc, spoken
        return f"Clean 100-packet window: frame={flen:.1f}B, TTL={ttl:.1f}, SYN={syn:.0f}.", ""

    # ------------------------------------------------------------------
    # Realistic Threat Spacing Gate (NEVER back-to-back sirens!)
    # ------------------------------------------------------------------
    def _should_emit_threat(self, force_threat: bool | None) -> bool:
        if force_threat is not None:
            return bool(force_threat)

        now_m = time.monotonic()
        elapsed = now_m - self._last_threat_monotonic if self._last_threat_monotonic > 0 else 999.0

        policy = {
            "realistic_bank": {"min_normals": 4, "min_gap_sec": 26.0, "prob": 0.35},
            "quiet_monitor":  {"min_normals": 7, "min_gap_sec": 45.0, "prob": 0.25},
            "attack_drill":   {"min_normals": 2, "min_gap_sec": 14.0, "prob": 0.65},
        }[self.mode]

        if self._normals_since_last_threat < policy["min_normals"] or elapsed < policy["min_gap_sec"]:
            return False
        # Guarantee we don't wait forever once min_normals + 2 have passed
        if self._normals_since_last_threat >= policy["min_normals"] + 2:
            return True
        return random.random() < policy["prob"]

    def process_one_event(
        self,
        domain_choice: str = "RANDOM",
        force_threat: bool | None = None,
        auto_block: bool | None = None,
    ) -> dict[str, Any]:
        """Sample a realistic event -> run real frozen ML -> write SQL Server -> AI Agent stops threats."""
        want_threat = self._should_emit_threat(force_threat)
        do_block = self.auto_block if auto_block is None else bool(auto_block)

        if domain_choice == "RANDOM":
            if want_threat:
                # Rotate threat domain cleanly (FRAUD -> SQLI -> NETWORK) so all 3 engines shine!
                dom = self._domain_rotation[self._threat_domain_idx % len(self._domain_rotation)]
                self._threat_domain_idx += 1
            else:
                dom = random.choice(["FRAUD", "FRAUD", "SQLI", "NETWORK"])
        else:
            dom = domain_choice.upper()

        now_dt = datetime.now(timezone.utc)
        ts_short = datetime.now().astimezone().strftime("%I:%M:%S %p")

        if dom == "FRAUD":
            if want_threat:
                tx_type = random.choice(["TRANSFER", "CASH_OUT"])
                amt = float(random.randint(48_000, 520_000))
                if random.random() < 0.78:
                    payload = {
                        "transaction_type": tx_type, "amount": amt,
                        "oldbalanceOrg": amt, "newbalanceOrig": 0.0,
                        "oldbalanceDest": 0.0, "newbalanceDest": 0.0, "mode": "dual_layer",
                    }
                else:
                    payload = {
                        "transaction_type": tx_type, "amount": amt,
                        "oldbalanceOrg": amt, "newbalanceOrig": None,
                        "oldbalanceDest": 0.0, "newbalanceDest": None, "mode": "dual_layer",
                    }
            else:
                tx_type = random.choice(["PAYMENT", "CASH_IN", "DEBIT", "TRANSFER"])
                old_o = float(random.randint(18_000, 140_000))
                amt = float(random.randint(75, min(6_500, int(old_o * 0.22))))
                old_d = float(random.randint(2_500, 48_000))
                new_o = old_o + amt if tx_type == "CASH_IN" else max(old_o - amt, 0.0)
                new_d = max(old_d - amt, 0.0) if tx_type == "CASH_IN" else old_d + amt
                payload = {
                    "transaction_type": tx_type, "amount": amt,
                    "oldbalanceOrg": old_o, "newbalanceOrig": new_o,
                    "oldbalanceDest": old_d, "newbalanceDest": new_d, "mode": "dual_layer",
                }
            ml_res = self.ml.predict_paysim(**payload)
            is_threat = ml_res["predicted_label"] == "Fraud"
            root_cause, spoken_short = self._explain_fraud(payload, ml_res)
            stop_cmd = f"BLOCK {payload['transaction_type']} (${payload['amount']:,.0f}) & FREEZE RECEIVER"
            sample_source = "Virtual Banking Gateway (PaySim Distribution)"
            payload_summary = f"{payload['transaction_type']} ${payload['amount']:,.0f} (Sender Old Bal: ${payload['oldbalanceOrg']:,.0f})"

        elif dom == "SQLI":
            if want_threat and self._sqli_attack_pool:
                payload = dict(random.choice(self._sqli_attack_pool))
            elif (not want_threat) and self._sqli_normal_pool:
                payload = dict(random.choice(self._sqli_normal_pool))
            else:
                payload = {
                    "no_letter": 48.0 if want_threat else 12.0, "no_digit": 8.0 if want_threat else 2.0,
                    "no_special_char": 10.0 if want_threat else 0.0, "no_keyword": 8.0 if want_threat else 1.0,
                    "query_length": 110.0 if want_threat else 16.0, "query_entropy": 4.38 if want_threat else 3.1,
                    "no_semicolon": 1.0 if want_threat else 0.0, "no_single_quote": 4.0 if want_threat else 0.0,
                    "no_double_quote": 0.0, "no_percentage": 2.0 if want_threat else 0.0,
                    "no_whitespace": 14.0 if want_threat else 2.0, "no_punctuation": 6.0 if want_threat else 0.0,
                    "no_logical_operator": 3.0 if want_threat else 0.0, "no_operator": 4.0 if want_threat else 0.0,
                    "no_or": 2.0 if want_threat else 0.0, "no_and": 1.0 if want_threat else 0.0,
                    "no_comment": 2.0 if want_threat else 0.0, "no_null_value": 1.0 if want_threat else 0.0,
                }
            ml_res = self.ml.predict_sqli(payload, policy="max_f1")
            is_threat = ml_res["predicted_label"] == "Malicious"
            root_cause, spoken_short = self._explain_sqli(payload, ml_res)
            stop_cmd = "DROP SQL QUERY, REVOKE SESSION & BLOCK CLIENT AT WAF"
            sample_source = "Virtual WAF Sensor (sqli_clean_dataset.parquet)"
            payload_summary = f"SQL Query: len={payload.get('query_length',0):.0f}, kw={payload.get('no_keyword',0):.0f}, quotes={payload.get('no_single_quote',0):.0f}"

        else:  # NETWORK
            if want_threat and self._net_attack_pool:
                true_cls, feats = random.choice(self._net_attack_pool)
            elif (not want_threat) and self._net_normal_pool:
                true_cls, feats = random.choice(self._net_normal_pool)
            else:
                true_cls = "SYN-Flood" if want_threat else "Normal"
                feats = {"frame_len_mean": 1380.0 if want_threat else 120.0, "ip_ttl_mean": 128.0 if want_threat else 64.0, "tcp_syn_sum": 95.0 if want_threat else 1.0}
            payload = {
                "sampled_class": true_cls,
                "frame_len_mean": round(feats.get("frame_len_mean", 0), 2),
                "ip_ttl_mean": round(feats.get("ip_ttl_mean", 0), 2),
                "tcp_syn_sum": round(feats.get("tcp_syn_sum", 0), 1),
                "arp_request_sum": round(feats.get("arp_request_sum", 0), 1),
            }
            ml_res = self.ml.predict_network(feats, policy="max_f1")
            is_threat = (ml_res["binary_prediction"] == "Attack") or (ml_res["predicted_label"] != "Normal")
            root_cause, spoken_short = self._explain_network(feats, ml_res)
            stop_cmd = f"QUARANTINE SOURCE VLAN & MITIGATE {ml_res['predicted_label']}"
            sample_source = f"Virtual Network Tap (LSNM2024 100-pkt window: {true_cls})"
            payload_summary = f"100-Pkt Window ({true_cls}): len={payload['frame_len_mean']}B, SYN={payload['tcp_syn_sum']}, ARP={payload['arp_request_sum']}"

        # Write EVERY live event to SQL Server sec.LivePredictions (real integration!)
        enriched_payload = {"input": payload, "root_cause": root_cause, "source": sample_source}
        live_event_id = self.db.log_live_prediction(
            domain=dom,
            task_name=ml_res["task_name"],
            model_name=ml_res["model_name"],
            model_version=ml_res["model_version"],
            predicted_label=ml_res["predicted_label"],
            risk_tier=ml_res["risk_tier"],
            recommended_action=stop_cmd if is_threat else ml_res["recommended_action"],
            score_value=ml_res["score_value"],
            score_type=ml_res["score_type"],
            threshold_used=ml_res["threshold_used"],
            input_payload=enriched_payload,
            auto_queue=False,
        )
        incident_id = f"INC-{dom}-{live_event_id or 0:05d}"

        action_id = None
        notif_status = {"email_status": "NOT_NEEDED", "telegram_status": "NOT_NEEDED"}
        if is_threat:
            act_status = "Executed" if do_block else "Proposed"
            act_res = self.db.create_action(
                dataset_domain=dom,
                reference_id=incident_id,
                proposed_action=stop_cmd[:78],
                severity=ml_res["risk_tier"],
                analyst_note=f"AUTO-STOPPED by SentinelBank AI Agent | {root_cause[:180]}" if do_block else f"Pending stop | {root_cause[:180]}",
                status=act_status,
            )
            action_id = act_res.get("action_id")
            op_status = "BLOCKED_BY_AI_AGENT" if do_block else "PENDING_ANALYST_STOP"
        else:
            op_status = "ALLOWED_NORMAL"

        record = {
            "incident_id": incident_id,
            "live_event_id": int(live_event_id or 0),
            "action_id": action_id,
            "domain": dom,
            "is_threat": is_threat,
            "predicted_label": ml_res["predicted_label"],
            "risk_tier": ml_res["risk_tier"],
            "score_value": ml_res["score_value"],
            "score_type": ml_res["score_type"],
            "threshold_used": ml_res["threshold_used"],
            "risk_gauge_pct": ml_res.get("risk_gauge_pct", 0.0),
            "model_name": ml_res["model_name"],
            "latency_ms": ml_res["latency_ms"],
            "operation_status": op_status,
            "stop_command": stop_cmd if is_threat else "ALLOW_OPERATION",
            "root_cause": root_cause,
            "spoken_alert": spoken_short,
            "sample_source": sample_source,
            "payload_summary": payload_summary,
            "input_payload": payload,
            "ml_verdict": ml_res,
            "playbook": PLAYBOOKS.get(dom, PLAYBOOKS["NETWORK"]),
            "timestamp_short": ts_short,
            "timestamp_utc": now_dt.isoformat(),
        }

        if is_threat:
            notif_status = self.notifier.dispatch_incident_alert(record, async_mode=True)
            record["kill_chain_alert"] = self._get_correlator().ingest_verdict(record)
        record["notifications"] = notif_status

        with self._lock:
            self.total_processed += 1
            if is_threat:
                self.threats_blocked += 1
                self.last_threat_event = record
                self._normals_since_last_threat = 0
                self._last_threat_monotonic = time.monotonic()
            else:
                self.normal_allowed += 1
                self._normals_since_last_threat += 1
            if live_event_id and int(live_event_id) > self.latest_event_id:
                self.latest_event_id = int(live_event_id)
            self.recent_events.append(record)

        return record

    def _get_correlator(self):
        if not hasattr(self, '_meta_correlator') or self._meta_correlator is None:
            from agents.meta_correlator import DecisionLevelMetaCorrelator
            self._meta_correlator = DecisionLevelMetaCorrelator(
                window_seconds=60.0,
                cooldown_seconds=25.0,
                notifier=getattr(self, 'notifier', None),
            )
        return self._meta_correlator

    def _loop(self) -> None:
        if self._stop_evt.wait(2.5):
            return
        while not self._stop_evt.is_set():
            try:
                self.process_one_event(domain_choice="RANDOM", force_threat=None)
            except Exception:
                pass
            if self._stop_evt.wait(max(2.0, self.interval_sec)):
                break

    def start(self, interval_sec: float | None = None, mode: str | None = None, auto_block: bool | None = None) -> dict[str, Any]:
        with self._lock:
            if interval_sec is not None:
                self.interval_sec = max(2.0, min(float(interval_sec), 60.0))
            if mode is not None:
                self.mode = self._normalize_mode(mode)
            if auto_block is not None:
                self.auto_block = bool(auto_block)
            if not self.running:
                self._stop_evt.clear()
                self.running = True
                self._thread = threading.Thread(target=self._loop, name="SentinelVirtualSensor", daemon=True)
                self._thread.start()
        return self.get_status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_evt.set()
            self.running = False
        return self.get_status()

    def get_status(self, since_event_id: int = 0) -> dict[str, Any]:
        with self._lock:
            events_list = list(self.recent_events)
            db_latest = self.db.get_latest_live_event_id()
            eff_latest = max(self.latest_event_id, db_latest)
            new_events = [e for e in events_list if int(e["live_event_id"]) > int(since_event_id)] if since_event_id > 0 else []
            new_threats = [e for e in new_events if e["is_threat"]]
            label_counts = Counter(e["predicted_label"] for e in events_list)
            domain_counts = Counter(e["domain"] for e in events_list)
            return {
                "running": self.running,
                "interval_sec": self.interval_sec,
                "mode": self.mode,
                "auto_block": self.auto_block,
                "total_processed": self.total_processed,
                "threats_blocked": self.threats_blocked,
                "kill_chains": self._get_correlator().get_summary(),
                "normal_allowed": self.normal_allowed,
                "latest_event_id": eff_latest,
                "pools_loaded": {
                    "sqli_normal": len(self._sqli_normal_pool),
                    "sqli_attack": len(self._sqli_attack_pool),
                    "network_normal": len(self._net_normal_pool),
                    "network_attacks_15_families": len(self._net_attack_pool),
                },
                "label_breakdown": dict(label_counts),
                "domain_breakdown": dict(domain_counts),
                "last_threat_event": self.last_threat_event,
                "new_events": new_events,
                "new_threats": new_threats,
                "recent_events": events_list[-40:][::-1],
                "notification_channels": self.notifier.get_public_status(),
            }
