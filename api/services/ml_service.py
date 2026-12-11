"""
Real-time ML Inference Engine for SentinelBank FastAPI.
Loads frozen artifacts from models/sqli, models/paysim, and models/network with zero leakage.
"""
from __future__ import annotations

import json
import math
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

try:
    import lightgbm as lgb
except ImportError:
    lgb = None

ROOT = Path(__file__).resolve().parents[2]
TRANSACTION_TYPES = ("CASH_IN", "CASH_OUT", "DEBIT", "PAYMENT", "TRANSFER")


class SentinelMLService:
    """Lazy-loading multi-domain model server with strict frozen-threshold enforcement."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or ROOT
        self._sqli_bundle: dict[str, Any] | None = None
        self._paysim_reg: dict[str, Any] | None = None
        self._paysim_boosters: dict[str, Any] = {}
        self._net_bin_bundle: dict[str, Any] | None = None
        self._net_multi_bundle: dict[str, Any] | None = None

    # ------------------------------------------------------------------
    # SQLI Live Scoring (18 Engineered Numeric Features)
    # ------------------------------------------------------------------
    def _load_sqli(self) -> dict[str, Any]:
        if self._sqli_bundle is None:
            p = self.root / "models" / "sqli" / "sqli_best_pipeline_v1.joblib"
            if not p.is_file():
                raise FileNotFoundError(f"SQLI model artifact missing: {p}")
            self._sqli_bundle = joblib.load(p)
        return self._sqli_bundle

    def predict_sqli(self, payload: dict[str, Any], policy: str = "max_f1") -> dict[str, Any]:
        t0 = time.perf_counter()
        bundle = self._load_sqli()
        pipe = bundle["pipeline"]
        fnames: list[str] = bundle["feature_names"]
        row_df = pd.DataFrame([{f: float(payload.get(f, 0.0)) for f in fnames}])

        pos_idx = list(pipe.named_steps["clf"].classes_).index(1)
        prob = float(pipe.predict_proba(row_df)[0, pos_idx])

        alt = bundle.get("alternative_thresholds", {})
        thr = float(alt.get("low_fpr_threshold", bundle["frozen_threshold"])) if policy == "low_fpr" else float(bundle["frozen_threshold"])
        is_malicious = prob >= thr

        if prob >= max(thr, 0.80):
            tier, action = "CRITICAL", "Block Query & Alert SOC"
        elif is_malicious:
            tier, action = "HIGH", "Block Query & Quarantine Session"
        elif prob >= thr * 0.5:
            tier, action = "MEDIUM", "Log & Rate-Limit Client"
        else:
            tier, action = "LOW", "Allow Query Execution"

        return {
            "domain": "SQLI",
            "task_name": "Binary",
            "model_name": bundle["model_name"],
            "model_version": bundle["model_version"],
            "predicted_label": "Malicious" if is_malicious else "Normal",
            "score_value": round(prob, 6),
            "score_type": "Probability",
            "threshold_used": round(thr, 6),
            "policy_used": policy,
            "risk_gauge_pct": round(prob * 100.0, 2),
            "risk_tier": tier,
            "recommended_action": action,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    # ------------------------------------------------------------------
    # PaySim Fraud Live Scoring (Stage 2 Pre-Tx 10/13 & Stage 3 Post-Tx 11)
    # ------------------------------------------------------------------
    def _load_paysim_registry(self) -> dict[str, Any]:
        if self._paysim_reg is None:
            p = self.root / "models" / "paysim" / "paysim_model_registry_v1.json"
            if not p.is_file():
                raise FileNotFoundError(f"PaySim registry missing: {p}")
            self._paysim_reg = json.loads(p.read_text(encoding="utf-8"))
        return self._paysim_reg

    def _get_paysim_booster(self, model_label: str):
        if model_label not in self._paysim_boosters:
            if lgb is None:
                raise RuntimeError("lightgbm is not installed.")
            reg = self._load_paysim_registry()
            meta = reg["models"][model_label]
            art_p = Path(meta["artifact_path"])
            if not art_p.is_file():
                art_p = self.root / "models" / "paysim" / art_p.name
            self._paysim_boosters[model_label] = lgb.Booster(model_file=str(art_p))
        return self._paysim_boosters[model_label]

    @staticmethod
    def _paysim_type_vec(tx_type: str) -> list[float]:
        return [1.0 if tx_type == t else 0.0 for t in TRANSACTION_TYPES]

    @staticmethod
    def _margin_to_gauge(raw_score: float, threshold: float) -> float:
        """Convert raw margin relative to frozen threshold into a 0-100 display gauge (NOT a calibrated probability)."""
        z = (raw_score - threshold) / max(abs(threshold) * 0.35, 1.5)
        z = max(-20.0, min(20.0, z))
        return round(100.0 / (1.0 + math.exp(-z)), 2)

    def predict_paysim(
        self,
        transaction_type: str,
        amount: float,
        oldbalanceOrg: float,
        oldbalanceDest: float = 0.0,
        newbalanceOrig: float | None = None,
        newbalanceDest: float | None = None,
        mode: str = "dual_layer",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        reg = self._load_paysim_registry()
        tvec = self._paysim_type_vec(transaction_type)

        amt = max(float(amount), 0.0)
        old_o = max(float(oldbalanceOrg), 0.0)
        old_d = max(float(oldbalanceDest), 0.0)

        x_s10 = np.array([[
            math.log1p(amt), math.log1p(old_o), 1.0 if old_o == 0.0 else 0.0,
            math.log1p(amt / (old_o + 1.0)), 1.0 if amt >= old_o else 0.0, *tvec
        ]], dtype=np.float32)

        x_p13 = np.array([[
            math.log1p(amt), math.log1p(old_o), 1.0 if old_o == 0.0 else 0.0,
            math.log1p(amt / (old_o + 1.0)), 1.0 if amt >= old_o else 0.0,
            math.log1p(old_d), 1.0 if old_d == 0.0 else 0.0,
            math.log1p(amt / (old_d + 1.0)), *tvec
        ]], dtype=np.float32)

        stage_outputs: dict[str, Any] = {}

        def _score_model(label: str, X: np.ndarray) -> dict[str, Any]:
            meta = reg["models"][label]
            booster = self._get_paysim_booster(label)
            raw_val = float(booster.predict(X, raw_score=True)[0])
            thr = float(meta["frozen_threshold"])
            is_fraud = raw_val >= thr
            return {
                "model_name": label,
                "stage": meta["stage"],
                "raw_score": round(raw_val, 6),
                "score_type": "RAW_SCORE_UNCALIBRATED",
                "frozen_threshold": round(thr, 6),
                "predicted_label": "Fraud" if is_fraud else "Normal",
                "risk_gauge_pct": self._margin_to_gauge(raw_val, thr),
            }

        if mode in ("sender_10", "dual_layer"):
            stage_outputs["sender_10"] = _score_model("LGBM Sender-Only (10)", x_s10)
        if mode in ("pre_tx_13", "dual_layer"):
            stage_outputs["pre_tx_13"] = _score_model("LGBM Pre-Tx (13)", x_p13)

        if mode in ("post_tx_11", "dual_layer") and (newbalanceOrig is not None and newbalanceDest is not None):
            new_o = max(float(newbalanceOrig), 0.0)
            new_d = max(float(newbalanceDest), 0.0)
            o_err = old_o - amt - new_o
            d_err = old_d + amt - new_d
            x_p11 = np.array([[
                math.log1p(amt),
                1.0 if (old_o > 0.0 and new_o == 0.0) else 0.0,
                math.copysign(math.log1p(abs(o_err)), o_err) if o_err != 0 else 0.0,
                math.copysign(math.log1p(abs(d_err)), d_err) if d_err != 0 else 0.0,
                1.0 if abs(o_err) > 0.01 else 0.0,
                1.0 if abs(d_err) > 0.01 else 0.0,
                *tvec,
            ]], dtype=np.float32)
            stage_outputs["post_tx_11"] = _score_model("LGBM Post-Tx Full (11)", x_p11)

        # Determine primary decision according to requested mode
        if mode == "post_tx_11" and "post_tx_11" in stage_outputs:
            primary = stage_outputs["post_tx_11"]
            task_name = "PostTx_Full11"
        elif mode == "pre_tx_13":
            primary = stage_outputs["pre_tx_13"]
            task_name = "PreTx_IntraBank13"
        elif mode == "sender_10":
            primary = stage_outputs["sender_10"]
            task_name = "PreTx_Sender10"
        else:
            # dual_layer: prefer post_tx_11 if post balances were supplied, else pre_tx_13/sender_10
            if "post_tx_11" in stage_outputs:
                primary = stage_outputs["post_tx_11"]
                task_name = "DualLayer_PostAudit"
            else:
                primary = stage_outputs["pre_tx_13"]
                task_name = "DualLayer_PreTx"

        is_pos = primary["predicted_label"] == "Fraud"
        and_agree = (
            "sender_10" in stage_outputs
            and "pre_tx_13" in stage_outputs
            and stage_outputs["sender_10"]["predicted_label"] == "Fraud"
            and stage_outputs["pre_tx_13"]["predicted_label"] == "Fraud"
        )

        if "post_tx_11" in stage_outputs and stage_outputs["post_tx_11"]["predicted_label"] == "Fraud":
            tier, action = "CRITICAL", "Freeze Receiver Account & Escalate SOC"
        elif and_agree or (is_pos and primary["risk_gauge_pct"] >= 75.0):
            tier, action = "HIGH", "Block Transfer Before Settlement"
        elif is_pos or primary["risk_gauge_pct"] >= 45.0:
            tier, action = "MEDIUM", "Challenge via OTP / Customer Callback"
        else:
            tier, action = "LOW", "Approve Transfer"

        return {
            "domain": "FRAUD",
            "task_name": task_name,
            "model_name": primary["model_name"],
            "model_version": reg["model_version"],
            "predicted_label": primary["predicted_label"],
            "score_value": primary["raw_score"],
            "score_type": primary["score_type"],
            "threshold_used": primary["frozen_threshold"],
            "risk_gauge_pct": primary["risk_gauge_pct"],
            "risk_tier": tier,
            "recommended_action": action,
            "pre_tx_and_agreement": and_agree,
            "stages": stage_outputs,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "note": "ScoreValue is an uncalibrated raw LightGBM margin, not a calibrated probability.",
        }

    # ------------------------------------------------------------------
    # LSNM2024 Network Live Scoring (Binary Gate + 16-Class Threat Family)
    # ------------------------------------------------------------------
    def _load_network(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if self._net_bin_bundle is None:
            bp = self.root / "models" / "network" / "network_binary_best_pipeline_v1.joblib"
            mp = self.root / "models" / "network" / "network_multiclass_best_pipeline_v1.joblib"
            if not bp.is_file() or not mp.is_file():
                raise FileNotFoundError(f"Network model artifacts missing under {bp.parent}")
            self._net_bin_bundle = joblib.load(bp)
            self._net_multi_bundle = joblib.load(mp)
        return self._net_bin_bundle, self._net_multi_bundle

    def predict_network(self, features: dict[str, float], policy: str = "max_f1") -> dict[str, Any]:
        t0 = time.perf_counter()
        bin_b, mul_b = self._load_network()
        fnames: list[str] = bin_b["feature_names"]
        row_df = pd.DataFrame([{f: float(features[f]) if f in features and features[f] is not None else np.nan for f in fnames}])

        # 1. Binary Gate
        bin_pipe = bin_b["pipeline"]
        pos_idx = list(bin_pipe.named_steps["clf"].classes_).index(1)
        att_prob = float(bin_pipe.predict_proba(row_df)[0, pos_idx])
        thr = float(bin_b["frozen_low_fpr_threshold"]) if policy == "low_fpr" else float(bin_b["frozen_max_f1_threshold"])
        is_attack = att_prob >= thr

        # 2. Multiclass 16-Family Threat Classifier
        mul_pipe = mul_b["pipeline"]
        classes: list[str] = mul_b["classes"]
        m_probs = mul_pipe.predict_proba(row_df)[0]
        top_idx = np.argsort(m_probs)[::-1][:3]
        top3 = [{"attack_family": classes[int(i)], "probability": round(float(m_probs[int(i)]), 6)} for i in top_idx]
        raw_pred_family = top3[0]["attack_family"]
        pred_family = raw_pred_family
        family_conf = top3[0]["probability"]
        protocol_guard_applied = False

        # Layer-2 Physical Protocol Sanity Guard (ARP has no IP TTL and no UDP payload)
        ttl_mean = float(features.get("ip_ttl_mean") or 0.0)
        arp_total = float(features.get("arp_request_sum") or 0.0) + float(features.get("arp_reply_sum") or 0.0)
        udp_len = float(features.get("udp_len_mean") or 0.0)
        if is_attack and ttl_mean <= 0.1 and arp_total >= 80.0 and udp_len <= 0.1 and pred_family != "MITM-ARP-Spoofing":
            pred_family = "MITM-ARP-Spoofing"
            protocol_guard_applied = True

        if is_attack and pred_family != "Normal":
            tier = "CRITICAL" if pred_family in {"MITM-ARP-Spoofing", "SYN-Flood", "DDoS-RAW", "DDoS-UDP", "DoS", "Remote-Code-Execution"} else "HIGH"
            action = f"Isolate Source Flow & Mitigate {pred_family}"
        elif is_attack or pred_family != "Normal":
            tier, action = "MEDIUM", "Deep-Packet Inspection & Rate Limit"
        else:
            tier, action = "LOW", "Allow Network Traffic"

        return {
            "domain": "NETWORK",
            "task_name": "DualTask_Binary_and_Multiclass",
            "model_name": f"{bin_b['model_name']} + {mul_b['model_name']}",
            "model_version": bin_b["model_version"],
            "binary_prediction": "Attack" if is_attack else "Normal",
            "binary_attack_probability": round(att_prob, 6),
            "binary_threshold_used": round(thr, 6),
            "predicted_label": pred_family,
            "raw_model_predicted_label": raw_pred_family,
            "protocol_guard_applied": protocol_guard_applied,
            "score_value": round(att_prob, 6),
            "score_type": "Binary_Probability",
            "family_confidence": family_conf,
            "threshold_used": round(thr, 6),
            "top3_families": top3,
            "risk_gauge_pct": round(att_prob * 100.0, 2),
            "risk_tier": tier,
            "recommended_action": action,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }
