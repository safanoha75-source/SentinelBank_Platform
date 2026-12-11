"""
Real Email (SMTP) & Telegram Bot Notification Service for SentinelBank.
Configured automatically from .env or updated dynamically via REST API.
Every alert dispatch (SENT, DRY_RUN_LOGGED, or FAILED) is audited in SQL Server ops.NotificationLog.
"""
from __future__ import annotations

import os
import smtplib
import threading
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any

import requests

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

from api.services.db_service import SentinelDBService


class SentinelNotificationService:
    """Non-blocking real Email (SMTP) + Telegram Bot dispatcher with SQL Server audit trail."""

    def __init__(self, db: SentinelDBService, root: Path) -> None:
        self.db = db
        self.root = root
        self._lock = threading.Lock()
        self.config: dict[str, Any] = {
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_user": "",
            "smtp_password": "",
            "alert_email_to": "",
            "telegram_bot_token": "",
            "telegram_chat_id": "",
            "enable_email": True,
            "enable_telegram": True,
        }
        self._load_from_env()
        self.db.ensure_notification_table()

    def _load_from_env(self) -> None:
        if load_dotenv is not None and (self.root / ".env").is_file():
            load_dotenv(self.root / ".env", override=False)
        self.config["smtp_host"] = os.getenv("SMTP_HOST", self.config["smtp_host"]).strip()
        try:
            self.config["smtp_port"] = int(os.getenv("SMTP_PORT", str(self.config["smtp_port"])))
        except ValueError:
            self.config["smtp_port"] = 587
        self.config["smtp_user"]          = os.getenv("SMTP_USER", "").strip()
        self.config["smtp_password"]      = os.getenv("SMTP_PASSWORD", "").strip()
        self.config["alert_email_to"]     = os.getenv("ALERT_EMAIL_TO", "").strip()
        self.config["telegram_bot_token"] = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        self.config["telegram_chat_id"]   = os.getenv("TELEGRAM_CHAT_ID", "").strip()

    def get_public_status(self) -> dict[str, Any]:
        with self._lock:
            email_ready = bool(self.config["smtp_user"] and self.config["smtp_password"] and self.config["alert_email_to"])
            tg_ready    = bool(self.config["telegram_bot_token"] and self.config["telegram_chat_id"])
            return {
                "email_configured": email_ready,
                "email_enabled": bool(self.config["enable_email"]),
                "smtp_host": self.config["smtp_host"],
                "smtp_port": self.config["smtp_port"],
                "smtp_user": self.config["smtp_user"],
                "alert_email_to": self.config["alert_email_to"],
                "telegram_configured": tg_ready,
                "telegram_enabled": bool(self.config["enable_telegram"]),
                "telegram_chat_id": self.config["telegram_chat_id"],
                "telegram_token_masked": (self.config["telegram_bot_token"][:8] + "..." if self.config["telegram_bot_token"] else ""),
            }

    def update_config(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            for k in ("smtp_host", "smtp_port", "smtp_user", "alert_email_to", "telegram_chat_id", "enable_email", "enable_telegram"):
                if k in updates and updates[k] is not None:
                    self.config[k] = updates[k]
            # Only overwrite secrets if a non-empty value is supplied
            if updates.get("smtp_password"):
                self.config["smtp_password"] = str(updates["smtp_password"]).strip()
            if updates.get("telegram_bot_token"):
                self.config["telegram_bot_token"] = str(updates["telegram_bot_token"]).strip()
        return self.get_public_status()

    def _send_email_sync(self, incident_id: str, domain: str, severity: str, subject: str, body_text: str, body_html: str) -> dict[str, Any]:
        with self._lock:
            cfg = dict(self.config)
        recipient = cfg["alert_email_to"] or "soc-analyst@sentinelbank.local"
        if not (cfg["enable_email"] and cfg["smtp_user"] and cfg["smtp_password"] and cfg["alert_email_to"]):
            self.db.log_notification(
                incident_id, domain, "EMAIL", recipient, severity, "DRY_RUN_LOGGED",
                subject, body_text[:1500], "SMTP credentials not configured in .env or Settings UI",
            )
            return {"channel": "EMAIL", "status": "DRY_RUN_LOGGED", "recipient": recipient}

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = cfg["smtp_user"]
            msg["To"] = cfg["alert_email_to"]
            msg.attach(MIMEText(body_text, "plain", "utf-8"))
            msg.attach(MIMEText(body_html, "html", "utf-8"))

            with smtplib.SMTP(cfg["smtp_host"], int(cfg["smtp_port"]), timeout=10) as server:
                server.ehlo()
                server.starttls()
                server.login(cfg["smtp_user"], cfg["smtp_password"])
                server.sendmail(cfg["smtp_user"], [cfg["alert_email_to"]], msg.as_string())

            self.db.log_notification(incident_id, domain, "EMAIL", cfg["alert_email_to"], severity, "SENT", subject, body_text[:1500], "")
            return {"channel": "EMAIL", "status": "SENT", "recipient": cfg["alert_email_to"]}
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            self.db.log_notification(incident_id, domain, "EMAIL", cfg["alert_email_to"], severity, "FAILED", subject, body_text[:1500], err)
            return {"channel": "EMAIL", "status": "FAILED", "recipient": cfg["alert_email_to"], "error": err}

    def _send_telegram_sync(self, incident_id: str, domain: str, severity: str, subject: str, tg_message: str) -> dict[str, Any]:
        with self._lock:
            cfg = dict(self.config)
        chat_id = cfg["telegram_chat_id"] or "unconfigured_chat"
        if not (cfg["enable_telegram"] and cfg["telegram_bot_token"] and cfg["telegram_chat_id"]):
            self.db.log_notification(
                incident_id, domain, "TELEGRAM", chat_id, severity, "DRY_RUN_LOGGED",
                subject, tg_message[:1500], "Telegram Bot Token / Chat ID not configured in .env or Settings UI",
            )
            return {"channel": "TELEGRAM", "status": "DRY_RUN_LOGGED", "recipient": chat_id}

        try:
            url = f"https://api.telegram.org/bot{cfg['telegram_bot_token']}/sendMessage"
            resp = requests.post(
                url,
                json={"chat_id": cfg["telegram_chat_id"], "text": tg_message, "parse_mode": "HTML"},
                timeout=8,
            )
            if resp.status_code == 200 and resp.json().get("ok"):
                self.db.log_notification(incident_id, domain, "TELEGRAM", chat_id, severity, "SENT", subject, tg_message[:1500], "")
                return {"channel": "TELEGRAM", "status": "SENT", "recipient": chat_id}
            err = f"HTTP {resp.status_code}: {resp.text[:200]}"
            self.db.log_notification(incident_id, domain, "TELEGRAM", chat_id, severity, "FAILED", subject, tg_message[:1500], err)
            return {"channel": "TELEGRAM", "status": "FAILED", "recipient": chat_id, "error": err}
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            self.db.log_notification(incident_id, domain, "TELEGRAM", chat_id, severity, "FAILED", subject, tg_message[:1500], err)
            return {"channel": "TELEGRAM", "status": "FAILED", "recipient": chat_id, "error": err}

    def dispatch_incident_alert(self, incident: dict[str, Any], async_mode: bool = True) -> dict[str, Any]:
        """Format and dispatch real Email + Telegram alerts with domain-aware metrics and Email cooldown."""
        import os as _os

        inc_id     = str(incident.get("incident_id", "INC-00000"))
        domain     = str(incident.get("domain", "SOC"))
        ml_v       = incident.get("ml_verdict", {})
        severity   = str(ml_v.get("risk_tier", "HIGH"))
        label      = str(ml_v.get("predicted_label", "Threat"))
        score      = ml_v.get("score_value", 0)
        thr        = ml_v.get("threshold_used", 0)
        score_type = str(ml_v.get("score_type", "Score"))
        gauge      = ml_v.get("risk_gauge_pct")
        fam_conf   = ml_v.get("family_confidence")
        guard_used = bool(ml_v.get("protocol_guard_applied", False))
        raw_lbl    = ml_v.get("raw_model_predicted_label")
        stop_cmd   = str(incident.get("stop_command", "Operation Blocked"))
        root_c     = str(incident.get("root_cause", "Anomalous behavioral signature exceeded frozen ML threshold."))
        act_id     = incident.get("action_id")
        now_str    = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        # Domain-aware metric formatting (no confusion between Raw Margin & [0,1] Probability)
        if "margin" in score_type.lower() or domain.upper() == "FRAUD":
            g_txt = f" | Gauge: {gauge}%" if gauge is not None else ""
            metric_plain = f"Raw Margin: {score} vs Frozen Thr: {thr}{g_txt} (Log-Odds)"
            metric_tg    = f"Raw Margin: <code>{score}</code> (Thr: <code>{thr}</code>{g_txt})"
        elif domain.upper() == "NETWORK":
            f_plain = f" | Family Conf: {fam_conf}" if fam_conf is not None else ""
            f_tg    = f" | Family Conf: <code>{fam_conf}</code>" if fam_conf is not None else ""
            g_flag  = f" [L2 Guard from {raw_lbl}]" if guard_used else ""
            metric_plain = f"Bin Prob: {score} vs Thr: {thr}{f_plain}{g_flag}"
            metric_tg    = f"Bin Prob: <code>{score}</code> (Thr: <code>{thr}</code>){f_tg}{g_flag}"
        else:
            metric_plain = f"Prob: {score} vs Frozen Thr: {thr}"
            metric_tg    = f"Prob: <code>{score}</code> (Thr: <code>{thr}</code>)"

        subject = f"[SENTINELBANK {severity}] {domain}: {label} STOPPED ({inc_id})"
        body_text = (
            f"SENTINELBANK AUTONOMOUS SOC ALERT\n"
            f"==================================================\n"
            f"Incident ID    : {inc_id}\n"
            f"Timestamp      : {now_str}\n"
            f"Domain         : {domain}\n"
            f"Threat Verdict : {label} (Severity: {severity})\n"
            f"ML Model       : {ml_v.get('model_name')} ({ml_v.get('model_version')})\n"
            f"Score Metrics  : {metric_plain}\n"
            f"Root Cause     : {root_c}\n"
            f"Agent Action   : {stop_cmd}\n"
            f"SQL Action ID  : #{act_id} (Status: {incident.get('operation_status')})\n"
        )
        body_html = f"""
        <div style="font-family:Segoe UI,Arial,sans-serif;background:#0a0f1d;color:#f1f5f9;padding:20px;border-radius:10px;border:2px solid #ff2e55;">
          <h2 style="color:#ff2e55;margin-top:0;">SENTINELBANK AUTONOMOUS SOC ALERT -- {severity}</h2>
          <p><b>Incident:</b> {inc_id} | <b>Domain:</b> {domain} | <b>Time:</b> {now_str}</p>
          <p><b>Detected Threat:</b> <span style="color:#fbbf24;font-weight:bold;">{label}</span> ({metric_plain})</p>
          <p><b>Root-Cause Analysis:</b> {root_c}</p>
          <div style="background:#052e16;border-left:4px solid #10b981;padding:12px;margin-top:12px;color:#a7f3d0;">
            <b>OPERATION STOPPED BY AI AGENT:</b> {stop_cmd} (SQL Server ops.ActionQueue #{act_id})
          </div>
        </div>
        """
        tg_msg = (
            f"<b>SENTINELBANK {severity} ALERT</b>\n"
            f"<b>Incident:</b> <code>{inc_id}</code> ({domain})\n"
            f"<b>Threat:</b> <b>{label}</b> | {metric_tg}\n"
            f"<b>Root Cause:</b> {root_c}\n"
            f"<b>AI Agent Status:</b> <b>STOPPED &amp; BLOCKED</b>\n"
            f"<b>Action:</b> {stop_cmd} (SQL Action #{act_id})"
        )

        # Per-domain Email rate-limit protection (default 60s); Telegram stays instant
        if not hasattr(self, "_last_email_ts"):
            self._last_email_ts = {}
        st = self.get_public_status()
        cooldown_sec = int(_os.getenv("EMAIL_COOLDOWN_SECONDS", "60") or "60")
        email_throttled = False
        if st["email_configured"] and cooldown_sec > 0:
            now_ts = datetime.now(timezone.utc).timestamp()
            if (now_ts - self._last_email_ts.get(domain, 0.0)) < cooldown_sec:
                email_throttled = True
            else:
                self._last_email_ts[domain] = now_ts

        def _worker():
            if not email_throttled:
                self._send_email_sync(inc_id, domain, severity, subject, body_text, body_html)
            self._send_telegram_sync(inc_id, domain, severity, subject, tg_msg)

        if async_mode:
            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            return {
                "email_status": "COOLDOWN_SKIPPED" if email_throttled else ("DISPATCHING" if st["email_configured"] else "DRY_RUN_LOGGED"),
                "telegram_status": "DISPATCHING" if st["telegram_configured"] else "DRY_RUN_LOGGED",
            }
        r_e = {"channel": "EMAIL", "status": "COOLDOWN_SKIPPED"} if email_throttled else self._send_email_sync(inc_id, domain, severity, subject, body_text, body_html)
        r_t = self._send_telegram_sync(inc_id, domain, severity, subject, tg_msg)
        return {"email": r_e, "telegram": r_t}

    def send_test(self, channel: str = "BOTH") -> dict[str, Any]:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        subj = "[SENTINELBANK TEST] Autonomous SOC Alert Channel Verification"
        txt  = f"SentinelBank Alert Channel Test succeeded at {now_str}. Real-time Fraud, SQLi, and Network alerts are active."
        html = f"<div style='background:#0c1220;color:#e2e8f0;padding:16px;border-left:4px solid #00e5ff;'><h3>SentinelBank Alert Channel Verified</h3><p>{txt}</p></div>"
        tg   = f"<b>SENTINELBANK ALERT TEST</b>\nConnection verified at <code>{now_str}</code>.\nReal-time Fraud, SQLi, and Network interceptions will arrive here."
        out: dict[str, Any] = {}
        if channel in ("EMAIL", "BOTH"):
            out["email"] = self._send_email_sync("TEST-NOTIF", "SYSTEM", "LOW", subj, txt, html)
        if channel in ("TELEGRAM", "BOTH"):
            out["telegram"] = self._send_telegram_sync("TEST-NOTIF", "SYSTEM", "LOW", subj, tg)
        return out
