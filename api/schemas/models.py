"""Pydantic v2 request and response schemas for SentinelBank FastAPI."""
from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


class SqliPredictRequest(BaseModel):
    """18 pre-engineered numeric SQL query features matching sqli_feature_dictionary.json."""
    no_letter: float = Field(12.0, ge=0)
    no_digit: float = Field(2.0, ge=0)
    no_special_char: float = Field(1.0, ge=0)
    no_keyword: float = Field(1.0, ge=0)
    query_length: float = Field(18.0, ge=0)
    query_entropy: float = Field(3.2, ge=0)
    no_semicolon: float = Field(0.0, ge=0)
    no_single_quote: float = Field(0.0, ge=0)
    no_double_quote: float = Field(0.0, ge=0)
    no_percentage: float = Field(0.0, ge=0)
    no_whitespace: float = Field(2.0, ge=0)
    no_punctuation: float = Field(1.0, ge=0)
    no_logical_operator: float = Field(0.0, ge=0)
    no_operator: float = Field(0.0, ge=0)
    no_or: float = Field(0.0, ge=0)
    no_and: float = Field(0.0, ge=0)
    no_comment: float = Field(0.0, ge=0)
    no_null_value: float = Field(0.0, ge=0)
    policy: Literal["max_f1", "low_fpr"] = "max_f1"
    log_event: bool = True


class PaySimPredictRequest(BaseModel):
    """Financial transfer payload supporting Before-Transfer (10/13) and After-Transfer (11) modes."""
    transaction_type: Literal["CASH_IN", "CASH_OUT", "DEBIT", "PAYMENT", "TRANSFER"] = "TRANSFER"
    amount: float = Field(..., ge=0)
    oldbalanceOrg: float = Field(..., ge=0)
    oldbalanceDest: float = Field(0.0, ge=0)
    newbalanceOrig: float | None = Field(None, ge=0)
    newbalanceDest: float | None = Field(None, ge=0)
    mode: Literal["sender_10", "pre_tx_13", "post_tx_11", "dual_layer"] = "dual_layer"
    log_event: bool = True


class NetworkPredictRequest(BaseModel):
    """Behavioral 100-packet window features (partial dicts are imputed safely via Pipeline median)."""
    features: dict[str, float] = Field(default_factory=dict)
    policy: Literal["max_f1", "low_fpr"] = "max_f1"
    log_event: bool = True


class ActionReviewRequest(BaseModel):
    status: Literal["Approved", "Rejected", "Executed"]
    analyst_note: str = Field("", max_length=350)


class AgentQueryRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=400)
    domain: Literal["ALL", "SQLI", "FRAUD", "NETWORK"] = "ALL"
    prediction_id: str | None = None


class CreateActionRequest(BaseModel):
    dataset_domain: Literal["SQLI", "FRAUD", "NETWORK"]
    reference_id: str = Field(..., min_length=1, max_length=60)
    proposed_action: str = Field(..., min_length=2, max_length=80)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    analyst_note: str = Field("", max_length=350)


class LiveIncidentRequest(BaseModel):
    """Real-time end-to-end attack/fraud simulation with AI SOC Agent interception."""
    scenario: Literal[
        "fraud_account_drain",
        "fraud_normal_payment",
        "sqli_critical_injection",
        "sqli_normal_query",
        "network_syn_flood",
        "network_mitm_arp",
        "network_normal_traffic",
    ] = "fraud_account_drain"
    auto_block: bool = True
    # Optional custom overrides for live interactive demonstrations
    custom_amount: float | None = Field(None, ge=0)
    custom_old_orig: float | None = Field(None, ge=0)
    custom_new_orig: float | None = Field(None, ge=0)
    custom_old_dest: float | None = Field(None, ge=0)
    custom_new_dest: float | None = Field(None, ge=0)
    custom_sqli_length: float | None = Field(None, ge=0)
    custom_sqli_keywords: float | None = Field(None, ge=0)
    custom_sqli_quotes: float | None = Field(None, ge=0)


class StreamTickRequest(BaseModel):
    """Trigger one autonomous real-time traffic event scored by real frozen ML models."""
    auto_block: bool = True
    bias_threat: bool = True


class ChatRequest(BaseModel):
    """Interactive Voice-Enabled AI SOC Copilot chat request."""
    message: str = Field(..., min_length=1, max_length=600)
    domain: Literal["ALL", "SQLI", "FRAUD", "NETWORK"] = "ALL"
    auto_execute: bool = True
    last_incident_id: str | None = None


class StreamControlRequest(BaseModel):
    interval_sec: float = Field(5.0, ge=2.0, le=60.0)
    mode: Literal["realistic_bank", "quiet_monitor", "attack_drill", "balanced", "attack_wave", "normal_ops"] = "realistic_bank"
    auto_block: bool = True


class StreamInjectRequest(BaseModel):
    domain: Literal["RANDOM", "FRAUD", "SQLI", "NETWORK"] = "RANDOM"
    force_threat: bool | None = None
    auto_block: bool = True


class NotificationConfigRequest(BaseModel):
    smtp_host: str = Field("smtp.gmail.com", max_length=120)
    smtp_port: int = Field(587, ge=1, le=65535)
    smtp_user: str = Field("", max_length=160)
    smtp_password: str = Field("", max_length=200)
    alert_email_to: str = Field("", max_length=200)
    telegram_bot_token: str = Field("", max_length=200)
    telegram_chat_id: str = Field("", max_length=80)
    enable_email: bool = True
    enable_telegram: bool = True


class TestNotificationRequest(BaseModel):
    channel: Literal["EMAIL", "TELEGRAM", "BOTH"] = "BOTH"
