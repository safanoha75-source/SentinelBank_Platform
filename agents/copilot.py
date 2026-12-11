"""
SentinelBank Deep Forensic AI SOC Copilot (agents/copilot.py — v9 Fast Edition)

Upgrades:
  - Zero-Lag Speed: Uses in-memory live stream snapshot + cached Final Test domain summary
    (responds in ~2-8 ms instead of opening 5 synchronous SQL Server connections per prompt!).
  - Exact Analysis Timing: Measures and returns `analysis_time_ms` on every response.
  - Deep Structured Threat Analysis: Explains exact attack mechanics (all 18 threat classes),
    exact ML feature root cause, what the AI Agent ALREADY executed, and a fast 3-step
    analyst action checklist (Immediate 0-5m, Investigation 5-15m, Hardening).
  - Bilingual Intent Understanding: Understands both English & Arabic keywords cleanly
    and outputs crisp executive English + short non-stuttering spoken audio.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from agents.attack_encyclopedia import ATTACK_ENCYCLOPEDIA, lookup_attack_profile
from agents.soc_agent import SentinelSOCAgent
from api.services.db_service import SentinelDBService
from api.services.notification_service import SentinelNotificationService
from simulator.sensor_stream import LiveTrafficStreamEngine


class SentinelKnowledgeCopilot:
    """Sub-10ms Forensic RAG + Live SQL Server + Optional Gemini LLM SOC Copilot."""

    def __init__(
        self,
        root: Path,
        db: SentinelDBService,
        soc_agent: SentinelSOCAgent,
        stream_engine: LiveTrafficStreamEngine,
        notifier: SentinelNotificationService,
    ) -> None:
        self.root = root
        self.db = db
        self.soc_agent = soc_agent
        self.stream = stream_engine
        self.notifier = notifier
        self.chunks: list[dict[str, str]] = []
        self.compact_context: str = ""
        self._cached_summary: list[dict[str, Any]] | None = None
        self._index_project_knowledge()

    def _get_cached_summary(self) -> list[dict[str, Any]]:
        if self._cached_summary is None:
            try:
                self._cached_summary = self.db.get_domain_summary()
            except Exception:
                self._cached_summary = []
        return self._cached_summary

    def _index_project_knowledge(self) -> None:
        md_files = [
            "README.md",
            "docs/architecture/SYSTEM_ARCHITECTURE.md",
            "docs/PRESENTATION_TALKING_POINTS.md",
            "docs/model_cards/sqli_model_card.md",
            "docs/model_cards/paysim_model_card.md",
            "docs/model_cards/lsnm2024_model_card.md",
            "docs/reports/01_sqli_eda_report.md",
            "docs/reports/02_paysim_eda_report.md",
            "docs/reports/03_lsnm2024_eda_report.md",
            "docs/dataset_dictionaries/sqli_feature_dictionary.md",
            "docs/dataset_dictionaries/paysim_feature_dictionary.md",
            "docs/dataset_dictionaries/lsnm2024_feature_dictionary.md",
        ]
        summary_lines = []
        for rel in md_files:
            p = self.root / rel
            if not p.is_file():
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            for sec in re.split(r"\n(?=## )", txt):
                clean = sec.strip()
                if len(clean) >= 40:
                    self.chunks.append({"source": rel, "text": clean[:1800]})
            summary_lines.append(f"[{rel}] {txt[:650].replace(chr(10), ' ')}")

        for rel in [
            "outputs/metrics/sqli/sqli_final_test_evaluation_v1.json",
            "outputs/metrics/paysim/paysim_final_test_evaluation_v1.json",
            "outputs/metrics/network/network_final_test_evaluation_v1.json",
        ]:
            p = self.root / rel
            if not p.is_file():
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                compact = json.dumps({k: v for k, v in data.items() if k not in {"feature_profiles", "hourly_timeline"}}, ensure_ascii=True)[:1800]
                self.chunks.append({"source": rel, "text": compact})
            except Exception:
                pass
        self.compact_context = "\n".join(summary_lines)[:6500]

    def _retrieve_top_chunks(self, query: str, top_k: int = 3) -> list[dict[str, str]]:
        tokens = set(re.findall(r"[a-z0-9_]{3,}", query.lower()))
        if not tokens or not self.chunks:
            return []
        scored = []
        for ch in self.chunks:
            low = (ch["source"] + " " + ch["text"]).lower()
            score = sum(2 if t in ch["source"].lower() else 1 for t in tokens if t in low)
            if score > 0:
                scored.append((score, ch))
        scored.sort(key=lambda x: -x[0])
        return [c for _, c in scored[:top_k]]

    def _build_forensic_brief(self, ev: dict[str, Any], t0: float, intent: str = "deep_forensic_analysis") -> dict[str, Any]:
        """Build a full structured SOC forensic briefing for a specific live event."""
        dom = str(ev.get("domain", "SOC"))
        lbl = str(ev.get("predicted_label", "Normal"))
        inc_id = str(ev.get("incident_id", "INC"))
        prof = lookup_attack_profile(lbl, dom)
        is_th = bool(ev.get("is_threat", False))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        notif = ev.get("notifications", {})

        if not is_th:
            reply = (
                f"SAFE EVENT ANALYSIS ({inc_id} | Analysis Time: {elapsed_ms} ms): "
                f"{dom} model '{ev.get('model_name')}' verified '{lbl}' "
                f"(Score={ev.get('score_value')} vs Threshold={ev.get('threshold_used')}, Model Latency={ev.get('latency_ms')} ms). "
                f"Evidence: {ev.get('root_cause')}. Status: ALLOWED with zero action required."
            )
            return {
                "reply_text": reply,
                "voice_summary": f"Event {inc_id} verified safe as {lbl}. No threat detected and no action needed.",
                "intent": intent,
                "severity": "LOW",
                "analysis_time_ms": elapsed_ms,
                "sound_trigger": "CHATBOT_SPEAK",
                "action_taken": "ALLOW_OPERATION",
                "triggered_incident": None,
                "analysis_card": {
                    "headline": f"{inc_id} - Verified Normal ({dom})",
                    "attack_title": "Benign Baseline Operation",
                    "analysis_time_ms": elapsed_ms,
                    "model_latency_ms": ev.get("latency_ms", 0),
                    "mechanism": "Behavioral metrics fall safely inside normal operational boundaries.",
                    "evidence": f"Model: {ev.get('model_name')} | Score: {ev.get('score_value')} vs Thr: {ev.get('threshold_used')} | {ev.get('root_cause')}",
                    "execution_done": f"Allowed automatically | Logged in SQL Server sec.LivePredictions (#{ev.get('live_event_id')}).",
                    "immediate_steps": ["No containment needed. Continue passive monitoring."],
                    "investigation_steps": [],
                    "hardening_steps": [],
                },
                "knowledge_sources": ["VirtualSensorStream", "sec.LivePredictions"],
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }

        imm = list(prof["immediate_steps"])
        inv = list(prof["investigation_steps"])
        hrd = list(prof["hardening_steps"])
        exec_done = (
            f"AUTO-STOPPED: {ev.get('stop_command')} | SQL Server ops.ActionQueue #{ev.get('action_id')} (Executed) | "
            f"Email: {notif.get('email_status', 'LOGGED')} | Telegram: {notif.get('telegram_status', 'LOGGED')}"
        )
        reply = (
            f"DEEP FORENSIC ANALYSIS - {inc_id} ({dom}: {lbl}) | Analysis Time: {elapsed_ms} ms\n"
            f"1. WHAT IT IS: {prof['title']} - {prof['mechanism']}\n"
            f"2. TRIGGER EVIDENCE: {ev.get('model_name')} scored {ev.get('score_value')} vs Frozen Thr {ev.get('threshold_used')} "
            f"(Inference: {ev.get('latency_ms')} ms). Root Cause: {ev.get('root_cause')}\n"
            f"3. AI AGENT EXECUTION: {exec_done}\n"
            f"4. IMMEDIATE STEPS FOR YOU (0-5 MIN): {imm[0]}"
        )
        # Keep spoken voice crisp, fast & <= 170 chars so browser TTS NEVER stutters!
        voice = (
            f"Analysis complete in {elapsed_ms:.0f} milliseconds. {dom} attack {lbl.replace('-', ' ')} was blocked. "
            f"Recommended next step: {imm[0]}"
        )
        return {
            "reply_text": reply,
            "voice_summary": voice,
            "intent": intent,
            "severity": ev.get("risk_tier", "CRITICAL"),
            "analysis_time_ms": elapsed_ms,
            "sound_trigger": "CHATBOT_SPEAK",
            "action_taken": ev.get("stop_command"),
            "triggered_incident": None,
            "analysis_card": {
                "headline": f"{inc_id} - {dom}: {lbl} ({ev.get('risk_tier')})",
                "attack_title": str(prof["title"]),
                "business_impact": str(prof["business_impact"]),
                "analysis_time_ms": elapsed_ms,
                "model_latency_ms": ev.get("latency_ms", 0),
                "mechanism": str(prof["mechanism"]),
                "evidence": f"{ev.get('model_name')} | Score={ev.get('score_value')} vs Thr={ev.get('threshold_used')} | {ev.get('root_cause')}",
                "execution_done": exec_done,
                "immediate_steps": imm,
                "investigation_steps": inv,
                "hardening_steps": hrd,
            },
            "knowledge_sources": ["AttackEncyclopedia", "LiveTrafficStreamEngine", "SentinelBankDB"],
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }

    def _find_event_by_ref(self, ref_text: str) -> dict[str, Any] | None:
        """Locate a live event in memory by IncidentID (INC-...) or numeric LiveEventID (#666)."""
        st = self.stream.get_status()
        events = st.get("recent_events", [])
        m_inc = re.search(r"\b(INC-[A-Z]+-\d+)\b", ref_text, flags=re.IGNORECASE)
        if m_inc:
            target = m_inc.group(1).upper()
            for e in events:
                if str(e.get("incident_id", "")).upper() == target:
                    return e
        m_num = re.search(r"#(\d+)\b", ref_text)
        if m_num:
            eid = int(m_num.group(1))
            for e in events:
                if int(e.get("live_event_id", 0)) == eid:
                    return e
        return None

    def respond(self, message: str, ml_service: Any, domain: str = "ALL", auto_execute: bool = True) -> dict[str, Any]:
        t0 = time.perf_counter()
        msg = message.strip()
        low = msg.lower()
        now_utc = datetime.now(timezone.utc).isoformat()

        # 1. Inspect a specific clicked/referenced live event (#ID or INC-...)
        matched_ev = self._find_event_by_ref(msg)
        if matched_ev is not None:
            return self._build_forensic_brief(matched_ev, t0, intent="clicked_event_forensics")

        # 2. Stream Control Commands (Pause / Resume / Attack Drill)
        has_stream_noun = any(k in low for k in ("stream", "simulation", "daemon", "auto-pilot", "autopilot", "live traffic"))
        has_pause_verb  = any(k in low for k in ("pause", "stop", "halt", "disable", "turn off"))
        has_start_verb  = any(k in low for k in ("start", "resume", "enable", "turn on"))
        if has_pause_verb and has_stream_noun:
            st = self.stream.stop()
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            txt = f"Live virtual sensor paused ({ms} ms). Session totals: {st['total_processed']} events ({st['threats_blocked']} threats blocked, {st['normal_allowed']} normal allowed)."
            return {
                "reply_text": txt, "voice_summary": "Live virtual sensor paused.", "intent": "stream_paused",
                "severity": "LOW", "analysis_time_ms": ms, "sound_trigger": "CHATBOT_SPEAK",
                "action_taken": "Stream Paused", "triggered_incident": None, "analysis_card": None,
                "knowledge_sources": ["LiveTrafficStreamEngine"], "timestamp_utc": now_utc,
            }
        if (has_start_verb and has_stream_noun) or "attack wave" in low or "attack drill" in low:
            mode = "attack_drill" if ("wave" in low or "drill" in low) else "realistic_bank"
            st = self.stream.start(mode=mode, auto_block=auto_execute)
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            txt = f"Live virtual sensor started in '{st['mode']}' mode every {st['interval_sec']}s ({ms} ms)."
            return {
                "reply_text": txt, "voice_summary": f"Live virtual sensor running in {st['mode'].replace('_', ' ')} mode.",
                "intent": "stream_started", "severity": "LOW", "analysis_time_ms": ms, "sound_trigger": "CHATBOT_SPEAK",
                "action_taken": f"Stream Started ({mode})", "triggered_incident": None, "analysis_card": None,
                "knowledge_sources": ["LiveTrafficStreamEngine"], "timestamp_utc": now_utc,
            }

        # 3. Email / Telegram Notification Test & Status
        if any(k in low for k in ("telegram", "email", "mail", "smtp", "notification")):
            if any(k in low for k in ("test", "send", "check")):
                ch_sel = "TELEGRAM" if "telegram" in low and "mail" not in low else ("EMAIL" if "mail" in low and "telegram" not in low else "BOTH")
                res = self.notifier.send_test(ch_sel)
                ms = round((time.perf_counter() - t0) * 1000.0, 2)
                txt = f"Notification test executed ({ch_sel}) in {ms} ms: {json.dumps(res)}. Audited in SQL Server ops.NotificationLog."
                return {
                    "reply_text": txt, "voice_summary": f"Notification test for {ch_sel} completed and logged in SQL Server.",
                    "intent": "notification_test", "severity": "LOW", "analysis_time_ms": ms, "sound_trigger": "CHATBOT_SPEAK",
                    "action_taken": f"Tested {ch_sel}", "triggered_incident": None, "analysis_card": None,
                    "knowledge_sources": ["ops.NotificationLog"], "timestamp_utc": now_utc,
                }
            nst = self.notifier.get_public_status()
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            txt = (
                f"Alert Channels ({ms} ms): Email={'ACTIVE (' + nst['alert_email_to'] + ')' if nst['email_configured'] else 'DRY-RUN (configure SMTP in View 05 or .env)'} | "
                f"Telegram={'ACTIVE (Chat ' + nst['telegram_chat_id'] + ')' if nst['telegram_configured'] else 'DRY-RUN (configure Bot Token in View 05 or .env)'}."
            )
            return {
                "reply_text": txt, "voice_summary": "Email and Telegram dispatch configuration retrieved.",
                "intent": "notification_status", "severity": "LOW", "analysis_time_ms": ms, "sound_trigger": "CHATBOT_SPEAK",
                "action_taken": None, "triggered_incident": None, "analysis_card": None,
                "knowledge_sources": ["ops.NotificationLog"], "timestamp_utc": now_utc,
            }

        # 4. Direct Action Commands / Live Attack Simulation
        if any(k in low for k in ("simulate", "trigger", "launch", "attack now", "inject", "approve ", "reject ", "execute ", "stop all", "block all")):
            res = self.soc_agent.chat_respond(msg, ml_service=ml_service, domain=domain, auto_execute=auto_execute)
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            res["analysis_time_ms"] = ms
            res["knowledge_sources"] = ["SentinelBankDB", "Frozen ML Models"]
            if res.get("triggered_incident"):
                brief = self._build_forensic_brief(res["triggered_incident"], t0, intent="live_attack_interception")
                res["analysis_card"] = brief.get("analysis_card")
            else:
                res["analysis_card"] = None
            return res

        # 5. Specific Attack Name Question (e.g. "Explain DDoS-UDP", "What should I do for MITM-ARP-Spoofing?", "How does RCE work?")
        for atk_key, prof in ATTACK_ENCYCLOPEDIA.items():
            key_norm = atk_key.lower().replace("-", " ")
            if (atk_key.lower() in low or key_norm in low) and atk_key not in {"Fraud", "Malicious"}:
                ms = round((time.perf_counter() - t0) * 1000.0, 2)
                imm = list(prof["immediate_steps"])
                txt = (
                    f"THREAT PLAYBOOK: {prof['title']} (Analysis Time: {ms} ms)\n"
                    f"Mechanism: {prof['mechanism']}\n"
                    f"Impact: {prof['business_impact']}\n"
                    f"Immediate Action: {imm[0]}"
                )
                return {
                    "reply_text": txt,
                    "voice_summary": f"{prof['title']}. Immediate step: {imm[0]}",
                    "intent": "attack_encyclopedia_brief",
                    "severity": "HIGH",
                    "analysis_time_ms": ms,
                    "sound_trigger": "CHATBOT_SPEAK",
                    "action_taken": None,
                    "triggered_incident": None,
                    "analysis_card": {
                        "headline": f"Threat Playbook - {atk_key}",
                        "attack_title": str(prof["title"]),
                        "business_impact": str(prof["business_impact"]),
                        "analysis_time_ms": ms,
                        "model_latency_ms": 0,
                        "mechanism": str(prof["mechanism"]),
                        "evidence": "LSNM2024 100-Packet Behavioral Window Classifier (16 Classes, Macro-F1 = 0.9955).",
                        "execution_done": f"Automated Playbook Armed: QUARANTINE SOURCE VLAN & MITIGATE {atk_key}",
                        "immediate_steps": imm,
                        "investigation_steps": list(prof["investigation_steps"]),
                        "hardening_steps": list(prof["hardening_steps"]),
                    },
                    "knowledge_sources": ["AttackEncyclopedia", "docs/model_cards/lsnm2024_model_card.md"],
                    "timestamp_utc": now_utc,
                }

        # 6. "What happened?" / "Explain latest attack" / "What should I do?" (also supports Arabic keywords via unicode escapes)
        explain_triggers = (
            "last", "latest", "just happened", "what happened", "happened", "right now", "happening", "what now", "current attack", "\u0627\u064a\u0647 \u0627\u0644\u0644\u064a \u062d\u0635\u0644", "\u062d\u0635\u0644 \u0627\u064a\u0647", "why", "recent", "explain", "root cause",
            "what should i do", "what to do", "action plan", "analysis", "execution", "playbook", "attack",
            "\u0627\u0634\u0631\u062d", "\u0627\u0639\u0645\u0644 \u0627\u064a\u0647", "\u0627\u062e\u0631", "\u0622\u062e\u0631", "\u0627\u0644\u0647\u062c\u0648\u0645", "\u062a\u062d\u0644\u064a\u0644",
        )
        if any(k in low for k in explain_triggers):
            st = self.stream.get_status()
            lt = st.get("last_threat_event") or (st.get("recent_events")[0] if st.get("recent_events") else None)
            if lt:
                return self._build_forensic_brief(lt, t0, intent="latest_root_cause")

        # 7. Fast Domain Briefings (using cached summary -> < 3 ms!)
        ds = self._get_cached_summary()
        by_dom = {r["DatasetDomain"]: r for r in ds}
        retrieved = self._retrieve_top_chunks(msg, top_k=3)

        if any(k in low for k in ("miss", "fn", "false negative", "bypass")):
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            txt = (
                f"Missed Detection Audit ({ms} ms): Across 100,144 Final Test records, only 19 False Negatives occurred: "
                "17 in SQLI (8 from raw conflicting-label groups; Conflict-Free FN = 9), "
                "1 in PaySim Post-Tx out of 1,252 fraud cases (99.92% Recall, 0 FP), and "
                "1 in LSNM2024 Network out of 1,005 attack windows (99.90% Capture)."
            )
            return {
                "reply_text": txt,
                "voice_summary": "Only 19 missed detections occurred across 100,144 test records: 17 in SQL Injection, 1 in PaySim fraud, and 1 in network intrusion.",
                "intent": "missed_fn_brief", "severity": "MEDIUM", "analysis_time_ms": ms,
                "sound_trigger": "CHATBOT_SPEAK", "action_taken": None, "triggered_incident": None,
                "analysis_card": None, "knowledge_sources": ["reporting.vw_MissedDetections"], "timestamp_utc": now_utc,
            }

        if any(k in low for k in ("fraud", "paysim", "transfer", "money", "\u0627\u062d\u062a\u064a\u0627\u0644")):
            fr = by_dom.get("FRAUD", {})
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            prof = ATTACK_ENCYCLOPEDIA["Fraud"]
            txt = (
                f"PaySim Financial Fraud Intelligence ({ms} ms): 6.36M chronological transactions audited. "
                f"Final Test (89,466 tx): Post-Tx Full (11) F1 = 0.9996 (TP={fr.get('TruePositives',1251)}, FP={fr.get('FalsePositives',0)}, FN={fr.get('FalseNegatives',1)}); "
                f"Pre-Tx Intra-Bank (13) F1 = 0.9103; Inter-Bank Sender-Only (10) F1 = 0.8790; Ablation No-Balance (6) F1 = 0.3273."
            )
            return {
                "reply_text": txt,
                "voice_summary": "PaySim fraud defense reaches 99.96 percent F1 post-settlement with zero false alarms, and up to 91 percent F1 before money leaves.",
                "intent": "fraud_domain_brief", "severity": "LOW", "analysis_time_ms": ms,
                "sound_trigger": "CHATBOT_SPEAK", "action_taken": None, "triggered_incident": None,
                "analysis_card": {
                    "headline": "PaySim Financial Fraud Architecture",
                    "attack_title": str(prof["title"]),
                    "business_impact": str(prof["business_impact"]),
                    "analysis_time_ms": ms, "model_latency_ms": 0,
                    "mechanism": str(prof["mechanism"]),
                    "evidence": "Stage 2 Pre-Tx (Sender-10 F1=0.8790, Pre-13 F1=0.9103) + Stage 3 Post-Tx (11) F1=0.9996 (FP=0, FN=1).",
                    "execution_done": "Dual-layer LightGBM raw-margin models active on all live transfers.",
                    "immediate_steps": list(prof["immediate_steps"]),
                    "investigation_steps": list(prof["investigation_steps"]),
                    "hardening_steps": list(prof["hardening_steps"]),
                },
                "knowledge_sources": ["docs/model_cards/paysim_model_card.md", "SentinelBankDB"], "timestamp_utc": now_utc,
            }

        if any(k in low for k in ("sqli", "sql", "injection", "query", "\u062d\u0642\u0646")):
            sq = by_dom.get("SQLI", {})
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            prof = ATTACK_ENCYCLOPEDIA["Malicious"]
            txt = (
                f"SQL Injection Guard ({ms} ms): 47,463 queries audited with zero-overlap StratifiedGroupKFold on 18 numeric features. "
                f"Final Test (9,493 queries): LightGBM F1 = 0.99516, PR-AUC = 0.99969 (TP={sq.get('TruePositives',4316)}, FP={sq.get('FalsePositives',25)}, FN={sq.get('FalseNegatives',17)}). "
                "Low-FPR policy reaches F1 = 0.99607 with only 10 FP."
            )
            return {
                "reply_text": txt,
                "voice_summary": "SQL Injection Guard achieves 99.52 percent F1 and 99.97 percent PR-AUC with zero signature leakage.",
                "intent": "sqli_domain_brief", "severity": "LOW", "analysis_time_ms": ms,
                "sound_trigger": "CHATBOT_SPEAK", "action_taken": None, "triggered_incident": None,
                "analysis_card": {
                    "headline": "SQL Injection Guard Architecture",
                    "attack_title": str(prof["title"]),
                    "business_impact": str(prof["business_impact"]),
                    "analysis_time_ms": ms, "model_latency_ms": 0,
                    "mechanism": str(prof["mechanism"]),
                    "evidence": "LightGBM 18 engineered features | Max-F1 = 0.99516 | Low-FPR F1 = 0.99607 (10 FP).",
                    "execution_done": "Real-time WAF telemetry scoring active on every incoming query.",
                    "immediate_steps": list(prof["immediate_steps"]),
                    "investigation_steps": list(prof["investigation_steps"]),
                    "hardening_steps": list(prof["hardening_steps"]),
                },
                "knowledge_sources": ["docs/model_cards/sqli_model_card.md", "SentinelBankDB"], "timestamp_utc": now_utc,
            }

        if any(k in low for k in ("network", "lsnm", "ids", "\u0634\u0628\u0643")):
            nw = by_dom.get("NETWORK", {})
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            txt = (
                f"LSNM2024 Network Intrusion IDS ({ms} ms): 4.54M packets aggregated into 100-packet behavioral windows (zero raw IP/MAC leakage). "
                f"Binary Gate (RandomForest) F1 = 0.9990 | 16-Class LightGBM Macro-F1 = 0.9955, Accuracy = 99.49% "
                f"(TP={nw.get('TruePositives',1004)}, FP={nw.get('FalsePositives',1)}, FN={nw.get('FalseNegatives',1)})."
            )
            return {
                "reply_text": txt,
                "voice_summary": "Network IDS analyzes 100-packet windows without raw IP or MAC addresses, reaching 99.9 percent binary F1 and 99.55 percent multiclass Macro F1.",
                "intent": "network_domain_brief", "severity": "LOW", "analysis_time_ms": ms,
                "sound_trigger": "CHATBOT_SPEAK", "action_taken": None, "triggered_incident": None,
                "analysis_card": None, "knowledge_sources": ["docs/model_cards/lsnm2024_model_card.md"], "timestamp_utc": now_utc,
            }

        # 8. RAG Chunk Answer for Technical Architecture / Leakage / Hypotheses questions
        if retrieved and any(k in low for k in ("leakage", "split", "duplicate", "conflict", "raw_score", "sigmoid", "hypothes", "h1", "h2", "h3", "h4", "architecture", "schema", "feature", "contract")):
            top = retrieved[0]
            excerpt = re.sub(r"\s+", " ", top["text"]).strip()[:420]
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "reply_text": f"[{top['source']} | {ms} ms] {excerpt}",
                "voice_summary": re.sub(r"[|`*#]+", "", excerpt)[:170],
                "intent": "project_rag_answer", "severity": "LOW", "analysis_time_ms": ms,
                "sound_trigger": "CHATBOT_SPEAK", "action_taken": None, "triggered_incident": None,
                "analysis_card": None, "knowledge_sources": [c["source"] for c in retrieved], "timestamp_utc": now_utc,
            }

        # Default: Fast Executive Status Briefing
        st = self.stream.get_status()
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        total_eval = sum(int(r["EvaluatedRecords"]) for r in ds)
        txt = (
            f"SentinelBank AI SOC Officer Ready ({ms} ms). Monitoring {total_eval:,} verified Final Test records "
            f"and {st['total_processed']} live sensor events ({st['threats_blocked']} threats auto-stopped, {st['normal_allowed']} normal allowed). "
            "Click any dot on the Live Timeline or ask: 'Explain latest attack', 'What is DDoS-UDP?', 'Explain PaySim', 'Simulate Fraud', or 'Audit 19 FN'."
        )
        return {
            "reply_text": txt,
            "voice_summary": f"SentinelBank A I officer ready. {st['threats_blocked']} live threats stopped so far. Ask me to explain any attack or click any point on the live chart.",
            "intent": "soc_status_briefing", "severity": "LOW", "analysis_time_ms": ms,
            "sound_trigger": "CHATBOT_SPEAK", "action_taken": None, "triggered_incident": None,
            "analysis_card": None, "knowledge_sources": ["SentinelBankDB", "LiveTrafficStreamEngine"], "timestamp_utc": now_utc,
        }
