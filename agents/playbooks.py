"""
SentinelBank Incident Response Playbooks (agents/playbooks.py).
Structured Containment, Eradication, and Recovery procedures per security domain.
"""
from __future__ import annotations

PLAYBOOKS: dict[str, dict[str, object]] = {
    "SQLI": {
        "threat_type": "SQL Injection Attack (Application / WAF Layer)",
        "containment": [
            "Drop malicious SQL query and block offending client session at WAF / API Gateway.",
            "Enforce parameterized prepared statements on targeted database endpoint.",
            "Switch SQLI threshold to strict Low-FPR policy (0.5830) if query volume spikes.",
        ],
        "eradication": [
            "Audit database query history for unauthorized UNION / SELECT / DROP execution.",
            "Rotate read-only database credentials if suspicious payload reached the DB engine.",
        ],
        "recovery": [
            "Deploy permanent WAF signature rule and re-verify against SQLI benchmark.",
        ],
    },
    "FRAUD": {
        "threat_type": "Financial Account-Drain Fraud (PaySim Dual-Layer Defense)",
        "containment": [
            "Stage 2 (Pre-Tx): Block outgoing TRANSFER / CASH_OUT prior to settlement (Sender-10 / Pre-Tx-13).",
            "Stage 3 (Post-Tx): Freeze destination receiver account immediately on ledger balance mismatch.",
            "Trigger out-of-band MFA / customer verification callback on sender account.",
        ],
        "eradication": [
            "Revoke compromised mobile banking session tokens and force credential reset.",
            "Trace multi-hop receiver mule accounts in core banking ledger.",
        ],
        "recovery": [
            "Initiate inter-bank funds recall and generate compliance SAR dossier.",
        ],
    },
    "NETWORK": {
        "threat_type": "Network Perimeter Intrusion (LSNM2024 100-Packet Window IDS)",
        "containment": [
            "Quarantine source host VLAN / switch port immediately on MITM, SYN-Flood, or DDoS.",
            "Activate SYN-cookie protection and upstream rate limiting on perimeter firewall.",
            "Enforce Low-FPR perimeter gate policy (<= 0.4% Normal FPR) during sustained flood.",
        ],
        "eradication": [
            "Flush poisoned ARP caches on subnet switches and enable Dynamic ARP Inspection (DAI).",
            "Block hostile port-scanning and brute-force source ranges.",
        ],
        "recovery": [
            "Confirm clean 100-packet behavioral baseline window before restoring full bandwidth.",
        ],
    },
}
