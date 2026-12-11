"""
SentinelBank Threat Intelligence Encyclopedia (agents/attack_encyclopedia.py).
Provides rich technical explanations, business impact, and timed SOC execution
checklists (0-5 min Immediate, 5-15 min Investigation, Hardening) for every
threat class across SQLI, PaySim Fraud, and all 15 LSNM2024 Network Attack Families.
"""
from __future__ import annotations

ATTACK_ENCYCLOPEDIA: dict[str, dict[str, object]] = {
    "Fraud": {
        "title": "Financial Account-Drain Fraud (PaySim Dual-Layer)",
        "mechanism": (
            "Adversary hijacks a customer account and initiates a high-value TRANSFER or CASH_OUT "
            "that empties the sender balance (oldbalanceOrg -> 0) and frequently creates a receiver "
            "ledger balance mismatch before laundering funds out."
        ),
        "business_impact": "Direct monetary loss, customer account takeover, regulatory SAR reporting obligation.",
        "immediate_steps": [
            "Confirm automated hold/block on the outgoing transfer and freeze destination mule account.",
            "Revoke active mobile/web banking session tokens and lock sender credentials.",
            "Trigger out-of-band MFA callback to verify transaction legitimacy with the account holder.",
        ],
        "investigation_steps": [
            "Inspect Stage 2 Pre-Tx (Sender-10 / Pre-Tx-13) vs Stage 3 Post-Tx (11) margin agreement.",
            "Trace linked destination accounts for multi-hop cash-out chains in the last 24 hours.",
        ],
        "hardening_steps": [
            "Enforce velocity limits and mandatory step-up MFA for full-balance drains.",
        ],
    },
    "Malicious": {
        "title": "SQL Injection Attack (Application / WAF Layer)",
        "mechanism": (
            "Attacker injects crafted SQL syntax (tautologies like OR 1=1, UNION SELECT, stacked semicolons, "
            "quotes, and inline comments) to manipulate backend query logic, bypass authentication, or exfiltrate tables."
        ),
        "business_impact": "Unauthorized database read/write, credential theft, full data breach.",
        "immediate_steps": [
            "Confirm WAF dropped the SQL request and invalidated the offending client session/IP.",
            "Check database audit logs to verify zero rows were returned or modified by the payload.",
            "Switch SQLI Guard to Low-FPR strict policy (0.5830) if burst traffic continues.",
        ],
        "investigation_steps": [
            "Correlate client IP and endpoint URI with recent 4xx/5xx database error spikes.",
            "Review query signature metrics (entropy, keywords, quotes, comments) to classify attack family.",
        ],
        "hardening_steps": [
            "Verify parameterized prepared statements (never string concatenation) on the targeted API route.",
        ],
    },
    "DDoS-UDP": {
        "title": "Distributed Denial of Service — UDP Flood",
        "mechanism": (
            "Multiple sources flood random or service UDP ports with high-rate packets, forcing target hosts "
            "to inspect ports and reply with ICMP Destination Unreachable packets until bandwidth/CPU saturates."
        ),
        "business_impact": "Service unavailability, degraded banking API latency, network link exhaustion.",
        "immediate_steps": [
            "Confirm upstream rate-limiting and UDP ingress drop rule on perimeter firewall.",
            "Quarantine targeted VLAN segment or divert traffic through DDoS scrubbing center.",
        ],
        "investigation_steps": [
            "Check 100-packet window metrics: UDP length distribution, frame length variance, and delta_time collapse.",
        ],
        "hardening_steps": [
            "Enforce strict stateless UDP rate-caps and block unused UDP ports at edge routers.",
        ],
    },
    "DDoS-ICMP": {
        "title": "Distributed Denial of Service — ICMP Flood",
        "mechanism": (
            "Volumetric flood of ICMP Echo Request (ping) packets overwhelms bandwidth and interrupts target CPU "
            "trying to generate Echo Replies."
        ),
        "business_impact": "Network congestion, dropped legitimate banking packets, monitoring disruption.",
        "immediate_steps": [
            "Apply ICMP rate limiting or temporary edge ICMP block on affected interface.",
            "Verify core gateway CPU and bandwidth return below 40% baseline.",
        ],
        "investigation_steps": [
            "Inspect icmp_type_mean and inter-packet delta_time_mean to identify flood intensity.",
        ],
        "hardening_steps": [
            "Disable external ICMP echo replies on public-facing perimeter interfaces.",
        ],
    },
    "DDoS-RAW": {
        "title": "Distributed Denial of Service — Raw Volumetric Packet Flood",
        "mechanism": (
            "Malformed or raw IP packets crafted at high frequency bypass standard stateful connection tracking "
            "to exhaust router buffers and firewall state tables."
        ),
        "business_impact": "Perimeter firewall state exhaustion and outage across banking microservices.",
        "immediate_steps": [
            "Activate stateless ACL drop rules for malformed IP flags/protocols at the edge.",
            "Verify perimeter firewall connection table utilization immediately.",
        ],
        "investigation_steps": [
            "Audit ip_flags, ip_protocol, and frame_depth anomalies in the captured 100-packet window.",
        ],
        "hardening_steps": [
            "Enable strict uRPF (Unicast Reverse Path Forwarding) and malformed-packet scrubbing.",
        ],
    },
    "DoS": {
        "title": "Denial of Service (Single-Source Volumetric / Resource Exhaustion)",
        "mechanism": (
            "Single hostile host floods target services with rapid repetitive requests or oversized frames "
            "to exhaust application threads or network sockets."
        ),
        "business_impact": "Targeted banking portal slowdown or outage.",
        "immediate_steps": [
            "Isolate the attacking source VLAN / IP via immediate perimeter blocklist.",
            "Confirm service response latency returns to normal SLA (< 100 ms).",
        ],
        "investigation_steps": [
            "Inspect burst rate (delta_time_mean) and frame_len_mean against baseline traffic.",
        ],
        "hardening_steps": [
            "Enforce per-IP connection rate limits and reverse-proxy request throttling.",
        ],
    },
    "SYN-Flood": {
        "title": "TCP SYN Flood (Half-Open Handshake Exhaustion)",
        "mechanism": (
            "Attacker transmits rapid TCP SYN packets without completing the 3-way ACK handshake, filling "
            "the target server's SYN backlog queue so legitimate users cannot establish connections."
        ),
        "business_impact": "Complete denial of new TCP/TLS banking sessions.",
        "immediate_steps": [
            "Enable SYN-cookies on perimeter firewall and core load balancers immediately.",
            "Quarantine source host/subnet generating abnormal TCP SYN-to-ACK ratio.",
        ],
        "investigation_steps": [
            "Verify tcp_syn_sum per 100 packets and confirm SYN backlog queue cleared.",
        ],
        "hardening_steps": [
            "Keep SYN-cookies enabled permanently and shorten half-open socket timeouts.",
        ],
    },
    "ICMP-Flood": {
        "title": "ICMP Echo Flood",
        "mechanism": "High-frequency ICMP packets saturate local network segment and target NIC interrupts.",
        "business_impact": "Packet loss and elevated latency on internal banking links.",
        "immediate_steps": [
            "Rate-limit ICMP traffic on switch port / firewall interface and isolate offending host.",
        ],
        "investigation_steps": ["Confirm icmp_type_mean spike and verify no secondary lateral movement."],
        "hardening_steps": ["Apply permanent ICMP policing policy on internal VLANs."],
    },
    "MITM-ARP-Spoofing": {
        "title": "Man-in-the-Middle — ARP Cache Poisoning",
        "mechanism": (
            "Attacker broadcasts forged ARP replies associating their MAC address with the gateway IP, "
            "silently intercepting, sniffing, or altering internal subnet traffic."
        ),
        "business_impact": "Credential interception, session hijacking, silent data tampering inside LAN.",
        "immediate_steps": [
            "Quarantine offending switch port immediately and flush poisoned ARP caches on subnet switches.",
            "Force re-authentication of active internal banking admin sessions on the affected VLAN.",
        ],
        "investigation_steps": [
            "Inspect arp_request_sum and arp_reply_sum bursts in the 100-packet window.",
            "Cross-check DHCP snooping table to locate the rogue physical port/host.",
        ],
        "hardening_steps": [
            "Enable Dynamic ARP Inspection (DAI) and DHCP Snooping on all access switches.",
        ],
    },
    "Port-Scanning": {
        "title": "Network Reconnaissance — Port Scanning",
        "mechanism": (
            "Host probes many destination ports in rapid succession (SYN/FIN/NULL/UDP scans) to map open "
            "banking services and identify vulnerable attack surfaces."
        ),
        "business_impact": "Early-stage kill-chain reconnaissance preceding exploitation or brute force.",
        "immediate_steps": [
            "Block scanning source at internal firewall and flag host for immediate EDR inspection.",
            "Check whether any probed port responded with an exposed administrative service.",
        ],
        "investigation_steps": [
            "Review unique_dst_port_w_max and tcp_rst_sum spikes in the behavioral window.",
        ],
        "hardening_steps": [
            "Enforce micro-segmentation and close non-essential listening ports.",
        ],
    },
    "Remote-Code-Execution": {
        "title": "Remote Code Execution (RCE) Exploit Attempt",
        "mechanism": (
            "Attacker delivers command-injection or exploit payloads over HTTP/application protocols "
            "aiming to execute arbitrary OS commands on the bank server."
        ),
        "business_impact": "CRITICAL — full host compromise, lateral movement, ransomware or data exfiltration.",
        "immediate_steps": [
            "Isolate the targeted application server from internal database subnets immediately.",
            "Block attacker IP/session at WAF and capture volatile process/memory snapshot.",
        ],
        "investigation_steps": [
            "Inspect HTTP request URIs, shell metacharacters, and spawned child processes on the server.",
            "Verify no persistence mechanism (cron, scheduled task, web shell) was written.",
        ],
        "hardening_steps": [
            "Patch vulnerable framework immediately and enforce least-privilege container execution.",
        ],
    },
    "Exploiting-FTP": {
        "title": "FTP Protocol Exploitation Attempt",
        "mechanism": "Attacker targets FTP control/data channels with crafted commands or buffer/auth exploits.",
        "business_impact": "Unauthorized file transfer, malware staging, credential exposure.",
        "immediate_steps": [
            "Terminate active FTP session and quarantine source IP.",
            "Verify no unauthorized files were uploaded or downloaded from FTP directories.",
        ],
        "investigation_steps": ["Audit FTP server logs and review port 20/21 session sequences."],
        "hardening_steps": ["Decommission plaintext FTP and enforce SFTP/FTPS with key-based auth."],
    },
    "SSH-Brute-Force": {
        "title": "SSH Credential Brute-Force Attack",
        "mechanism": "Automated rapid SSH login attempts targeting port 22 using credential wordlists.",
        "business_impact": "Unauthorized root/admin shell access if weak credentials exist.",
        "immediate_steps": [
            "Ban attacking source IP via firewall / fail2ban and confirm zero successful SSH logins.",
        ],
        "investigation_steps": ["Check auth logs for targeted usernames and parallel connection rate."],
        "hardening_steps": ["Disable SSH password login; require hardware-backed SSH keys + bastion host."],
    },
    "FTP-Brute-Force": {
        "title": "FTP Credential Brute-Force Attack",
        "mechanism": "Automated high-rate password guessing against FTP service accounts.",
        "business_impact": "Account compromise and unauthorized file repository access.",
        "immediate_steps": ["Block attacking IP and lock targeted FTP accounts temporarily."],
        "investigation_steps": ["Verify all attempted logins returned 530 Login Incorrect."],
        "hardening_steps": ["Enforce account lockout policy and migrate to SFTP."],
    },
    "Fuzzing": {
        "title": "Protocol / Application Fuzzing Probe",
        "mechanism": "Automated injection of malformed, randomized inputs to trigger crashes or discover zero-day bugs.",
        "business_impact": "Application instability, unhandled exceptions, vulnerability discovery by attackers.",
        "immediate_steps": ["Block fuzzing source IP at WAF/IPS and check application crash logs."],
        "investigation_steps": ["Inspect HTTP 500 error spikes and abnormal URI special-character density."],
        "hardening_steps": ["Enforce strict input schema validation and WAF anomaly blocking."],
    },
    "XSS": {
        "title": "Cross-Site Scripting (XSS) Injection",
        "mechanism": "Malicious JavaScript payload embedded in HTTP URI/parameters to hijack user browser sessions.",
        "business_impact": "Customer banking session theft, unauthorized UI actions.",
        "immediate_steps": ["Block request at WAF and rotate affected user session cookies if reflected/stored."],
        "investigation_steps": ["Inspect uri_xss_pattern hits and affected web endpoint."],
        "hardening_steps": ["Enforce strict Content-Security-Policy (CSP) and contextual output encoding."],
    },
    "SQL-Injection": {
        "title": "Network-Layer HTTP SQL Injection Payload",
        "mechanism": "SQL injection patterns detected inside HTTP Request URIs at the network capture layer.",
        "business_impact": "Database compromise via exposed web endpoints.",
        "immediate_steps": ["Drop connection at WAF/IPS and audit database logs for matching timestamps."],
        "investigation_steps": ["Review uri_sql_pattern hits and client source behavior."],
        "hardening_steps": ["Enforce parameterized SQL queries and WAF OWASP CRS rules."],
    },
}


def lookup_attack_profile(label: str, domain: str) -> dict[str, object]:
    """Return exact threat intelligence profile for any detected label across all 3 domains."""
    if label in ATTACK_ENCYCLOPEDIA:
        return ATTACK_ENCYCLOPEDIA[label]
    low = (label or "").lower()
    for k, v in ATTACK_ENCYCLOPEDIA.items():
        if k.lower() == low or k.lower().replace("-", " ") in low:
            return v
    fallback_key = "Fraud" if domain == "FRAUD" else ("Malicious" if domain == "SQLI" else "DoS")
    return ATTACK_ENCYCLOPEDIA[fallback_key]
