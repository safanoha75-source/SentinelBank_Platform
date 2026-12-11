# LSNM2024 Network Intrusion — Exploratory Data Analysis & Governance Report

- **Generated (UTC):** `2026-12-08T05:13:28.491682+00:00`
- **Raw Archive:** `data/raw/lsnm2024/LSNM2024 Dataset.zip`
- **SHA-256:** `f8213ac5df47370137b17e9027e10a8b18a52984724ceaa0ccb97b668e5eb254`
- **Processed Windows:** `lsnm2024_clean_windows.parquet` (`parquet`)

## 1. Archive & Window Summary
| Metric | Raw Archive | Processed Window Dataset |
| :--- | ---: | ---: |
| Total Records | 4,543,916 packets | 5,924 windows (100 pkts/win) |
| Benign (`Normal`) | 1,259,470 (27.72%) | 900 (15.19%) |
| Malicious (`Attack`) | 3,284,446 (72.28%) | 5,024 (84.81%) |
| CSV Captures | 21 CSVs (4 explicit label col) | 21 captures represented |
| PCAP Files Excluded | 2 files | Excluded from tabular training |
| Behavioral Features | 61 raw packet fields | 46 window features |

## 2. Leakage & Generalization Safeguards
1. **Zero Topology Leakage:** Raw IPs, MACs, frame numbers, and timestamps are excluded; only rolling diversity counters are kept.
2. **Source-Overlap Transparency:** Because most attack families originate from a single capture file, within-dataset evaluation results are documented transparently as capture-local benchmarks and not cross-capture generalization claims.
