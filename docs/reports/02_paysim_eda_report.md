# PaySim Domain — Exploratory Data Analysis & Leakage Governance Report

- **Generated (UTC):** `2026-12-07T11:16:40.779672+00:00`
- **Source File:** `data/raw/paysim/PS_20174392719_1491204439457_log.csv`
- **SHA-256:** `16910f90577b0d981bf8ff289714510bb89bc71bff7d3f220f024e287e4eea6b`

## 1. Chronological Split & Temporal Distribution Shift
| Split | Step Range | Rows | Fraud Cases | Fraud Rate |
| :--- | :--- | ---: | ---: | ---: |
| Train | `1 - 520` | 6,082,007 | 5,781 | 0.0951% |
| Validation | `521 - 631` | 191,147 | 1,180 | 0.6173% |
| Final Test | `632 - 743` | 89,466 | 1,252 | 1.3994% |

> **Drift Warning:** Fraud prevalence rises sharply across chronological periods, proving why random splits are invalid and why thresholds must be frozen strictly on Validation.

## 2. Leakage & Feature-Timing Policy
- **Before Transfer (Real-Time Authorization):** `newbalanceOrig` and `newbalanceDest` do not exist yet. Only `sender_10` (inter-bank) and `pre_tx_13` (intra-bank) are permitted.
- **After Transfer (Post-Settlement Audit):** `post_tx_11` uses updated ledger balances strictly for post-execution reconciliation and receiver-account freezing.
- **Legacy Rule Audit:** `isFlaggedFraud` triggers only `16` times (`16` true positives) and is excluded from all model features.
