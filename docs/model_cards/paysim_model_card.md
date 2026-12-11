# Model Card — PaySim Financial Fraud Detection Suite (`paysim_v1`)

- **Platform:** SentinelBank — Platform Cyber Attack
- **Generated (UTC):** `2026-12-07T11:22:20.607782+00:00`
- **Source Dataset SHA-256:** `16910f90577b0d981bf8ff289714510bb89bc71bff7d3f220f024e287e4eea6b`
- **Chronological Final Test:** Steps `632-743` (`89,466` transactions, `1,252` actual fraud)
- **Threshold Policy:** All thresholds frozen strictly on Validation (`steps 521-631`) using `raw_score=True` (no Sigmoid saturation).

## 1. Dual-Layer Production Recommendation
1. **Stage 2 (During Transaction — Real-Time Blocking, Zero Leakage):**
   - Inter-Bank Transfers: **`LGBM Sender-Only (10)`** (uses amount, type, and sender old balance only).
   - Intra-Bank Transfers: **`LGBM Pre-Tx (13)`** (+3 receiver old-balance signals) or high-precision `Sender 10 AND Pre 13`.
2. **Stage 3 (After Transaction — Post-Settlement Ledger Audit):**
   - Core Ledger Reconciliation: **`LGBM Post-Tx Full (11)`** flags ledger balance anomalies and triggers receiver-account freeze.

## 2. Official One-Time Final Test Leaderboard (Frozen Thresholds)
| Model | Stage | Features | Precision | Recall | F1-Score | PR-AUC | ROC-AUC | FP | FN | TP |
| :--- | :--- | :-: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `LGBM Post-Tx Full (11)` | Post-Audit | 11 | 1.00000 | 0.99920 | 0.99960 | 0.99997 | 1.00000 | 0 | 1 | 1,251 |
| `Incremental SGD (11)` | Post-Audit | 11 | 0.75604 | 0.97524 | 0.85176 | 0.84614 | 0.99694 | 394 | 31 | 1,221 |
| `LGBM Sender-Only (10)` | Pre-Tx (Inter-Bank) | 10 | 0.93435 | 0.82987 | 0.87902 | 0.96468 | 0.99865 | 73 | 213 | 1,039 |
| `LGBM Pre-Tx (13)` | Pre-Tx (Intra-Bank) | 13 | 0.91318 | 0.90735 | 0.91026 | 0.97592 | 0.99968 | 108 | 116 | 1,136 |
| `LGBM No-Balance (6)` | Ablation | 6 | 0.89007 | 0.20048 | 0.32725 | 0.31490 | 0.89239 | 31 | 1,001 | 251 |

## 3. Scope & Limitations
- PaySim is a synthetic mobile-money simulation; scores represent an analytical upper bound and must be recalibrated on live bank traffic.
- `ScoreValue` for LightGBM and SGD represents **uncalibrated raw decision margins/logits**, not calibrated probabilities.
