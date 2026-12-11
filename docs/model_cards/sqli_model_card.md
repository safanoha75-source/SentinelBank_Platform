# Model Card — SQL Injection Guard (`LightGBM` / `sqli_v1`)

- **Platform:** SentinelBank — Platform Cyber Attack
- **Generated (UTC):** `2026-12-07T11:02:16.261679+00:00`
- **Model Artifact:** `models/sqli/sqli_best_pipeline_v1.joblib`
- **Reload Parity:** `PASSED`
- **Source Dataset SHA-256:** `47c62d0e4feddaa56132ce459cf5bbc8d170427212b01208ab784fce0d21ed03`

## 1. Intended Use & Scope
- Binary classification (`Normal` vs. `Malicious`) of 18 pre-engineered numeric SQL query features.
- Designed as an application/API gateway screening layer and historical test-set analytics module.
- **Limitation:** Source CSV does not include raw SQL query strings; real-time deployment on raw HTTP inputs requires a validated 18-feature extractor matching the training feature definitions.

## 2. Leakage Governance
- **Split Strategy:** `StratifiedGroupKFold` grouped strictly by `feature_group_id` (hash of all 18 features).
- **Group Overlap Verification:** `Train ∩ Validation = 0`, `Train ∩ Final Test = 0`, `Validation ∩ Final Test = 0`.
- **Threshold Policy:** Frozen strictly on Validation (`Max-F1 = 0.235768`, `Low-FPR = 0.582955`) before opening Final Test.

## 3. Official Final Test Performance (`9,493` rows)
| Metric | Official Full Final Test | Conflict-Free View | Unique-Signature View |
| :--- | ---: | ---: | ---: |
| Precision | 0.99424 | 0.99470 | 0.99543 |
| Recall | 0.99608 | 0.99792 | 0.99771 |
| F1-Score | 0.99516 | 0.99630 | 0.99657 |
| Specificity | 0.99516 | 0.99547 | 0.99327 |
| Balanced Accuracy | 0.99562 | 0.99669 | 0.99549 |
| PR-AUC | 0.99969 | 0.99991 | 0.99994 |
| ROC-AUC | 0.99969 | 0.99992 | 0.99991 |
| Confusion Matrix (`TN / FP / FN / TP`) | `5135 / 25 / 17 / 4316` | `5055 / 23 / 9 / 4314` | `2656 / 18 / 9 / 3923` |

## 4. Top 5 Most Important Features
1. `query_entropy` — Importance: `1485.0000`
2. `no_letter` — Importance: `984.0000`
3. `no_digit` — Importance: `864.0000`
4. `query_length` — Importance: `778.0000`
5. `no_whitespace` — Importance: `771.0000`
