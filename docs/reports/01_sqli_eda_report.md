# SQLI Domain — Exploratory Data Analysis & Governance Report

- **Generated (UTC):** `2026-12-07T10:22:38.221804+00:00`
- **Source File:** `data/raw/sqli/SQLI_Dataset.csv`
- **SHA-256:** `47c62d0e4feddaa56132ce459cf5bbc8d170427212b01208ab784fce0d21ed03`
- **Processed Output:** `sqli_clean_dataset.parquet` (`parquet`)

## 1. Dataset Summary
| Metric | Value |
| :--- | ---: |
| Total Rows | 47,463 |
| Normal (`0`) | 25,799 (54.36%) |
| Malicious SQLi (`1`) | 21,664 (45.64%) |
| Engineered Numeric Features | 18 |
| Missing Cells | 0 |
| Exact Duplicate Rows | 14,411 (30.36%) |
| Unique Feature Signatures | 33,019 |
| Conflicting-Label Groups | 33 groups (1,007 rows) |
| High Collinearity Pairs (`|rho| >= 0.70`) | 14 |

## 2. Key Governance Decisions for Modeling (`02_SQLI_Modeling_and_Frozen_Test.ipynb`)
1. **No Raw Query Text:** This dataset provides 18 numeric features only; no TF-IDF or text-cleaning pipeline is claimed.
2. **Duplicate Leakage Prevention:** All rows are retained, and `StratifiedGroupKFold` is applied strictly on `feature_group_id` so identical feature signatures never cross between Train, Validation, and Final Test.
3. **Conflicting Labels Sensitivity Audit:** Conflicting groups are preserved in the official Final Test and evaluated separately in a Conflict-Free and Unique-Signature sensitivity audit.
4. **Outlier Policy:** Extreme query lengths and symbol counts are attack signals; outliers are never auto-deleted and are handled via `RobustScaler` inside linear pipelines.
