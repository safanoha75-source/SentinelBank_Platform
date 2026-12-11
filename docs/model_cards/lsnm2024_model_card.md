# Model Card — LSNM2024 Network Intrusion Detection Suite (`lsnm2024_v1`)

- **Platform:** SentinelBank — Platform Cyber Attack
- **Generated (UTC):** `2026-12-08T05:14:07.940249+00:00`
- **Source Archive SHA-256:** `f8213ac5df47370137b17e9027e10a8b18a52984724ceaa0ccb97b668e5eb254`
- **Window Aggregation:** `100` consecutive packets per observation (`46` behavioral features)
- **Reload Parity:** `PASSED` (Both Binary and Multiclass artifacts verified via `np.allclose`)

## 1. Dual-Task Architecture
1. **Task A (Binary Perimeter Gate):** `RandomForest` (Frozen Max-F1 = `0.539131`, Low-FPR <= 0.4% = `0.539131`).
2. **Task B (Multiclass Threat Classifier):** `LightGBM_Multiclass` across `16` classes (Final Test Macro-F1 = `0.9955`, Accuracy = `0.9949`).

## 2. Official Binary Final Test Performance (`1,185` Windows)
| Metric | Frozen Max-F1 Policy | Frozen Low-FPR Policy (<= 0.4%) |
| :--- | ---: | ---: |
| Precision | 0.99900 | 0.99900 |
| Recall | 0.99900 | 0.99900 |
| F1-Score | 0.99900 | 0.99900 |
| Specificity | 0.99444 | 0.99444 |
| FPR | 0.55556% | 0.55556% |
| PR-AUC | 1.00000 | 1.00000 |
| Confusion Matrix (`TN/FP/FN/TP`) | `179/1/1/1004` | `179/1/1/1004` |

## 3. Per-Class Multiclass Final Test Breakdown
- **`Normal`**: Recall=`0.9944` | Precision=`0.9944` | F1=`0.9944` (Support=180)
- **`DDoS-ICMP`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`DDoS-RAW`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`DDoS-UDP`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`DoS`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`Exploiting-FTP`**: Recall=`1.0000` | Precision=`0.9917` | F1=`0.9959` (Support=120)
- **`FTP-Brute-Force`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`Fuzzing`**: Recall=`0.9667` | Precision=`1.0000` | F1=`0.9831` (Support=60)
- **`ICMP-Flood`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`MITM-ARP-Spoofing`**: Recall=`1.0000` | Precision=`0.9836` | F1=`0.9917` (Support=60)
- **`Port-Scanning`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`Remote-Code-Execution`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`SQL-Injection`**: Recall=`0.9896` | Precision=`0.9794` | F1=`0.9845` (Support=96)
- **`SSH-Brute-Force`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`SYN-Flood`**: Recall=`1.0000` | Precision=`1.0000` | F1=`1.0000` (Support=60)
- **`XSS`**: Recall=`0.9710` | Precision=`0.9853` | F1=`0.9781` (Support=69)

## 4. Governance & Generalization Limitations
- Raw host identifiers (IP, MAC, cookies, frame numbers, timestamps) are strictly excluded.
- Because most attack families in LSNM2024 originate from a single capture file, metrics represent within-capture behavioral performance and do not establish generalization to unseen network environments.
