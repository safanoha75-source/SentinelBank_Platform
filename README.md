<div align="center">

<img src="dashboard/assets/sentinelbank_icon_dark.png" alt="SentinelBank AI SOC Logo" width="110" />

# SentinelBank — Autonomous AI SOC & Financial Cyber-Intelligence Platform

**Enterprise-Grade Multi-Domain Threat Detection • Cross-Domain Kill-Chain Correlation • Autonomous SOC Mitigation • MLOps Governance**

[![Python 3.14](https://img.shields.io/badge/Python-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-19_Endpoints-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Plotly Dash](https://img.shields.io/badge/Plotly_Dash-5_SOC_Views-3F4F75?style=for-the-badge&logo=plotly&logoColor=white)](https://dash.plotly.com/)
[![LightGBM](https://img.shields.io/badge/LightGBM-8_Frozen_Models-2E7D32?style=for-the-badge)](https://lightgbm.readthedocs.io/)
[![MLflow 3.18](https://img.shields.io/badge/MLflow-3.18_Model_Registry-0194E2?style=for-the-badge&logo=mlflow&logoColor=white)](https://mlflow.org/)
[![SQL Server](https://img.shields.io/badge/SQL_Server-ODBC_Driver_18-CC2927?style=for-the-badge&logo=microsoftsqlserver&logoColor=white)](https://www.microsoft.com/sql-server)
[![Docker Compose](https://img.shields.io/badge/Docker-3_Container_Stack-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![Gemini 2.5 Flash](https://img.shields.io/badge/Gemini_2.5_Flash-RAG_Voice_Copilot-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://ai.google.dev/)

[Architecture](#-system-architecture) • [Kill-Chain Flow](#-autonomous-kill-chain-response-flow) • [MLOps Governance](#-mlops--model-registry-lifecycle) • [Benchmarks](#-verified-benchmark-results) • [Quick Start](#-quick-start-guide) • [Repository Tree](#-repository-blueprint) • [Team](#-team--leadership)

</div>

---

## Executive Overview

**SentinelBank** is a production-grade, containerized **AI Security Operations Center (AI SOC)** engineered to defend modern banking infrastructure against multi-vector cyber-financial attacks. Instead of treating web attacks, network intrusions, and payment fraud as isolated silos, SentinelBank unifies **three independently validated ML detection engines**, correlates cross-domain attack patterns in real time, triggers **autonomous mitigation playbooks**, persists audit trails in **Microsoft SQL Server**, and equips SOC analysts with a **Gemini 2.5 Flash RAG Voice Copilot**.

### Core Engineering Capabilities
* **Three Isolated Frozen ML Engines (8 Registered Models):** Dedicated LightGBM & SGD pipelines for **SQL Injection (SQLi)**, **Financial Payment Fraud (PaySim)**, and **Network Intrusion Detection (LSNM2024 Multiclass)** — strictly audited on **100,144 holdout test records** with zero cross-domain data leakage.
* **Cross-Domain Kill-Chain Meta-Correlator:** Links multi-stage attacker behavior across Network, Database, and Financial layers into unified kill-chain incidents (`KC-*`) with escalated severity.
* **Autonomous AI SOC Agent & Playbooks:** Executes automated containment actions (VLAN quarantine, IP/account blocking, wire-transfer interception) with full audit logging (`SQL Action #ID`) and toggleable human-in-the-loop approval.
* **Enterprise Persistence & Ultra-Low Latency:** Containerized FastAPI gateway connected to host **Microsoft SQL Server (`SentinelBankDB`) via ODBC Driver 18**, backed by a **Thread-Safe TTL Cache (`0.01s – 0.15s`)** and automatic SQLite fallback for portable teammate development.
* **Live Multi-Channel Alerting & AI Voice Copilot:** Dispatches real-time critical notifications via **Gmail SMTP** and **Telegram Bot**, paired with an interactive **Gemini 2.5 Flash** assistant grounded in live telemetry and verified evaluation contracts.
* **End-to-End MLOps Vault (MLflow 3.18):** Tracks experiments, frozen artifacts, decision thresholds, and `@champion` / `@companion` aliases for reproducible, zero-downtime model governance.

---

## 🏗 System Architecture

```mermaid
flowchart TB
    classDef source fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f8fafc
    classDef api fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#ecfdf5
    classDef ml fill:#1e293b,stroke:#22c55e,stroke-width:2px,color:#f0fdf4
    classDef data fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    classDef ui fill:#4c1d95,stroke:#c084fc,stroke-width:2px,color:#faf5ff
    classDef alert fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2

    subgraph SRC["1. Live Telemetry & Simulation Layer"]
        S1["Virtual Sensor Stream<br/>(SQLi • PaySim • Network)"]:::source
        S2["Attack & Fraud Interception Studio<br/>(Live Scenario Injection)"]:::source
    end

    subgraph API["2. FastAPI Inference & Orchestration Container (:8000)"]
        GW["FastAPI REST Gateway<br/>19 Live Endpoints + Healthchecks"]:::api
        subgraph ML["Three Isolated Frozen ML Engines (8 Models)"]
            M1["SQL Injection Engine<br/>LightGBM Binary (F1: 0.99516)"]:::ml
            M2["PaySim Fraud Engine<br/>LightGBM Post-Tx 11 (F1: 0.99960)"]:::ml
            M3["Network IDS Engine<br/>LSNM2024 Multiclass (F1: 0.99900)"]:::ml
        end
        MC["Cross-Domain Meta-Correlator<br/>Kill-Chain Detection Engine"]:::api
        AG["Autonomous AI SOC Agent<br/>Auto-Stop • Quarantine • Playbooks"]:::api
        RAG["AI Voice Copilot<br/>Gemini 2.5 Flash + Project RAG"]:::api
        CACHE["Thread-Safe TTL Cache<br/>(0.01s – 0.15s Read Latency)"]:::api
    end

    subgraph DATA["3. Enterprise Persistence & MLOps Vault"]
        SQL[("Microsoft SQL Server<br/>SentinelBankDB via ODBC 18<br/>100,144 Verified Test Records")]:::data
        MLF["MLflow 3.18 Tracking & Registry (:5000)<br/>@champion & @companion Aliases"]:::data
    end

    subgraph UI["4. Command Center & Real-Time Dispatch"]
        DASH["Plotly Dash SOC Command Center (:8050)<br/>5 Operational Views + Voice UI"]:::ui
        MAIL["Gmail SMTP<br/>Critical Email Alerts"]:::alert
        TG["Telegram Bot<br/>Instant SOC Alerts"]:::alert
    end

    S1 & S2 --> GW
    GW --> M1 & M2 & M3
    M1 & M2 & M3 --> MC
    MC --> AG
    GW <--> CACHE
    CACHE <--> SQL
    AG -->|"Persists SQL Action #ID"| SQL
    AG -->|"Critical Threat Dispatch"| MAIL & TG
    RAG <-->|"Verified Metrics & Live State"| SQL
    MLF -.->|"Model Governance & @champion"| ML
    DASH <-->|"REST API Polling"| GW
    DASH -.->|"MLflow Vault Deep-Link"| MLF
    DASH <-->|"Voice / Text Queries"| RAG
```

---

## ⚡ Autonomous Kill-Chain Response Flow

```mermaid
sequenceDiagram
    autonumber
    participant Sensor as Live Sensor / Attack Studio
    participant API as FastAPI Gateway (:8000)
    participant ML as Frozen LightGBM Engines
    participant Corr as Meta-Correlator & SOC Agent
    participant SQL as SQL Server (SentinelBankDB)
    participant Alerts as Email / Telegram / Dash UI

    Sensor->>API: Stream Event (Network / SQLi / Wire Transfer)
    API->>ML: Score against Frozen Champion & Threshold
    ML-->>API: Risk Score > Operating Threshold (Threat Confirmed)
    API->>Corr: Evaluate Cross-Domain Kill-Chain Window
    Corr->>SQL: Log Incident + Execute Autonomous Playbook (SQL Action #ID)
    SQL-->>Corr: Committed Audit Record
    par Real-Time Dispatch
        Corr->>Alerts: Send Critical Email (SMTP) & Telegram Alert
        API->>Alerts: Push Live Telemetry & Auto-Stop Badge to Dash (:8050)
    end
```

---

## 🔬 MLOps & Model Registry Lifecycle

```mermaid
flowchart LR
    A["1. Offline Training &<br/>Strict Holdout Audit"] --> B["2. MLflow Experiments<br/>Log Params, Metrics & Plots"]
    B --> C{"3. Champion Gate<br/>Highest F1 & Lowest FN"}
    C -->|"Production Winner"| D["4. Model Registry<br/>Assign @champion Alias"]
    C -->|"Shadow / Ablation"| E["Assign @companion Alias"]
    D --> F["5. Dockerized FastAPI<br/>Zero-Downtime Serving"]
    F --> G["6. Live SOC Telemetry<br/>SQL Action Queue + Alerts"]
```

---

## 📊 Verified Benchmark Results

> [!IMPORTANT]
> **Strict Evaluation Governance (`MASTER_PROJECT_CONTRACT.md`):** Total test volume is summed across three isolated holdout populations (**100,144 verified records**, `IsDemo = 0`). Classification metrics (`F1`, `Precision`, `Recall`) are **reported strictly per domain** and never averaged across heterogeneous attack distributions.

### Production Champion Performance Summary

| Security Domain | Champion Architecture | F1-Score | Precision | Recall | TP | FP | FN | MLflow Alias |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Financial Fraud (PaySim)** | LightGBM Post-Tx Full (11) | **0.99960** | 100.00% | 99.92% | 1,251 | 0 | 1 | `@champion` |
| **Network Intrusion (LSNM2024)** | LightGBM Multiclass | **0.99900** | 99.90% | 99.90% | 1,004 | 1 | 1 | `@champion` |
| **SQL Injection (SQLI)** | LightGBM Binary | **0.99516** | 99.42% | 99.61% | 4,316 | 25 | 17 | `@champion` |
| **Platform Totals** | **8 Frozen Registered Models** | — | — | — | **6,571** | **26** | **19** | **MLflow 3.18** |

### Complete Registered Model Vault (8 Frozen Artifacts)

| # | Registry Card | Domain | Role / Deployment Track |
| :-: | :--- | :--- | :--- |
| 1 | `reg_1_SQLI_Binary` | SQL Injection | `@champion` — Primary SQLi payload classifier |
| 2 | `reg_2_FRAUD_PreTx_Sender10` | Financial Fraud | `@companion` — Pre-transaction sender risk scoring |
| 3 | `reg_3_FRAUD_PreTx_IntraBank13` | Financial Fraud | `@companion` — Intra-bank pre-settlement fraud scoring |
| 4 | `reg_4_FRAUD_PostTx_Full11` | Financial Fraud | `@champion` — Primary post-transaction fraud engine |
| 5 | `reg_5_FRAUD_PostTx_SGD11` | Financial Fraud | `@companion` — Incremental SGD linear baseline (`RAW_DECISION_MARGIN`) |
| 6 | `reg_6_FRAUD_Ablation_NoBalance6` | Financial Fraud | `@companion` — Balance-leakage ablation audit model |
| 7 | `reg_7_NETWORK_Binary` | Network IDS | `@companion` — High-speed binary anomaly gate |
| 8 | `reg_8_NETWORK_Multiclass` | Network IDS | `@champion` — Full attack-family multiclass classifier |

<details>
<summary><b>📈 Click to expand Verified Final Test Diagnostic Plots (PaySim • LSNM2024 • SQLi)</b></summary>
<br/>

#### 1. Financial Fraud (PaySim) — Final Test Diagnostics
![PaySim Final Test Diagnostics](outputs/figures/paysim/05_paysim_final_test_diagnostics.png)

#### 2. Network Intrusion (LSNM2024) — Final Test Diagnostics
![LSNM2024 Final Test Diagnostics](outputs/figures/lsnm2024/04_lsnm2024_final_test_diagnostics.png)

#### 3. SQL Injection (SQLI) — Final Test Diagnostics
![SQLI Final Test Diagnostics](outputs/figures/sqli/06_sqli_final_test_diagnostics.png)

</details>

---

## 🐳 Microservices Stack & Key Endpoints

| Container / Service | Tech Stack | Local Endpoint | Operational Responsibility |
| :--- | :--- | :--- | :--- |
| `sentinelbank-dash` | Plotly Dash + Bootstrap | `http://127.0.0.1:8050` | 5-View SOC Command Center, Attack Studio & AI Voice Copilot |
| `sentinelbank-api` | FastAPI + Uvicorn + ODBC 18 | `http://127.0.0.1:8000/docs` | Real-Time Inference, Autonomous Agent, Alerts & SQL Gateway |
| `sentinelbank-mlflow` | MLflow 3.18.1 | `http://127.0.0.1:5000` | Experiment Tracking, Artifacts & Model Registry Vault |
| Host Database | Microsoft SQL Server | `host.docker.internal,1433` | Enterprise `SentinelBankDB` Storage & SQL Action Queue |

<details>
<summary><b>🔌 Core REST API Capabilities (<code>http://127.0.0.1:8000/docs</code>)</b></summary>

* `GET /api/v1/health` — Live service health, active `database_backend` (`sqlserver` or `sqlite`), and model registry status
* `GET /api/v1/overview` — Executive KPIs, verified 100,144 population metrics, and recent SQL action queue
* `POST /api/v1/predict/sqli` • `/predict/fraud` • `/predict/network` — Real-time inference against frozen `@champion` models
* `POST /api/v1/stream/start` • `/stream/stop` — Live virtual sensor traffic & autonomous mitigation stream controls
* `POST /api/v1/copilot/chat` — Gemini 2.5 Flash grounded SOC investigation & root-cause analysis

</details>

---

## 🚀 Quick Start Guide

> [!CAUTION]
> **Zero Hardcoded Secrets Policy:** Never commit your local `.env` file, API keys, SMTP passwords, or Telegram tokens. Only `.env.example` is tracked in Git.

### Option A — Docker Production Stack (Recommended for All Teammates)

1. **Clone the repository & create your local `.env`:**
   ```bash
   git clone [https://github.com/safanoha75-source/SentinelBank_Platform.git](https://github.com/safanoha75-source/SentinelBank_Platform.git)
   cd SentinelBank_Platform
   cp .env.example .env
   ```
   *(On Windows PowerShell use: `Copy-Item .env.example .env`)*

2. **Configure environment options:**
   * Add your `GEMINI_API_KEY` inside `.env` to enable live **AI Voice Copilot** responses (optional — dashboards and ML models work even without it).
   * **Running with SQL Server:** Ensure SQL Server `TCP/IP` is enabled on port `1433` and update `SQLSERVER_*` in `.env`.
   * **Running WITHOUT SQL Server (Portable Mode):** Set `SENTINEL_FORCE_SQLITE: "1"` under the `api` service in `docker-compose.yml` to run immediately on local SQLite.

3. **Build and launch all 3 containers:**
   ```bash
   docker compose up -d --build
   docker compose ps
   ```

4. **Verify health & open the platform:**
   ```bash
   curl [http://127.0.0.1:8000/api/v1/health](http://127.0.0.1:8000/api/v1/health)
   ```
   * **SOC Command Center:** `http://127.0.0.1:8050`
   * **FastAPI Interactive Swagger:** `http://127.0.0.1:8000/docs`
   * **MLflow Model Registry:** `http://127.0.0.1:5000`

5. **Clean shutdown:**
   ```bash
   docker compose down
   ```

<details>
<summary><b>💻 Option B — Direct Local Python Execution (Without Docker)</b></summary>

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SENTINEL_FORCE_SQLITE="1"
.\run_platform.ps1
```

</details>

---

## 📂 Repository Blueprint

```text
SentinelBank_Platform/
├── .github/                  # CODEOWNERS & Pull Request review checklist template
├── agents/                   # Autonomous SOC Agent, Meta-Correlator, Playbooks & Gemini Copilot
├── api/                      # FastAPI gateway, Pydantic schemas & ODBC 18 / TTL Cache services
├── configs/                  # Central platform configuration & operating thresholds
├── dashboard/                # Plotly Dash 5-view Command Center, custom CSS, audio alerts & charts
├── data/metadata/            # Three-domain governance manifest & LSNM2024 capture catalog
├── docs/                     # Master contract, EDA reports, feature dictionaries & model cards
├── mlops/                    # MLflow 3.18 registry sync script, model cards & tracking DB
├── notebooks/                # Reproducible EDA, leakage audits & frozen-test modeling notebooks
├── outputs/                  # Verified EDA outputs, diagnostic figures & final test metrics
├── simulator/                # Standalone multi-domain banking traffic & cyberattack stream engine
├── sql/migrations/           # Enterprise SQL Server schema, analytical views & telemetry tables
├── src/                      # Governance manifest builder & SQL Server data loader
├── tests/                    # FastAPI integration tests & Dash smoke tests
├── Dockerfile                # Python 3.14 + Microsoft ODBC Driver 18 + LightGBM image
├── docker-compose.yml        # 3-container orchestration (MLflow, FastAPI, Dash)
├── CONTRIBUTING.md           # Team branching rules & Pull Request standards
└── .env.example              # Secret-free environment variable template
```

---

## 👥 Team & Leadership

| # | Role | Full Name | GitHub | Core Ownership |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **Team Lead & Principal AI/MLOps Architect** | **Noha Gharib Mohamed** | [@safanoha75-source](https://github.com/safanoha75-source) | End-to-End Architecture, Dockerization, SQL Server ODBC 18, MLflow Registry, FastAPI, AI SOC Agent & Governance |
| 2 | **Team Member** | **Shad Mohamed Mahmoud Mohamed** | — | AI/ML Engineering & Domain Analytics |
| 3 | **Team Member** | **Khalid Arif Mohamad Bahnasi** | — | AI/ML Engineering & Domain Analytics |
| 4 | **Team Member** | **Youmna Mohammed Zaian** | [@youmna24zaian](https://github.com/youmna24zaian) | AI/ML Engineering & Domain Analytics |
| 5 | **Team Member** | **Nevein Mostafa Elsayed** | — | AI/ML Engineering & Domain Analytics |
| 6 | **Team Member** | **Fayrouz Hassan Fouad** | — | AI/ML Engineering & Domain Analytics |

### Branch Protection & Collaboration Policy
All contributions must follow [`CONTRIBUTING.md`](CONTRIBUTING.md):
```bash
git checkout main && git pull origin main
git checkout -b feature/<your-name>-<task>
# ... develop & verify in Docker ...
git add <changed-files>
git commit -m "feat(scope): clear summary"
git push -u origin feature/<your-name>-<task>
```
Direct pushes to `main` are restricted; every Pull Request triggers automated `@safanoha75-source` **CODEOWNERS** review before merging.

---

<div align="center">
<sub>Built with engineering discipline for enterprise banking defense • <b>SentinelBank AI SOC Platform</b></sub>
</div>