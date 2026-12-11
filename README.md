# SentinelBank - Autonomous AI SOC and Financial Cyber-Intelligence Platform

**SentinelBank** is a containerized **AI Security Operations Center (AI SOC)** combining three isolated LightGBM detection engines (SQL Injection, PaySim Fraud, and Network Intrusion), a Kill-Chain Meta-Correlator, an Autonomous Response Agent, MLflow 3.18 Model Governance, SQL Server persistence (ODBC Driver 18), and a Gemini 2.5 Flash Voice Copilot.

## System Architecture Flowchart

```mermaid
flowchart TB
    SRC[Live Telemetry and Attack Studio] --> API[FastAPI :8000 - 3 ML Engines + Agent + RAG + TTL Cache]
    API --> DATA[SQL Server ODBC 18 : 100144 Records and MLflow 3.18 :5000]
    API --> UI[Dash SOC UI :8050 + Email and Telegram Alerts]
    DATA -.-> API
    UI <--> API
```

## MLOps and Deployment Flowchart

```mermaid
flowchart LR
    Train[Offline Training and Eval] --> Exp[MLflow Experiments]
    Exp --> Reg[Model Registry @champion]
    Reg --> Deploy[Dockerized FastAPI Serving]
    Deploy --> SOC[Live SOC and SQL Action Queue]
```

## Verified Benchmark Results (100,144 Final Test Records)

| Domain | Champion Model | F1-Score | Precision | Recall | Alias |
| :--- | :--- | :---: | :---: | :---: | :---: |
| Financial Fraud (PaySim) | LightGBM Post-Tx Full (11) | 0.99960 | 100.00% | 99.92% | @champion |
| Network Intrusion (LSNM2024) | LightGBM Multiclass | 0.99900 | 99.90% | 99.90% | @champion |
| SQL Injection (SQLI) | LightGBM Binary | 0.99516 | 99.42% | 99.61% | @champion |

## Quick Start (Docker)

```bash
git clone [https://github.com/safanoha75-source/SentinelBank_Platform.git](https://github.com/safanoha75-source/SentinelBank_Platform.git)
cd SentinelBank_Platform
cp .env.example .env
docker compose up -d --build
```

## Team and Leadership

| Role | Name | Ownership |
| :--- | :--- | :--- |
| Team Lead | Noha Gharib | Architecture, Docker, SQL Server ODBC 18, MLflow, FastAPI and AI SOC Agent |
| Team Member | Add Teammate Name | Add Domain |
| Team Member | Add Teammate Name | Add Domain |
