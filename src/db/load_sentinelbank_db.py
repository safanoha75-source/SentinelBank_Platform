"""
SentinelBank — Platform Cyber Attack
Step 6 ETL Loader: src/db/load_sentinelbank_db.py

Purpose:
  1. Connect to local SQL Server (auto-detecting .env or standard local instances).
  2. Execute sql/migrations/01_sentinelbank_schema_and_views.sql (idempotent GO batches).
  3. Load all verified Model Registries, Evaluation Metrics, and 15-field Unified
     Final Test Predictions across all 3 domains (SQLI, FRAUD/PaySim, NETWORK/LSNM2024)
     using strictly parameterized SQL and fast_executemany.
  4. Run SQL integrity checks and export outputs/reports/step6_sql_integrity_report_v1.json.
  5. Optional: pass --sqlite-mirror to also build data/processed/sentinelbank_mirror.db
     for offline testing without altering SQL Server governance.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

try:
    import pyodbc
except ImportError:
    pyodbc = None

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

ROOT = Path(__file__).resolve().parents[2]
SQL_MIGRATION_PATH = ROOT / "sql" / "migrations" / "01_sentinelbank_schema_and_views.sql"
REPORTS_DIR = ROOT / "outputs" / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

EXPECTED_15_COLS = [
    "PredictionID", "DatasetDomain", "TaskName", "SourceRecordReference",
    "ActualLabel", "PredictedLabel", "ModelName", "ModelVersion",
    "ScoreValue", "ScoreType", "ThresholdUsed", "ResultType",
    "EvaluationSplit", "ReviewStatus", "CreatedAtUTC",
]


def detect_odbc_driver() -> str:
    """Pick the newest installed Microsoft ODBC Driver for SQL Server."""
    if pyodbc is None:
        raise RuntimeError("pyodbc is not installed in the active virtual environment.")
    drivers = [d for d in pyodbc.drivers() if "sql server" in d.lower()]
    if not drivers:
        raise RuntimeError("No SQL Server ODBC driver detected. Install ODBC Driver 17 or 18 for SQL Server.")
    for pref in ("ODBC Driver 18 for SQL Server", "ODBC Driver 17 for SQL Server", "SQL Server Native Client 11.0"):
        if pref in drivers:
            return pref
    return sorted(drivers)[-1]


def build_conn_str(server: str, database: str, driver: str, trust_cert: bool = True) -> str:
    parts = [
        f"DRIVER={{{driver}}}",
        f"SERVER={server}",
        f"DATABASE={database}",
        "Trusted_Connection=yes",
    ]
    if "18" in driver or "17" in driver:
        parts.append("Encrypt=yes")
        parts.append(f"TrustServerCertificate={'yes' if trust_cert else 'no'}")
    return ";".join(parts)


def connect_sql_server(database: str = "master", explicit_server: str | None = None):
    """Connect using .env SQLSERVER_HOST or auto-probe standard Windows SQL Server instances."""
    if load_dotenv is not None and (ROOT / ".env").is_file():
        load_dotenv(ROOT / ".env")

    driver = os.getenv("SQLSERVER_DRIVER") or detect_odbc_driver()
    env_host = explicit_server or os.getenv("SQLSERVER_HOST", "").strip()

    candidates = []
    if env_host:
        candidates.append(env_host)
    for fallback in (r"localhost\SQLEXPRESS", "localhost", r".\SQLEXPRESS", r"(localdb)\MSSQLLocalDB"):
        if fallback not in candidates:
            candidates.append(fallback)

    last_err = None
    for host in candidates:
        try:
            conn = pyodbc.connect(build_conn_str(host, database, driver, trust_cert=True), timeout=5)
            return conn, host, driver
        except Exception as exc:
            last_err = exc
    raise ConnectionError(
        f"Could not connect to SQL Server on any of {candidates} using '{driver}'. Last error: {last_err}"
    )


def run_sql_script_batches(conn, sql_path: Path) -> int:
    """Split a T-SQL file on GO lines and execute every batch safely."""
    raw_sql = sql_path.read_text(encoding="utf-8")
    batches = re.split(r"(?im)^\s*GO\s*$", raw_sql)
    executed = 0
    conn.autocommit = True
    cur = conn.cursor()
    for batch in batches:
        stmt = batch.strip()
        if not stmt:
            continue
        cur.execute(stmt)
        executed += 1
    conn.autocommit = False
    return executed


def collect_registry_and_metrics() -> tuple[list[tuple], list[tuple]]:
    """Read verified JSON registries & evaluation reports for SQLI, PaySim, and LSNM2024."""
    reg_rows: list[tuple] = []
    metric_rows: list[tuple] = []

    # 1. SQLI Domain
    sqli_eval_p = ROOT / "outputs" / "metrics" / "sqli" / "sqli_final_test_evaluation_v1.json"
    if sqli_eval_p.is_file():
        d = json.loads(sqli_eval_p.read_text(encoding="utf-8"))
        reg_rows.append((
            "SQLI", "Binary", d["model_name"], d["model_version"], d["model_artifact"],
            len(d["feature_names"]), d["score_type"], float(d["frozen_threshold_max_f1"]),
            float(d["frozen_threshold_low_fpr"]), d["reload_parity"], d["raw_sha256"],
            1, 1, json.dumps({"feature_names": d["feature_names"]}),
        ))
        m = d["official_final_test_metrics"]
        metric_rows.append((
            "SQLI", "Binary", d["model_name"], d["model_version"], "Final Test (Max-F1)",
            m.get("Threshold"), m.get("Accuracy"), m.get("Balanced_Acc"), m.get("Precision"),
            m.get("Recall"), m.get("Specificity"), m.get("FPR"), m.get("F1"), None,
            m.get("PR_AUC"), m.get("ROC_AUC"), m.get("TN"), m.get("FP"), m.get("FN"), m.get("TP"),
            json.dumps(m),
        ))
        m_low = d.get("official_final_test_low_fpr_metrics")
        if m_low:
            metric_rows.append((
                "SQLI", "Binary", d["model_name"], d["model_version"], "Final Test (Low-FPR)",
                m_low.get("Threshold"), m_low.get("Accuracy"), m_low.get("Balanced_Acc"), m_low.get("Precision"),
                m_low.get("Recall"), m_low.get("Specificity"), m_low.get("FPR"), m_low.get("F1"), None,
                m_low.get("PR_AUC"), m_low.get("ROC_AUC"), m_low.get("TN"), m_low.get("FP"), m_low.get("FN"), m_low.get("TP"),
                json.dumps(m_low),
            ))
        for vr in d.get("validation_leaderboard", []):
            metric_rows.append((
                "SQLI", "Binary", vr["Model"], d["model_version"], "Validation",
                vr.get("Threshold"), vr.get("Accuracy"), vr.get("Balanced_Acc"), vr.get("Precision"),
                vr.get("Recall"), vr.get("Specificity"), vr.get("FPR"), vr.get("F1"), None,
                vr.get("PR_AUC"), vr.get("ROC_AUC"), vr.get("TN"), vr.get("FP"), vr.get("FN"), vr.get("TP"),
                json.dumps(vr),
            ))

    # 2. PaySim (FRAUD) Domain
    pay_reg_p  = ROOT / "models" / "paysim" / "paysim_model_registry_v1.json"
    pay_eval_p = ROOT / "outputs" / "metrics" / "paysim" / "paysim_final_test_evaluation_v1.json"
    if pay_reg_p.is_file() and pay_eval_p.is_file():
        pr = json.loads(pay_reg_p.read_text(encoding="utf-8"))
        pe = json.loads(pay_eval_p.read_text(encoding="utf-8"))
        task_map = {
            "LGBM Post-Tx Full (11)": ("PostTx_Full11", 1),
            "Incremental SGD (11)":   ("PostTx_SGD11", 0),
            "LGBM Sender-Only (10)":  ("PreTx_Sender10", 0),
            "LGBM Pre-Tx (13)":       ("PreTx_IntraBank13", 0),
            "LGBM No-Balance (6)":    ("Ablation_NoBalance6", 0),
        }
        for mname, meta in pr["models"].items():
            tname, is_prim = task_map.get(mname, (meta.get("contract_name", "Other"), 0))
            reg_rows.append((
                "FRAUD", tname, mname, pr["model_version"], meta["artifact_path"],
                len(meta["feature_names"]), meta["score_type"], float(meta["frozen_threshold"]),
                None, meta["reload_parity"], pr["raw_sha256"],
                is_prim, 1, json.dumps({"stage": meta.get("stage"), "feature_names": meta["feature_names"]}),
            ))
        for split_label, key in (("Validation", "validation_leaderboard"), ("Final Test", "final_test_leaderboard")):
            for r in pe.get(key, []):
                tname, _ = task_map.get(r["Model"], (r.get("Contract", "Other"), 0))
                metric_rows.append((
                    "FRAUD", tname, r["Model"], pe["model_version"], split_label,
                    r.get("Threshold"), r.get("Accuracy"), r.get("Balanced_Acc"), r.get("Precision"),
                    r.get("Recall"), r.get("Specificity"), r.get("FPR"), r.get("F1"), None,
                    r.get("PR_AUC"), r.get("ROC_AUC"), r.get("TN"), r.get("FP"), r.get("FN"), r.get("TP"),
                    json.dumps(r),
                ))

    # 3. LSNM2024 (NETWORK) Domain
    net_reg_p  = ROOT / "models" / "network" / "network_model_registry_v1.json"
    net_eval_p = ROOT / "outputs" / "metrics" / "network" / "network_final_test_evaluation_v1.json"
    if net_reg_p.is_file() and net_eval_p.is_file():
        nr = json.loads(net_reg_p.read_text(encoding="utf-8"))
        ne = json.loads(net_eval_p.read_text(encoding="utf-8"))
        b_meta = nr["models"]["binary"]
        m_meta = nr["models"]["multiclass"]
        f_cnt  = len(nr.get("feature_names", []))
        reg_rows.append((
            "NETWORK", "Binary", b_meta["name"], nr["model_version"], b_meta["artifact_path"],
            f_cnt, "Probability", float(b_meta["frozen_threshold"]), float(b_meta["low_fpr_threshold"]),
            b_meta["reload_parity"], nr["raw_sha256"], 0, 1, json.dumps({"task": "Binary"}),
        ))
        reg_rows.append((
            "NETWORK", "Multiclass", m_meta["name"], nr["model_version"], m_meta["artifact_path"],
            f_cnt, "Probability", round(1.0 / max(len(m_meta["classes"]), 1), 6), None,
            m_meta["reload_parity"], nr["raw_sha256"], 1, 1, json.dumps({"classes": m_meta["classes"]}),
        ))
        bm = ne["binary_champion"]["final_test_max_f1_metrics"]
        metric_rows.append((
            "NETWORK", "Binary", ne["binary_champion"]["name"], ne["model_version"], "Final Test (Max-F1)",
            bm.get("Threshold"), bm.get("Accuracy"), bm.get("Balanced_Acc"), bm.get("Precision"),
            bm.get("Recall"), bm.get("Specificity"), bm.get("FPR"), bm.get("F1"), None,
            bm.get("PR_AUC"), bm.get("ROC_AUC"), bm.get("TN"), bm.get("FP"), bm.get("FN"), bm.get("TP"),
            json.dumps(bm),
        ))
        bm_low = ne["binary_champion"].get("final_test_low_fpr_metrics")
        if bm_low:
            metric_rows.append((
                "NETWORK", "Binary", ne["binary_champion"]["name"], ne["model_version"], "Final Test (Low-FPR)",
                bm_low.get("Threshold"), bm_low.get("Accuracy"), bm_low.get("Balanced_Acc"), bm_low.get("Precision"),
                bm_low.get("Recall"), bm_low.get("Specificity"), bm_low.get("FPR"), bm_low.get("F1"), None,
                bm_low.get("PR_AUC"), bm_low.get("ROC_AUC"), bm_low.get("TN"), bm_low.get("FP"), bm_low.get("FN"), bm_low.get("TP"),
                json.dumps(bm_low),
            ))
        mm = ne["multiclass_model"]
        metric_rows.append((
            "NETWORK", "Multiclass", mm["name"], ne["model_version"], "Final Test",
            None, mm.get("final_test_accuracy"), None, None, None, None, None,
            mm.get("final_test_weighted_f1"), mm.get("final_test_macro_f1"),
            None, None, None, None, None, None, json.dumps(mm),
        ))
        for vr in ne.get("binary_validation_leaderboard", []):
            metric_rows.append((
                "NETWORK", "Binary", vr["Model"], ne["model_version"], "Validation",
                vr.get("Threshold"), vr.get("Accuracy"), vr.get("Balanced_Acc"), vr.get("Precision"),
                vr.get("Recall"), vr.get("Specificity"), vr.get("FPR"), vr.get("F1"), None,
                vr.get("PR_AUC"), vr.get("ROC_AUC"), vr.get("TN"), vr.get("FP"), vr.get("FN"), vr.get("TP"),
                json.dumps(vr),
            ))

    return reg_rows, metric_rows


def _clean_timestamp(series: pd.Series) -> list[str]:
    """Normalize ISO timestamps to SQL Server DATETIME2(0) friendly strings."""
    dt = pd.to_datetime(series, utc=True, errors="coerce")
    return dt.dt.strftime("%Y-%m-%d %H:%M:%S").fillna(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")).tolist()


def bulk_insert_predictions(cur, table_name: str, csv_paths: list[Path], batch_size: int = 20_000) -> int:
    """Truncate and bulk-load 15-field prediction CSVs into an isolated domain table."""
    cur.execute(f"DELETE FROM {table_name} WHERE IsDemo = 0;")
    insert_sql = (
        f"INSERT INTO {table_name} "
        "(PredictionID, DatasetDomain, TaskName, SourceRecordReference, ActualLabel, PredictedLabel, "
        "ModelName, ModelVersion, ScoreValue, ScoreType, ThresholdUsed, ResultType, EvaluationSplit, "
        "ReviewStatus, CreatedAtUTC, IsDemo) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)"
    )
    cur.fast_executemany = True
    total_inserted = 0

    for csv_p in csv_paths:
        if not csv_p.is_file():
            print(f"  [SKIP] Missing prediction file: {csv_p.name}")
            continue
        df = pd.read_csv(csv_p)
        assert list(df.columns) == EXPECTED_15_COLS, f"Contract mismatch in {csv_p.name}: {list(df.columns)}"
        df["CreatedAtUTC"] = _clean_timestamp(df["CreatedAtUTC"])
        df["SourceRecordReference"] = df["SourceRecordReference"].astype(str)
        df["ThresholdUsed"] = pd.to_numeric(df["ThresholdUsed"], errors="coerce")

        rows = [
            (
                str(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4]), str(r[5]),
                str(r[6]), str(r[7]), float(r[8]), str(r[9]),
                None if pd.isna(r[10]) else float(r[10]),
                str(r[11]), str(r[12]), str(r[13]), str(r[14]),
            )
            for r in df.itertuples(index=False, name=None)
        ]
        for start in range(0, len(rows), batch_size):
            cur.executemany(insert_sql, rows[start : start + batch_size])
        total_inserted += len(rows)
        print(f"  [LOADED] {csv_p.name:<56} -> {len(rows):>8,} rows into {table_name}")

    return total_inserted


def build_sqlite_mirror(reg_rows: list[tuple], metric_rows: list[tuple], pred_sources: dict[str, list[Path]]) -> Path:
    """Create a local SQLite analytical mirror with the exact same 15-field unified schema."""
    db_path = ROOT / "data" / "processed" / "sentinelbank_analytics.db"
    if db_path.exists():
        db_path.unlink()
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.executescript("""
        CREATE TABLE model_registry (
            DatasetDomain TEXT, TaskName TEXT, ModelName TEXT, ModelVersion TEXT, ArtifactPath TEXT,
            FeatureCount INT, ScoreType TEXT, FrozenThreshold REAL, AltThreshold REAL,
            ReloadParity TEXT, RawDatasetSHA256 TEXT, IsPrimaryUnified INT, IsActive INT, MetadataJSON TEXT
        );
        CREATE TABLE evaluation_metrics (
            DatasetDomain TEXT, TaskName TEXT, ModelName TEXT, ModelVersion TEXT, EvaluationSplit TEXT,
            ThresholdUsed REAL, Accuracy REAL, BalancedAccuracy REAL, PrecisionScore REAL, RecallScore REAL,
            Specificity REAL, FPR REAL, F1Score REAL, MacroF1 REAL, PRAUC REAL, ROCAUC REAL,
            TN INT, FP INT, FN INT, TP INT, DetailsJSON TEXT
        );
        CREATE TABLE unified_predictions (
            PredictionID TEXT PRIMARY KEY, DatasetDomain TEXT, TaskName TEXT, SourceRecordReference TEXT,
            ActualLabel TEXT, PredictedLabel TEXT, ModelName TEXT, ModelVersion TEXT,
            ScoreValue REAL, ScoreType TEXT, ThresholdUsed REAL, ResultType TEXT,
            EvaluationSplit TEXT, ReviewStatus TEXT, CreatedAtUTC TEXT, IsDemo INT DEFAULT 0
        );
        CREATE TABLE live_predictions (
            LiveEventID INTEGER PRIMARY KEY AUTOINCREMENT, DatasetDomain TEXT, TaskName TEXT,
            ModelName TEXT, ModelVersion TEXT, PredictedLabel TEXT, RiskTier TEXT, RecommendedAct TEXT,
            ScoreValue REAL, ScoreType TEXT, ThresholdUsed REAL, InputPayload TEXT,
            ReviewStatus TEXT DEFAULT 'Open', IsDemo INT DEFAULT 0, CreatedAtUTC TEXT
        );
    """)
    cur.executemany("INSERT INTO model_registry VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", reg_rows)
    cur.executemany("INSERT INTO evaluation_metrics VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", metric_rows)
    for csv_list in pred_sources.values():
        for csv_p in csv_list:
            if csv_p.is_file():
                df = pd.read_csv(csv_p)
                df["IsDemo"] = 0
                df.to_sql("unified_predictions", con, if_exists="append", index=False)
    cur.execute("CREATE INDEX idx_up_domain_task_res ON unified_predictions (DatasetDomain, TaskName, ResultType)")
    con.commit()
    con.close()
    return db_path


def main() -> int:
    parser = argparse.ArgumentParser(description="SentinelBank Step 6 SQL Server ETL Loader")
    parser.add_argument("--server", default=None, help="Explicit SQL Server host (overrides .env)")
    parser.add_argument("--sqlite-mirror", action="store_true", help="Also build local SQLite mirror")
    parser.add_argument("--sqlite-only", action="store_true", help="Build SQLite mirror only (skip SQL Server)")
    args = parser.parse_args()

    t0 = time.perf_counter()
    pred_dir = ROOT / "outputs" / "predictions"
    pred_sources = {
        "sec.SqliPredictions": [pred_dir / "sqli_final_test_unified_predictions_v1.csv"],
        "sec.FraudPredictions": [
            pred_dir / "paysim_final_test_unified_predictions_v1.csv",
            pred_dir / "paysim_final_test_pretx_sender10_predictions_v1.csv",
            pred_dir / "paysim_final_test_pretx_13_predictions_v1.csv",
        ],
        "sec.NetworkPredictions": [
            pred_dir / "network_final_test_unified_predictions_v1.csv",
            pred_dir / "network_final_test_binary_predictions_v1.csv",
        ],
    }

    reg_rows, metric_rows = collect_registry_and_metrics()
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "sql_server_status": "SKIPPED",
        "sqlite_mirror_path": None,
        "registry_rows": len(reg_rows),
        "metric_rows": len(metric_rows),
        "domain_summary": [],
    }

    if args.sqlite_mirror or args.sqlite_only:
        mirror_p = build_sqlite_mirror(reg_rows, metric_rows, pred_sources)
        report["sqlite_mirror_path"] = str(mirror_p)
        print(f"[OK] Built local analytical SQLite mirror: {mirror_p} ({mirror_p.stat().st_size / (1024**2):.2f} MB)")

    if not args.sqlite_only:
        print("=" * 80)
        print("SENTINELBANK STEP 6 — SQL SERVER DEPLOYMENT & THREE-DOMAIN INGESTION")
        print("=" * 80)
        assert SQL_MIGRATION_PATH.is_file(), f"Missing SQL migration file: {SQL_MIGRATION_PATH}"

        conn_master, host, driver = connect_sql_server("master", args.server)
        print(f"[CONNECTED] Server: {host} | Driver: {driver}")
        n_batches = run_sql_script_batches(conn_master, SQL_MIGRATION_PATH)
        conn_master.close()
        print(f"[MIGRATION] Executed {n_batches} T-SQL batches cleanly -> SentinelBankDB ready.")

        conn_db, _, _ = connect_sql_server("SentinelBankDB", host)
        cur = conn_db.cursor()

        # Upsert ModelRegistry & refresh EvaluationMetrics
        cur.execute("DELETE FROM ml.ModelRegistry;")
        cur.execute("DELETE FROM ml.EvaluationMetrics;")
        cur.fast_executemany = True
        cur.executemany(
            "INSERT INTO ml.ModelRegistry "
            "(DatasetDomain, TaskName, ModelName, ModelVersion, ArtifactPath, FeatureCount, ScoreType, "
            "FrozenThreshold, AltThreshold, ReloadParity, RawDatasetSHA256, IsPrimaryUnified, IsActive, MetadataJSON) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            reg_rows,
        )
        cur.executemany(
            "INSERT INTO ml.EvaluationMetrics "
            "(DatasetDomain, TaskName, ModelName, ModelVersion, EvaluationSplit, ThresholdUsed, Accuracy, "
            "BalancedAccuracy, PrecisionScore, RecallScore, Specificity, FPR, F1Score, MacroF1, PRAUC, ROCAUC, "
            "TN, FP, FN, TP, DetailsJSON) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            metric_rows,
        )
        conn_db.commit()
        print(f"[GOVERNANCE] Loaded {len(reg_rows)} models into ml.ModelRegistry & {len(metric_rows)} rows into ml.EvaluationMetrics.")

        # Bulk-load 15-field predictions into isolated domain tables
        loaded_counts = {}
        for tbl, csv_list in pred_sources.items():
            loaded_counts[tbl] = bulk_insert_predictions(cur, tbl, csv_list)
            conn_db.commit()

        # Integrity Verification via reporting.vw_DomainSummary
        cur.execute(
            "SELECT DatasetDomain, TaskName, ModelName, EvaluatedRecords, ActualPositives, "
            "PredictedPositives, TruePositives, FalsePositives, FalseNegatives, TrueNegatives "
            "FROM reporting.vw_DomainSummary ORDER BY DatasetDomain;"
        )
        cols = [c[0] for c in cur.description]
        summary_rows = [dict(zip(cols, row)) for row in cur.fetchall()]
        cur.execute("SELECT COUNT(*) FROM dbo.vw_UnifiedDashboardResults;")
        unified_total = int(cur.fetchone()[0])
        cur.execute("SELECT COUNT(*) FROM reporting.vw_UnifiedAlertCenter;")
        alert_total = int(cur.fetchone()[0])
        cur.execute("SELECT COUNT(*) FROM reporting.vw_MissedDetections;")
        missed_total = int(cur.fetchone()[0])
        conn_db.close()

        report.update({
            "sql_server_status": "VERIFIED",
            "server": host,
            "driver": driver,
            "database": "SentinelBankDB",
            "table_row_counts": loaded_counts,
            "unified_view_total_rows": unified_total,
            "unified_alert_center_rows": alert_total,
            "missed_detections_rows": missed_total,
            "domain_summary": summary_rows,
            "elapsed_sec": round(time.perf_counter() - t0, 2),
        })

        print("\n" + "=" * 80)
        print("SQL SERVER INTEGRITY CHECK — reporting.vw_DomainSummary (IsDemo = 0)")
        print("=" * 80)
        print(pd.DataFrame(summary_rows).to_string(index=False))
        print(f"\nUnified View Total (1:1 No Double-Count) : {unified_total:,}")
        print(f"Unified Alert Center (TP + FP)           : {alert_total:,}")
        print(f"Missed Detections (FN)                   : {missed_total:,}")
        print(f"Elapsed Time                             : {report['elapsed_sec']}s")

    out_report = REPORTS_DIR / "step6_sql_integrity_report_v1.json"
    out_report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n[SAVED] Integrity Report -> {out_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
