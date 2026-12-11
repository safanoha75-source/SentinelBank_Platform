"""
Database access layer for SentinelBank FastAPI.
Primary backend : Microsoft SQL Server (SentinelBankDB via pyodbc, strictly parameterized SQL).
Fallback mirror : Local SQLite analytical mirror (data/processed/sentinelbank_analytics.db).
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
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
SQLITE_MIRROR_PATH = ROOT / "data" / "processed" / "sentinelbank_analytics.db"


class SentinelDBService:
    """Thread-safe parameterized data access service with SQL Server primary & SQLite fallback."""

    def __init__(self, root: Path | None = None, force_sqlite: bool = False) -> None:
        self.root = root or ROOT
        self.sqlite_path = self.root / "data" / "processed" / "sentinelbank_analytics.db"
        self.force_sqlite = force_sqlite or os.getenv("SENTINEL_FORCE_SQLITE", "0") == "1"
        self.backend = "sqlite"
        self.server_info = "sqlite_mirror"
        self._conn_str: str | None = None

        if not self.force_sqlite:
            self._probe_sql_server()

    def _probe_sql_server(self) -> None:
        if pyodbc is None:
            return
        if load_dotenv is not None and (self.root / ".env").is_file():
            load_dotenv(self.root / ".env")
        drivers = [d for d in pyodbc.drivers() if "sql server" in d.lower()]
        if not drivers:
            return
        driver = next(
            (p for p in ("ODBC Driver 18 for SQL Server", "ODBC Driver 17 for SQL Server") if p in drivers),
            sorted(drivers)[-1],
        )
        env_host = os.getenv("SQLSERVER_HOST", "").strip()
        db_name = os.getenv("SQLSERVER_DATABASE", "SentinelBankDB").strip() or "SentinelBankDB"
        candidates = ([env_host] if env_host else []) + ["localhost", r"localhost\SQLEXPRESS", r".\SQLEXPRESS"]
        seen = set()
        for host in candidates:
            if not host or host in seen:
                continue
            seen.add(host)
            _sql_u = os.getenv("SQLSERVER_USER", "").strip()
            _sql_p = os.getenv("SQLSERVER_PASSWORD", "").strip()
            if _sql_u and _sql_p:
                _sql_p_esc = _sql_p.replace("}", "}}")
                parts = [f"DRIVER={{{driver}}}", f"SERVER={host}", f"DATABASE={db_name}", f"UID={_sql_u}", f"PWD={{{_sql_p_esc}}}", "Encrypt=yes", "TrustServerCertificate=yes"]
            else:
                parts = [f"DRIVER={{{driver}}}", f"SERVER={host}", f"DATABASE={db_name}", "Trusted_Connection=yes", "TrustServerCertificate=yes"]
            if "18" in driver or "17" in driver:
                parts += ["Encrypt=yes", "TrustServerCertificate=yes"]
            cstr = ";".join(parts)
            try:
                conn = pyodbc.connect(cstr, timeout=3)
                conn.close()
                self._conn_str = cstr
                self.backend = "sqlserver"
                self.server_info = f"{host} ({db_name} / {driver})"
                return
            except Exception:
                continue

    def _connect(self):
        if self.backend == "sqlserver" and self._conn_str and pyodbc is not None:
            return pyodbc.connect(self._conn_str, timeout=5)
        if not self.sqlite_path.is_file():
            raise FileNotFoundError(f"SQLite mirror not found: {self.sqlite_path}")
        return sqlite3.connect(self.sqlite_path, timeout=30.0)

    def _query_rows(self, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(sql, params)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            conn.close()

    def _execute(self, sql: str, params: tuple = ()) -> int | None:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(sql, params)
            last_id = getattr(cur, "lastrowid", None)
            sql_up = sql.upper()
            if self.backend == "sqlserver" and "OUTPUT INSERTED." in sql_up:
                row = cur.fetchone()
                if row and row[0] is not None:
                    last_id = int(row[0])
            elif self.backend == "sqlserver" and "INSERT" in sql_up:
                try:
                    cur.execute("SELECT CAST(COALESCE(SCOPE_IDENTITY(), @@IDENTITY) AS BIGINT);")
                    row = cur.fetchone()
                    if row and row[0] is not None:
                        last_id = int(row[0])
                except Exception:
                    pass
            conn.commit()
            return last_id
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Health & Summary Queries
    # ------------------------------------------------------------------
    def health(self) -> dict[str, Any]:
        summary = self.get_domain_summary()
        total_eval = sum(int(r["EvaluatedRecords"]) for r in summary)
        live_cnt = len(self.get_live_predictions(limit=5000))
        return {
            "status": "healthy",
            "database_backend": self.backend,
            "server_info": self.server_info,
            "domains_loaded": [r["DatasetDomain"] for r in summary],
            "total_evaluated_final_test_records": total_eval,
            "live_predictions_logged": live_cnt,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }

    def get_domain_summary(self) -> list[dict[str, Any]]:
        if self.backend == "sqlserver":
            return self._query_rows(
                "SELECT DatasetDomain, TaskName, ModelName, ModelVersion, EvaluatedRecords, "
                "ActualPositives, PredictedPositives, TruePositives, FalsePositives, "
                "FalseNegatives, TrueNegatives "
                "FROM reporting.vw_DomainSummary ORDER BY DatasetDomain;"
            )
        return self._query_rows("""
            SELECT
                DatasetDomain, TaskName, ModelName, ModelVersion,
                COUNT(*) AS EvaluatedRecords,
                SUM(CASE WHEN ResultType IN ('TP','FN') THEN 1 ELSE 0 END) AS ActualPositives,
                SUM(CASE WHEN ResultType IN ('TP','FP') THEN 1 ELSE 0 END) AS PredictedPositives,
                SUM(CASE WHEN ResultType = 'TP' THEN 1 ELSE 0 END) AS TruePositives,
                SUM(CASE WHEN ResultType = 'FP' THEN 1 ELSE 0 END) AS FalsePositives,
                SUM(CASE WHEN ResultType = 'FN' THEN 1 ELSE 0 END) AS FalseNegatives,
                SUM(CASE WHEN ResultType = 'TN' THEN 1 ELSE 0 END) AS TrueNegatives
            FROM unified_predictions
            WHERE IsDemo = 0 AND (
                (DatasetDomain = 'SQLI' AND TaskName = 'Binary') OR
                (DatasetDomain = 'FRAUD' AND TaskName = 'PostTx_Full11') OR
                (DatasetDomain = 'NETWORK' AND TaskName = 'Multiclass')
            )
            GROUP BY DatasetDomain, TaskName, ModelName, ModelVersion
            ORDER BY DatasetDomain;
        """)

    def get_model_registry(self, domain: str | None = None) -> list[dict[str, Any]]:
        tbl = "ml.ModelRegistry" if self.backend == "sqlserver" else "model_registry"
        if domain:
            return self._query_rows(
                f"SELECT DatasetDomain, TaskName, ModelName, ModelVersion, ArtifactPath, FeatureCount, "
                f"ScoreType, FrozenThreshold, AltThreshold, ReloadParity, RawDatasetSHA256, IsPrimaryUnified, IsActive "
                f"FROM {tbl} WHERE DatasetDomain = ? ORDER BY IsPrimaryUnified DESC, ModelName;",
                (domain.upper(),),
            )
        return self._query_rows(
            f"SELECT DatasetDomain, TaskName, ModelName, ModelVersion, ArtifactPath, FeatureCount, "
            f"ScoreType, FrozenThreshold, AltThreshold, ReloadParity, RawDatasetSHA256, IsPrimaryUnified, IsActive "
            f"FROM {tbl} ORDER BY DatasetDomain, IsPrimaryUnified DESC, ModelName;"
        )

    def get_evaluation_metrics(self, domain: str | None = None) -> list[dict[str, Any]]:
        tbl = "ml.EvaluationMetrics" if self.backend == "sqlserver" else "evaluation_metrics"
        cols = (
            "DatasetDomain, TaskName, ModelName, ModelVersion, EvaluationSplit, ThresholdUsed, "
            "Accuracy, BalancedAccuracy, PrecisionScore, RecallScore, Specificity, FPR, "
            "F1Score, MacroF1, PRAUC, ROCAUC, TN, FP, FN, TP"
        )
        if domain:
            return self._query_rows(
                f"SELECT {cols} FROM {tbl} WHERE DatasetDomain = ? ORDER BY EvaluationSplit, F1Score DESC;",
                (domain.upper(),),
            )
        return self._query_rows(f"SELECT {cols} FROM {tbl} ORDER BY DatasetDomain, EvaluationSplit, F1Score DESC;")

    # ------------------------------------------------------------------
    # Unified Alert Center, Missed Detections & Domain Explorers
    # ------------------------------------------------------------------
    def get_unified_alerts(
        self,
        domain: str | None = None,
        result_type: str | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 2000))
        clauses = ["ResultType IN ('TP', 'FP')"]
        params: list[Any] = []
        if domain and domain.upper() in {"SQLI", "FRAUD", "NETWORK"}:
            clauses.append("DatasetDomain = ?")
            params.append(domain.upper())
        if result_type and result_type.upper() in {"TP", "FP"}:
            clauses.append("ResultType = ?")
            params.append(result_type.upper())
        if search:
            clauses.append("(PredictionID LIKE ? OR SourceRecordReference LIKE ? OR PredictedLabel LIKE ?)")
            like = f"%{search.strip()}%"
            params.extend([like, like, like])

        where_sql = " AND ".join(clauses)
        if self.backend == "sqlserver":
            sql = (
                f"SELECT TOP ({limit}) PredictionID, DatasetDomain, TaskName, SourceRecordReference, "
                "ActualLabel, PredictedLabel, ModelName, ModelVersion, ScoreValue, ScoreType, "
                "ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC "
                f"FROM reporting.vw_UnifiedAlertCenter WHERE {where_sql} ORDER BY ScoreValue DESC;"
            )
        else:
            sql = (
                "SELECT PredictionID, DatasetDomain, TaskName, SourceRecordReference, "
                "ActualLabel, PredictedLabel, ModelName, ModelVersion, ScoreValue, ScoreType, "
                "ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC "
                "FROM unified_predictions WHERE IsDemo = 0 AND ("
                "(DatasetDomain='SQLI' AND TaskName='Binary') OR "
                "(DatasetDomain='FRAUD' AND TaskName='PostTx_Full11') OR "
                "(DatasetDomain='NETWORK' AND TaskName='Multiclass')"
                f") AND {where_sql} ORDER BY ScoreValue DESC LIMIT {limit};"
            )
        rows = self._query_rows(sql, tuple(params))
        for r in rows:
            if hasattr(r.get("CreatedAtUTC"), "isoformat"):
                r["CreatedAtUTC"] = r["CreatedAtUTC"].isoformat()
        return rows

    def get_missed_detections(self, domain: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 2000))
        params: list[Any] = []
        dom_clause = ""
        if domain and domain.upper() in {"SQLI", "FRAUD", "NETWORK"}:
            dom_clause = " AND DatasetDomain = ?"
            params.append(domain.upper())

        if self.backend == "sqlserver":
            sql = (
                f"SELECT TOP ({limit}) PredictionID, DatasetDomain, TaskName, SourceRecordReference, "
                "ActualLabel, PredictedLabel, ModelName, ModelVersion, ScoreValue, ScoreType, "
                "ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC "
                f"FROM reporting.vw_MissedDetections WHERE 1=1{dom_clause} ORDER BY ScoreValue DESC;"
            )
        else:
            sql = (
                "SELECT PredictionID, DatasetDomain, TaskName, SourceRecordReference, "
                "ActualLabel, PredictedLabel, ModelName, ModelVersion, ScoreValue, ScoreType, "
                "ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC "
                "FROM unified_predictions WHERE IsDemo = 0 AND ResultType = 'FN' AND ("
                "(DatasetDomain='SQLI' AND TaskName='Binary') OR "
                "(DatasetDomain='FRAUD' AND TaskName='PostTx_Full11') OR "
                "(DatasetDomain='NETWORK' AND TaskName='Multiclass')"
                f"){dom_clause} ORDER BY ScoreValue DESC LIMIT {limit};"
            )
        rows = self._query_rows(sql, tuple(params))
        for r in rows:
            if hasattr(r.get("CreatedAtUTC"), "isoformat"):
                r["CreatedAtUTC"] = r["CreatedAtUTC"].isoformat()
        return rows

    def get_domain_predictions(
        self,
        domain: str,
        task_name: str | None = None,
        result_type: str | None = None,
        search: str | None = None,
        limit: int = 300,
    ) -> list[dict[str, Any]]:
        dom = domain.upper()
        table_map = {"SQLI": "sec.SqliPredictions", "FRAUD": "sec.FraudPredictions", "NETWORK": "sec.NetworkPredictions"}
        if dom not in table_map:
            raise ValueError(f"Unsupported domain: {domain}")
        limit = max(1, min(int(limit), 2000))

        clauses = ["IsDemo = 0"]
        params: list[Any] = []
        if self.backend != "sqlserver":
            clauses.append("DatasetDomain = ?")
            params.append(dom)
        if task_name:
            clauses.append("TaskName = ?")
            params.append(task_name)
        if result_type and result_type.upper() in {"TP", "FP", "FN", "TN"}:
            clauses.append("ResultType = ?")
            params.append(result_type.upper())
        if search:
            clauses.append("(PredictionID LIKE ? OR SourceRecordReference LIKE ? OR ActualLabel LIKE ? OR PredictedLabel LIKE ?)")
            like = f"%{search.strip()}%"
            params.extend([like, like, like, like])

        where_sql = " AND ".join(clauses)
        if self.backend == "sqlserver":
            sql = (
                f"SELECT TOP ({limit}) PredictionID, DatasetDomain, TaskName, SourceRecordReference, "
                "ActualLabel, PredictedLabel, ModelName, ModelVersion, ScoreValue, ScoreType, "
                "ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC "
                f"FROM {table_map[dom]} WHERE {where_sql} ORDER BY ScoreValue DESC;"
            )
        else:
            sql = (
                "SELECT PredictionID, DatasetDomain, TaskName, SourceRecordReference, "
                "ActualLabel, PredictedLabel, ModelName, ModelVersion, ScoreValue, ScoreType, "
                "ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC "
                f"FROM unified_predictions WHERE {where_sql} ORDER BY ScoreValue DESC LIMIT {limit};"
            )
        rows = self._query_rows(sql, tuple(params))
        for r in rows:
            if hasattr(r.get("CreatedAtUTC"), "isoformat"):
                r["CreatedAtUTC"] = r["CreatedAtUTC"].isoformat()
        return rows

    def get_score_distribution(self, domain: str, task_name: str, bins: int = 28) -> dict[str, Any]:
        """Return binned ScoreValue histogram for Normal vs Positive classes for Plotly visualization."""
        dom = domain.upper()
        table_map = {"SQLI": "sec.SqliPredictions", "FRAUD": "sec.FraudPredictions", "NETWORK": "sec.NetworkPredictions"}
        if self.backend == "sqlserver":
            rows = self._query_rows(
                f"SELECT ActualLabel, ScoreValue, ThresholdUsed FROM {table_map[dom]} WHERE IsDemo = 0 AND TaskName = ?;",
                (task_name,),
            )
        else:
            rows = self._query_rows(
                "SELECT ActualLabel, ScoreValue, ThresholdUsed FROM unified_predictions "
                "WHERE IsDemo = 0 AND DatasetDomain = ? AND TaskName = ?;",
                (dom, task_name),
            )
        if not rows:
            return {"domain": dom, "task_name": task_name, "bins": [], "normal_counts": [], "positive_counts": [], "threshold": None}

        df = pd.DataFrame(rows)
        scores = pd.to_numeric(df["ScoreValue"], errors="coerce").dropna().to_numpy(dtype=float)
        if not len(scores):
            return {"domain": dom, "task_name": task_name, "bins": [], "normal_counts": [], "positive_counts": [], "threshold": None}

        is_norm = df["ActualLabel"].astype(str).str.lower().isin(["normal", "benign", "0"]).to_numpy()
        s_norm = df.loc[is_norm, "ScoreValue"].to_numpy(dtype=float)
        s_pos  = df.loc[~is_norm, "ScoreValue"].to_numpy(dtype=float)

        lo, hi = float(np.percentile(scores, 0.5)), float(np.percentile(scores, 99.5))
        if hi <= lo:
            lo, hi = float(scores.min()), float(scores.max() + 1e-6)
        edges = np.linspace(lo, hi, bins + 1)
        h_norm, _ = np.histogram(np.clip(s_norm, lo, hi), bins=edges)
        h_pos, _  = np.histogram(np.clip(s_pos, lo, hi), bins=edges)
        centers = ((edges[:-1] + edges[1:]) / 2.0).round(4).tolist()
        thr = float(df["ThresholdUsed"].dropna().iloc[0]) if df["ThresholdUsed"].notna().any() else None

        return {
            "domain": dom,
            "task_name": task_name,
            "bin_centers": centers,
            "normal_counts": h_norm.tolist(),
            "positive_counts": h_pos.tolist(),
            "threshold": thr,
            "total_records": int(len(df)),
        }

    # ------------------------------------------------------------------
    # Live Operational Events & Analyst Action Queue (Human-in-the-Loop)
    # ------------------------------------------------------------------
    def log_live_prediction(
        self,
        domain: str,
        task_name: str,
        model_name: str,
        model_version: str,
        predicted_label: str,
        risk_tier: str,
        recommended_action: str,
        score_value: float,
        score_type: str,
        threshold_used: float | None,
        input_payload: dict[str, Any],
        auto_queue: bool = True,
    ) -> int | None:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        payload_json = json.dumps(input_payload)
        if self.backend == "sqlserver":
            live_id = self._execute(
                "INSERT INTO sec.LivePredictions "
                "(DatasetDomain, TaskName, ModelName, ModelVersion, PredictedLabel, RiskTier, RecommendedAct, "
                "ScoreValue, ScoreType, ThresholdUsed, InputPayload, ReviewStatus, IsDemo, CreatedAtUTC) "
                "OUTPUT INSERTED.LiveEventID "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?, 'Open', 0, ?);",
                (
                    domain, task_name, model_name, model_version, predicted_label, risk_tier,
                    recommended_action, float(score_value), score_type, threshold_used, payload_json, now_str,
                ),
            )
            if auto_queue and risk_tier in {"HIGH", "CRITICAL"}:
                self._execute(
                    "INSERT INTO ops.ActionQueue (DatasetDomain, ReferenceID, ProposedAction, Severity, Status, AnalystNote, CreatedAtUTC) "
                    "OUTPUT INSERTED.ActionID "
                    "VALUES (?, ?, ?, ?, 'Executed', 'AUTO-STOPPED by Autonomous Sentinel Watchdog', ?);",
                    (domain, f"LIVE-{live_id}", recommended_action[:78], risk_tier, now_str),
                )
            return live_id

        # SQLite mirror persistence
        live_id = self._execute(
            "INSERT INTO live_predictions "
            "(DatasetDomain, TaskName, ModelName, ModelVersion, PredictedLabel, RiskTier, RecommendedAct, "
            "ScoreValue, ScoreType, ThresholdUsed, InputPayload, ReviewStatus, IsDemo, CreatedAtUTC) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?, 'Open', 0, ?);",
            (
                domain, task_name, model_name, model_version, predicted_label, risk_tier,
                recommended_action, float(score_value), score_type, threshold_used, payload_json, now_str,
            ),
        )
        return live_id

    def get_live_predictions(self, domain: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        params: list[Any] = []
        dom_clause = ""
        if domain and domain.upper() in {"SQLI", "FRAUD", "NETWORK"}:
            dom_clause = " AND DatasetDomain = ?"
            params.append(domain.upper())

        if self.backend == "sqlserver":
            sql = (
                f"SELECT TOP ({limit}) LiveEventID, DatasetDomain, TaskName, ModelName, ModelVersion, "
                "PredictedLabel, RiskTier, RecommendedAct, ScoreValue, ScoreType, ThresholdUsed, "
                "ReviewStatus, CreatedAtUTC "
                f"FROM sec.LivePredictions WHERE IsDemo = 0{dom_clause} ORDER BY LiveEventID DESC;"
            )
        else:
            sql = (
                "SELECT LiveEventID, DatasetDomain, TaskName, ModelName, ModelVersion, "
                "PredictedLabel, RiskTier, RecommendedAct, ScoreValue, ScoreType, ThresholdUsed, "
                "ReviewStatus, CreatedAtUTC "
                f"FROM live_predictions WHERE IsDemo = 0{dom_clause} ORDER BY LiveEventID DESC LIMIT {limit};"
            )
        rows = self._query_rows(sql, tuple(params))
        for r in rows:
            if hasattr(r.get("CreatedAtUTC"), "isoformat"):
                r["CreatedAtUTC"] = r["CreatedAtUTC"].isoformat()
        return rows

    def get_action_queue(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if self.backend != "sqlserver":
            return []
        limit = max(1, min(int(limit), 500))
        params: list[Any] = []
        st_clause = ""
        if status:
            st_clause = " WHERE Status = ?"
            params.append(status)
        rows = self._query_rows(
            f"SELECT TOP ({limit}) ActionID, DatasetDomain, ReferenceID, ProposedAction, Severity, Status, AnalystNote, CreatedAtUTC "
            f"FROM ops.ActionQueue{st_clause} ORDER BY ActionID DESC;",
            tuple(params),
        )
        for r in rows:
            if hasattr(r.get("CreatedAtUTC"), "isoformat"):
                r["CreatedAtUTC"] = r["CreatedAtUTC"].isoformat()
        return rows

    def update_action_status(self, action_id: int, status: str, note: str) -> dict[str, Any]:
        if self.backend != "sqlserver":
            return {"updated": False, "reason": "ActionQueue requires SQL Server backend"}
        self._execute(
            "UPDATE ops.ActionQueue SET Status = ?, AnalystNote = ? WHERE ActionID = ?;",
            (status, note, int(action_id)),
        )
        return {"updated": True, "action_id": int(action_id), "status": status}

    def create_action(
        self,
        dataset_domain: str,
        reference_id: str,
        proposed_action: str,
        severity: str,
        analyst_note: str = "",
        status: str = "Proposed",
    ) -> dict[str, Any]:
        valid_status = status if status in {"Proposed", "Approved", "Rejected", "Executed"} else "Proposed"
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if self.backend == "sqlserver":
            act_id = self._execute(
                "INSERT INTO ops.ActionQueue (DatasetDomain, ReferenceID, ProposedAction, Severity, Status, AnalystNote, CreatedAtUTC) "
                "OUTPUT INSERTED.ActionID "
                "VALUES (?, ?, ?, ?, ?, ?, ?);",
                (dataset_domain.upper(), reference_id, proposed_action, severity.upper(), valid_status, analyst_note, now_str),
            )
            return {"created": True, "action_id": act_id, "status": valid_status}
        return {"created": False, "action_id": None, "status": valid_status, "reason": "ActionQueue write requires SQL Server backend"}

    def get_prediction_by_id(self, prediction_id: str) -> dict[str, Any] | None:
        pid = prediction_id.strip()
        if not pid:
            return None
        if self.backend == "sqlserver":
            rows = self._query_rows(
                "SELECT TOP (1) PredictionID, DatasetDomain, TaskName, SourceRecordReference, "
                "ActualLabel, PredictedLabel, ModelName, ModelVersion, ScoreValue, ScoreType, "
                "ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC "
                "FROM dbo.vw_AllDomainPredictions WHERE PredictionID = ?;",
                (pid,),
            )
        else:
            rows = self._query_rows(
                "SELECT PredictionID, DatasetDomain, TaskName, SourceRecordReference, "
                "ActualLabel, PredictedLabel, ModelName, ModelVersion, ScoreValue, ScoreType, "
                "ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC "
                "FROM unified_predictions WHERE PredictionID = ? LIMIT 1;",
                (pid,),
            )
        if not rows:
            return None
        r = rows[0]
        if hasattr(r.get("CreatedAtUTC"), "isoformat"):
            r["CreatedAtUTC"] = r["CreatedAtUTC"].isoformat()
        return r


    def get_latest_live_event_id(self) -> int:
        if self.backend == "sqlserver":
            rows = self._query_rows("SELECT ISNULL(MAX(LiveEventID), 0) AS MaxID FROM sec.LivePredictions WHERE IsDemo = 0;")
        else:
            rows = self._query_rows("SELECT COALESCE(MAX(LiveEventID), 0) AS MaxID FROM live_predictions WHERE IsDemo = 0;")
        return int(rows[0]["MaxID"]) if rows else 0

    def get_live_events_since(self, since_id: int, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        if self.backend == "sqlserver":
            rows = self._query_rows(
                f"SELECT TOP ({limit}) LiveEventID, DatasetDomain, TaskName, ModelName, ModelVersion, "
                "PredictedLabel, RiskTier, RecommendedAct, ScoreValue, ScoreType, ThresholdUsed, "
                "ReviewStatus, CreatedAtUTC "
                "FROM sec.LivePredictions WHERE IsDemo = 0 AND LiveEventID > ? ORDER BY LiveEventID ASC;",
                (int(since_id),),
            )
        else:
            rows = self._query_rows(
                "SELECT LiveEventID, DatasetDomain, TaskName, ModelName, ModelVersion, "
                "PredictedLabel, RiskTier, RecommendedAct, ScoreValue, ScoreType, ThresholdUsed, "
                "ReviewStatus, CreatedAtUTC "
                f"FROM live_predictions WHERE IsDemo = 0 AND LiveEventID > ? ORDER BY LiveEventID ASC LIMIT {limit};",
                (int(since_id),),
            )
        for r in rows:
            if hasattr(r.get("CreatedAtUTC"), "isoformat"):
                r["CreatedAtUTC"] = r["CreatedAtUTC"].isoformat()
        return rows

    def stop_all_pending_actions(self, note: str = "Batch executed by AI SOC Voice Copilot") -> int:
        if self.backend != "sqlserver":
            return 0
        rows = self._query_rows("SELECT ActionID FROM ops.ActionQueue WHERE Status = 'Proposed';")
        if not rows:
            return 0
        self._execute(
            "UPDATE ops.ActionQueue SET Status = 'Executed', AnalystNote = ? WHERE Status = 'Proposed';",
            (note,),
        )
        return len(rows)


    def ensure_notification_table(self) -> None:
        """Auto-create ops.NotificationLog (SQL Server) or notification_log (SQLite) idempotently."""
        try:
            if self.backend == "sqlserver":
                self._execute("""
                    IF OBJECT_ID(N'ops.NotificationLog', N'U') IS NULL
                    BEGIN
                        CREATE TABLE ops.NotificationLog (
                            NotificationID  BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
                            IncidentID      VARCHAR(50)          NOT NULL,
                            DatasetDomain   VARCHAR(20)          NOT NULL,
                            Channel         VARCHAR(20)          NOT NULL,
                            Recipient       NVARCHAR(200)        NOT NULL,
                            Severity        VARCHAR(20)          NOT NULL,
                            Status          VARCHAR(30)          NOT NULL,
                            Subject         NVARCHAR(220)        NOT NULL,
                            MessagePreview  NVARCHAR(MAX)        NULL,
                            ErrorDetail     NVARCHAR(400)        NULL,
                            SentAtUTC       DATETIME2(0)         NOT NULL DEFAULT (SYSUTCDATETIME())
                        );
                    END
                """)
            else:
                self._execute("""
                    CREATE TABLE IF NOT EXISTS notification_log (
                        NotificationID INTEGER PRIMARY KEY AUTOINCREMENT,
                        IncidentID TEXT NOT NULL, DatasetDomain TEXT NOT NULL,
                        Channel TEXT NOT NULL, Recipient TEXT NOT NULL,
                        Severity TEXT NOT NULL, Status TEXT NOT NULL,
                        Subject TEXT NOT NULL, MessagePreview TEXT,
                        ErrorDetail TEXT, SentAtUTC TEXT NOT NULL
                    );
                """)
        except Exception:
            pass

    def log_notification(
        self,
        incident_id: str,
        dataset_domain: str,
        channel: str,
        recipient: str,
        severity: str,
        status: str,
        subject: str,
        message_preview: str,
        error_detail: str = "",
    ) -> int | None:
        self.ensure_notification_table()
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if self.backend == "sqlserver":
            return self._execute(
                "INSERT INTO ops.NotificationLog "
                "(IncidentID, DatasetDomain, Channel, Recipient, Severity, Status, Subject, MessagePreview, ErrorDetail, SentAtUTC) "
                "OUTPUT INSERTED.NotificationID "
                "VALUES (?,?,?,?,?,?,?,?,?,?);",
                (incident_id, dataset_domain.upper(), channel.upper(), recipient, severity.upper(), status, subject[:215], message_preview, error_detail[:390], now_str),
            )
        return self._execute(
            "INSERT INTO notification_log "
            "(IncidentID, DatasetDomain, Channel, Recipient, Severity, Status, Subject, MessagePreview, ErrorDetail, SentAtUTC) "
            "VALUES (?,?,?,?,?,?,?,?,?,?);",
            (incident_id, dataset_domain.upper(), channel.upper(), recipient, severity.upper(), status, subject[:215], message_preview, error_detail[:390], now_str),
        )

    def get_notification_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        self.ensure_notification_table()
        limit = max(1, min(int(limit), 300))
        try:
            if self.backend == "sqlserver":
                rows = self._query_rows(
                    f"SELECT TOP ({limit}) NotificationID, IncidentID, DatasetDomain, Channel, Recipient, "
                    "Severity, Status, Subject, ErrorDetail, SentAtUTC "
                    "FROM ops.NotificationLog ORDER BY NotificationID DESC;"
                )
            else:
                rows = self._query_rows(
                    "SELECT NotificationID, IncidentID, DatasetDomain, Channel, Recipient, "
                    "Severity, Status, Subject, ErrorDetail, SentAtUTC "
                    f"FROM notification_log ORDER BY NotificationID DESC LIMIT {limit};"
                )
            for r in rows:
                if hasattr(r.get("SentAtUTC"), "isoformat"):
                    r["SentAtUTC"] = r["SentAtUTC"].isoformat()
            return rows
        except Exception:
            return []

# === SENTINELBANK DOCKER TTL CACHE ===
import copy as _sb_copy
import threading as _sb_threading
import time as _sb_time

_SB_CACHE: dict = {}
_SB_CACHE_LOCK = _sb_threading.Lock()


def _sb_make_ttl_wrapper(fn, ttl_sec: float, fn_name: str):
    def _wrapped(self, *args, **kwargs):
        try:
            key = (id(self), fn_name, args, tuple(sorted(kwargs.items())))
            hash(key)
        except TypeError:
            return fn(self, *args, **kwargs)
        now = _sb_time.monotonic()
        with _SB_CACHE_LOCK:
            hit = _SB_CACHE.get(key)
            if hit is not None and (now - hit[0]) < ttl_sec:
                return _sb_copy.deepcopy(hit[1])
        res = fn(self, *args, **kwargs)
        with _SB_CACHE_LOCK:
            _SB_CACHE[key] = (_sb_time.monotonic(), _sb_copy.deepcopy(res))
        return res
    return _wrapped


if "SentinelDBService" in globals():
    for _m_name, _ttl in [
        ("get_domain_summary", 60.0),
        ("get_model_registry", 60.0),
        ("get_metrics", 60.0),
        ("get_model_metrics", 60.0),
        ("get_score_distribution", 60.0),
        ("get_missed_detections", 45.0),
        ("get_alerts", 10.0),
        ("get_daily_report", 5.0),
        ("get_live_predictions", 3.0),
        ("get_action_queue", 3.0),
    ]:
        if hasattr(SentinelDBService, _m_name):
            setattr(
                SentinelDBService,
                _m_name,
                _sb_make_ttl_wrapper(getattr(SentinelDBService, _m_name), _ttl, _m_name),
            )
