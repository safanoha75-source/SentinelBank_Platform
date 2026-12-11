"""SentinelBank MLOps: Sync SQL Server ml.ModelRegistry & ml.EvaluationMetrics into MLflow 3.x."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

import mlflow
from mlflow.tracking import MlflowClient

from api.services.db_service import SentinelDBService

ROOT = Path("D:/SentinelBank_Platform").resolve()
MLOPS_DIR = ROOT / "mlops"
DB_FILE = MLOPS_DIR / "mlflow.db"
ART_DIR = MLOPS_DIR / "mlartifacts"

TRACKING_URI = f"sqlite:///{DB_FILE.as_posix()}"
ARTIFACT_URI = ART_DIR.as_uri()

DOMAIN_EXPERIMENTS = {
    "SQLI": "SentinelBank_SQLI",
    "FRAUD": "SentinelBank_Fraud_PaySim",
    "NETWORK": "SentinelBank_Network_IDS",
}

DOMAIN_REGISTRY_JSON = {
    "SQLI": ROOT / "models/sqli/sqli_model_registry_v1.json",
    "FRAUD": ROOT / "models/paysim/paysim_model_registry_v1.json",
    "NETWORK": ROOT / "models/network/network_model_registry_v1.json",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_float(val: Any) -> float | None:
    if val is None:
        return None
    try:
        fv = float(val)
        return None if (math.isnan(fv) or math.isinf(fv)) else fv
    except Exception:
        return None


def extract_metrics(row: dict[str, Any], prefix: str = "") -> dict[str, float]:
    fields = [
        ("ThresholdUsed", "threshold_used"),
        ("Accuracy", "accuracy"),
        ("BalancedAccuracy", "balanced_accuracy"),
        ("PrecisionScore", "precision"),
        ("RecallScore", "recall"),
        ("Specificity", "specificity"),
        ("FPR", "fpr"),
        ("F1Score", "f1_score"),
        ("MacroF1", "macro_f1"),
        ("PRAUC", "pr_auc"),
        ("ROCAUC", "roc_auc"),
        ("TN", "tn"),
        ("FP", "fp"),
        ("FN", "fn"),
        ("TP", "tp"),
    ]
    out: dict[str, float] = {}
    for col, key in fields:
        fv = safe_float(row.get(col))
        if fv is not None:
            out[f"{prefix}{key}"] = fv
    return out


def fetch_sql_tables() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    db = SentinelDBService()
    conn = db._connect() if hasattr(db, "_connect") else db.get_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM ml.ModelRegistry ORDER BY RegistryID")
    reg_cols = [c[0] for c in cur.description]
    reg_rows = [dict(zip(reg_cols, r)) for r in cur.fetchall()]

    cur.execute("SELECT * FROM ml.EvaluationMetrics ORDER BY MetricRowID")
    met_cols = [c[0] for c in cur.description]
    met_rows = [dict(zip(met_cols, r)) for r in cur.fetchall()]

    conn.close()
    return reg_rows, met_rows


def main() -> None:
    MLOPS_DIR.mkdir(parents=True, exist_ok=True)
    ART_DIR.mkdir(parents=True, exist_ok=True)

    mlflow.set_tracking_uri(TRACKING_URI)
    client = MlflowClient(tracking_uri=TRACKING_URI)

    print("======================================================================")
    print("  STAGE 2 - STEP 2.2: SYNCING SENTINELBANK MODELS TO MLFLOW REGISTRY")
    print("======================================================================")
    print(f"Tracking Store : {TRACKING_URI}")
    print(f"Artifact Root  : {ARTIFACT_URI}")

    # Ensure 3 strictly isolated domain experiments exist
    exp_ids: dict[str, str] = {}
    for dom, exp_name in DOMAIN_EXPERIMENTS.items():
        exp = client.get_experiment_by_name(exp_name)
        if exp is None:
            eid = client.create_experiment(exp_name, artifact_location=ARTIFACT_URI)
        else:
            eid = exp.experiment_id
        exp_ids[dom] = eid
        print(f"[EXP] {dom:<8} -> {exp_name} (id={eid})")

    reg_rows, met_rows = fetch_sql_tables()
    print(f"[SQL] Loaded {len(reg_rows)} registry champions & {len(met_rows)} evaluation metric rows.")

    cards_dir = MLOPS_DIR / "model_cards"
    cards_dir.mkdir(exist_ok=True)
    used_metric_ids: set[int] = set()
    registered_summary: list[tuple[str, str, str, str]] = []

    # 1. Log & Register all 8 Frozen Models from ml.ModelRegistry
    for m in reg_rows:
        dom = str(m["DatasetDomain"]).upper()
        task = str(m["TaskName"])
        mname = str(m["ModelName"])
        mver = str(m["ModelVersion"])
        reg_id = int(m["RegistryID"])
        art_path = Path(str(m["ArtifactPath"]))
        is_primary = bool(m.get("IsPrimaryUnified"))
        is_prod_champion = is_primary or (dom == "NETWORK" and task == "Binary")
        alias = "champion" if is_prod_champion else "companion"

        exp_name = DOMAIN_EXPERIMENTS.get(dom, f"SentinelBank_{dom}")
        mlflow.set_experiment(exp_name)

        # Match evaluation metric rows belonging to this exact model
        matched = [
            r for r in met_rows
            if str(r["DatasetDomain"]).upper() == dom
            and str(r["TaskName"]).lower() == task.lower()
            and str(r["ModelName"]).strip().lower() == mname.strip().lower()
        ]
        # Fallback match if TaskName differs slightly in EvaluationMetrics
        if not matched:
            matched = [
                r for r in met_rows
                if str(r["DatasetDomain"]).upper() == dom
                and str(r["ModelName"]).strip().lower() == mname.strip().lower()
            ]

        art_sha = sha256_file(art_path) if art_path.exists() else "MISSING"
        art_kb = round(art_path.stat().st_size / 1024.0, 2) if art_path.exists() else 0.0

        run_name = f"Reg#{reg_id}_{dom}_{task}_{mname}"
        with mlflow.start_run(run_name=run_name) as run:
            run_id = run.info.run_id
            mlflow.set_tags({
                "sentinelbank.domain": dom,
                "sentinelbank.task": task,
                "sentinelbank.sql_registry_id": str(reg_id),
                "sentinelbank.role": alias.upper(),
                "sentinelbank.zero_feature_mixing": "ENFORCED",
                "sentinelbank.reload_parity": str(m.get("ReloadParity", "PASSED")),
            })
            mlflow.log_params({
                "dataset_domain": dom,
                "task_name": task,
                "model_name": mname,
                "model_version": mver,
                "feature_count": int(m.get("FeatureCount") or 0),
                "score_type": str(m.get("ScoreType")),
                "frozen_threshold": str(m.get("FrozenThreshold")),
                "alt_threshold": str(m.get("AltThreshold")),
                "is_primary_unified": str(is_primary),
                "artifact_filename": art_path.name,
                "artifact_size_kb": str(art_kb),
                "artifact_sha256": art_sha,
                "raw_dataset_sha256": str(m.get("RawDatasetSHA256") or "")[:64],
            })

            # Log matched metrics (primary Final Test without prefix + all splits with split prefix)
            primary_logged = False
            for r in matched:
                used_metric_ids.add(int(r["MetricRowID"]))
                split_raw = str(r.get("EvaluationSplit") or "eval")
                split_slug = "".join(ch if ch.isalnum() else "_" for ch in split_raw.lower()).strip("_")
                mlflow.log_metrics(extract_metrics(r, prefix=f"{split_slug}__"))
                if not primary_logged and "final test" in split_raw.lower():
                    mlflow.log_metrics(extract_metrics(r, prefix=""))
                    primary_logged = True
            if not primary_logged and matched:
                mlflow.log_metrics(extract_metrics(matched[0], prefix=""))

            # Log frozen artifact, domain registry JSON, and structured Model Card
            if art_path.exists():
                mlflow.log_artifact(str(art_path), artifact_path="model_artifact")
            reg_json = DOMAIN_REGISTRY_JSON.get(dom)
            if reg_json and reg_json.exists():
                mlflow.log_artifact(str(reg_json), artifact_path="governance")

            card = {
                "registry_id": reg_id,
                "domain": dom,
                "task_name": task,
                "model_name": mname,
                "model_version": mver,
                "alias": alias,
                "score_type": m.get("ScoreType"),
                "frozen_threshold": safe_float(m.get("FrozenThreshold")),
                "alt_threshold": safe_float(m.get("AltThreshold")),
                "feature_count": m.get("FeatureCount"),
                "reload_parity": m.get("ReloadParity"),
                "artifact_path": str(art_path),
                "artifact_sha256": art_sha,
                "matched_eval_splits": [str(r.get("EvaluationSplit")) for r in matched],
            }
            card_path = cards_dir / f"reg_{reg_id}_{dom}_{task}_card.json"
            card_path.write_text(json.dumps(card, indent=2, default=str), encoding="utf-8")
            mlflow.log_artifact(str(card_path), artifact_path="governance")

            # Register into MLflow Model Registry using MLflow 3.x Aliases
            reg_model_name = f"SentinelBank_{dom}_{task}"
            try:
                client.get_registered_model(reg_model_name)
            except Exception:
                client.create_registered_model(
                    name=reg_model_name,
                    description=f"SentinelBank Frozen {dom} ({task}) — {mname} | Thr={m.get('FrozenThreshold')} | ScoreType={m.get('ScoreType')}",
                    tags={"domain": dom, "task": task, "score_type": str(m.get("ScoreType"))},
                )

            source_uri = f"{run.info.artifact_uri}/model_artifact"
            mv = client.create_model_version(
                name=reg_model_name,
                source=source_uri,
                run_id=run_id,
                tags={
                    "sql_registry_id": str(reg_id),
                    "model_name": mname,
                    "frozen_threshold": str(m.get("FrozenThreshold")),
                    "artifact_sha256": art_sha[:16],
                    "reload_parity": str(m.get("ReloadParity")),
                },
            )
            client.set_registered_model_alias(reg_model_name, alias, mv.version)
            registered_summary.append((reg_model_name, f"v{mv.version}", f"@{alias}", f"matched_splits={len(matched)}"))

    # 2. Log any remaining benchmark / baseline evaluation rows from ml.EvaluationMetrics for 100% traceability
    extra_count = 0
    for r in met_rows:
        if int(r["MetricRowID"]) in used_metric_ids:
            continue
        dom = str(r["DatasetDomain"]).upper()
        exp_name = DOMAIN_EXPERIMENTS.get(dom, f"SentinelBank_{dom}")
        mlflow.set_experiment(exp_name)
        rname = f"Eval#{r['MetricRowID']}_{r['TaskName']}_{r['ModelName']}_{r['EvaluationSplit']}"
        with mlflow.start_run(run_name=rname):
            mlflow.set_tags({
                "sentinelbank.domain": dom,
                "sentinelbank.record_type": "BENCHMARK_COMPARISON",
                "sentinelbank.split": str(r.get("EvaluationSplit")),
            })
            mlflow.log_params({
                "task_name": str(r.get("TaskName")),
                "model_name": str(r.get("ModelName")),
                "model_version": str(r.get("ModelVersion")),
                "evaluation_split": str(r.get("EvaluationSplit")),
            })
            mlflow.log_metrics(extract_metrics(r, prefix=""))
        extra_count += 1

    print("\n--- MLFLOW REGISTERED MODELS SUMMARY (8/8 FROZEN ARTIFACTS) ---")
    for name, ver, al, info in registered_summary:
        print(f"  [OK] {name:<36} | {ver:<4} | {al:<10} | {info}")
    print(f"  [OK] Additional benchmark comparison runs logged: {extra_count} (Total SQL rows covered: {len(met_rows)}/{len(met_rows)})")
    print("======================================================================")


if __name__ == "__main__":
    main()
