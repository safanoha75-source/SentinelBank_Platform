"""
SentinelBank Platform — Step 2: Three-Domain Data Governance & Lineage Audit
- Reads SQLI_Dataset.csv, PaySim (chunked), and LSNM2024 Dataset.zip (streamed, no extraction).
- Computes SHA-256 hashes, verifies schemas, row counts, duplicates, conflicts, and splits.
- Exports:
    1) data/metadata/lsnm2024_csv_manifest.csv
    2) data/metadata/three_domain_governance_manifest_v1.json
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

import pandas as pd

# 1. تحديد مسارات المشروع وملفات البيانات الخام (قراءة فقط)
ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = ROOT / "data" / "raw"
META_DIR = ROOT / "data" / "metadata"
META_DIR.mkdir(parents=True, exist_ok=True)

SQLI_PATH = RAW_DIR / "sqli" / "SQLI_Dataset.csv"
PAYSIM_PATH = RAW_DIR / "paysim" / "PS_20174392719_1491204439457_log.csv"
LSNM_PATH = RAW_DIR / "lsnm2024" / "LSNM2024 Dataset.zip"


def sha256_file(path: Path, block_size: int = 4 * 1024 * 1024) -> str:
    """حساب بصمة SHA-256 للملف على دفعات 4MB لحماية الذاكرة."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(block_size), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_sqli(path: Path) -> dict:
    """فحص شامل لداتا SQL Injection: الصفوف، الأعمدة، التكرارات، والتسميات المتضاربة."""
    t0 = time.perf_counter()
    assert path.is_file(), f"Missing SQLI dataset: {path}"
    df = pd.read_csv(path)
    label_col = "label" if "label" in df.columns else df.columns[-1]
    feature_cols = [c for c in df.columns if c != label_col]

    exact_dups = int(df.duplicated().sum())
    grp_labels = df.groupby(feature_cols, dropna=False)[label_col].nunique()
    conflict_keys = grp_labels[grp_labels > 1].reset_index()[feature_cols]
    conflict_rows = int(df.merge(conflict_keys, on=feature_cols, how="inner").shape[0]) if len(conflict_keys) else 0
    dirty_cols = [c for c in df.columns if c != c.strip() or " " in c]

    return {
        "domain": "SQLI",
        "path": str(path),
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        "rows": int(len(df)),
        "columns_total": int(df.shape[1]),
        "feature_count": int(len(feature_cols)),
        "label_column": label_col,
        "missing_cells": int(df.isna().sum().sum()),
        "exact_duplicate_rows": exact_dups,
        "unique_feature_groups": int(len(grp_labels)),
        "conflicting_label_groups": int(len(conflict_keys)),
        "conflicting_label_rows": conflict_rows,
        "class_distribution": {str(k): int(v) for k, v in df[label_col].value_counts().to_dict().items()},
        "columns_with_spaces_or_typos": dirty_cols,
        "schema_columns": list(df.columns),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
    }


def audit_paysim(path: Path) -> dict:
    """فحص PaySim بالتدفق (Chunks) لحساب التقسيم الزمني الصارم بدون ملء الـ RAM."""
    t0 = time.perf_counter()
    assert path.is_file(), f"Missing PaySim dataset: {path}"
    header = list(pd.read_csv(path, nrows=0).columns)

    splits = {
        "train_1_520": {"rows": 0, "fraud": 0},
        "val_521_631": {"rows": 0, "fraud": 0},
        "test_632_plus": {"rows": 0, "fraud": 0},
    }
    type_counts: dict[str, int] = {}
    type_fraud: dict[str, int] = {}

    for chunk in pd.read_csv(
        path,
        usecols=["step", "type", "isFraud"],
        dtype={"step": "int16", "type": "category", "isFraud": "int8"},
        chunksize=200_000,
    ):
        for t, cnt in chunk["type"].value_counts().items():
            type_counts[str(t)] = type_counts.get(str(t), 0) + int(cnt)
        for t, cnt in chunk.loc[chunk["isFraud"] == 1, "type"].value_counts().items():
            type_fraud[str(t)] = type_fraud.get(str(t), 0) + int(cnt)

        for key, mask in (
            ("train_1_520", chunk["step"] <= 520),
            ("val_521_631", (chunk["step"] >= 521) & (chunk["step"] <= 631)),
            ("test_632_plus", chunk["step"] >= 632),
        ):
            splits[key]["rows"] += int(mask.sum())
            splits[key]["fraud"] += int(chunk.loc[mask, "isFraud"].sum())

    total_rows = sum(v["rows"] for v in splits.values())
    total_fraud = sum(v["fraud"] for v in splits.values())
    for v in splits.values():
        v["fraud_rate_pct"] = round((v["fraud"] / v["rows"]) * 100, 4) if v["rows"] else 0.0

    return {
        "domain": "PAYSIM",
        "path": str(path),
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        "rows": int(total_rows),
        "total_fraud": int(total_fraud),
        "overall_fraud_rate_pct": round((total_fraud / total_rows) * 100, 4) if total_rows else 0.0,
        "columns_total": int(len(header)),
        "schema_columns": header,
        "chronological_splits": splits,
        "rows_by_type": type_counts,
        "fraud_by_type": type_fraud,
        "elapsed_sec": round(time.perf_counter() - t0, 2),
    }


def _norm_family(member_path: str) -> str:
    parts = PurePosixPath(member_path).parts
    low = [p.lower() for p in parts]
    if "benign" in low:
        return "Normal"
    if "malicious" in low:
        idx = low.index("malicious")
        if idx + 1 < len(parts):
            return parts[idx + 1].strip()
    return "Unknown"


def audit_lsnm(path: Path) -> dict:
    """فحص أرشيف LSNM2024 ZIP بالتدفق المباشر بدون فك ضغط وفصل ملفات PCAP."""
    t0 = time.perf_counter()
    assert path.is_file(), f"Missing LSNM2024 archive: {path}"
    csv.field_size_limit(10_000_000)

    manifest_rows = []
    header_sets = []
    pcap_files = []

    with zipfile.ZipFile(path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"Corrupted ZIP member: {bad}")
        members = [m for m in zf.infolist() if not m.is_dir()]
        csv_members = [m for m in members if m.filename.lower().endswith(".csv")]
        pcap_files = [m.filename for m in members if m.filename.lower().endswith((".pcap", ".pcapng"))]

        for idx, info in enumerate(csv_members, 1):
            with zf.open(info.filename, "r") as raw:
                with io.TextIOWrapper(raw, encoding="utf-8-sig", newline="") as stream:
                    reader = csv.reader(stream, strict=True)
                    header = next(reader, None) or []
                    row_cnt = sum(1 for r in reader if r)
            header_sets.append(set(header))
            has_label = "label" in header
            fam = _norm_family(info.filename)
            manifest_rows.append({
                "member_path": info.filename,
                "attack_family_raw": fam,
                "uncompressed_member_bytes": int(info.file_size),
                "verified_csv_rows": int(row_cnt),
                "column_count": int(len(header)),
                "label_column_present": bool(has_label),
                "label_provenance": "csv_label" if has_label else "folder_path",
            })
            print(f"  [LSNM {idx:02d}/{len(csv_members)}] {fam:<24} | {row_cnt:>10,} rows | cols={len(header)} | label={has_label}")

    df_m = pd.DataFrame(manifest_rows)
    manifest_csv = META_DIR / "lsnm2024_csv_manifest.csv"
    df_m.to_csv(manifest_csv, index=False, encoding="utf-8-sig")

    union_cols = sorted(set.union(*header_sets)) if header_sets else []
    common_cols = sorted(set.intersection(*header_sets)) if header_sets else []
    varying_cols = sorted(set(union_cols) - set(common_cols))

    total_rows = int(df_m["verified_csv_rows"].sum())
    normal_rows = int(df_m.loc[df_m["attack_family_raw"] == "Normal", "verified_csv_rows"].sum())
    attack_rows = total_rows - normal_rows

    return {
        "domain": "NETWORK_LSNM2024",
        "path": str(path),
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        "zip_integrity": "PASSED",
        "csv_file_count": int(len(manifest_rows)),
        "pcap_file_count": int(len(pcap_files)),
        "pcap_files_excluded_from_csv_counts": pcap_files,
        "verified_csv_rows": total_rows,
        "normal_rows": normal_rows,
        "attack_rows": attack_rows,
        "attack_share_pct": round((attack_rows / total_rows) * 100, 2) if total_rows else 0.0,
        "union_column_count": len(union_cols),
        "common_column_count": len(common_cols),
        "varying_columns": varying_cols,
        "files_with_explicit_label_col": int(df_m["label_column_present"].sum()),
        "manifest_csv": str(manifest_csv),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
    }


def main() -> None:
    print("=" * 80)
    print("SENTINELBANK PLATFORM — STEP 2: THREE-DOMAIN DATA GOVERNANCE AUDIT")
    print("=" * 80)

    print("[1/3] Auditing SQLI_Dataset.csv ...")
    sqli = audit_sqli(SQLI_PATH)
    print(f"  -> {sqli['rows']:,} rows | {sqli['feature_count']} features | dups={sqli['exact_duplicate_rows']:,} | conflicts={sqli['conflicting_label_groups']} groups ({sqli['conflicting_label_rows']} rows)")

    print("\n[2/3] Auditing PaySim (chunked, RAM-safe) ...")
    paysim = audit_paysim(PAYSIM_PATH)
    s = paysim["chronological_splits"]
    print(f"  -> {paysim['rows']:,} rows | fraud={paysim['total_fraud']:,} ({paysim['overall_fraud_rate_pct']}%)")
    print(f"     Train(<=520)={s['train_1_520']['rows']:,} ({s['train_1_520']['fraud']:,} fraud) | Val(521-631)={s['val_521_631']['rows']:,} ({s['val_521_631']['fraud']:,} fraud) | Test(>=632)={s['test_632_plus']['rows']:,} ({s['test_632_plus']['fraud']:,} fraud)")

    print("\n[3/3] Auditing LSNM2024 Dataset.zip (streamed, no extraction) ...")
    lsnm = audit_lsnm(LSNM_PATH)
    print(f"  -> {lsnm['verified_csv_rows']:,} CSV rows across {lsnm['csv_file_count']} CSVs (+{lsnm['pcap_file_count']} PCAPs excluded)")

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project_root": str(ROOT),
        "domains": {"sqli": sqli, "paysim": paysim, "lsnm2024": lsnm},
    }
    out_json = META_DIR / "three_domain_governance_manifest_v1.json"
    out_json.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    print("\n" + "=" * 80)
    print("STEP 2 GOVERNANCE MANIFEST COMPLETED SUCCESSFULLY")
    print("=" * 80)
    print("Saved JSON :", out_json)
    print("SQLI SHA256:", sqli["sha256"][:24] + "...")
    print("PAY  SHA256:", paysim["sha256"][:24] + "...")
    print("LSNM SHA256:", lsnm["sha256"][:24] + "...")


if __name__ == "__main__":
    main()
