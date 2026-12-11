"""
PayGuardX - PaySim Machine Learning Training Pipeline (Phase 2)

Trains and evaluates:
1. XGBoost Classifier (with chronological validation calibration)
2. Isolation Forest (unsupervised anomaly detector trained on genuine transactions)

Key anti-leakage guarantees:
- Excludes `isFraud`, `isFlaggedFraud`, post-transaction balances (`newbalanceOrig`,
  `newbalanceDest`), raw `step`, and arbitrary account ID encodings.
- Chronological split by `step`:
    Train: step <= 450
    Validation: 451 <= step <= 580
    Test (held-out): step >= 581
- Preprocessing (`StandardScaler`) fitted strictly on training data.
- Causal destination history features computed strictly from prior steps/rows.
- Class imbalance handled via `scale_pos_weight` and calibrated on unsampled validation data.
"""

from __future__ import annotations

import gc
import json
import os
import time
from typing import Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

DATASET_PATH = os.path.join("dataset", "paysimdataset.csv")
MODELS_DIR = "models"

TRAIN_MAX_STEP = 450
VAL_MAX_STEP = 580
TRAIN_NEG_SAMPLE_RATE = 0.10  # ~600k genuine rows + all 5,057 fraud rows (~1:119 ratio)
RANDOM_STATE = 42

TX_TYPES = ("PAYMENT", "TRANSFER", "CASH_OUT", "CASH_IN", "DEBIT")

FEATURE_COLUMNS: List[str] = [
    "type_PAYMENT",
    "type_TRANSFER",
    "type_CASH_OUT",
    "type_CASH_IN",
    "type_DEBIT",
    "log_amount",
    "log_oldbalance_orig",
    "amount_to_orig_ratio",
    "log_expected_newbalance_orig",
    "is_full_balance_drain",
    "is_zero_orig_balance",
    "is_zero_amount",
    "is_dest_merchant",
    "log_oldbalance_dest",
    "is_zero_dest_balance",
    "sin_hour",
    "cos_hour",
    "is_night_hours",
    "log_dest_prev_tx_count",
    "amount_vs_dest_avg_ratio",
]


def build_single_feature_vector(
    tx_type: str,
    amount: float,
    old_balance_orig: float,
    old_balance_dest: float,
    hour_of_day: int,
    is_dest_merchant: bool,
    dest_prev_tx_count: int = 0,
    dest_prev_avg_amount: float = 0.0,
) -> np.ndarray:
    """Build the exact 20-feature pre-transaction vector for live inference."""
    tx_type_upper = (tx_type or "TRANSFER").upper()
    amt = max(0.0, float(amount))
    orig_bal = max(0.0, float(old_balance_orig))
    dest_bal = max(0.0, float(old_balance_dest))
    hour = int(hour_of_day) % 24

    expected_new_orig = (
        orig_bal + amt if tx_type_upper == "CASH_IN" else max(0.0, orig_bal - amt)
    )
    ratio = min(100.0, amt / (orig_bal + 1.0))
    is_drain = 1.0 if (orig_bal > 0.0 and amt >= orig_bal * 0.99 and tx_type_upper != "CASH_IN") else 0.0
    is_zero_orig = 1.0 if (orig_bal == 0.0 and amt > 0.0 and tx_type_upper != "CASH_IN") else 0.0
    is_zero_amt = 1.0 if amt == 0.0 else 0.0
    is_merch = 1.0 if is_dest_merchant else 0.0
    is_zero_dest = 1.0 if dest_bal == 0.0 else 0.0

    angle = 2.0 * np.pi * (hour / 24.0)
    sin_h = float(np.sin(angle))
    cos_h = float(np.cos(angle))
    is_night = 1.0 if 0 <= hour <= 5 else 0.0

    prev_cnt = max(0, int(dest_prev_tx_count))
    log_prev_cnt = float(np.log1p(prev_cnt))
    if prev_cnt > 0 and dest_prev_avg_amount > 0.0:
        amt_vs_dest = min(50.0, amt / (float(dest_prev_avg_amount) + 1.0))
    else:
        amt_vs_dest = 1.0

    vec = np.array(
        [[
            1.0 if tx_type_upper == "PAYMENT" else 0.0,
            1.0 if tx_type_upper == "TRANSFER" else 0.0,
            1.0 if tx_type_upper == "CASH_OUT" else 0.0,
            1.0 if tx_type_upper == "CASH_IN" else 0.0,
            1.0 if tx_type_upper == "DEBIT" else 0.0,
            float(np.log1p(amt)),
            float(np.log1p(orig_bal)),
            float(ratio),
            float(np.log1p(expected_new_orig)),
            is_drain,
            is_zero_orig,
            is_zero_amt,
            is_merch,
            float(np.log1p(dest_bal)),
            is_zero_dest,
            sin_h,
            cos_h,
            is_night,
            log_prev_cnt,
            float(amt_vs_dest),
        ]],
        dtype=np.float32,
    )
    return vec


def _pack_dest_key(name: str) -> int:
    """Pack PaySim account ID (e.g., C12345 / M12345) into a compact int."""
    prefix = 1 if name and name[0] == "M" else 0
    try:
        num = int(name[1:])
        return (prefix << 48) | num
    except (ValueError, IndexError):
        return hash(name)


def _engineer_chunk_features(
    chunk: pd.DataFrame,
    dest_count_map: Dict[int, int],
    dest_sum_map: Dict[int, float],
) -> np.ndarray:
    """Vectorized pre-transaction feature engineering + causal destination history."""
    n = len(chunk)
    tx_type = chunk["type"].to_numpy()
    amt = np.maximum(chunk["amount"].to_numpy(dtype=np.float32), 0.0)
    orig_bal = np.maximum(chunk["oldbalanceOrg"].to_numpy(dtype=np.float32), 0.0)
    dest_bal = np.maximum(chunk["oldbalanceDest"].to_numpy(dtype=np.float32), 0.0)
    step_arr = chunk["step"].to_numpy(dtype=np.int32)
    dest_names = chunk["nameDest"].tolist()

    # Causal lookup before updating state
    prev_counts = np.zeros(n, dtype=np.float32)
    amt_vs_dest = np.ones(n, dtype=np.float32)
    is_merch = np.zeros(n, dtype=np.float32)

    for idx, dname in enumerate(dest_names):
        if dname and dname[0] == "M":
            is_merch[idx] = 1.0
        key = _pack_dest_key(dname)
        cnt = dest_count_map.get(key, 0)
        if cnt > 0:
            prev_counts[idx] = float(cnt)
            avg_amt = dest_sum_map[key] / cnt
            amt_vs_dest[idx] = min(50.0, float(amt[idx]) / (avg_amt + 1.0))
            dest_count_map[key] = cnt + 1
            dest_sum_map[key] += float(amt[idx])
        else:
            dest_count_map[key] = 1
            dest_sum_map[key] = float(amt[idx])

    is_cash_in = tx_type == "CASH_IN"
    expected_new_orig = np.where(
        is_cash_in,
        orig_bal + amt,
        np.maximum(0.0, orig_bal - amt),
    )
    ratio = np.clip(amt / (orig_bal + 1.0), 0.0, 100.0)
    is_drain = ((orig_bal > 0.0) & (amt >= orig_bal * 0.99) & (~is_cash_in)).astype(np.float32)
    is_zero_orig = ((orig_bal == 0.0) & (amt > 0.0) & (~is_cash_in)).astype(np.float32)
    is_zero_amt = (amt == 0.0).astype(np.float32)
    is_zero_dest = (dest_bal == 0.0).astype(np.float32)

    hour = (step_arr % 24).astype(np.float32)
    angle = 2.0 * np.pi * (hour / 24.0)
    sin_h = np.sin(angle).astype(np.float32)
    cos_h = np.cos(angle).astype(np.float32)
    is_night = ((hour >= 0) & (hour <= 5)).astype(np.float32)

    X = np.column_stack([
        (tx_type == "PAYMENT").astype(np.float32),
        (tx_type == "TRANSFER").astype(np.float32),
        (tx_type == "CASH_OUT").astype(np.float32),
        is_cash_in.astype(np.float32),
        (tx_type == "DEBIT").astype(np.float32),
        np.log1p(amt).astype(np.float32),
        np.log1p(orig_bal).astype(np.float32),
        ratio.astype(np.float32),
        np.log1p(expected_new_orig).astype(np.float32),
        is_drain,
        is_zero_orig,
        is_zero_amt,
        is_merch,
        np.log1p(dest_bal).astype(np.float32),
        is_zero_dest,
        sin_h,
        cos_h,
        is_night,
        np.log1p(prev_counts).astype(np.float32),
        amt_vs_dest,
    ]).astype(np.float32)

    return X


def load_and_prepare_splits(dataset_path: str = DATASET_PATH) -> Tuple[
    np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, Dict
]:
    """Stream PaySim chronologically, engineer causal features, and split by step."""
    rng = np.random.default_rng(RANDOM_STATE)
    dest_count_map: Dict[int, int] = {}
    dest_sum_map: Dict[int, float] = {}

    X_train_parts, y_train_parts = [], []
    X_val_parts, y_val_parts = [], []
    X_test_parts, y_test_parts = [], []

    dataset_stats = {
        "total_rows": 0,
        "total_fraud": 0,
        "total_genuine": 0,
        "train_full_rows": 0,
        "train_full_fraud": 0,
        "val_rows": 0,
        "val_fraud": 0,
        "test_rows": 0,
        "test_fraud": 0,
        "type_counts": {t: 0 for t in TX_TYPES},
        "type_fraud_counts": {t: 0 for t in TX_TYPES},
    }

    usecols = ["step", "type", "amount", "oldbalanceOrg", "nameDest", "oldbalanceDest", "isFraud"]
    dtypes = {
        "step": np.int32,
        "type": "object",
        "amount": np.float32,
        "oldbalanceOrg": np.float32,
        "nameDest": "object",
        "oldbalanceDest": np.float32,
        "isFraud": np.int8,
    }

    print(f"Streaming PaySim dataset in chunks from {dataset_path}...")
    for chunk_idx, chunk in enumerate(
        pd.read_csv(dataset_path, usecols=usecols, dtype=dtypes, chunksize=250_000)
    ):
        dataset_stats["total_rows"] += len(chunk)
        y_chunk = chunk["isFraud"].to_numpy(dtype=np.int8)
        dataset_stats["total_fraud"] += int(y_chunk.sum())
        dataset_stats["total_genuine"] += int((y_chunk == 0).sum())

        for t in TX_TYPES:
            mask_t = chunk["type"] == t
            cnt_t = int(mask_t.sum())
            if cnt_t:
                dataset_stats["type_counts"][t] += cnt_t
                dataset_stats["type_fraud_counts"][t] += int((mask_t & (chunk["isFraud"] == 1)).sum())

        X_chunk = _engineer_chunk_features(chunk, dest_count_map, dest_sum_map)
        step_arr = chunk["step"].to_numpy(dtype=np.int32)

        train_mask = step_arr <= TRAIN_MAX_STEP
        val_mask = (step_arr > TRAIN_MAX_STEP) & (step_arr <= VAL_MAX_STEP)
        test_mask = step_arr > VAL_MAX_STEP

        if np.any(train_mask):
            y_tr = y_chunk[train_mask]
            X_tr = X_chunk[train_mask]
            dataset_stats["train_full_rows"] += int(len(y_tr))
            dataset_stats["train_full_fraud"] += int(y_tr.sum())

            keep_pos = y_tr == 1
            keep_neg = (y_tr == 0) & (rng.random(len(y_tr)) < TRAIN_NEG_SAMPLE_RATE)
            keep = keep_pos | keep_neg
            if np.any(keep):
                X_train_parts.append(X_tr[keep])
                y_train_parts.append(y_tr[keep])

        if np.any(val_mask):
            X_v = X_chunk[val_mask]
            y_v = y_chunk[val_mask]
            dataset_stats["val_rows"] += int(len(y_v))
            dataset_stats["val_fraud"] += int(y_v.sum())
            X_val_parts.append(X_v)
            y_val_parts.append(y_v)

        if np.any(test_mask):
            X_te = X_chunk[test_mask]
            y_te = y_chunk[test_mask]
            dataset_stats["test_rows"] += int(len(y_te))
            dataset_stats["test_fraud"] += int(y_te.sum())
            X_test_parts.append(X_te)
            y_test_parts.append(y_te)

        if (chunk_idx + 1) % 5 == 0:
            print(f"  Processed {dataset_stats['total_rows']:,} rows...")

    # Free causal hash maps before model training
    del dest_count_map, dest_sum_map
    gc.collect()

    X_train = np.vstack(X_train_parts)
    y_train = np.concatenate(y_train_parts)
    X_val = np.vstack(X_val_parts)
    y_val = np.concatenate(y_val_parts)
    X_test = np.vstack(X_test_parts)
    y_test = np.concatenate(y_test_parts)

    dataset_stats["train_sampled_rows"] = int(len(y_train))
    dataset_stats["train_sampled_fraud"] = int(y_train.sum())

    return X_train, y_train, X_val, y_val, X_test, y_test, dataset_stats


def compute_classification_metrics(
    y_true: np.ndarray, y_scores: np.ndarray, threshold: float
) -> Dict:
    """Compute confusion matrix, precision, recall, F1, PR-AUC, ROC-AUC, FPR, FNR."""
    y_pred = (y_scores >= threshold).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    pr_auc = float(average_precision_score(y_true, y_scores))
    roc_auc = float(roc_auc_score(y_true, y_scores))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    return {
        "threshold": round(float(threshold), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fnr, 4),
    }


def select_best_f1_threshold(y_true: np.ndarray, y_scores: np.ndarray) -> float:
    """Select probability threshold maximizing F1 on the validation split."""
    precisions, recalls, thresholds = precision_recall_curve(y_true, y_scores)
    if len(thresholds) == 0:
        return 0.5
    f1s = (2.0 * precisions[:-1] * recalls[:-1]) / np.maximum(precisions[:-1] + recalls[:-1], 1e-12)
    best_idx = int(np.argmax(f1s))
    return float(thresholds[best_idx])


def train_models() -> Dict:
    t0 = time.time()
    os.makedirs(MODELS_DIR, exist_ok=True)

    X_train, y_train, X_val, y_val, X_test, y_test, dataset_stats = load_and_prepare_splits()
    print(
        f"Splits ready -> Train (sampled): {len(y_train):,} ({int(y_train.sum())} fraud) | "
        f"Val (full): {len(y_val):,} ({int(y_val.sum())} fraud) | "
        f"Test (full): {len(y_test):,} ({int(y_test.sum())} fraud)"
    )

    # Fit scaler strictly on training data
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train).astype(np.float32)
    X_val_scaled = scaler.transform(X_val).astype(np.float32)
    X_test_scaled = scaler.transform(X_test).astype(np.float32)

    # ------------------------------------------------------------------
    # 1. XGBoost Classifier (tuned on chronological validation PR-AUC)
    # ------------------------------------------------------------------
    neg_count = int((y_train == 0).sum())
    pos_count = int((y_train == 1).sum())
    scale_pos_weight = neg_count / max(pos_count, 1)
    print(f"Training XGBoost (scale_pos_weight={scale_pos_weight:.2f})...")

    candidates = [
        {"n_estimators": 250, "max_depth": 5, "learning_rate": 0.08, "min_child_weight": 5, "subsample": 0.85, "colsample_bytree": 0.85},
        {"n_estimators": 350, "max_depth": 6, "learning_rate": 0.06, "min_child_weight": 3, "subsample": 0.85, "colsample_bytree": 0.85},
        {"n_estimators": 300, "max_depth": 7, "learning_rate": 0.05, "min_child_weight": 5, "subsample": 0.80, "colsample_bytree": 0.80},
    ]

    best_xgb = None
    best_params = None
    best_val_prauc = -1.0

    for params in candidates:
        model = XGBClassifier(
            objective="binary:logistic",
            eval_metric="aucpr",
            scale_pos_weight=scale_pos_weight,
            tree_method="hist",
            n_jobs=4,
            random_state=RANDOM_STATE,
            **params,
        )
        model.fit(X_train_scaled, y_train)
        val_probs = model.predict_proba(X_val_scaled)[:, 1]
        val_prauc = float(average_precision_score(y_val, val_probs))
        print(f"  Candidate {params} -> Val PR-AUC: {val_prauc:.4f}")
        if val_prauc > best_val_prauc:
            best_val_prauc = val_prauc
            best_xgb = model
            best_params = params

    # Calibrate XGBoost probabilities on unsampled chronological validation set
    print("Calibrating XGBoost probabilities on chronological validation set...")
    calibrator = CalibratedClassifierCV(FrozenEstimator(best_xgb), method="sigmoid")
    calibrator.fit(X_val_scaled, y_val)

    val_cal_probs = calibrator.predict_proba(X_val_scaled)[:, 1]
    optimal_cal_threshold = select_best_f1_threshold(y_val, val_cal_probs)

    val_raw_probs = best_xgb.predict_proba(X_val_scaled)[:, 1]
    optimal_raw_threshold = select_best_f1_threshold(y_val, val_raw_probs)

    test_raw_probs = best_xgb.predict_proba(X_test_scaled)[:, 1]
    test_cal_probs = calibrator.predict_proba(X_test_scaled)[:, 1]

    xgb_val_metrics = compute_classification_metrics(y_val, val_cal_probs, optimal_cal_threshold)
    xgb_test_metrics_opt = compute_classification_metrics(y_test, test_cal_probs, optimal_cal_threshold)
    xgb_test_metrics_05 = compute_classification_metrics(y_test, test_cal_probs, 0.5)
    xgb_raw_test_metrics = compute_classification_metrics(y_test, test_raw_probs, optimal_raw_threshold)

    # ------------------------------------------------------------------
    # 2. Isolation Forest (trained strictly on genuine training rows)
    # ------------------------------------------------------------------
    print("Training Isolation Forest on genuine training transactions...")
    X_train_genuine = X_train_scaled[y_train == 0]
    if len(X_train_genuine) > 250_000:
        rng = np.random.default_rng(RANDOM_STATE)
        idx = rng.choice(len(X_train_genuine), size=250_000, replace=False)
        X_iso_fit = X_train_genuine[idx]
    else:
        X_iso_fit = X_train_genuine

    iso_forest = IsolationForest(
        n_estimators=150,
        max_samples=4096,
        contamination=0.005,
        n_jobs=4,
        random_state=RANDOM_STATE,
    )
    iso_forest.fit(X_iso_fit)

    # Higher anomaly_score_raw = more anomalous (-decision_function)
    val_anom_raw = -iso_forest.decision_function(X_val_scaled)
    test_anom_raw = -iso_forest.decision_function(X_test_scaled)

    # Quantiles on genuine validation rows for 0-100 mapping in risk_engine.py
    val_anom_genuine = val_anom_raw[y_val == 0]
    anom_p50 = float(np.percentile(val_anom_genuine, 50))
    anom_p95 = float(np.percentile(val_anom_genuine, 95))
    anom_p99 = float(np.percentile(val_anom_genuine, 99))
    anom_p999 = float(np.percentile(val_anom_genuine, 99.9))

    # Evaluate Isolation Forest on held-out test using 99th percentile normal val cutoff
    iso_test_metrics = compute_classification_metrics(y_test, test_anom_raw, anom_p99)

    # Feature importances
    importances = {
        col: round(float(imp), 4)
        for col, imp in sorted(
            zip(FEATURE_COLUMNS, best_xgb.feature_importances_),
            key=lambda kv: kv[1],
            reverse=True,
        )
    }

    # Save artifacts
    joblib.dump(best_xgb, os.path.join(MODELS_DIR, "xgb_model.pkl"))
    joblib.dump(calibrator, os.path.join(MODELS_DIR, "xgb_calibrator.pkl"))
    joblib.dump(iso_forest, os.path.join(MODELS_DIR, "iso_forest.pkl"))
    joblib.dump(scaler, os.path.join(MODELS_DIR, "scaler.pkl"))

    feature_config = {
        "feature_columns": FEATURE_COLUMNS,
        "tx_types": list(TX_TYPES),
        "chronological_split": {
            "train_step_max": TRAIN_MAX_STEP,
            "val_step_range": [TRAIN_MAX_STEP + 1, VAL_MAX_STEP],
            "test_step_min": VAL_MAX_STEP + 1,
        },
        "optimal_calibrated_threshold": round(optimal_cal_threshold, 6),
        "anomaly_reference_quantiles": {
            "p50_genuine": round(anom_p50, 6),
            "p95_genuine": round(anom_p95, 6),
            "p99_genuine": round(anom_p99, 6),
            "p999_genuine": round(anom_p999, 6),
        },
    }
    with open(os.path.join(MODELS_DIR, "feature_config.json"), "w", encoding="utf-8") as f:
        json.dump(feature_config, f, indent=2)

    elapsed = round(time.time() - t0, 2)
    metrics_report = {
        "trained_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "training_duration_seconds": elapsed,
        "dataset": {
            "name": "PaySim Synthetic Mobile Money Dataset",
            "path": DATASET_PATH,
            **dataset_stats,
        },
        "xgboost": {
            "best_params": best_params,
            "scale_pos_weight": round(scale_pos_weight, 2),
            "validation_calibrated": xgb_val_metrics,
            "test_calibrated_optimal_threshold": xgb_test_metrics_opt,
            "test_calibrated_threshold_0_5": xgb_test_metrics_05,
            "test_uncalibrated_optimal_threshold": xgb_raw_test_metrics,
            "feature_importances": importances,
        },
        "isolation_forest": {
            "fit_samples_genuine": int(len(X_iso_fit)),
            "threshold_p99_genuine_val": round(anom_p99, 6),
            "test_evaluation": iso_test_metrics,
        },
    }

    with open(os.path.join(MODELS_DIR, "model_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(metrics_report, f, indent=2)

    print("\n=== HELD-OUT TEST EVALUATION (step >= 581, 160,723 rows, 1,786 frauds) ===")
    print("XGBoost (Calibrated, Val-Optimal Threshold):", json.dumps(xgb_test_metrics_opt, indent=2))
    print("XGBoost (Calibrated, Threshold 0.50):", json.dumps(xgb_test_metrics_05, indent=2))
    print("Isolation Forest (p99 Genuine Val Cutoff):", json.dumps(iso_test_metrics, indent=2))
    print("Top Feature Importances:", json.dumps(dict(list(importances.items())[:8]), indent=2))
    print(f"Completed in {elapsed}s. Saved artifacts in '{MODELS_DIR}/'.")
    return metrics_report


if __name__ == "__main__":
    train_models()
