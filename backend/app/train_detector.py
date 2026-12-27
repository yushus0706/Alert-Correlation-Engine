from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

from app.generate_sample_data import NUMERIC_FEATURES, generate_synthetic_dataset
from app.security import sanitize_text

EXCLUDED_COLUMNS = {
    "flow id",
    "source ip",
    "source port",
    "destination ip",
    "timestamp",
    "label",
    "external ip",
}

MITRE_MAP: dict[str, str] = {
    "PortScan": "Reconnaissance",
    "FTP-Patator": "Credential Access",
    "SSH-Patator": "Credential Access",
    "Web Attack": "Initial Access",
    "DoS/DDoS": "Impact",
    "Bot": "Command & Control",
    "Infiltration": "Exfiltration",
    "BENIGN": "Benign",
}

PROTOCOL_NAMES: dict[int, str] = {6: "TCP", 17: "UDP", 1: "ICMP"}


def normalize_cic_label(raw_label: object) -> str:
    text = sanitize_text(raw_label, max_len=80)
    upper = text.upper()
    if "BENIGN" in upper:
        return "BENIGN"
    if "PORTSCAN" in upper or "PORT SCAN" in upper:
        return "PortScan"
    if "FTP" in upper and "PATATOR" in upper:
        return "FTP-Patator"
    if "SSH" in upper and "PATATOR" in upper:
        return "SSH-Patator"
    if "WEB ATTACK" in upper or "SQL INJECTION" in upper or "XSS" in upper or "BRUTE FORCE" in upper:
        return "Web Attack"
    if "DOS" in upper or "DDOS" in upper or "HEARTBLEED" in upper:
        return "DoS/DDoS"
    if "BOT" in upper:
        return "Bot"
    if "INFILTRATION" in upper:
        return "Infiltration"
    return "Web Attack" if text else "BENIGN"


def clean_cic_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Strip whitespace from column names, normalize labels, and replace Inf/NaN safely."""
    cleaned = df.copy()
    cleaned.columns = [str(col).strip() for col in cleaned.columns]

    for col in ("Flow Bytes/s", "Flow Packets/s"):
        if col in cleaned.columns:
            cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce")
            cleaned[col] = cleaned[col].replace([np.inf, -np.inf], np.nan)
            median_val = float(cleaned[col].dropna().median()) if cleaned[col].notna().any() else 0.0
            cleaned[col] = cleaned[col].fillna(median_val)

    # Coerce all remaining numeric features and remove Inf/NaN
    for col in NUMERIC_FEATURES:
        if col in cleaned.columns:
            cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
        else:
            cleaned[col] = 0.0

    # Sanitize string/metadata columns
    cleaned["Label"] = cleaned["Label"].apply(normalize_cic_label)
    for col, fallback in (
        ("Source IP", "0.0.0.0"),
        ("Destination IP", "0.0.0.0"),
        ("Timestamp", "2026-12-26 00:00:00"),
    ):
        if col in cleaned.columns:
            cleaned[col] = cleaned[col].apply(lambda v: sanitize_text(v, max_len=64) or fallback)
        else:
            cleaned[col] = fallback

    if "Flow ID" not in cleaned.columns:
        cleaned["Flow ID"] = [f"flow-{i}" for i in range(len(cleaned))]
    else:
        cleaned["Flow ID"] = cleaned["Flow ID"].apply(lambda v: sanitize_text(v, max_len=128))

    for col in ("Source Port", "Destination Port", "Protocol"):
        if col in cleaned.columns:
            cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce").fillna(0).astype(int)
        else:
            cleaned[col] = 0

    return cleaned


@dataclass
class DetectorOutput:
    data_source: str
    total_flows: int
    train_flows: int
    test_flows: int
    alerts: list[dict[str, Any]]
    false_positive_alerts: int
    model_accuracy: float
    model_macro_f1: float
    confusion_labels: list[str]
    confusion_matrix: list[list[int]]
    feature_importances: list[dict[str, float | str]]
    campaign_map: dict[str, str]


def _extract_top_shap_contributions(
    contrib_row: np.ndarray,
    feature_values: np.ndarray,
    feature_names: list[str],
    class_idx: int,
    num_classes: int,
    top_k: int = 3,
) -> list[dict[str, Any]]:
    """
    Parse LightGBM pred_contrib=True output (exact TreeSHAP values).
    Shape per row is (num_classes * (n_features + 1),) for multiclass.
    """
    n_features = len(feature_names)
    stride = n_features + 1
    if len(contrib_row) == num_classes * stride:
        class_contribs = contrib_row[class_idx * stride : class_idx * stride + n_features]
    else:
        class_contribs = contrib_row[:n_features]

    ranked_indices = np.argsort(np.abs(class_contribs))[::-1][:top_k]
    result: list[dict[str, Any]] = []
    for idx in ranked_indices:
        val = float(feature_values[idx])
        c = float(class_contribs[idx])
        result.append(
            {
                "feature": feature_names[idx],
                "value": round(val, 2),
                "contribution": round(c, 4),
                "direction": "risk_up" if c >= 0 else "risk_down",
            }
        )
    return result


def train_and_detect(
    df_raw: pd.DataFrame,
    data_source: str,
    campaign_map: dict[str, str] | None = None,
    model_path: Path | None = None,
    confidence_threshold: float = 0.45,
) -> DetectorOutput:
    """
    Zero-leakage LightGBM training & alert emission:
    - Excludes Flow ID, Source IP, Destination IP, Timestamp, and Label from X.
    - Trains on 60% train split, emits alert stream on held-out 40% test split (realistic TPs + FPs).
    """
    cleaned = clean_cic_dataframe(df_raw)
    feature_cols = [c for c in NUMERIC_FEATURES if c in cleaned.columns and c.lower() not in EXCLUDED_COLUMNS]

    X = cleaned[feature_cols].astype(np.float32)
    y_labels = cleaned["Label"].astype(str)

    classes = sorted(y_labels.unique().tolist())
    label_to_idx = {lbl: idx for idx, lbl in enumerate(classes)}
    y = y_labels.map(label_to_idx).to_numpy()

    # Handle rare single-sample classes safely before stratified split
    counts = pd.Series(y).value_counts()
    stratify = y if counts.min() >= 2 else None

    train_idx, test_idx = train_test_split(
        np.arange(len(cleaned)),
        test_size=0.40,
        random_state=42,
        stratify=stratify,
    )

    X_train, y_train = X.iloc[train_idx], y[train_idx]
    X_test, y_test = X.iloc[test_idx], y[test_idx]
    meta_test = cleaned.iloc[test_idx].reset_index(drop=True)

    num_classes = len(classes)
    params: dict[str, Any] = {
        "n_estimators": 90,
        "learning_rate": 0.08,
        "num_leaves": 31,
        "subsample": 0.85,
        "colsample_bytree": 0.85,
        "random_state": 42,
        "n_jobs": -1,
        "verbose": -1,
    }
    if num_classes > 2:
        params["objective"] = "multiclass"
        params["num_class"] = num_classes
    else:
        params["objective"] = "binary"

    model = lgb.LGBMClassifier(**params)
    model.fit(X_train, y_train)

    if model_path is not None:
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": model, "classes": classes, "features": feature_cols}, model_path)

    proba = model.predict_proba(X_test)
    pred_idx = np.argmax(proba, axis=1)
    pred_conf = np.max(proba, axis=1)

    accuracy = float(accuracy_score(y_test, pred_idx))
    macro_f1 = float(f1_score(y_test, pred_idx, average="macro", zero_division=0))
    cm = confusion_matrix(y_test, pred_idx, labels=list(range(num_classes))).tolist()

    # Exact TreeSHAP contributions via LightGBM booster for flagged alert rows only (fast!)
    alert_positions = [
        i
        for i in range(len(meta_test))
        if classes[int(pred_idx[i])] != "BENIGN" and float(pred_conf[i]) >= confidence_threshold
    ]

    X_test_np = X_test.to_numpy(dtype=np.float32)
    shap_matrix: np.ndarray | None = None
    if alert_positions:
        X_alerts = X_test_np[alert_positions]
        # Cap SHAP computation chunk for ultra-large CSVs to keep startup instant
        if len(X_alerts) <= 10_000:
            shap_matrix = np.asarray(model.booster_.predict(X_alerts, pred_contrib=True))
        else:
            shap_matrix = np.asarray(model.booster_.predict(X_alerts[:10_000], pred_contrib=True))

    alerts: list[dict[str, Any]] = []
    fp_count = 0
    cmap = campaign_map or {}

    for list_pos, row_pos in enumerate(alert_positions):
        row = meta_test.iloc[row_pos]
        cls_idx = int(pred_idx[row_pos])
        alert_type = classes[cls_idx]
        true_label = str(row["Label"])
        is_tp = true_label != "BENIGN"
        if not is_tp:
            fp_count += 1
        conf = round(float(pred_conf[row_pos]), 4)
        mitre_tactic = MITRE_MAP.get(alert_type, "Discovery")

        if alert_type in ("Infiltration", "Bot") and conf >= 0.7:
            sev = "critical"
        elif alert_type in ("Web Attack", "FTP-Patator", "SSH-Patator", "DoS/DDoS") and conf >= 0.75:
            sev = "high"
        elif alert_type in ("DoS/DDoS", "PortScan") and conf >= 0.6:
            sev = "medium"
        else:
            sev = "low"

        if shap_matrix is not None and list_pos < len(shap_matrix):
            top_feats = _extract_top_shap_contributions(
                shap_matrix[list_pos],
                X_test_np[row_pos],
                feature_cols,
                cls_idx,
                num_classes,
                top_k=3,
            )
        else:
            top_feats = []

        flow_id = str(row["Flow ID"])
        proto_num = int(row["Protocol"])
        alerts.append(
            {
                "alert_id": f"ALR-{list_pos + 1:05d}",
                "flow_id": flow_id,
                "timestamp": str(row["Timestamp"]),
                "source_ip": str(row["Source IP"]),
                "source_port": int(row["Source Port"]),
                "destination_ip": str(row["Destination IP"]),
                "destination_port": int(row["Destination Port"]),
                "protocol": PROTOCOL_NAMES.get(proto_num, f"IP/{proto_num}"),
                "alert_type": alert_type,
                "mitre_tactic": mitre_tactic,
                "confidence": conf,
                "severity": sev,
                "is_true_positive": is_tp,
                "true_label": true_label,
                "campaign_id": cmap.get(flow_id, "BENIGN" if not is_tp else f"FLOW-{true_label}"),
                "top_features": top_feats,
            }
        )

    # Sort raw alert stream chronologically (realistic SIEM firehose order)
    alerts.sort(key=lambda a: a["timestamp"])

    # Global feature importances (gain)
    importances = model.booster_.feature_importance(importance_type="gain")
    total_imp = float(np.sum(importances)) or 1.0
    ranked_imp = sorted(
        [
            {"feature": feat, "importance": round(float(val / total_imp) * 100.0, 2)}
            for feat, val in zip(feature_cols, importances)
        ],
        key=lambda x: float(x["importance"]),
        reverse=True,
    )[:10]

    return DetectorOutput(
        data_source=data_source,
        total_flows=len(cleaned),
        train_flows=len(train_idx),
        test_flows=len(test_idx),
        alerts=alerts,
        false_positive_alerts=fp_count,
        model_accuracy=round(accuracy * 100.0, 2),
        model_macro_f1=round(macro_f1 * 100.0, 2),
        confusion_labels=classes,
        confusion_matrix=cm,
        feature_importances=ranked_imp,
        campaign_map=cmap,
    )


def load_raw_dataset_or_sample(raw_dir: Path) -> tuple[pd.DataFrame, str, dict[str, str]]:
    """
    Load real CIC-IDS2017 CSVs from /backend/data/raw/ if present;
    otherwise run deterministic synthetic CIC-IDS2017-schema generator.
    """
    csv_files = sorted(p for p in raw_dir.glob("*.csv") if not p.name.startswith("sample_"))
    if csv_files:
        frames = [pd.read_csv(path, low_memory=False) for path in csv_files[:4]]
        combined = pd.concat(frames, ignore_index=True)
        # Keep memory responsive on hackathon laptops if multi-GB
        if len(combined) > 120_000:
            combined = combined.sample(n=120_000, random_state=42).reset_index(drop=True)
        return combined, f"CIC-IDS2017 CSV ({len(csv_files)} file{'s' if len(csv_files) > 1 else ''})", {}

    sample_path = raw_dir / "sample_cic_ids2017.csv"
    df, cmap = generate_synthetic_dataset(sample_path, seed=42)
    return df, "Synthetic CIC-IDS2017 Demo Stream", cmap


if __name__ == "__main__":
    base = Path(__file__).resolve().parent.parent
    raw_df, src, cmap = load_raw_dataset_or_sample(base / "data" / "raw")
    out = train_and_detect(raw_df, src, cmap, model_path=base / "models" / "lgbm_detector.joblib")
    print(f"Trained on {out.train_flows} flows, emitted {len(out.alerts)} alerts ({out.false_positive_alerts} FPs), macro-F1={out.model_macro_f1}%")
