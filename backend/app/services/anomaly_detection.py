
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

from app.models.network_flow import NetworkFlow


MINIMUM_FLOWS = 5
MAX_CONTAMINATION = 0.20

PROJECT_ROOT = Path(__file__).resolve().parents[3]
MODEL_DIRECTORY = PROJECT_ROOT / "ml_models"
MODEL_PATH = MODEL_DIRECTORY / "isolation_forest.joblib"


def extract_flow_features(
    flows: list[NetworkFlow],
) -> pd.DataFrame:
    """Convert network flows into numerical ML features."""

    records = []

    for flow in flows:
        packets = (
            flow.total_forward_packets
            + flow.total_backward_packets
        )

        total_bytes = (
            flow.total_forward_bytes
            + flow.total_backward_bytes
        )

        duration = max(flow.flow_duration, 0.001)
        protocol = (flow.protocol or "").upper()

        records.append({
            "source_port": flow.source_port or 0,
            "destination_port": flow.destination_port or 0,
            "flow_duration": duration,
            "total_packets": packets,
            "total_bytes": total_bytes,
            "bytes_per_packet": total_bytes / max(packets, 1),
            "packets_per_second": packets / duration,
            "bytes_per_second": total_bytes / duration,
            "protocol_tcp": int(protocol == "TCP"),
            "protocol_udp": int(protocol == "UDP"),
            "protocol_icmp": int(protocol == "ICMP"),
            "protocol_other": int(
                protocol not in {"TCP", "UDP", "ICMP"}
            ),
        })

    return pd.DataFrame(records)


def train_and_save_model(
    flows: list[NetworkFlow],
    contamination: float = 0.05,
) -> dict:
    """Train Isolation Forest and persist the model."""

    if len(flows) < MINIMUM_FLOWS:
        raise ValueError(
            f"At least {MINIMUM_FLOWS} flows are required for training."
        )

    if not 0.01 <= contamination <= MAX_CONTAMINATION:
        raise ValueError(
            "Contamination must be between 0.01 and 0.20."
        )

    features = extract_flow_features(flows)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )

    model.fit(features)

    MODEL_DIRECTORY.mkdir(parents=True, exist_ok=True)

    artifact = {
        "model": model,
        "feature_columns": list(features.columns),
        "contamination": contamination,
        "training_samples": len(flows),
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    joblib.dump(artifact, MODEL_PATH)

    return {
        "message": "Isolation Forest model trained and saved.",
        "model": "Isolation Forest",
        "training_samples": len(flows),
        "contamination": contamination,
        "model_path": str(MODEL_PATH),
        "trained_at": artifact["trained_at"],
    }


def load_saved_model() -> dict:
    """Load the persisted model artifact."""

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "No trained model found. Train the model first."
        )

    return joblib.load(MODEL_PATH)


def detect_anomalies(
    flows: list[NetworkFlow],
) -> dict:
    """Predict anomalies using the saved Isolation Forest model."""

    if not flows:
        raise ValueError("No network flows are available for analysis.")

    artifact = load_saved_model()

    features = extract_flow_features(flows)
    features = features[artifact["feature_columns"]]

    model = artifact["model"]

    predictions = model.predict(features)
    decision_scores = model.decision_function(features)

    results = []

    for index, flow in enumerate(flows):
        is_anomaly = int(predictions[index]) == -1

        results.append({
            "flow_id": flow.id,
            "source_ip": flow.source_ip,
            "destination_ip": flow.destination_ip,
            "protocol": flow.protocol,
            "prediction": "ANOMALY" if is_anomaly else "NORMAL",
            "anomaly_score": round(
                float(-decision_scores[index]), 6
            ),
        })

    anomaly_count = sum(
        item["prediction"] == "ANOMALY"
        for item in results
    )

    return {
        "model": "Isolation Forest",
        "total_flows_analyzed": len(flows),
        "total_anomalies_detected": anomaly_count,
        "total_normal_flows": len(flows) - anomaly_count,
        "contamination": artifact["contamination"],
        "model_trained_at": artifact["trained_at"],
        "results": results,
    }


def get_model_status() -> dict:
    """Return saved model information."""

    if not MODEL_PATH.exists():
        return {
            "model_available": False,
            "message": "No trained model available.",
        }

    artifact = load_saved_model()

    return {
        "model_available": True,
        "model": "Isolation Forest",
        "training_samples": artifact["training_samples"],
        "contamination": artifact["contamination"],
        "trained_at": artifact["trained_at"],
    }
