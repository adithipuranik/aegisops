
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.db.database import Base, get_db
from app.models.network_flow import NetworkFlow
from app.models.threat import Threat
from app.services import anomaly_detection


test_engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)

TestingSessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=test_engine,
)


@pytest.fixture
def client(monkeypatch, tmp_path):
    Base.metadata.create_all(bind=test_engine)

    monkeypatch.setattr(
        anomaly_detection,
        "MODEL_DIRECTORY",
        tmp_path,
    )
    monkeypatch.setattr(
        anomaly_detection,
        "MODEL_PATH",
        tmp_path / "test_model.joblib",
    )

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def sample_flows():
    db = TestingSessionLocal()

    for index in range(10):
        db.add(
            NetworkFlow(
                source_ip=f"192.168.1.{index + 10}",
                destination_ip="192.168.1.100",
                source_port=50000 + index,
                destination_port=443,
                protocol="TCP",
                flow_duration=5.0 + index,
                total_forward_packets=10 + index,
                total_backward_packets=5 + index,
                total_forward_bytes=1000 + index * 100,
                total_backward_bytes=500 + index * 50,
            )
        )

    db.commit()
    db.close()


def test_model_training(client, sample_flows):
    response = client.post(
        "/api/v1/anomaly-detection/train"
    )

    assert response.status_code == 200
    assert response.json()["training_samples"] == 10


def test_model_status_before_training(client):
    response = client.get(
        "/api/v1/anomaly-detection/status"
    )

    assert response.status_code == 200
    assert response.json()["model_available"] is False


def test_model_status_after_training(client, sample_flows):
    client.post("/api/v1/anomaly-detection/train")

    response = client.get(
        "/api/v1/anomaly-detection/status"
    )

    assert response.status_code == 200
    assert response.json()["model_available"] is True


def test_anomaly_analysis_requires_trained_model(
    client,
    sample_flows,
):
    response = client.get(
        "/api/v1/anomaly-detection/analyze"
    )

    assert response.status_code == 409


def test_anomaly_analysis_after_training(
    client,
    sample_flows,
):
    client.post("/api/v1/anomaly-detection/train")

    response = client.get(
        "/api/v1/anomaly-detection/analyze"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_flows_analyzed"] == 10
    assert (
        data["total_anomalies_detected"]
        + data["total_normal_flows"]
        == 10
    )

    assert all(
        item["prediction"] in ["ANOMALY", "NORMAL"]
        for item in data["results"]
    )


def test_training_rejects_invalid_contamination(
    client,
    sample_flows,
):
    response = client.post(
        "/api/v1/anomaly-detection/train",
        params={"contamination": 0.5},
    )

    assert response.status_code == 422
