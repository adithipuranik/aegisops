
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.db.database import Base, get_db
from app.models.network_flow import NetworkFlow
from app.models.threat import Threat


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
def client():
    Base.metadata.create_all(bind=test_engine)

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


def valid_flow():
    return {
        "source_ip": "192.168.1.101",
        "destination_ip": "192.168.1.201",
        "source_port": 50001,
        "destination_port": 443,
        "protocol": "tcp",
        "flow_duration": 12.5,
        "total_forward_packets": 20,
        "total_backward_packets": 15,
        "total_forward_bytes": 2000,
        "total_backward_bytes": 1500,
    }


def test_batch_ingestion_success(client):
    response = client.post(
        "/api/v1/flow-ingestion/batch",
        json=[valid_flow(), valid_flow()],
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_received"] == 2
    assert data["total_ingested"] == 2
    assert data["total_rejected"] == 0

    db = TestingSessionLocal()
    try:
        assert db.query(NetworkFlow).count() == 2
    finally:
        db.close()


def test_empty_batch_rejected(client):
    response = client.post(
        "/api/v1/flow-ingestion/batch",
        json=[],
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "At least one network flow is required."
    )


def test_oversized_batch_rejected(client):
    flows = [valid_flow() for _ in range(1001)]

    response = client.post(
        "/api/v1/flow-ingestion/batch",
        json=flows,
    )

    assert response.status_code == 400
    assert "Batch size cannot exceed 1000" in response.json()["detail"]
