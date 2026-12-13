
import csv
import io
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.db.database import Base, get_db
from app.models.network_flow import NetworkFlow
from app.models.threat import Threat


# Create an isolated in-memory SQLite database for testing.
TEST_DATABASE_URL = "sqlite://"

test_engine = create_engine(
    TEST_DATABASE_URL,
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


@pytest.fixture
def sample_threats():
    db = TestingSessionLocal()

    flow1 = NetworkFlow(
        source_ip="192.168.1.10",
        destination_ip="192.168.1.20",
        source_port=50000,
        destination_port=3389,
        protocol="TCP",
        flow_duration=10.5,
        total_forward_packets=20,
        total_backward_packets=15,
        total_forward_bytes=1500,
        total_backward_bytes=1200,
        timestamp=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
    )

    flow2 = NetworkFlow(
        source_ip="192.168.1.15",
        destination_ip="192.168.1.25",
        source_port=50001,
        destination_port=80,
        protocol="TCP",
        flow_duration=5.0,
        total_forward_packets=10,
        total_backward_packets=8,
        total_forward_bytes=800,
        total_backward_bytes=600,
        timestamp=datetime(2026, 12, 12, 11, 0, tzinfo=timezone.utc),
    )

    db.add_all([flow1, flow2])
    db.commit()
    db.refresh(flow1)
    db.refresh(flow2)

    threat1 = Threat(
        flow_id=flow1.id,
        rule_id="PORT-001",
        threat_type="Suspicious Port Activity",
        severity="HIGH",
        risk_score=80,
        description="Suspicious activity detected on a network port.",
        detected_at=datetime(2026, 12, 12, 10, 5, tzinfo=timezone.utc),
    )

    threat2 = Threat(
        flow_id=flow2.id,
        rule_id="PORT-003",
        threat_type="Remote Desktop Protocol Activity",
        severity="MEDIUM",
        risk_score=55,
        description="RDP traffic detected.",
        detected_at=datetime(2026, 12, 12, 11, 5, tzinfo=timezone.utc),
    )

    db.add_all([threat1, threat2])
    db.commit()

    db.close()


def test_threat_history_returns_records(client, sample_threats):
    response = client.get("/api/v1/threat-detection/history")

    assert response.status_code == 200

    data = response.json()

    assert data["total_records"] == 2
    assert data["returned_records"] == 2
    assert len(data["threat_history"]) == 2


def test_threat_history_filters_by_severity(client, sample_threats):
    response = client.get(
        "/api/v1/threat-detection/history",
        params={"severity": "HIGH"},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_records"] == 1
    assert data["returned_records"] == 1
    assert data["threat_history"][0]["severity"] == "HIGH"


def test_threat_history_rejects_invalid_severity(client, sample_threats):
    response = client.get(
        "/api/v1/threat-detection/history",
        params={"severity": "INVALID"},
    )

    assert response.status_code == 422


def test_severity_analytics(client, sample_threats):
    response = client.get(
        "/api/v1/threat-detection/analytics/severity"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_threats"] == 2
    assert data["severity_counts"]["HIGH"] == 1
    assert data["severity_counts"]["MEDIUM"] == 1
    assert data["average_risk_score"] == 67.5
    assert data["maximum_risk_score"] == 80


def test_rule_analytics(client, sample_threats):
    response = client.get(
        "/api/v1/threat-detection/analytics/rules"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_rules_triggered"] == 2
    assert len(data["rule_statistics"]) == 2


def test_trend_analytics(client, sample_threats):
    response = client.get(
        "/api/v1/threat-detection/analytics/trends"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_days_with_threats"] == 1
    assert len(data["daily_trends"]) == 1
    assert data["daily_trends"][0]["total_threats"] == 2


def test_csv_export_returns_csv_file(client, sample_threats):
    response = client.get(
        "/api/v1/threat-detection/export/csv"
    )

    assert response.status_code == 200
    assert "text/csv" in response.headers["content-type"]
    assert "aegisops_threat_history.csv" in response.headers[
        "content-disposition"
    ]

    csv_content = response.text
    reader = csv.DictReader(io.StringIO(csv_content))
    rows = list(reader)

    assert len(rows) == 2

    expected_columns = [
        "Threat ID",
        "Flow ID",
        "Rule ID",
        "Threat Type",
        "Severity",
        "Risk Score",
        "Description",
        "Detected At",
    ]

    assert reader.fieldnames == expected_columns
