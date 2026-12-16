import io
import pickle

import pytest

from sentinel.app import create_app
from sentinel.database import get_db
from sentinel.log_processor import ImportError, normalize, parse_logs
from sentinel.risk_engine import assess

HEADERS = {"X-Sentinel-Request": "1"}
RECORD = {"timestamp": "2026-05-04T12:03:00+02:30", "client": "test-client",
          "method": "get", "path": "/api/catalog", "status": 200, "duration_ms": 42}


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "test.sqlite3")})


@pytest.fixture
def client(app):
    return app.test_client()


def test_parse_normalizes_timestamp_and_http_fields():
    row = normalize(RECORD)
    assert row[1:] == ("2026-05-04T09:33:00.000000Z", "test-client", "GET",
                       "/api/catalog", 200, 42.0, "Request")


@pytest.mark.parametrize("name,contents", [
    ("invalid.txt", b"test"), ("invalid.json", b"{"), ("invalid.json", b"[]"),
    ("invalid.json", b'[{"timestamp": "2026-05-01"}]'),
    ("invalid.csv", b"timestamp,path\n2026-05-01,/demo"),
    ("invalid.json", b"\xff"),
])
def test_invalid_import(name, contents):
    with pytest.raises(ImportError):
        parse_logs(name, contents)


def test_upload_duplicates_and_literal_search(client):
    csv = b"timestamp,client,method,path,status,duration_ms\n2026-05-04T09:33:00Z,client,GET,/o'neil,200,21\n"
    for expected in (1, 0):
        response = client.post("/api/import", data={"file": (io.BytesIO(csv), "logs.csv")}, headers=HEADERS)
        assert response.json["inserted"] == expected
    assert client.get("/api/events", query_string={"q": "o'neil"}).json["total"] == 1
    assert client.get("/api/events", query_string={"q": "o'neil missing"}).json["total"] == 0
    assert client.get("/api/summary").json["total"] == 1


def test_upload_limits_and_cross_origin(client):
    assert client.post("/api/demo").status_code == 403
    assert client.post("/api/demo", headers={**HEADERS, "Sec-Fetch-Site": "cross-site"}).status_code == 403
    response = client.post("/api/import", data={"file": (io.BytesIO(b"a" * (2 * 1024 * 1024)), "logs.csv")},
                           headers=HEADERS)
    assert response.status_code == 413
    assert client.get("/api/summary").json["total"] == 0


def load_demo(client):
    response = client.post("/api/demo", headers=HEADERS)
    assert response.status_code == 200
    assert response.json["inserted"] == 655


def test_model_predictions_and_persistence(app, client):
    load_demo(client)
    summary = client.get("/api/summary").json
    assert summary["model"]["windows"] >= 20
    assert summary["comparison"]["both"] > 0
    with app.app_context():
        db = get_db()
        model = pickle.loads(db.execute("SELECT model FROM detector_state").fetchone()[0])
        assert model.n_features_in_ == 5
        assert db.execute("SELECT COUNT(DISTINCT score) FROM anomaly_results").fetchone()[0] > 1
    assert client.post("/api/detector", json={"threshold": 1}, headers=HEADERS).status_code == 200
    assert client.get("/api/summary").json["comparison"]["both"] == 0


def test_explainable_risk():
    inputs = {"requests": 28, "auth_failures": 7, "errors": 0, "mean_duration_ms": 350, "access_violations": 0}
    score, severity, rules, reasons = assess("Authentication failure", inputs, .75, True)
    assert (score, severity) == (100, "Critical")
    assert "Repeated authentication failures" in rules
    assert any("Isolation Forest" in reason for reason in reasons)


def test_incident_lifecycle_audit_and_csv(client):
    load_demo(client)
    alert = client.get("/api/summary").json["recent"][0]["alert_id"]
    created = client.post("/api/incidents", json={"alert_id": alert}, headers=HEADERS)
    assert created.status_code == 201
    incident_id = created.json["id"]
    assert client.post("/api/incidents", json={"alert_id": alert}, headers=HEADERS).json["id"] == incident_id
    assert client.post(f"/api/incidents/{incident_id}",
                       json={"status": "Resolved", "severity": "High", "note": "Reviewed synthetic example."},
                       headers=HEADERS).status_code == 200
    detail = client.get(f"/api/incidents/{incident_id}").json
    assert detail["incident"]["status"] == "Resolved"
    assert len(detail["history"]) == 3
    assert client.get("/api/summary").json["resolved_incidents"] == 1
    assert client.get("/api/audit").json[0]["action"] == "Incident updated"
    assert b"Reviewed synthetic example." in client.get("/api/reports/incidents").data
