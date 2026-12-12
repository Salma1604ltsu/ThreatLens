from fastapi.testclient import TestClient
import tempfile
from pathlib import Path
import app.main as main
from app.main import app


ORIGINAL_DB = main.DB_PATH


def setup_function():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    main.DB_PATH = Path(tmp.name)
    main.init_db()


def test_health():
    client = TestClient(app)
    assert client.get("/health").json()["status"] == "ok"


def test_event_ingestion_and_detection():
    client = TestClient(app)
    for _ in range(5):
        r = client.post("/api/events", json={
            "source_ip": "198.51.100.44", "username": "demo",
            "event_type": "login_failed", "message": "synthetic failed login"
        })
        assert r.status_code == 200
    alerts = client.get("/api/alerts").json()
    assert any(a["title"] == "Possible brute-force activity" for a in alerts)


def test_invalid_alert_status():
    client = TestClient(app)
    r = client.patch("/api/alerts/1?status=banana")
    assert r.status_code == 400


def teardown_function():
    if main.DB_PATH != ORIGINAL_DB:
        main.DB_PATH.unlink(missing_ok=True)
        main.DB_PATH = ORIGINAL_DB


def test_incident_lifecycle():
    client = TestClient(app)
    assert client.post("/api/demo/seed").status_code == 200
    alert = client.get("/api/alerts").json()[0]["id"]
    path = f"/api/alerts/{alert}"
    assert client.patch(path + "?status=investigating").status_code == 200
    created = client.post(path + "/incidents").json()
    assert any(row["id"] == created["incident_id"] for row in client.get("/api/incidents").json())
    assert client.patch(path + "?status=resolved").status_code == 200
    assert client.get("/api/alerts?status=resolved").json()[0]["id"] == alert


def test_access():
    from unittest.mock import patch
    import os
    with patch.dict(os.environ, {"THREATLENS_VIEWER_PASSWORD":"test-view",
                                 "THREATLENS_ANALYST_PASSWORD":"test-write"}):
        client = TestClient(app)
        assert client.get("/health").status_code == 200
        assert client.get("/").status_code == 401
        viewer = ("viewer", "test-view")
        assert client.get("/", auth=viewer).status_code == 200
        assert client.post("/api/demo/seed", auth=viewer).status_code == 403
        assert client.post("/api/demo/seed", auth=("analyst","test-write")).status_code == 200
