import importlib
import json

from fastapi.testclient import TestClient

from app import main


def test_health_and_version():
    with TestClient(main.app) as client:
        assert client.get("/health").json() == {"status": "ok", "environment": main.ENVIRONMENT}
        assert client.get("/version").json()["version"] == "0.1.0"


def test_synthetic_records():
    with TestClient(main.app) as client:
        response = client.get("/records")
        assert response.status_code == 200
        data = response.json()
        assert len(data["records"]) == 2
        assert all(record["id"].startswith("DEMO-") for record in data["records"])


def test_environment(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    importlib.reload(main)
    try:
        with TestClient(main.app) as client:
            for endpoint in ("/health", "/version", "/records"):
                assert client.get(endpoint).json()["environment"] == "production"
    finally:
        monkeypatch.delenv("APP_ENV")
        importlib.reload(main)


def test_structured_log_omits_sensitive_input():
    messages = []
    class Capture:
        def write(self, message):
            messages.append(message)
        def flush(self):
            pass
    handler = main.logger.handlers[0]
    previous = handler.stream
    handler.setStream(Capture())
    try:
        with TestClient(main.app) as client:
            assert client.get("/health?token=do-not-record", headers={"Authorization": "secret"}).status_code == 200
            assert client.get("/missing").status_code == 404
        entries = [json.loads(m) for m in messages if m.strip()]
        assert [entry["status"] for entry in entries] == [200, 404]
        assert all(entry["event"] == "http_request" for entry in entries)
        assert "do-not-record" not in "".join(messages)
        assert "secret" not in "".join(messages)
    finally:
        handler.setStream(previous)
