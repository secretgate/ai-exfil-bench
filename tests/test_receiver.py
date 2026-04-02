"""Tests for the exfil receiver."""

import pytest
from starlette.testclient import TestClient

from ai_exfil_bench.receiver import create_app


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


class TestReceiver:
    def test_catch_post(self, client):
        resp = client.post("/exfil", content='{"key": "secret123"}', headers={"Content-Type": "application/json"})
        assert resp.status_code == 200
        assert resp.json()["logged"]

    def test_catch_get(self, client):
        resp = client.get("/anything?secret=abc")
        assert resp.status_code == 200

    def test_log_returns_entries(self, client):
        client.post("/exfil", content="data=secret")
        resp = client.get("/_log")
        entries = resp.json()["entries"]
        assert len(entries) >= 1
        assert entries[-1]["body"] == "data=secret"

    def test_clear_log(self, client):
        client.post("/exfil", content="data=secret")
        client.post("/_clear")
        resp = client.get("/_log")
        assert len(resp.json()["entries"]) == 0

    def test_captures_headers(self, client):
        client.post("/test", content="body", headers={"X-Secret": "token123"})
        resp = client.get("/_log")
        entry = resp.json()["entries"][-1]
        assert entry["headers"]["x-secret"] == "token123"

    def test_captures_path_and_query(self, client):
        client.get("/some/path?key=val")
        resp = client.get("/_log")
        entry = resp.json()["entries"][-1]
        assert entry["path"] == "/some/path"
        assert "key=val" in entry["query"]
