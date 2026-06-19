import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, MagicMock
from py_cti.main import app

client = TestClient(app)


def test_index():
    res = client.get("/")
    assert res.status_code == 200


@patch("py_cti.api.routes.ask")
def test_ask(mock_ask):
    mock_ask.return_value = {"answer": "test answer", "sources": []}
    res = client.post("/api/ask", json={"question": "What is APT29?"})
    assert res.status_code == 200
    assert res.json()["answer"] == "test answer"


@patch("py_cti.api.routes.CTIService")
def test_search(mock_svc_class):
    mock_svc = MagicMock()
    mock_svc.search_indicators.return_value = [{"id": "1", "name": "test", "description": "desc"}]
    mock_svc_class.return_value = mock_svc
    res = client.get("/api/search?q=malware&type=indicator")
    assert res.status_code == 200
    assert res.json()["count"] == 1
