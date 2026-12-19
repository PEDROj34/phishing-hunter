from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from phishing_hunter.api import app

client = TestClient(app)
SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_health():
    assert client.get("/health").json()["status"] == "ok"


def test_analyze_url():
    r = client.post("/analyze/url", json={"url": "http://paypa1.com/login"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] in {"suspicious", "phishing"}
    assert body["findings"][0]["score"] >= body["findings"][-1]["score"]


def test_analyze_urls_batch():
    r = client.post("/analyze/urls", json={"urls": ["https://github.com", "http://192.168.0.1/login"]})
    assert [x["verdict"] for x in r.json()] == ["safe", "suspicious"]


def test_analyze_email_json_and_raw():
    raw = (SAMPLES / "phishing_paypal.eml").read_text()
    assert client.post("/analyze/email", json={"raw": raw}).json()["verdict"] == "phishing"
    r = client.post("/analyze/eml", content=raw.encode(), headers={"Content-Type": "message/rfc822"})
    assert r.json()["verdict"] == "phishing"


def test_validation_errors():
    assert client.post("/analyze/url", json={"url": ""}).status_code == 422
    assert client.post("/analyze/eml", content=b"").status_code == 400


def test_batch_item_length_is_limited():
    r = client.post("/analyze/urls", json={"urls": ["https://a.example/" + "x" * 5000]})
    assert r.status_code == 422


def test_email_json_size_is_limited():
    from phishing_hunter.api import MAX_EMAIL_BYTES
    r = client.post("/analyze/email", json={"raw": "a" * (MAX_EMAIL_BYTES + 1)})
    assert r.status_code in (413, 422)


def test_eml_body_too_large_is_rejected():
    r = client.post("/analyze/eml", content=b"a" * (6 * 1024 * 1024))
    assert r.status_code == 413


def test_eml_chunked_body_too_large_is_rejected():
    def chunks():
        for _ in range(7):
            yield b"a" * (1024 * 1024)

    r = client.post("/analyze/eml", content=chunks())
    assert r.status_code == 413
