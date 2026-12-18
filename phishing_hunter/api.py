"""REST API (FastAPI). Run with:  phishing-hunter serve   → docs at /docs"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from . import __version__
from .email_analyzer import analyze_email
from .url_analyzer import analyze_url

MAX_EMAIL_BYTES = 5 * 1024 * 1024
MAX_BATCH = 100

app = FastAPI(
    title="Phishing Hunter API",
    version=__version__,
    description="Offline, explainable phishing detection for URLs and emails. "
    "Nothing is fetched or executed: analysis is purely static.",
)


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096, examples=["http://paypa1-secure.xyz/login"])


class UrlBatchRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=MAX_BATCH)


class EmailRequest(BaseModel):
    raw: str = Field(..., min_length=1, description="The full raw email (RFC 5322), as in a .eml file.")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.post("/analyze/url")
def analyze_url_endpoint(body: UrlRequest) -> dict:
    return analyze_url(body.url).to_dict()


@app.post("/analyze/urls")
def analyze_urls_endpoint(body: UrlBatchRequest) -> list[dict]:
    return [analyze_url(u).to_dict() for u in body.urls]


@app.post("/analyze/email")
def analyze_email_endpoint(body: EmailRequest) -> dict:
    if len(body.raw.encode()) > MAX_EMAIL_BYTES:
        raise HTTPException(413, "Email too large")
    return analyze_email(body.raw).to_dict()


@app.post("/analyze/eml", summary="Analyse a raw .eml sent as the request body")
async def analyze_eml_endpoint(request: Request) -> dict:
    """`curl --data-binary @mail.eml -H 'Content-Type: message/rfc822' .../analyze/eml`"""
    raw = await request.body()
    if not raw:
        raise HTTPException(400, "Empty body")
    if len(raw) > MAX_EMAIL_BYTES:
        raise HTTPException(413, "Email too large")
    return analyze_email(raw).to_dict()
