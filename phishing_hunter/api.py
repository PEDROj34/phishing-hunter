"""REST API (FastAPI). Run with:  phishing-hunter serve   → docs at /docs"""

from __future__ import annotations

from typing import Annotated

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from . import __version__
from .email_analyzer import analyze_email
from .url_analyzer import analyze_url

MAX_EMAIL_BYTES = 5 * 1024 * 1024
MAX_URL_LENGTH = 4096
MAX_BATCH = 100

app = FastAPI(
    title="Phishing Hunter API",
    version=__version__,
    description="Offline, explainable phishing detection for URLs and emails. "
    "Nothing is fetched or executed: analysis is purely static.",
)


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=MAX_URL_LENGTH, examples=["http://paypa1-secure.xyz/login"])


class UrlBatchRequest(BaseModel):
    # Limit each item too, not only the list: 100 URLs of 1 MB each would otherwise pass.
    urls: list[Annotated[str, Field(min_length=1, max_length=MAX_URL_LENGTH)]] = Field(
        ..., min_length=1, max_length=MAX_BATCH)


class EmailRequest(BaseModel):
    raw: str = Field(..., min_length=1, max_length=MAX_EMAIL_BYTES,
                     description="The full raw email (RFC 5322), as in a .eml file.")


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
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_EMAIL_BYTES:
        raise HTTPException(413, "Email too large")
    # Read in chunks and stop as soon as the limit is crossed: a chunked upload has no
    # Content-Length, and request.body() would buffer all of it into memory first.
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_EMAIL_BYTES:
            raise HTTPException(413, "Email too large")
    if not raw:
        raise HTTPException(400, "Empty body")
    return analyze_email(bytes(raw)).to_dict()
