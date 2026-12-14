from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import time
from typing import List, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, HttpUrl

from . import api_integrations
from . import database
from . import phishing_model_adapter
from . import threat_scoring
from . import url_analyzer


class ScanRequest(BaseModel):
    url: HttpUrl


class BatchScanRequest(BaseModel):
    urls: List[HttpUrl] = Field(..., min_length=1, max_length=20)


class ScanResult(BaseModel):
    url: str
    classification: Literal["SAFE", "SUSPICIOUS", "PHISHING"]
    threat_score: int
    details: dict
    timestamp: datetime


_RATE_LIMIT_WINDOW_SECONDS = 60.0
_REQUEST_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def _get_rate_limit() -> int:
    raw = os.getenv("PHISHGUARD_RATE_LIMIT", "120").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 120


@asynccontextmanager
async def lifespan(_app: FastAPI):
    database.init_db()
    yield


app = FastAPI(title="PhishGuard AI", version="1.2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    if request.url.path in {"/scan-url", "/analyze", "/scan-batch"}:
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket = _REQUEST_BUCKETS[client_ip]
        while bucket and now - bucket[0] > _RATE_LIMIT_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= _get_rate_limit():
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
        bucket.append(now)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _run_single_scan(url: str) -> ScanResult:
    url_features = url_analyzer.extract_url_features(url)
    heuristics = url_analyzer.apply_heuristics(url_features)
    ml_prediction, ml_proba = phishing_model_adapter.predict_url(url_features)
    reputation_data = (
        {"skipped": "internal_target"}
        if url_features.get("is_internal_target")
        else api_integrations.fetch_reputation_all(url)
    )
    threat_score, classification = threat_scoring.compute_threat_score(
        heuristics=heuristics,
        ml_label=ml_prediction,
        ml_proba=ml_proba,
        reputation=reputation_data,
    )
    timestamp = datetime.now(timezone.utc)
    details = {
        "features": url_features,
        "heuristics": heuristics,
        "ml_prediction": ml_prediction,
        "ml_proba": ml_proba,
        "reputation": reputation_data,
    }
    database.log_scan(
        url=url,
        classification=classification,
        threat_score=threat_score,
        details=details,
        timestamp=timestamp,
    )
    return ScanResult(
        url=url,
        classification=classification,
        threat_score=threat_score,
        details=details,
        timestamp=timestamp,
    )


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "phishguard-ai", "version": "1.2.0"}


@app.get("/stats")
def stats() -> dict:
    return database.get_scan_stats()


@app.post("/scan-url", response_model=ScanResult)
def scan_url(payload: ScanRequest):
    try:
        return _run_single_scan(str(payload.url))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/scan-batch", response_model=List[ScanResult])
def scan_batch(payload: BatchScanRequest):
    try:
        return [_run_single_scan(str(u)) for u in payload.urls]
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/scan-history", response_model=List[ScanResult])
def scan_history(limit: int = 20):
    records = database.get_scan_history(limit=limit)
    return [
        ScanResult(
            url=row["url"],
            classification=row["classification"],
            threat_score=row["threat_score"],
            details=row["details"],
            timestamp=row["timestamp"],
        )
        for row in records
    ]


@app.post("/analyze", response_model=ScanResult)
def analyze(payload: ScanRequest):
    return scan_url(payload)


FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if FRONTEND_DIR.exists():
    @app.get("/", include_in_schema=False)
    def serve_dashboard():
        return FileResponse(FRONTEND_DIR / "index.html")

    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("backend.app:app", host="0.0.0.0", port=8000, reload=True)
