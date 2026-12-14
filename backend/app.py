from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, HttpUrl
from typing import List, Literal
from datetime import datetime, timezone

from . import url_analyzer
from . import threat_scoring
from . import api_integrations
from . import database
from . import phishing_model_adapter


class ScanRequest(BaseModel):
    url: HttpUrl


class ScanResult(BaseModel):
    url: str
    classification: Literal["SAFE", "SUSPICIOUS", "PHISHING"]
    threat_score: int
    details: dict
    timestamp: datetime


@asynccontextmanager
async def lifespan(_app: FastAPI):
    database.init_db()
    yield


app = FastAPI(title="PhishGuard AI", version="1.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "phishguard-ai"}


@app.post("/scan-url", response_model=ScanResult)
def scan_url(payload: ScanRequest):
    url = str(payload.url)

    try:
        url_features = url_analyzer.extract_url_features(url)
        heuristics = url_analyzer.apply_heuristics(url_features)

        ml_prediction, ml_proba = phishing_model_adapter.predict_url(url_features)

        reputation_data = api_integrations.fetch_reputation_all(url)

        threat_score, classification = threat_scoring.compute_threat_score(
            heuristics=heuristics,
            ml_label=ml_prediction,
            ml_proba=ml_proba,
            reputation=reputation_data,
        )

        timestamp = datetime.now(timezone.utc)

        database.log_scan(
            url=url,
            classification=classification,
            threat_score=threat_score,
            details={
                "features": url_features,
                "heuristics": heuristics,
                "ml_prediction": ml_prediction,
                "ml_proba": ml_proba,
                "reputation": reputation_data,
            },
            timestamp=timestamp,
        )

        return ScanResult(
            url=url,
            classification=classification,
            threat_score=threat_score,
            details={
                "features": url_features,
                "heuristics": heuristics,
                "ml_prediction": ml_prediction,
                "ml_proba": ml_proba,
                "reputation": reputation_data,
            },
            timestamp=timestamp,
        )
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

