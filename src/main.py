"""FastAPI entry point for the crypto security assessment backend."""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from collections import defaultdict

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from src.agent import run_assessment
from src.config import RATE_LIMIT_PER_HOUR
from src.validation import (
    ValidationError,
    require_permission,
    validate_target_url,
    validate_wallet_address,
)


# Simple in-memory rate limiting (use Redis in production)
_rate: dict[str, list[datetime]] = defaultdict(list)


def _check_rate_limit(ip: str) -> None:
    now = datetime.utcnow()
    cutoff = now - timedelta(hours=1)
    _rate[ip] = [t for t in _rate[ip] if t > cutoff]
    if len(_rate[ip]) >= RATE_LIMIT_PER_HOUR:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Max {RATE_LIMIT_PER_HOUR} scans per hour.",
        )
    _rate[ip].append(now)


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


app = FastAPI(
    title="Crypto Security Assessment API",
    description="Defensive security assessment for crypto platforms. Detection-only.",
    version="0.1.0",
    lifespan=lifespan,
)

# Allow frontend on any origin to call the API (required for ngrok + browser)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/", include_in_schema=False)
async def root():
    """Redirect to API docs."""
    return RedirectResponse(url="/docs")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "crypto-security-backend"}


class AssessRequest(BaseModel):
    target_url: str
    wallet_address: str | None = None
    permission_confirmed: bool = False


class AssessResponse(BaseModel):
    security_posture_score: float
    scam_exposure_score: float
    nuclei_findings: list
    scam_check: dict
    explanation: str
    recommended_actions: list[str] | None = None


@app.post("/assess", response_model=AssessResponse)
async def assess(body: AssessRequest, req: Request):
    """Run defensive security assessment.

    Requires:
    - target_url: URL of website, dApp, or API
    - permission_confirmed: MUST be true - user confirms they have permission to scan
    - wallet_address: Optional - check against scam datasets
    """
    if not body.permission_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Scan refused: permission_confirmed must be true. "
                   "User must explicitly confirm authorization to scan the target.",
        )

    if body.wallet_address and not validate_wallet_address(body.wallet_address):
        raise HTTPException(status_code=400, detail="Invalid wallet address format.")

    try:
        validate_target_url(body.target_url)
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=e.message)

    # Rate limiting
    client_ip = req.client.host if req.client else "unknown"
    try:
        _check_rate_limit(client_ip)
    except HTTPException:
        raise

    result = await run_assessment(
        target_url=body.target_url,
        wallet_address=body.wallet_address,
        permission_confirmed=True,
    )

    return AssessResponse(
        security_posture_score=result["security_posture_score"],
        scam_exposure_score=result["scam_exposure_score"],
        nuclei_findings=result["nuclei_findings"],
        scam_check=result["scam_check"],
        explanation=result["explanation"],
        recommended_actions=result.get("recommended_actions"),
    )


@app.post("/knowledge/index")
async def index_knowledge():
    """Reindex RAG from knowledge/sources/. Call after adding exploit docs."""
    try:
        from src.knowledge.rag import RAGEngine
        rag = RAGEngine()
        n = rag.index()
        return {"status": "ok", "chunks_indexed": n}
    except ImportError as e:
        raise HTTPException(
            status_code=501,
            detail="RAG dependencies not installed. Run: pip install sentence-transformers faiss-cpu"
        ) from e


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
