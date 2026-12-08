"""PhishGuard-India API: authenticated, persistent, evidence-first analysis."""
from collections import defaultdict, deque
from datetime import datetime, timezone
import hashlib
import os
import threading

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.analysis import analyze_email, analyze_qr, analyze_sms
from backend.auth import Principal, get_principal, require_admin, require_analyst
from backend.db import get_db
from backend.inference import prediction_payload
from backend.models import AnalysisResult, AnalysisSubmission, AuditEvent, Campaign, Feedback, UploadedFile, User
from backend.storage import save_upload
from backend.url_analyzer import analyze_url


app = FastAPI(
    title="PhishGuard-India API",
    description="Authenticated, campaign-aware phishing research analysis API.",
    version="0.2.0",
)
origins = [item.strip() for item in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if item.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


class Payload(BaseModel):
    url: str | None = Field(default=None, max_length=2048)
    text: str | None = Field(default=None, max_length=20000)


class FeedbackPayload(BaseModel):
    submission_id: str | None = Field(default=None, max_length=36)
    rating: int | None = Field(default=None, ge=1, le=5)
    report_type: str = Field(default="feedback", pattern="^(feedback|report)$")
    message: str = Field(min_length=1, max_length=5000)


_rate_lock = threading.Lock()
_rate_events: dict[str, deque[float]] = defaultdict(deque)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    del request
    fields = [{"field": ".".join(str(part) for part in item["loc"] if part != "body"), "message": item["msg"]} for item in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": "Request validation failed.", "fields": fields})


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                limit = 6 * 1024 * 1024 if request.url.path in {"/api/analyze/email", "/api/analyze/qr", "/api/analyze"} else 64 * 1024
                if int(content_length) > limit:
                    return JSONResponse(status_code=413, content={"detail": "Request body exceeds the configured size limit."})
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})
        try:
            check_rate_limit(request)
        except HTTPException as exc:
            return JSONResponse(status_code=exc.status_code, content={"detail": str(exc.detail)})
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def check_rate_limit(request: Request) -> None:
    """Small per-process fallback limiter; deploy behind a shared edge limiter for multi-worker scale."""
    key = request.client.host if request.client else "unknown"
    now = datetime.now(timezone.utc).timestamp()
    with _rate_lock:
        events = _rate_events[key]
        while events and events[0] < now - 60:
            events.popleft()
        if len(_rate_events) > 10_000:
            expired = [address for address, values in _rate_events.items() if not values or values[-1] < now - 60]
            for address in expired:
                _rate_events.pop(address, None)
        if len(events) >= int(os.getenv("RATE_LIMIT_PER_MINUTE", "30")):
            raise HTTPException(429, "Rate limit exceeded. Try again shortly.")
        events.append(now)


def _domains(result: dict) -> list[str]:
    evidence = result.get("evidence", {})
    found = []
    if evidence.get("hostname"):
        found.append(evidence["hostname"])
    for item in evidence.get("indicators", []):
        if item.get("kind") == "linked_domain":
            found.append(item.get("value", ""))
    for item in evidence.get("url_findings", []):
        host = item.get("evidence", {}).get("hostname")
        if host:
            found.append(host)
    return list(dict.fromkeys(host.lower().rstrip(".") for host in found if host))


def _campaign_for(db: Session, domains: list[str]) -> Campaign | None:
    if not domains:
        return None
    domain = domains[0]
    fingerprint = hashlib.sha256(("domain:" + domain).encode("utf-8")).hexdigest()
    campaign = db.query(Campaign).filter(Campaign.fingerprint == fingerprint).one_or_none()
    now = datetime.now(timezone.utc)
    if campaign is None:
        campaign = Campaign(fingerprint=fingerprint, first_seen=now, last_seen=now, shared_indicators=[f"domain:{domain}"])
        db.add(campaign)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            campaign = db.query(Campaign).filter(Campaign.fingerprint == fingerprint).one()
    else:
        campaign.last_seen = now
        shared = list(campaign.shared_indicators or [])
        for value in domains:
            indicator = f"domain:{value}"
            if indicator not in shared:
                shared.append(indicator)
        campaign.shared_indicators = shared
    return campaign


def _persist(
    db: Session,
    principal: Principal,
    kind: str,
    result: dict,
    upload_metadata: dict | None = None,
) -> dict:
    campaign = _campaign_for(db, _domains(result))
    submission = AnalysisSubmission(user_id=principal.user.id, campaign=campaign, submission_type=kind)
    db.add(submission)
    db.flush()
    reliability = result.get("reliability", {})
    ml_prediction = prediction_payload(result.get("evidence", {}))
    reliability = {**reliability, "ml_prediction": ml_prediction, "model_version": ml_prediction["model_version"]}
    stored = AnalysisResult(
        submission_id=submission.id,
        verdict=result["verdict"],
        evidence=result.get("evidence", {}),
        explanation=result.get("explanation", []),
        reliability=reliability,
        abstained=bool(reliability.get("abstained", False)),
        confidence=reliability.get("confidence"),
    )
    db.add(stored)
    if upload_metadata:
        db.add(UploadedFile(submission_id=submission.id, **upload_metadata))
    db.commit()
    db.refresh(submission)
    response = {
        "submission_id": submission.id,
        "type": kind,
        "created_at": submission.created_at.isoformat(),
        "verdict": result["verdict"],
        "evidence": result.get("evidence", {}),
        "explanation": result.get("explanation", []),
        "reliability": reliability,
        "rule_based_findings": result.get("evidence", {}),
        "ml_prediction": ml_prediction,
        "combined_result": {"verdict": result["verdict"], "abstained": bool(reliability.get("abstained", False))},
        "next_steps": result.get("next_steps", []),
        "campaign_id": campaign.id if campaign else None,
    }
    return response


def _run_analysis(kind: str, payload: Payload) -> dict:
    if kind == "URL":
        if not payload.url or not payload.url.strip():
            raise HTTPException(422, "A URL is required.")
        return analyze_url(payload.url)
    if kind == "SMS":
        if payload.text is None:
            raise HTTPException(422, "Message text is required.")
        try:
            return analyze_sms(payload.text)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
    raise HTTPException(404, "This analysis type is not available through this endpoint.")


@app.get("/")
def root():
    return {"name": "PhishGuard-India API", "status": "running", "analysis": ["URL", "SMS", "EMAIL", "QR"]}


@app.get("/health")
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(503, "Database is unavailable.")
    return {"status": "healthy", "service": "phishguard-api", "database": "connected"}


@app.post("/api/analyze/url")
def analyze_url_endpoint(payload: Payload, request: Request, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    del request
    return _persist(db, principal, "URL", _run_analysis("URL", payload))


@app.post("/api/analyze/sms")
def analyze_sms_endpoint(payload: Payload, request: Request, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    del request
    return _persist(db, principal, "SMS", _run_analysis("SMS", payload))


@app.post("/api/analyze/email")
async def analyze_email_endpoint(request: Request, file: UploadFile = File(...), principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    del request
    path, metadata = await save_upload(file, "EMAIL")
    try:
        result = analyze_email(path.read_bytes())
        response = _persist(db, principal, "EMAIL", result, metadata)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return response


@app.post("/api/analyze/qr")
async def analyze_qr_endpoint(request: Request, file: UploadFile = File(...), principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    del request
    path, metadata = await save_upload(file, "QR")
    try:
        result = analyze_qr(path)
        response = _persist(db, principal, "QR", result, metadata)
    except ValueError as exc:
        path.unlink(missing_ok=True)
        raise HTTPException(422, str(exc)) from exc
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return response


@app.post("/api/analyze")
async def analyze_compat(
    request: Request,
    mode: str = Form(...),
    text: str = Form(""),
    file: UploadFile | None = File(None),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Compatibility endpoint for the original scanner form; all modes are real analyzers."""
    del request
    if mode in {"link", "url"}:
        return _persist(db, principal, "URL", _run_analysis("URL", Payload(url=text)))
    if mode in {"message", "sms"}:
        return _persist(db, principal, "SMS", _run_analysis("SMS", Payload(text=text)))
    if mode == "email" and file is not None:
        path, metadata = await save_upload(file, "EMAIL")
        try:
            response = _persist(db, principal, "EMAIL", analyze_email(path.read_bytes()), metadata)
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return response
    if mode == "qr" and file is not None:
        path, metadata = await save_upload(file, "QR")
        try:
            response = _persist(db, principal, "QR", analyze_qr(path), metadata)
        except ValueError as exc:
            path.unlink(missing_ok=True)
            raise HTTPException(422, str(exc)) from exc
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return response
    raise HTTPException(422, "Provide valid text for URL/SMS or a valid file for email/QR analysis.")


@app.get("/api/history")
def history(principal: Principal = Depends(get_principal), db: Session = Depends(get_db), limit: int = 50):
    if not 1 <= limit <= 100:
        raise HTTPException(422, "limit must be between 1 and 100.")
    rows = (db.query(AnalysisSubmission, AnalysisResult).join(AnalysisResult).filter(AnalysisSubmission.user_id == principal.user.id).order_by(AnalysisSubmission.created_at.desc()).limit(limit).all())
    return {"items": [{"submission_id": submission.id, "type": submission.submission_type, "created_at": submission.created_at.isoformat(), "verdict": result.verdict, "evidence": result.evidence, "explanation": result.explanation, "reliability": result.reliability, "campaign_id": submission.campaign_id} for submission, result in rows]}


@app.post("/api/feedback", status_code=201)
def feedback(payload: FeedbackPayload, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    if payload.submission_id:
        submission = db.query(AnalysisSubmission).filter(AnalysisSubmission.id == payload.submission_id, AnalysisSubmission.user_id == principal.user.id).one_or_none()
        if submission is None:
            raise HTTPException(404, "Submission not found.")
    item = Feedback(user_id=principal.user.id, **payload.model_dump())
    db.add(item)
    db.commit()
    return {"id": item.id, "created_at": item.created_at.isoformat(), "status": "received"}


@app.get("/api/campaigns")
def campaigns(principal: Principal = Depends(require_analyst), db: Session = Depends(get_db), limit: int = 50):
    if not 1 <= limit <= 100:
        raise HTTPException(422, "limit must be between 1 and 100.")
    rows = db.query(Campaign, func.count(AnalysisSubmission.id)).outerjoin(AnalysisSubmission).group_by(Campaign.id).order_by(Campaign.last_seen.desc()).limit(limit).all()
    items = []
    for campaign, count in rows:
        related = db.query(AnalysisSubmission).filter(AnalysisSubmission.campaign_id == campaign.id).order_by(AnalysisSubmission.created_at.desc()).limit(100).all()
        items.append({"id": campaign.id, "first_seen": campaign.first_seen.isoformat(), "last_seen": campaign.last_seen.isoformat(), "shared_indicators": campaign.shared_indicators, "submission_count": count, "related_submissions": [{"id": item.id, "type": item.submission_type, "created_at": item.created_at.isoformat()} for item in related]})
    return {"items": items}


@app.get("/api/analyst/feedback")
def analyst_feedback(principal: Principal = Depends(require_analyst), db: Session = Depends(get_db), limit: int = 50):
    if not 1 <= limit <= 100:
        raise HTTPException(422, "limit must be between 1 and 100.")
    items = db.query(Feedback).order_by(Feedback.created_at.desc()).limit(limit).all()
    return {"items": [{"id": item.id, "user_id": item.user_id, "submission_id": item.submission_id, "rating": item.rating, "report_type": item.report_type, "message": item.message, "created_at": item.created_at.isoformat()} for item in items]}


@app.get("/api/analyst/overview")
def analyst_overview(principal: Principal = Depends(require_analyst), db: Session = Depends(get_db)):
    total = db.query(func.count(AnalysisSubmission.id)).scalar() or 0
    verdicts = dict(db.query(AnalysisResult.verdict, func.count(AnalysisResult.id)).group_by(AnalysisResult.verdict).all())
    return {"submissions_total": total, "verdict_counts": verdicts, "campaigns_total": db.query(func.count(Campaign.id)).scalar() or 0}


@app.get("/api/admin/overview")
def admin_overview(principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    db.add(AuditEvent(actor_user_id=principal.user.id, action="admin_overview_read", target_type="dashboard", details={}))
    db.commit()
    users = dict(db.query(User.role, func.count(User.id)).group_by(User.role).all())
    return {"users_by_role": users, "submissions_total": db.query(func.count(AnalysisSubmission.id)).scalar() or 0, "feedback_total": db.query(func.count(Feedback.id)).scalar() or 0, "campaigns_total": db.query(func.count(Campaign.id)).scalar() or 0}


@app.get("/api/profile")
def profile(principal: Principal = Depends(get_principal)):
    return {"clerk_user_id": principal.clerk_user_id, "role": principal.user.role, "created_at": principal.user.created_at.isoformat()}
