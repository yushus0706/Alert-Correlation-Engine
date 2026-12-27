from __future__ import annotations

import io
import math
import os
import re
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated, Any

import pandas as pd
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.correlator import build_stix_bundle
from app.database import AuditLog, IngestionRun, StoryTriage, get_session, init_db
from app.generate_sample_data import REQUIRED_CIC_COLUMNS, generate_scenario_csv
from app.pipeline import engine_state
from app.schemas import (
    AttackStoryDetail,
    AttackStorySummary,
    AuditLogEntry,
    BenchmarksResponse,
    DemoAccountInfo,
    HealthResponse,
    LoginRequest,
    RawAlert,
    RawAlertsResponse,
    ScoreWeights,
    StoriesResponse,
    TriageRequest,
    TriageResponse,
    UploadCsvResponse,
    UserProfile,
)
from app.security import (
    AdminUserDep,
    CsrfDep,
    CurrentUserDep,
    SecurityHeadersMiddleware,
    clear_auth_cookies,
    issue_auth_cookies,
    limiter,
    sanitize_text,
    user_store,
)

settings = get_settings()

ALLOWED_CSV_MIMES = {
    "text/csv",
    "application/csv",
    "application/vnd.ms-excel",
    "text/plain",
    "application/octet-stream",
}
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
SessionDep = Annotated[Session, Depends(get_session)]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    cfg = get_settings()
    init_db(cfg.database_url)
    user_store.reload(cfg)
    if engine_state.detector is None:
        engine_state.initialize()
    yield


app = FastAPI(
    title="SOC Alert Correlation & Risk-Prioritization Engine",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
    openapi_url=None if settings.is_production else "/openapi.json",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)


@app.exception_handler(Exception)
async def safe_global_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    error_id = uuid.uuid4().hex[:12]
    if get_settings().is_production:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error.", "error_id": error_id},
        )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": f"Internal server error ({type(exc).__name__}).", "error_id": error_id},
    )


def _strip_story_summary(story: dict[str, Any]) -> AttackStorySummary:
    return AttackStorySummary(
        story_id=story["story_id"],
        title=story["title"],
        rank=story["rank"],
        risk_score=story["risk_score"],
        severity=story["severity"],
        alert_count=story["alert_count"],
        unique_sources=story["unique_sources"],
        unique_targets=story["unique_targets"],
        critical_ports_hit=story["critical_ports_hit"],
        mitre_tactics=story["mitre_tactics"],
        dominant_alert_type=story["dominant_alert_type"],
        avg_confidence=story["avg_confidence"],
        start_time=story["start_time"],
        end_time=story["end_time"],
        duration_minutes=story["duration_minutes"],
        triage_status=story["triage_status"],
        triage_note=story["triage_note"],
        updated_by=story.get("updated_by"),
        risk_breakdown=story["risk_breakdown"],
        is_material_ground_truth=story.get("is_material_ground_truth"),
        purity_score=story.get("purity_score"),
    )


def _to_raw_alert(a: dict[str, Any]) -> RawAlert:
    return RawAlert(
        alert_id=a["alert_id"],
        flow_id=a["flow_id"],
        timestamp=a["timestamp"],
        source_ip=a["source_ip"],
        source_port=a["source_port"],
        destination_ip=a["destination_ip"],
        destination_port=a["destination_port"],
        protocol=a["protocol"],
        alert_type=a["alert_type"],
        mitre_tactic=a["mitre_tactic"],
        confidence=a["confidence"],
        severity=a["severity"],
        is_true_positive=a.get("is_true_positive"),
        top_features=a.get("top_features", []),
    )


def _write_audit(session: Session, actor: str, role: str, action: str, target_id: str, detail: str) -> None:
    session.add(
        AuditLog(
            actor=sanitize_text(actor, 64),
            role=sanitize_text(role, 32),
            action=sanitize_text(action, 64),
            target_id=sanitize_text(target_id, 128),
            detail=sanitize_text(detail, 500),
            created_at=datetime.now(timezone.utc),
        )
    )
    session.commit()


# ── Health ────────────────────────────────────────────────────────────────────
@app.get("/api/health", response_model=HealthResponse, tags=["system"])
@limiter.limit(settings.rate_limit_default)
def health(request: Request) -> HealthResponse:
    det = engine_state.detector
    return HealthResponse(
        status="ok",
        environment=get_settings().app_env,
        data_source=det.data_source if det else "uninitialized",
        stories_loaded=len(engine_state.stories),
        alerts_loaded=len(det.alerts) if det else 0,
    )


# ── Auth & RBAC ───────────────────────────────────────────────────────────────
@app.get("/api/auth/demo-accounts", response_model=list[DemoAccountInfo], tags=["auth"])
@limiter.limit(settings.rate_limit_default)
def demo_accounts(request: Request) -> list[DemoAccountInfo]:
    cfg = get_settings()
    if not cfg.demo_login_allowed:
        return []
    return [
        DemoAccountInfo(
            username=cfg.demo_analyst_username,
            display_name="SOC Analyst",
            role="analyst",
            description="Read-only queue inspection, attack graph, SHAP evidence, and benchmarks.",
        ),
        DemoAccountInfo(
            username=cfg.demo_admin_username,
            display_name="SOC Lead / Admin",
            role="admin",
            description="Full access: live weight re-scoring, triage escalation/suppression, STIX export, and CSV upload.",
        ),
    ]


@app.post("/api/auth/demo-login/{role}", response_model=UserProfile, tags=["auth"])
@limiter.limit(settings.rate_limit_login)
def demo_login(request: Request, role: str, response: Response, session: SessionDep) -> UserProfile:
    cfg = get_settings()
    if not cfg.demo_login_allowed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demo login disabled in production.")
    if role == "analyst":
        user = user_store.get_by_username(cfg.demo_analyst_username)
    elif role == "admin":
        user = user_store.get_by_username(cfg.demo_admin_username)
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid demo role.")
    if not user:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Demo user not initialized.")

    csrf_token = issue_auth_cookies(response, str(user["username"]), user["role"], cfg)  # type: ignore[arg-type]
    _write_audit(session, str(user["username"]), str(user["role"]), "auth.demo_login", str(user["username"]), "One-click demo session started")
    return UserProfile(
        username=str(user["username"]),
        display_name=str(user["display_name"]),
        role=user["role"],  # type: ignore[arg-type]
        permissions=list(user["permissions"]),  # type: ignore[arg-type]
        csrf_token=csrf_token,
    )


@app.post("/api/auth/login", response_model=UserProfile, tags=["auth"])
@limiter.limit(settings.rate_limit_login)
def login(request: Request, payload: LoginRequest, response: Response, session: SessionDep) -> UserProfile:
    user = user_store.authenticate(payload.username, payload.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )
    cfg = get_settings()
    csrf_token = issue_auth_cookies(response, str(user["username"]), user["role"], cfg)  # type: ignore[arg-type]
    _write_audit(session, str(user["username"]), str(user["role"]), "auth.login", str(user["username"]), "Password login succeeded")
    return UserProfile(
        username=str(user["username"]),
        display_name=str(user["display_name"]),
        role=user["role"],  # type: ignore[arg-type]
        permissions=list(user["permissions"]),  # type: ignore[arg-type]
        csrf_token=csrf_token,
    )


@app.post("/api/auth/logout", tags=["auth"])
@limiter.limit(settings.rate_limit_default)
def logout(request: Request, response: Response) -> dict[str, str]:
    clear_auth_cookies(response, get_settings())
    return {"status": "signed_out"}


@app.get("/api/auth/me", response_model=UserProfile, tags=["auth"])
@limiter.limit(settings.rate_limit_default)
def get_me(request: Request, user: CurrentUserDep) -> UserProfile:
    return user


# ── Raw SIEM Firehose ("Before" view) ─────────────────────────────────────────
@app.get("/api/alerts/raw", response_model=RawAlertsResponse, tags=["alerts"])
@limiter.limit(settings.rate_limit_default)
def list_raw_alerts(
    request: Request,
    _user: CurrentUserDep,
    page: Annotated[int, Query(ge=1, le=5000)] = 1,
    page_size: Annotated[int, Query(ge=10, le=200)] = 50,
    search: Annotated[str | None, Query(max_length=80)] = None,
    alert_type: Annotated[str | None, Query(max_length=40)] = None,
    severity: Annotated[str | None, Query(max_length=20)] = None,
) -> RawAlertsResponse:
    det = engine_state.detector
    if det is None:
        raise HTTPException(status_code=503, detail="Detection engine not ready.")

    filtered = det.alerts
    if search:
        q = search.strip().lower()
        filtered = [
            a
            for a in filtered
            if q in str(a["source_ip"]).lower()
            or q in str(a["destination_ip"]).lower()
            or q in str(a["alert_type"]).lower()
            or q in str(a["alert_id"]).lower()
        ]
    if alert_type and alert_type.lower() != "all":
        filtered = [a for a in filtered if str(a["alert_type"]).lower() == alert_type.lower()]
    if severity and severity.lower() != "all":
        filtered = [a for a in filtered if str(a["severity"]).lower() == severity.lower()]

    total = len(filtered)
    total_pages = max(1, math.ceil(total / page_size))
    start = (page - 1) * page_size
    items = [_to_raw_alert(a) for a in filtered[start : start + page_size]]
    return RawAlertsResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        uninvestigated_rate=22.0,
    )


# ── Attack Stories ("After" view) ─────────────────────────────────────────────
@app.get("/api/stories", response_model=StoriesResponse, tags=["stories"])
@limiter.limit(settings.rate_limit_default)
def list_stories(request: Request, _user: CurrentUserDep) -> StoriesResponse:
    det = engine_state.detector
    if det is None:
        raise HTTPException(status_code=503, detail="Detection engine not ready.")

    stories = engine_state.stories
    total_alerts = len(det.alerts)
    compression = round((1.0 - (len(stories) / max(1, total_alerts))) * 100.0, 2) if total_alerts > 0 else 0.0
    critical_count = sum(1 for s in stories if float(s["risk_score"]) >= 80.0)
    return StoriesResponse(
        stories=[_strip_story_summary(s) for s in stories],
        total_raw_alerts=total_alerts,
        total_flows_analyzed=det.total_flows,
        compression_ratio_pct=compression,
        critical_stories=critical_count,
        material_attack_recall_top20=float(engine_state.benchmarks.get("material_recall_top_20_pct", 0.0)),
        weights_used=engine_state.weights,
        data_source=det.data_source,
        model_metrics_summary={
            "accuracy": det.model_accuracy,
            "macro_f1": det.model_macro_f1,
            "false_positives": float(det.false_positive_alerts),
        },
    )


@app.get("/api/stories/{story_id}", response_model=AttackStoryDetail, tags=["stories"])
@limiter.limit(settings.rate_limit_default)
def get_story_detail(request: Request, story_id: str, _user: CurrentUserDep) -> AttackStoryDetail:
    safe_id = sanitize_text(story_id, 64)
    story = engine_state.get_story(safe_id)
    if not story:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attack story not found.")

    summary = _strip_story_summary(story)
    return AttackStoryDetail(
        **summary.model_dump(),
        graph_nodes=story["graph_nodes"],
        graph_edges=story["graph_edges"],
        timeline=story["timeline"],
        top_features=story["top_features"],
        sample_alerts=[_to_raw_alert(a) for a in story["sample_alerts"]],
    )


@app.post("/api/stories/rescore", response_model=StoriesResponse, tags=["stories"], dependencies=[CsrfDep])
@limiter.limit(settings.rate_limit_rescore)
def rescore_all_stories(
    request: Request,
    weights: ScoreWeights,
    admin: AdminUserDep,
    session: SessionDep,
) -> StoriesResponse:
    det = engine_state.detector
    if det is None:
        raise HTTPException(status_code=503, detail="Detection engine not ready.")

    stories = engine_state.rescore(weights)
    _write_audit(
        session,
        admin.username,
        admin.role,
        "stories.rescore",
        "global",
        f"sev={weights.severity:.2f} prog={weights.stage_progression:.2f} blast={weights.blast_radius:.2f} vol={weights.volume:.2f}",
    )
    total_alerts = len(det.alerts)
    compression = round((1.0 - (len(stories) / max(1, total_alerts))) * 100.0, 2) if total_alerts > 0 else 0.0
    critical_count = sum(1 for s in stories if float(s["risk_score"]) >= 80.0)
    return StoriesResponse(
        stories=[_strip_story_summary(s) for s in stories],
        total_raw_alerts=total_alerts,
        total_flows_analyzed=det.total_flows,
        compression_ratio_pct=compression,
        critical_stories=critical_count,
        material_attack_recall_top20=float(engine_state.benchmarks.get("material_recall_top_20_pct", 0.0)),
        weights_used=weights,
        data_source=det.data_source,
        model_metrics_summary={
            "accuracy": det.model_accuracy,
            "macro_f1": det.model_macro_f1,
            "false_positives": float(det.false_positive_alerts),
        },
    )


@app.post("/api/stories/{story_id}/triage", response_model=TriageResponse, tags=["stories"], dependencies=[CsrfDep])
@limiter.limit(settings.rate_limit_default)
def triage_story(
    request: Request,
    story_id: str,
    payload: TriageRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> TriageResponse:
    safe_id = sanitize_text(story_id, 64)
    story = engine_state.get_story(safe_id)
    if not story:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attack story not found.")

    now = datetime.now(timezone.utc)
    stix_bundle: dict[str, Any] | None = None
    safe_note = sanitize_text(payload.note, 500)

    if payload.action == "export_stix":
        stix_bundle = build_stix_bundle(story)
        new_status = str(story["triage_status"])
        _write_audit(session, admin.username, admin.role, "story.export_stix", safe_id, "Exported STIX 2.1 bundle")
    else:
        status_map = {
            "escalate": "escalated",
            "suppress": "suppressed",
            "reopen": "open",
        }
        new_status = status_map[payload.action]
        existing = session.execute(select(StoryTriage).where(StoryTriage.story_id == safe_id)).scalar_one_or_none()
        if existing:
            existing.status = new_status
            existing.note = safe_note or existing.note
            existing.updated_by = admin.username
            existing.updated_at = now
        else:
            session.add(
                StoryTriage(
                    story_id=safe_id,
                    status=new_status,
                    note=safe_note,
                    updated_by=admin.username,
                    updated_at=now,
                )
            )
        session.commit()
        engine_state.update_story_triage(safe_id, new_status, safe_note or str(story.get("triage_note", "")), admin.username)
        _write_audit(session, admin.username, admin.role, f"story.{payload.action}", safe_id, safe_note or f"Status set to {new_status}")

    return TriageResponse(
        story_id=safe_id,
        action=payload.action,
        status=new_status,  # type: ignore[arg-type]
        note=safe_note or str(story.get("triage_note", "")),
        updated_by=admin.username,
        updated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        stix_bundle=stix_bundle,
    )


# ── Secure CSV Ingestion (Admin + CSRF protected) ─────────────────────────────
@app.post("/api/upload/csv", response_model=UploadCsvResponse, tags=["ingestion"], dependencies=[CsrfDep])
@limiter.limit(settings.rate_limit_upload)
async def upload_cic_csv(
    request: Request,
    admin: AdminUserDep,
    session: SessionDep,
    file: UploadFile = File(...),
) -> UploadCsvResponse:
    cfg = get_settings()
    raw_name = os.path.basename(file.filename or "")
    safe_name = _SAFE_FILENAME_RE.sub("_", raw_name).strip("._")
    if not safe_name.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .csv files are accepted.",
        )

    content_type = (file.content_type or "").split(";")[0].strip().lower()
    if content_type and content_type not in ALLOWED_CSV_MIMES:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Unsupported media type '{content_type}'. Upload a valid text/csv file.",
        )

    # Read bounded stream to enforce max upload size safely
    chunks: list[bytes] = []
    total_bytes = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > cfg.max_upload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {cfg.max_upload_mb} MB.",
            )
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded CSV file is empty.")

    # Stream-validate required CIC-IDS2017 headers before full parsing
    try:
        header_line = raw_bytes.split(b"\n", 1)[0].decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="CSV must be valid UTF-8 text.") from exc

    parsed_headers = {col.strip() for col in header_line.strip().split(",")}
    missing_headers = [col for col in REQUIRED_CIC_COLUMNS if col not in parsed_headers]
    if missing_headers:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Missing required CIC-IDS2017 columns: {', '.join(missing_headers[:6])}.",
        )

    try:
        df = pd.read_csv(io.BytesIO(raw_bytes), low_memory=False)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Malformed CSV content.") from exc

    if len(df) < 30:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV must contain at least 30 rows for train/test splitting and correlation.",
        )

    alerts_count, stories_count = engine_state.load_dataframe(df, f"Uploaded CSV ({safe_name})")
    compression = round((1.0 - (stories_count / max(1, alerts_count))) * 100.0, 2) if alerts_count > 0 else 0.0

    session.add(
        IngestionRun(
            filename=safe_name,
            row_count=len(df),
            story_count=stories_count,
            source_type="csv_upload",
            uploaded_by=admin.username,
            created_at=datetime.now(timezone.utc),
        )
    )
    _write_audit(session, admin.username, admin.role, "ingestion.csv_upload", safe_name, f"rows={len(df)} stories={stories_count}")

    return UploadCsvResponse(
        filename=safe_name,
        rows_ingested=len(df),
        alerts_emitted=alerts_count,
        stories_created=stories_count,
        compression_ratio_pct=compression,
        message=f"Ingested {len(df)} flows and correlated {alerts_count} alerts into {stories_count} Attack Stories.",
    )


@app.get("/api/dataset/sample-csv", tags=["ingestion"])
@limiter.limit(settings.rate_limit_default)
def download_sample_csv(
    request: Request,
    _user: CurrentUserDep,
    scenario: Annotated[str, Query(pattern="^(full|apt|ddos|fp_stress)$")] = "apt",
) -> StreamingResponse:
    df, filename = generate_scenario_csv(scenario=scenario)
    buffer = io.StringIO()
    df.to_csv(buffer, index=False)
    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


# ── Benchmarks & Audit Log ────────────────────────────────────────────────────
@app.get("/api/benchmarks", response_model=BenchmarksResponse, tags=["benchmarks"])
@limiter.limit(settings.rate_limit_default)
def get_benchmarks(request: Request, _user: CurrentUserDep) -> BenchmarksResponse:
    if not engine_state.benchmarks:
        raise HTTPException(status_code=503, detail="Benchmarks not yet computed.")
    return BenchmarksResponse(**engine_state.benchmarks)


@app.get("/api/audit", response_model=list[AuditLogEntry], tags=["audit"])
@limiter.limit(settings.rate_limit_default)
def list_audit_logs(request: Request, _admin: AdminUserDep, session: SessionDep) -> list[AuditLogEntry]:
    rows = session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(50)).scalars().all()
    return [
        AuditLogEntry(
            id=r.id,
            actor=r.actor,
            role=r.role,
            action=r.action,
            target_id=r.target_id,
            detail=r.detail,
            created_at=r.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        for r in rows
    ]


# ── Static Frontend SPA Serving (Production single-container deploy) ──────────
_FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend_dist"
if not _FRONTEND_DIST.is_dir():
    _FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"

if _FRONTEND_DIST.is_dir():
    _assets_dir = _FRONTEND_DIST / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")
        candidate = (_FRONTEND_DIST / full_path).resolve()
        if candidate.is_file() and candidate.is_relative_to(_FRONTEND_DIST.resolve()):
            return FileResponse(str(candidate))
        return FileResponse(str(_FRONTEND_DIST / "index.html"))

