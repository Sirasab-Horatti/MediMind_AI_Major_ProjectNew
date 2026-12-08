"""
MediMind backend - FastAPI application entry point.

Run (from project root):
    venv/Scripts/uvicorn backend.main:app --reload --port 8000

Route map:
    /auth/register  /auth/login  /auth/logout
    /symptoms/analyze
    /prediction/predict  /prediction/history
    /chat/message
    /reports  /reports/{id}  /reports/generate  /reports/{id}/pdf
    /profile  /profile/summary
    /voice/languages  /voice/settings  /voice/normalize  /voice/search
    /medical-reports (upload/list/detail/download/delete/compare/evidence)
    /doctor/medical-reports (review)  /chat/report-question
    /ai/health  /ai/chat  /admin/ai/health   (6.5 AI gateway)
    /knowledge/ask  /knowledge/topics  /admin/knowledge/sources (7.0)
    /clinical/patient/{id}/... /clinical/reports/{id}/... (8.0 clinical data)
    /clinical/diseases... /clinical/recommendations/assess (9.0 knowledge)
    /admin/clinical-knowledge (9.0 knowledge center)
    /clinical/differential/assess  /clinical/diseases/{id}/knowledge (9.1)
    /clinical/red-flags/rules  /clinical/report-integration/types|analyze
    /clinical/health-guidance/assess|conditions|medicines (9.2)
    /admin/medicines (create/edit/submit/review/history - doctor/admin)
    /health  /model/info  /docs
"""

from __future__ import annotations

from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from agents.diagnosis_agent import DiagnosisAgent
from backend import models  # noqa: F401  (registers Pydantic schemas)
from backend.config import enforce_settings, settings, validate_settings
from backend.middleware import RequestContextMiddleware
from backend.utils.logging_config import configure_logging, get_logger
from backend.database.connection import init_db
from backend.routes import auth, chat, prediction, profile, reports, symptoms
from backend.routes import admin as admin_routes
from backend.routes import assessment as assessment_routes
from backend.routes import ai as ai_routes
from backend.routes import clinical as clinical_routes
from backend.routes import clinical_intelligence as clinical_intelligence_routes
from backend.routes import clinical_knowledge as clinical_knowledge_routes
from backend.routes import evidence_review as evidence_review_routes
from backend.routes import health_guidance as health_guidance_routes
from backend.routes import knowledge as knowledge_routes
from backend.routes import analytics as analytics_routes
from backend.routes import doctor as doctor_routes
from backend.routes import feedback as feedback_routes
from backend.routes import medical_reports as medical_reports_routes
from backend.routes import models as model_routes
from backend.routes import monitoring as monitoring_routes
from backend.routes import timeline as timeline_routes
from backend.routes import voice as voice_routes

# Structured logging first: import-time and startup failures must be
# diagnosable. Every line carries a request id when one exists.
configure_logging(settings.LOG_LEVEL)
logger = get_logger("medimind.app")

for _problem in enforce_settings():  # fatal in production, warning in dev
    logger.warning("configuration warning: %s", _problem)

app = FastAPI(
    title=settings.APP_NAME,
    description=settings.APP_DESCRIPTION,
    version=settings.APP_VERSION,
)

# ------------------------------------------------------------------
# CORS - restricted to the configured frontend origins
# ------------------------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

# Outer-most middleware: assigns X-Request-ID and logs one line per request.
app.add_middleware(RequestContextMiddleware)

# ------------------------------------------------------------------
# Routers
# ------------------------------------------------------------------

app.include_router(auth.router)
app.include_router(symptoms.router)
app.include_router(assessment_routes.router)
app.include_router(prediction.router)
app.include_router(chat.router)
app.include_router(reports.router)
app.include_router(profile.router)
app.include_router(admin_routes.router)
app.include_router(doctor_routes.router)
app.include_router(feedback_routes.router)
app.include_router(feedback_routes.admin_router)
app.include_router(analytics_routes.router)
app.include_router(model_routes.router)
app.include_router(timeline_routes.router)
app.include_router(monitoring_routes.router)
app.include_router(monitoring_routes.alerts_router)
app.include_router(monitoring_routes.doctor_router)
app.include_router(monitoring_routes.admin_router)
app.include_router(voice_routes.router)
app.include_router(ai_routes.router)
app.include_router(ai_routes.admin_router)
app.include_router(knowledge_routes.router)
app.include_router(knowledge_routes.admin_router)
app.include_router(clinical_routes.router)
app.include_router(clinical_routes.admin_router)
app.include_router(clinical_knowledge_routes.router)
app.include_router(clinical_knowledge_routes.admin_router)
app.include_router(clinical_intelligence_routes.router)
app.include_router(evidence_review_routes.router)
app.include_router(health_guidance_routes.router)
app.include_router(health_guidance_routes.admin_router)
app.include_router(health_guidance_routes.reviewer_router)
app.include_router(medical_reports_routes.router)
app.include_router(medical_reports_routes.doctor_router)
app.include_router(medical_reports_routes.qa_router)


@app.on_event("startup")
def on_startup() -> None:
    """Create database tables, warm up the ML model, seed knowledge."""
    # Startup diagnostics: enough to identify a bad deployment, no secrets.
    logger.info(
        "startup: environment=%s database=%s token_minutes=%s storage=%s",
        settings.ENVIRONMENT,
        settings.DATABASE_URL.split("://", 1)[0],
        settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        "configured" if settings.MEDICAL_REPORTS_DIR else "missing",
    )
    init_db()
    try:
        DiagnosisAgent()  # fail fast if the model artifact is missing
    except FileNotFoundError as exc:
        logger.warning("model artifact missing: %s Run `python ml/train.py`.", exc)
    # MediMind 7.0: seed the curated knowledge registry + retrieval index
    try:
        from backend.database.connection import SessionLocal
        from backend.services import knowledge_bridge

        with SessionLocal() as db:
            knowledge_bridge.seed_registry(db)
            knowledge_bridge.rebuild_index(db)
    except Exception as exc:  # knowledge must never block startup
        logger.warning("knowledge index unavailable: %s", exc)


# ------------------------------------------------------------------
# Error handling - human-readable messages, no stack traces
# ------------------------------------------------------------------


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Return a friendly message for validation failures."""
    first = exc.errors()[0] if exc.errors() else {}
    error_type = first.get("type", "")
    if error_type.startswith("json"):
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": "Invalid JSON in request body. Please check the format."},
        )
    field = ".".join(str(loc) for loc in first.get("loc", []) if loc != "body")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": f"Invalid value for '{field}'. Please check your input."},
    )


@app.exception_handler(SQLAlchemyError)
async def database_exception_handler(request: Request, exc: SQLAlchemyError):
    """A database failure is an availability problem, not a code bug.

    503 tells the client to retry shortly and must never end the session.
    The technical detail stays in the server log.
    """
    logger.error(
        "database error",
        extra={"method": request.method, "path": request.url.path, "category": "database"},
        exc_info=exc,
    )
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "The database is temporarily unavailable. Please try again."},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Catch-all so users never see raw stack traces."""
    logger.exception(
        "unhandled error",
        extra={"method": request.method, "path": request.url.path, "category": "unhandled"},
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Something went wrong on our side. Please try again."},
    )


# ------------------------------------------------------------------
# System endpoints
# ------------------------------------------------------------------


@app.get("/", tags=["System"])
def root():
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "docs": "/docs",
        "disclaimer": settings.APP_DESCRIPTION,
    }


def _database_status() -> bool:
    """Cheap connectivity + read check. Never returns error text to clients."""
    from sqlalchemy import text

    from backend.database.connection import engine

    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            conn.execute(text("SELECT 1 FROM users LIMIT 1"))
        return True
    except Exception:
        logger.warning("health: database check failed", exc_info=True)
        return False


def _model_status() -> tuple[bool, str | None]:
    try:
        agent = DiagnosisAgent()
        return True, agent.model_name
    except Exception:
        logger.warning("health: model artifact unavailable", exc_info=True)
        return False, None


def _storage_status() -> bool:
    """Upload directory must exist and be writable for reports to work."""
    from pathlib import Path

    try:
        directory = Path(settings.MEDICAL_REPORTS_DIR)
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / ".health_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except Exception:
        logger.warning("health: upload storage unavailable", exc_info=True)
        return False


@app.get("/health", tags=["System"])
def health():
    """Liveness probe: process is up and can reach its critical services.

    Always returns 200 (the process answered). Use /health/ready for a
    deployment gate that fails when a dependency is down.
    """
    model_loaded, model_name = _model_status()
    database_ok = _database_status()

    return {
        "status": "ok" if (model_loaded and database_ok) else "degraded",
        "version": settings.APP_VERSION,
        "model_loaded": model_loaded,
        "model_name": model_name,
        "database": "connected" if database_ok else "unavailable",
    }


@app.get("/health/ready", tags=["System"])
def health_ready(response: Response):
    """Readiness probe: 200 only when every dependency the app needs works.

    Returns booleans and categories only - no paths, credentials, SQL or
    secret values, so it is safe to expose without authentication.
    """
    model_loaded, _ = _model_status()
    database_ok = _database_status()
    storage_ok = _storage_status()
    config_ok = not validate_settings() or not _is_production_environment()

    checks = {
        "database": "ok" if database_ok else "unavailable",
        "model": "ok" if model_loaded else "unavailable",
        "storage": "ok" if storage_ok else "unavailable",
        "configuration": "ok" if config_ok else "invalid",
    }
    ready = all(value == "ok" for value in checks.values())
    response.status_code = status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE
    return {
        "status": "ready" if ready else "degraded",
        "version": settings.APP_VERSION,
        "checks": checks,
    }


def _is_production_environment() -> bool:
    from backend.config import is_production

    return is_production()


@app.get("/health/db", tags=["System"])
def health_db(response: Response):
    """Database-only probe for operators (safe, unauthenticated)."""
    ok = _database_status()
    response.status_code = status.HTTP_200_OK if ok else status.HTTP_503_SERVICE_UNAVAILABLE
    return {"status": "ok" if ok else "unavailable", "database": "connected" if ok else "unavailable"}


@app.get("/model/info", tags=["System"])
def model_info():
    """Real metadata about the deployed model (from the training artifact)."""
    try:
        agent = DiagnosisAgent()
    except FileNotFoundError:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Model not trained yet. Run `python ml/train.py`."},
        )
    return {
        "model_name": agent.model_name,
        "metrics": agent.metrics,
        "classes": agent.label_encoder.classes_.tolist(),
        "disclaimer": "Metrics were computed on a held-out test set during training.",
    }
