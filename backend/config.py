"""
MediMind backend - application configuration.

All secrets and deployment-specific values come from environment
variables (optionally loaded from backend/.env). Nothing sensitive is
hard-coded in source.
"""

from __future__ import annotations

import os
from pathlib import Path

try:  # python-dotenv is optional; .env parsing falls back to a tiny loader
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent


def _normalize_postgres_driver(url: str) -> str:
    """Point a bare PostgreSQL URL at the psycopg 3 driver this project ships.

    Neon (and several other providers) hand out
    ``postgresql://user:pass@host/db`` or the legacy ``postgres://`` form.
    SQLAlchemy resolves both to psycopg2, which is NOT installed
    (requirements.txt installs ``psycopg[binary]``). Because ``create_engine``
    imports the DBAPI eagerly, a pasted provider URL crashed the whole app
    while importing the database module: the service never started, and every
    request - login included - came back as a generic proxy/gateway 5xx.

    An explicit driver (``postgresql+psycopg://``, ``postgresql+psycopg2://``)
    is never rewritten, and non-PostgreSQL URLs pass through untouched.
    """
    for prefix in ("postgres://", "postgresql://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url[len(prefix):]
    return url


def _resolve_database_url(url: str) -> str:
    """Anchor a relative SQLite database path to the project root.

    ``sqlite:///medimind.db`` is relative to the PROCESS working directory.
    Starting uvicorn from another folder silently opened (or created) a
    different database, so perfectly valid tokens referenced a user id that
    did not exist there - surfacing as "session invalid" across the app.
    Absolute paths, ``:memory:`` and non-SQLite URLs are returned unchanged.
    """
    url = _normalize_postgres_driver(url)
    prefix = "sqlite:///"
    if not url.startswith(prefix) or url.startswith("sqlite:////"):
        return url

    path = url[len(prefix):]
    if path in ("", ":memory:"):
        return url
    # Absolute POSIX path, or a Windows drive path (C:/..., C:\\...)
    if path.startswith("/") or (len(path) > 1 and path[1] == ":"):
        return url

    return prefix + (PROJECT_ROOT / path).as_posix()

# Load backend/.env if present
if load_dotenv is not None:
    load_dotenv(BASE_DIR / ".env")
else:  # minimal fallback parser (KEY=VALUE lines)
    env_file = BASE_DIR / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, value = line.partition("=")
                os.environ.setdefault(key.strip(), value.strip())


def _get(key: str, default: str) -> str:
    value = os.environ.get(key)
    return value if value not in (None, "") else default


class Settings:
    """Central application settings (populated from the environment)."""

    # --- Security ---------------------------------------------------
    SECRET_KEY: str = _get("SECRET_KEY", "CHANGE-ME-dev-secret")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(_get("ACCESS_TOKEN_EXPIRE_MINUTES", "720"))

    # RBAC invite codes (server-side only; empty code = doctor signup closed)
    DOCTOR_INVITE_CODE: str = _get("DOCTOR_INVITE_CODE", "")

    # --- Database ----------------------------------------------------
    # Works with sqlite (default) or an external MySQL/PostgreSQL URL.
    DATABASE_URL: str = _resolve_database_url(
        _get(
            "DATABASE_URL",
            f"sqlite:///{(PROJECT_ROOT / 'medimind.db').as_posix()}",
        )
    )

    # --- CORS ---------------------------------------------------------
    ALLOWED_ORIGINS: list[str] = [
        origin.strip()
        for origin in _get(
            "ALLOWED_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000",
        ).split(",")
        if origin.strip()
    ]

    # --- MediMind 6.0: medical report uploads --------------------------
    # Documents are stored OUTSIDE the web root; served ONLY through an
    # authorized endpoint (never a public URL). Oversized/invalid files
    # are rejected before touching the disk.
    MEDICAL_REPORTS_DIR: str = _get(
        "MEDICAL_REPORTS_DIR",
        str((PROJECT_ROOT / "uploads" / "medical_reports").as_posix()),
    )
    MEDICAL_REPORT_MAX_SIZE_MB: int = int(_get("MEDICAL_REPORT_MAX_SIZE_MB", "10"))

    # --- MediMind 6.5: AI gateway (availability / fallback / reliability) ---
    # The conversational assistant does NOT require an external AI provider.
    # When no primary provider is configured, the gateway uses the local
    # deterministic engines (NLP + ML + controlled report Q&A) directly.
    # "none" = no external provider (default, fully functional).
    AI_PROVIDER: str = _get("AI_PROVIDER", "none")  # none | openai-compatible
    AI_PROVIDER_BASE_URL: str = _get("AI_PROVIDER_BASE_URL", "")
    AI_PROVIDER_API_KEY: str = _get("AI_PROVIDER_API_KEY", "")
    AI_MODEL: str = _get("AI_MODEL", "")

    # Reliability knobs (retries are bounded; requests never hang)
    AI_TIMEOUT_SECONDS: float = float(_get("AI_TIMEOUT_SECONDS", "12"))
    AI_MAX_RETRIES: int = int(_get("AI_MAX_RETRIES", "1"))
    AI_RETRY_BASE_DELAY_MS: int = int(_get("AI_RETRY_BASE_DELAY_MS", "400"))
    AI_BREAKER_FAILURE_THRESHOLD: int = int(_get("AI_BREAKER_FAILURE_THRESHOLD", "3"))
    AI_BREAKER_RESET_SECONDS: int = int(_get("AI_BREAKER_RESET_SECONDS", "30"))

    # Dev/test-only failure simulation. MUST stay unset/empty in production.
    # Values: "" | down | timeout | rate_limit | invalid_response
    AI_FAILURE_SIMULATION: str = _get("AI_FAILURE_SIMULATION", "")
    # Second switch so a stray AI_FAILURE_SIMULATION cannot fire in prod
    AI_ALLOW_FAILURE_SIMULATION: str = _get("AI_ALLOW_FAILURE_SIMULATION", "")

    # --- MediMind 8.0: database engine (§2 PostgreSQL-preferred) ----------
    # Production: DATABASE_URL=postgresql+psycopg://user:pass@host:5432/medimind
    # Development default stays SQLite (zero-config, same models).
    DB_POOL_SIZE: int = int(_get("DB_POOL_SIZE", "10"))
    DB_MAX_OVERFLOW: int = int(_get("DB_MAX_OVERFLOW", "20"))
    DB_POOL_RECYCLE: int = int(_get("DB_POOL_RECYCLE", "1800"))
    # Soft delete horizon for privacy purges (§34): days before a soft-deleted
    # clinical record is eligible for hard deletion by a privacy job.
    CLINICAL_SOFT_DELETE_DAYS: int = int(_get("CLINICAL_SOFT_DELETE_DAYS", "90"))

    # --- MediMind 9.0: clinical knowledge governance ---------------------
    # Jurisdiction (section 17): default INDIA per project context; other
    # jurisdictions are supported and guidance is never assumed to travel.
    DEFAULT_JURISDICTION: str = _get("DEFAULT_JURISDICTION", "INDIA")
    # Source freshness horizon (section 18): days before an unverified
    # source becomes OUTDATED (older half moves to REVIEW_REQUIRED).
    SOURCE_FRESHNESS_DAYS: int = int(_get("SOURCE_FRESHNESS_DAYS", "730"))
    # WHO GHO integration (section 3): population statistics fetcher is
    # enabled by default but ALWAYS degrades gracefully offline; values are
    # stored only when actually retrieved. Set WHO_GHO_ENABLED=0 to disable.
    WHO_GHO_ENABLED: str = _get("WHO_GHO_ENABLED", "1")
    WHO_GHO_TIMEOUT_SECONDS: float = float(_get("WHO_GHO_TIMEOUT_SECONDS", "6"))
    # Semantic retrieval (section 43): lightweight, local, optional.
    # "off" keeps the pure keyword retriever; "hashing" enables the local
    # hashed-embedding hybrid with zero external dependencies.
    SEMANTIC_RETRIEVAL: str = _get("SEMANTIC_RETRIEVAL", "hashing")

    # --- Runtime environment (13.3) --------------------------------------
    # development | production. Production enables strict startup checks.
    ENVIRONMENT: str = _get("ENVIRONMENT", "development").strip().lower()
    LOG_LEVEL: str = _get("LOG_LEVEL", "INFO").strip().upper()

    # --- Metadata -------------------------------------------------------
    APP_NAME: str = "MediMind API"
    APP_DESCRIPTION: str = (
        "Agentic AI-based preliminary health assessment system. "
        "For educational decision-support only - not a medical diagnosis."
    )
    APP_VERSION: str = "1.0.0"


settings = Settings()


# Weak values that must never reach production.
_DEV_SECRET_PLACEHOLDERS = {
    "CHANGE-ME-dev-secret",
    "change-me",
    "secret",
    "your-secret-key",
    "",
}


def is_production() -> bool:
    return settings.ENVIRONMENT in {"production", "prod"}


def validate_settings() -> list[str]:
    """Validate required configuration as early as possible (13.3).

    Returns human-readable problems. In production every problem is fatal
    (the app refuses to start); in development they are logged as warnings
    so local work is never blocked by a missing production secret.

    Messages never include secret values - only the variable name.
    """
    problems: list[str] = []

    secret = (settings.SECRET_KEY or "").strip()
    if is_production():
        if secret in _DEV_SECRET_PLACEHOLDERS or len(secret) < 32:
            problems.append(
                "SECRET_KEY must be a random value of at least 32 characters in production."
            )

    if not 5 <= settings.ACCESS_TOKEN_EXPIRE_MINUTES <= 43200:
        problems.append("ACCESS_TOKEN_EXPIRE_MINUTES must be between 5 and 43200 (30 days).")

    if not 1 <= settings.MEDICAL_REPORT_MAX_SIZE_MB <= 100:
        problems.append("MEDICAL_REPORT_MAX_SIZE_MB must be between 1 and 100.")

    if not settings.ALLOWED_ORIGINS:
        problems.append("ALLOWED_ORIGINS must list at least one frontend origin.")

    if not (settings.DATABASE_URL or "").strip():
        problems.append("DATABASE_URL must not be empty.")

    if is_production() and settings.DATABASE_URL.startswith("sqlite"):
        problems.append(
            "DATABASE_URL uses SQLite in production; PostgreSQL is recommended for concurrency."
        )

    return problems


def enforce_settings() -> list[str]:
    """Raise on fatal production problems, otherwise return warnings."""
    problems = validate_settings()
    if problems and is_production():
        raise RuntimeError("Invalid configuration: " + " ".join(problems))
    return problems
