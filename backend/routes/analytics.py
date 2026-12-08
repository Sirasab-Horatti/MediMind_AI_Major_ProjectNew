"""
MediMind backend - system analytics routes (ADMIN only).

    GET /admin/analytics - real time-series computed from database rows

Every series is derived from actual records grouped per day (last 30
days). Empty platforms return honest zeros - nothing is fabricated.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.database.connection import get_db
from backend.database.tables import (
    AuditLog,
    DoctorNote,
    Feedback,
    Prediction,
    Report,
    SymptomRecord,
    User,
)
from backend.utils.authentication import require_admin

router = APIRouter(prefix="/admin/analytics", tags=["Admin / Analytics"])


def _dialect_name(db: Session) -> str | None:
    """Return the active database dialect, defensively handling a missing bind."""
    bind = db.get_bind()
    dialect = getattr(bind, "dialect", None)
    return dialect.name if dialect is not None else None


def _daily_counts(db: Session, model, column, days: int) -> list[dict]:
    """Count rows per day for the trailing ``days`` window (UTC)."""
    now = datetime.now(timezone.utc)
    start = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)

    # PostgreSQL keeps timezone-aware UTC values; SQLite stores naive UTC
    # values, so compare against a boundary matching the active dialect.
    dialect = _dialect_name(db)
    naive_start = start.replace(tzinfo=None)
    boundary = naive_start if dialect == "sqlite" else start

    # ``func.date(timestamptz)`` uses the PostgreSQL session time zone, which
    # may not be UTC. Convert the value to UTC explicitly before taking the
    # date so the daily series always follows the application's UTC day.
    day_column = (
        func.date(func.timezone("UTC", column))
        if dialect == "postgresql"
        else func.date(column)
    )

    rows = (
        db.query(day_column, func.count(model.id))
        .filter(column >= boundary)
        .group_by(day_column)
        .all()
    )
    counts = {str(r[0]): int(r[1]) for r in rows}

    series = []
    for i in range(days):
        day = (start + timedelta(days=i)).date().isoformat()
        series.append({"date": day, "count": counts.get(day, 0)})
    return series


@router.get("")
def analytics(
    days: int = Query(default=30, ge=7, le=90),
    db: Session = Depends(get_db),
    _admin=Depends(require_admin),
):
    """Per-day activity series (real data only, honest zeros)."""
    return {
        "window_days": days,
        "assessments": _daily_counts(db, SymptomRecord, SymptomRecord.created_at, days),
        "predictions": _daily_counts(db, Prediction, Prediction.created_at, days),
        "reports": _daily_counts(db, Report, Report.created_at, days),
        "registrations": _daily_counts(db, User, User.created_at, days),
        "feedback": _daily_counts(db, Feedback, Feedback.created_at, days),
        "notes": _daily_counts(db, DoctorNote, DoctorNote.created_at, days),
        "audit_events": _daily_counts(db, AuditLog, AuditLog.timestamp, days),
    }
