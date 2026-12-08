"""
MediMind backend - monitoring & alert routes.

    POST /monitoring            - store a patient-entered observation and run
                                  the Monitoring Agent (creates alerts if the
                                  rule engine flags it)
    GET  /monitoring            - the caller's own monitoring history
    GET  /monitoring/summary    - trends and latest values (real data only)

    GET  /alerts                - the caller's own alerts
    POST /alerts/{id}/read      - mark READ
    POST /alerts/{id}/acknowledge - mark ACKNOWLEDGED
    POST /alerts/{id}/resolve   - mark RESOLVED

    GET  /doctor/alerts         - alerts for the doctor's assigned patients
    GET  /admin/alert-stats     - system-wide alert statistics (admin)

All monitoring data is PATIENT-ENTERED. The Monitoring Agent only applies
reference rules and pattern checks - it never diagnoses.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from agents.monitoring_agent import MonitoringAgent
from backend.database.connection import get_db
from backend.database.tables import Alert, DoctorAssignment, MonitoringRecord, User
from backend.utils import audit
from backend.utils.authentication import require_admin, require_doctor, require_user

router = APIRouter(prefix="/monitoring", tags=["Monitoring"])
alerts_router = APIRouter(prefix="/alerts", tags=["Alerts"])


def _is_sqlite_session(db: Session) -> bool:
    """Return whether the session is bound to SQLite, defensively."""
    bind = db.get_bind()
    dialect = getattr(bind, "dialect", None)
    return dialect is not None and dialect.name == "sqlite"


_monitoring_agent: MonitoringAgent | None = None


def get_monitoring_agent() -> MonitoringAgent:
    """The Monitoring Agent is stateless and cheap - reuse one instance."""
    global _monitoring_agent
    if _monitoring_agent is None:
        _monitoring_agent = MonitoringAgent()
    return _monitoring_agent


# ----------------------------------------------------------------------
# Schemas
# ----------------------------------------------------------------------


class MonitoringCreate(BaseModel):
    symptom_note: str | None = Field(default=None, max_length=2000)
    severity: str | None = Field(default=None, pattern="^(mild|moderate|severe)$")
    duration: str | None = Field(default=None, max_length=120)
    temperature_c: float | None = Field(default=None, ge=30, le=45)
    heart_rate: int | None = Field(default=None, ge=25, le=250)
    systolic_bp: int | None = Field(default=None, ge=50, le=260)
    diastolic_bp: int | None = Field(default=None, ge=30, le=160)
    blood_glucose: float | None = Field(default=None, ge=20, le=600)


def _record_measurements(db: Session, record: MonitoringRecord) -> None:
    """8.0 §15: copy patient-entered vitals into clinical_measurements.
    The monitoring record stays the source of truth; measurements add the
    longitudinal, queryable view."""
    from backend.database.tables import ClinicalMeasurement

    observed_at = record.created_at or datetime.now(timezone.utc)
    vitals = (
        ("heart_rate", record.heart_rate, "bpm"),
        ("systolic_bp", record.systolic_bp, "mmHg"),
        ("diastolic_bp", record.diastolic_bp, "mmHg"),
        ("blood_glucose", record.blood_glucose, "mg/dL"),
        ("temperature_c", record.temperature_c, "°C"),
    )
    for code, value, unit in vitals:
        if value is None:
            continue
        db.add(ClinicalMeasurement(
            patient_id=record.user_id,
            parameter_code=code,
            value_numeric=float(value),
            unit=unit,
            original_value=str(value),
            original_unit=unit,
            observed_at=observed_at,
            source="PATIENT_ENTERED",
            source_id=record.id,
            monitoring_record_id=record.id,
            source_timestamp=observed_at,
        ))
    db.flush()


def _record_to_dict(r: MonitoringRecord) -> dict:
    return {
        "id": r.id,
        "symptom_note": r.symptom_note,
        "severity": r.severity,
        "duration": r.duration,
        "temperature_c": r.temperature_c,
        "heart_rate": r.heart_rate,
        "systolic_bp": r.systolic_bp,
        "diastolic_bp": r.diastolic_bp,
        "blood_glucose": r.blood_glucose,
        "agent_status": r.agent_status,
        "agent_notes": r.agent_notes,
        "created_at": r.created_at,
        # 6.0: set when the record was generated from an uploaded report
        "medical_report_id": r.medical_report_id,
    }


def _raise_alerts(db: Session, patient_id: int, record: MonitoringRecord, alerts: list[dict]) -> list[Alert]:
    """Persist alert specs from the Monitoring Agent (with deduplication).

    An identical monitoring alert for the same patient within the last 6
    hours is not duplicated.
    """
    created: list[Alert] = []
    now = datetime.now(timezone.utc)
    if _is_sqlite_session(db):
        now = now.replace(tzinfo=None)
    cutoff = now - timedelta(hours=6)

    for spec in alerts:
        duplicate = (
            db.query(Alert)
            .filter(
                Alert.patient_id == patient_id,
                Alert.alert_type == spec["alert_type"],
                Alert.title == spec["title"],
                Alert.created_at >= cutoff,
            )
            .first()
        )
        if duplicate is not None:
            continue

        alert = Alert(
            patient_id=patient_id,
            alert_type=spec["alert_type"],
            severity=spec["severity"],
            title=spec["title"],
            message=spec["message"],
            source=spec.get("source", "monitoring_agent"),
            monitoring_record_id=record.id,
            # 8.0 §26: full provenance
            source_record_id=record.id,
            rule_code=spec.get("rule_code") or f"monitoring.{spec['alert_type']}",
            rule_version=spec.get("rule_version") or "monitoring-agent-4.0",
        )
        db.add(alert)
        created.append(alert)

    if created:
        db.commit()
        for alert in created:
            db.refresh(alert)
    return created


# ----------------------------------------------------------------------
# Monitoring routes
# ----------------------------------------------------------------------


@router.post("", status_code=status.HTTP_201_CREATED)
def create_monitoring_record(
    payload: MonitoringCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    """Store a patient-entered observation, then run the Monitoring Agent."""
    if not (payload.symptom_note or any(
        v is not None
        for v in (
            payload.temperature_c, payload.heart_rate, payload.systolic_bp,
            payload.diastolic_bp, payload.blood_glucose,
        )
    )):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Provide a symptom note or at least one measurement.",
        )

    record = MonitoringRecord(
        user_id=user.id,
        symptom_note=(payload.symptom_note or "").strip() or None,
        severity=payload.severity,
        duration=payload.duration,
        temperature_c=payload.temperature_c,
        heart_rate=payload.heart_rate,
        systolic_bp=payload.systolic_bp,
        diastolic_bp=payload.diastolic_bp,
        blood_glucose=payload.blood_glucose,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    # 8.0 §15/§25: patient-entered vitals become time-series measurements
    # (provenance PATIENT_ENTERED, linked to this monitoring record).
    try:
        with db.begin_nested():
            _record_measurements(db, record)
    except Exception:
        pass  # measurement layer is best-effort; the record itself is safe

    previous = (
        db.query(MonitoringRecord)
        .filter(MonitoringRecord.user_id == user.id, MonitoringRecord.id < record.id)
        .order_by(MonitoringRecord.created_at.asc())
        .limit(10)
        .all()
    )

    agent = get_monitoring_agent()
    result = agent.analyze(record, previous)

    record.agent_status = result.status
    record.agent_notes = " ".join(result.notes) or None

    created_alerts = _raise_alerts(db, user.id, record, result.alerts)

    audit.record_audit(
        db,
        action=audit.ACTION_MONITORING_CREATE,
        user=user,
        resource_type="monitoring_record",
        resource_id=record.id,
        ip_address=audit.client_ip(request),
        metadata={"agent_status": result.status, "alerts_created": len(created_alerts)},
    )

    data = _record_to_dict(record)
    data["alerts_created"] = [
        {
            "id": a.id,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "title": a.title,
            "message": a.message,
        }
        for a in created_alerts
    ]
    data["agent_summary"] = (
        result.notes
        or ["Observation stored. All patient-entered values are within common reference ranges."]
    )
    return data


@router.get("")
def my_monitoring(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=30, ge=1, le=100),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    """The caller's own monitoring history (newest first)."""
    query = (
        db.query(MonitoringRecord)
        .filter(MonitoringRecord.user_id == user.id)
        .order_by(MonitoringRecord.created_at.desc())
    )
    total = query.count()
    rows = query.offset(skip).limit(limit).all()

    return {"total": total, "records": [_record_to_dict(r) for r in rows]}


@router.get("/summary")
def monitoring_summary(
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    """Latest values and simple real-data trend counts for the caller."""
    latest = (
        db.query(MonitoringRecord)
        .filter(MonitoringRecord.user_id == user.id)
        .order_by(MonitoringRecord.created_at.desc())
        .first()
    )
    if latest is None:
        return {"has_data": False, "latest": None, "trends": {}, "attention_count": 0}

    trends: dict = {}
    for field_name in ("temperature_c", "heart_rate", "systolic_bp", "diastolic_bp", "blood_glucose"):
        series = (
            db.query(MonitoringRecord)
            .filter(MonitoringRecord.user_id == user.id, getattr(MonitoringRecord, field_name).isnot(None))
            .order_by(MonitoringRecord.created_at.asc())
            .limit(20)
            .all()
        )
        if len(series) >= 2:
            trends[field_name] = [
                {"created_at": r.created_at, "value": getattr(r, field_name)} for r in series
            ]

    attention_count = (
        db.query(MonitoringRecord)
        .filter(
            MonitoringRecord.user_id == user.id,
            MonitoringRecord.agent_status.in_(("ATTENTION", "URGENT")),
        )
        .count()
    )

    return {
        "has_data": True,
        "latest": _record_to_dict(latest),
        "trends": trends,
        "attention_count": attention_count,
    }


# ----------------------------------------------------------------------
# Alerts routes
# ----------------------------------------------------------------------


def _alert_to_dict(a: Alert) -> dict:
    return {
        "id": a.id,
        "alert_type": a.alert_type,
        "severity": a.severity,
        "title": a.title,
        "message": a.message,
        "source": a.source,
        "status": a.status,
        "created_at": a.created_at,
        "acknowledged_at": a.acknowledged_at,
        "resolved_at": a.resolved_at,
        "monitoring_record_id": a.monitoring_record_id,
        "prediction_id": a.prediction_id,
        # 6.0: set when the alert was raised from a medical report analysis
        "medical_report_id": a.medical_report_id,
    }


@alerts_router.get("")
def my_alerts(
    alert_status: str | None = Query(default=None, pattern="^(UNREAD|READ|ACKNOWLEDGED|RESOLVED)$"),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=30, ge=1, le=100),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    """The caller's own alerts, newest first."""
    query = db.query(Alert).filter(Alert.patient_id == user.id)
    if alert_status:
        query = query.filter(Alert.status == alert_status)
    total = query.count()
    rows = query.order_by(Alert.created_at.desc()).offset(skip).limit(limit).all()
    return {"total": total, "alerts": [_alert_to_dict(a) for a in rows]}


def _get_own_alert(db: Session, alert_id: int, user: User) -> Alert:
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.patient_id == user.id).first()
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found.")
    return alert


@alerts_router.post("/{alert_id}/read")
def mark_read(
    alert_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    alert = _get_own_alert(db, alert_id, user)
    if alert.status == "UNREAD":
        alert.status = "READ"
        db.commit()
    return _alert_to_dict(alert)


@alerts_router.post("/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    alert = _get_own_alert(db, alert_id, user)
    alert.status = "ACKNOWLEDGED"
    now = datetime.now(timezone.utc)
    if _is_sqlite_session(db):
        now = now.replace(tzinfo=None)
    alert.acknowledged_at = now
    db.commit()
    audit.record_audit(
        db,
        action=audit.ACTION_ALERT_ACK,
        user=user,
        resource_type="alert",
        resource_id=alert.id,
        ip_address=audit.client_ip(request),
    )
    return _alert_to_dict(alert)


@alerts_router.post("/{alert_id}/resolve")
def resolve_alert(
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    alert = _get_own_alert(db, alert_id, user)
    alert.status = "RESOLVED"
    now = datetime.now(timezone.utc)
    if _is_sqlite_session(db):
        now = now.replace(tzinfo=None)
    alert.resolved_at = now
    db.commit()
    audit.record_audit(
        db,
        action=audit.ACTION_ALERT_RESOLVE,
        user=user,
        resource_type="alert",
        resource_id=alert.id,
        ip_address=audit.client_ip(request),
    )
    return _alert_to_dict(alert)


# ----------------------------------------------------------------------
# Doctor / admin visibility
# ----------------------------------------------------------------------


doctor_router = APIRouter(prefix="/doctor", tags=["Doctor Workspace / Alerts"])


@doctor_router.get("/alerts")
def doctor_alerts(
    alert_status: str | None = Query(default=None, pattern="^(UNREAD|READ|ACKNOWLEDGED|RESOLVED)$"),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    doctor: User = Depends(require_doctor),
):
    """Alerts for the doctor's assigned patients only."""
    assigned_ids = [
        row[0]
        for row in db.query(DoctorAssignment.patient_id)
        .filter(DoctorAssignment.doctor_id == doctor.id)
        .all()
    ]
    if not assigned_ids:
        return {"total": 0, "alerts": []}

    query = db.query(Alert).filter(Alert.patient_id.in_(assigned_ids))
    if alert_status:
        query = query.filter(Alert.status == alert_status)
    total = query.count()
    rows = query.order_by(Alert.created_at.desc()).offset(skip).limit(limit).all()

    items = []
    for alert in rows:
        item = _alert_to_dict(alert)
        item["patient_name"] = alert.patient.name if alert.patient else None
        items.append(item)
    return {"total": total, "alerts": items}


admin_router = APIRouter(prefix="/admin", tags=["Admin / Alerts"])


@admin_router.get("/alert-stats")
def alert_stats(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    """System-wide alert statistics (real counts)."""
    by_type = dict(db.query(Alert.alert_type, func.count(Alert.id)).group_by(Alert.alert_type).all())
    by_status = dict(db.query(Alert.status, func.count(Alert.id)).group_by(Alert.status).all())
    by_severity = dict(db.query(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all())
    return {
        "total": sum(by_status.values()),
        "by_type": by_type,
        "by_status": by_status,
        "by_severity": by_severity,
    }
