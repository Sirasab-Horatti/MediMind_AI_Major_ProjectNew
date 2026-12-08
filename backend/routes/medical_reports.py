"""
MediMind 6.0 - specialized medical report routes.

    GET  /medical-reports/specialties   - capability matrix (for the UI)
    GET  /medical-reports               - list the caller's own reports
    POST /medical-reports               - multipart upload + full pipeline
    GET  /medical-reports/{id}          - authorized detail (owner or assigned doctor)
    DELETE /medical-reports/{id}        - owner-only safe delete (file + row)
    GET  /medical-reports/{id}/download - authorized original download
    GET  /medical-reports/{id}/compare  - longitudinal comparison vs previous
    GET  /medical-reports/evidence      - Medical Evidence Library (all roles)
    GET  /medical-reports/admin/analytics - aggregate-only admin analytics

    PUT  /medical-reports/{id}/review   - doctor review (assignment-scoped)
    GET  /doctor/medical-reports        - reports for assigned patients
    POST /chat/report-question          - controlled report Q&A assistant

Every document access is audited. Files live outside the web root with
opaque names and are served ONLY through the authorized download endpoint.
"""

from __future__ import annotations

import io
import json
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database.connection import get_db
from backend.database.tables import (
    REPORT_STATUS_ANALYZED,
    REPORT_STATUS_FAILED,
    REPORT_STATUS_PROCESSING,
    REPORT_STATUS_REVIEW_REQUIRED,
    REPORT_STATUS_UPLOADED,
    REPORT_TYPE_CARDIAC,
    REPORT_TYPE_CBC,
    REPORT_TYPE_DIABETES,
    REPORT_TYPE_GENERAL_LAB,
    REPORT_TYPE_LIVER,
    REPORT_TYPE_OTHER,
    REPORT_TYPE_RENAL,
    REVIEW_PENDING,
    REVIEW_REVIEWED,
    SUPPORTED_REPORT_TYPES,
    Alert,
    DoctorAssignment,
    EvidenceSource,
    MedicalReport,
    MonitoringRecord,
    User,
)
from backend.services import report_storage
from backend.services.report_qa import answer_report_question
from backend.utils import audit
from backend.utils.authentication import (
    doctor_can_access_patient,
    get_optional_user,
    require_admin,
    require_doctor,
    require_user,
)

router = APIRouter(prefix="/medical-reports", tags=["Medical Reports"])
doctor_router = APIRouter(prefix="/doctor/medical-reports", tags=["Doctor / Medical Reports"])
qa_router = APIRouter(prefix="/chat", tags=["AI Assistant / Report Q&A"])


def _is_sqlite_session(db: Session) -> bool:
    """Return whether the session is bound to SQLite, defensively."""
    bind = db.get_bind()
    dialect = getattr(bind, "dialect", None)
    return dialect is not None and dialect.name == "sqlite"

REPORT_TYPE_LABELS = {
    REPORT_TYPE_CARDIAC: "Cardiology",
    REPORT_TYPE_DIABETES: "Diabetes",
    REPORT_TYPE_RENAL: "Renal / Kidney",
    REPORT_TYPE_LIVER: "Liver",
    REPORT_TYPE_CBC: "Complete Blood Count",
    REPORT_TYPE_GENERAL_LAB: "General Laboratory",
    REPORT_TYPE_OTHER: "Other",
}


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def _get_authorized_report(db: Session, report_id: int, user: User) -> MedicalReport:
    """Owner, assigned doctor, or admin - audited by the calling route."""
    report = db.query(MedicalReport).filter(MedicalReport.id == report_id).first()
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Medical report not found.")
    if user.id == report.user_id:
        return report
    if user.role == "ADMIN" or (
        user.role == "DOCTOR" and doctor_can_access_patient(db, user, report.user_id)
    ):
        return report
    raise HTTPException(
        status.HTTP_403_FORBIDDEN,
        "You are not authorized to access this medical report.",
    )


def _report_summary(report: MedicalReport, db: Session | None = None) -> dict:
    owner = report.user
    return {
        "id": report.id,
        "report_type": report.report_type,
        "report_type_label": REPORT_TYPE_LABELS.get(report.report_type, report.report_type),
        "patient_name": owner.name if owner else None,
        "file_name": report.file_name,
        "file_type": report.file_type,
        "file_size": report.file_size,
        "report_date": report.report_date,
        "uploaded_at": report.uploaded_at,
        "status": report.status,
        "processing_status": report.processing_status,
        "extraction_status": report.extraction_status,
        "specialist_status": report.specialist_status,
        "review_status": report.review_status,
        "reviewed_by": report.reviewed_by,
        "reviewed_at": report.reviewed_at,
        "review_notes": report.review_notes,
        "has_extracted_data": bool(report.extracted_data),
        "processing_error": report.processing_error,
    }


def _specialty_unavailable(report: MedicalReport) -> dict:
    return {
        "available": False,
        "message": (
            "Specialized analysis for this report type is not yet available. "
            "The document is stored securely and was classified, but MediMind "
            "does not yet provide specialized interpretation for it. You can "
            "still download the original report and share it with your "
            "healthcare professional."
        ),
        "report_type": report.report_type,
    }


def _knowledge_source_for_parameter(parameter: str) -> str | None:
    """7.0: authority source key for a cardiac parameter (compare §18)."""
    from medical_knowledge.knowledge_service import _PARAMETER_SOURCE

    return _PARAMETER_SOURCE.get(parameter)


def _load_json(raw: str | None) -> dict | list | None:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


def _analysis_payload(report: MedicalReport) -> dict:
    """Full authorized payload for the detail endpoint."""
    extracted = _load_json(report.extracted_data) or {}
    analysis = _load_json(report.analysis_json) or {}
    comparison_section = None

    if report.report_type == REPORT_TYPE_CARDIAC and analysis:
        from specialty_analyzers.cardiac_report_analyzer import COMPARABLE_FIELDS
        comparison_section = (analysis.get("suggestions") or {}).get("comparison") or {}
        payload_specialty = {
            "available": True,
            "specialty": "Cardiology",
            "findings": analysis.get("findings", []),
            "overall_flag": analysis.get("overall_flag"),
            "flag_wording": analysis.get("flag_wording"),
            "explanations": analysis.get("explanations", []),
            "suggestions": analysis.get("suggestions", {}),
            "comparable_fields": COMPARABLE_FIELDS,
        }
    elif report.report_type == REPORT_TYPE_DIABETES and analysis:
        from specialty_analyzers.diabetes_report_analyzer import (
            COMPARABLE_FIELDS as DIABETES_COMPARABLE,
        )
        comparison_section = (analysis.get("suggestions") or {}).get("comparison") or {}
        payload_specialty = {
            "available": True,
            "specialty": "Diabetes",
            "findings": analysis.get("findings", []),
            "overall_flag": analysis.get("overall_flag"),
            "flag_wording": analysis.get("flag_wording"),
            "explanations": analysis.get("explanations", []),
            "suggestions": analysis.get("suggestions", {}),
            "comparable_fields": DIABETES_COMPARABLE,
        }
    else:
        payload_specialty = _specialty_unavailable(report)

    return {
        **_report_summary(report),
        "extracted_data": extracted,
        "extracted_text": report.extracted_text,
        "specialty_analysis": payload_specialty,
        "comparison": comparison_section if report.report_type == REPORT_TYPE_CARDIAC else None,
        "disclaimer": (
            "MediMind's analysis is generated from the uploaded report and "
            "source-attributed reference ranges. It is not a medical diagnosis. "
            "Discuss all findings with a qualified healthcare professional."
        ),
    }


# ----------------------------------------------------------------------
# Capability matrix (UI)
# ----------------------------------------------------------------------


@router.get("/specialties")
def list_specialties(current_user: User = Depends(require_user)):
    """Which report types exist and which have specialized analysis."""
    from specialty_analyzers import IMPLEMENTED_SPECIALTIES

    return {
        "specialties": [
            {
                "report_type": report_type,
                "label": REPORT_TYPE_LABELS[report_type],
                "implemented": report_type in IMPLEMENTED_SPECIALTIES,
            }
            for report_type in SUPPORTED_REPORT_TYPES
        ],
        "formats": report_storage.FORMAT_SUPPORT,
        "max_size_mb": settings.MEDICAL_REPORT_MAX_SIZE_MB,
    }


# ----------------------------------------------------------------------
# Upload + processing pipeline
# ----------------------------------------------------------------------


def _process_report(db: Session, report: MedicalReport, data: bytes) -> None:
    """Extraction -> classification -> specialized analysis (synchronous).

    Updates stage statuses honestly; a failure anywhere marks the report
    FAILED (or falls back to UPLOADED) - never a fake success.
    """
    report.status = REPORT_STATUS_PROCESSING
    db.commit()

    started = time.perf_counter()
    try:
        # 1. Text extraction -------------------------------------------------
        try:
            text = None
            ocr_meta = None
            if report.file_type == report_storage.PDF_MIME:
                from specialty_analyzers.document_extraction import (
                    DocumentExtractionError,
                    extract_text,
                )
                try:
                    text = extract_text(data, report.file_type)
                except DocumentExtractionError as exc:
                    report.extraction_status = "UNAVAILABLE"
                    report.processing_error = str(exc)
                    report.status = REPORT_STATUS_UPLOADED
                    report.processing_ms = int((time.perf_counter() - started) * 1000)
                    db.commit()
                    return
            elif report.file_type == report_storage.TEXT_MIME:
                from specialty_analyzers.document_extraction import extract_text
                text = extract_text(data, report.file_type)
            else:
                # 13.0 - images: conservative local OCR when an engine exists.
                # Unavailable or low-confidence OCR contributes NOTHING and
                # says so; no value is ever inferred from a picture.
                from backend.services import report_ocr

                ocr = report_ocr.extract_image_text(data, report.file_type)
                ocr_meta = {
                    "engine": ocr["engine"],
                    "available": ocr["available"],
                    "reliable": ocr["reliable"],
                    "confidence": ocr["confidence"],
                    "word_count": ocr["word_count"],
                    "reason": ocr["reason"],
                }
                if not (ocr["available"] and ocr["reliable"] and ocr["text"]):
                    report.extraction_status = "UNAVAILABLE"
                    report.processing_error = ocr["reason"]
                    report.extracted_data = json.dumps({
                        "document_quality": ocr_meta,
                        "note": "No text was used from this image.",
                    })
                    report.status = REPORT_STATUS_UPLOADED
                    report.processing_ms = int(
                        (time.perf_counter() - started) * 1000)
                    db.commit()
                    return
                text = ocr["text"]

            report.extracted_text = text
            report.extraction_status = "DONE"
        except Exception as exc:  # noqa: BLE001 - honest failure
            report.extraction_status = "FAILED"
            report.processing_error = "Text extraction failed for this document."
            report.status = REPORT_STATUS_FAILED
            report.processing_ms = int((time.perf_counter() - started) * 1000)
            db.commit()
            return

        # 2. Report type classification (refines the heuristic on filename) --
        from specialty_analyzers.document_extraction import classify_report_type
        classification = classify_report_type(text)
        report.extracted_data = json.dumps({
            "classification": classification,
            "document_quality": ocr_meta,
            "note": "Structured extraction follows after specialty analysis",
        })

        # 3. Specialized analysis -------------------------------------------
        from specialty_analyzers import get_specialty_analyzer

        report_type = classification["report_type"]
        report.report_type = report_type
        analyzer = get_specialty_analyzer(report_type)

        if analyzer is None:
            report.specialist_status = "NOT_AVAILABLE"
            report.status = REPORT_STATUS_ANALYZED
            report.processing_ms = int((time.perf_counter() - started) * 1000)
            db.commit()
            return

        extracted = analyzer.extract(text, report.file_type)
        analysis = analyzer.analyze(extracted)
        explanations = analyzer.explain(extracted)

        comparison = _build_comparison(db, report.user_id, report_type, extracted)
        suggestions = analyzer.generate_suggestions(extracted, analysis, comparison)

        if ocr_meta:
            extracted["_document_quality"] = ocr_meta
        report.extracted_data = json.dumps(extracted, default=str)
        report.analysis_json = json.dumps(
            {
                "findings": analysis["findings"],
                "overall_flag": analysis["overall_flag"],
                "flag_wording": analysis["flag_wording"],
                "explanations": explanations,
                "suggestions": suggestions.to_dict(),
            },
            default=str,
        )
        report.specialist_status = "COMPLETED"
        report.status = (
            REPORT_STATUS_REVIEW_REQUIRED
            if analysis["overall_flag"] in ("REVIEW", "IMPORTANT_REVIEW", "URGENT")
            else REPORT_STATUS_ANALYZED
        )
        report.processing_ms = int((time.perf_counter() - started) * 1000)
        db.commit()
        # 8.0 §9/§15/§36: persist the structured layer AFTER analysis exists
        # (observation statuses derive from it) inside a SAVEPOINT - a
        # backfill failure rolls back ONLY the structured rows.
        try:
            from backend.database.migrations_8 import backfill_report_structures

            with db.begin_nested():
                backfill_report_structures(db, report)
                db.commit()
        except Exception:
            pass  # structured layer is best-effort; extraction data is safe
    except Exception:  # noqa: BLE001 - pipeline must never 500 the upload
        report.status = REPORT_STATUS_FAILED
        report.processing_error = report.processing_error or (
            "Processing failed for this document. You can delete it and try again."
        )
        report.processing_ms = int((time.perf_counter() - started) * 1000)
        db.commit()


def _build_comparison(db: Session, user_id: int, report_type: str,
                      extracted: dict) -> dict | None:
    """Compare recurring numeric fields against the previous report (REAL data)."""
    if report_type == REPORT_TYPE_CARDIAC:
        from specialty_analyzers.cardiac_report_analyzer import COMPARABLE_FIELDS
    elif report_type == REPORT_TYPE_DIABETES:
        from specialty_analyzers.diabetes_report_analyzer import COMPARABLE_FIELDS
    else:
        return None

    previous = (
        db.query(MedicalReport)
        .filter(
            MedicalReport.user_id == user_id,
            MedicalReport.report_type == report_type,
            MedicalReport.specialist_status == "COMPLETED",
            MedicalReport.extracted_data.isnot(None),
        )
        .order_by(MedicalReport.uploaded_at.desc())
        .first()
    )
    # NOTE: called BEFORE the new row is committed, so this returns the
    # previous report only. Guard anyway against self-comparison.
    if previous is None or previous.id == getattr(extracted, "id", None):
        return None

    try:
        prev_data = json.loads(previous.extracted_data or "{}")
    except (TypeError, ValueError):
        return None
    prev_rows = {row.get("parameter"): row for row in prev_data.get("parameters", []) if row.get("parameter")}

    current_rows = {row.get("parameter"): row for row in extracted.get("parameters", []) if row.get("parameter")}
    changes: list[dict] = []
    for parameter, meta in COMPARABLE_FIELDS.items():
        current_row = current_rows.get(parameter)
        previous_row = prev_rows.get(parameter)
        if not current_row or not previous_row:
            continue
        if not isinstance(current_row.get("value"), (int, float)) or not isinstance(previous_row.get("value"), (int, float)):
            continue
        if current_row.get("unit") != previous_row.get("unit"):
            continue  # unit mismatch: never guess a conversion
        current_value = float(current_row["value"])
        previous_value = float(previous_row["value"])
        change = round(current_value - previous_value, 2)
        changes.append({
            "parameter": parameter,
            "label": current_row.get("label", parameter),
            "unit": meta["unit"],
            "previous": previous_value,
            "current": current_value,
            "change": change,
            "previous_report_id": previous.id,
            "previous_uploaded_at": previous.uploaded_at.isoformat() if previous.uploaded_at else None,
        })

    if not changes:
        return None
    return {
        "previous_report_id": previous.id,
        "previous_uploaded_at": (
            previous.uploaded_at.isoformat() if previous.uploaded_at else None
        ),
        "changes": changes,
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def upload_medical_report(
    request: Request,
    file: UploadFile = File(...),
    report_type_hint: str | None = Form(default=None),
    report_date: str | None = Form(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_user),
):
    """Upload one medical report document and run the analysis pipeline."""
    # 1. Read with size enforcement (reject BEFORE writing to disk)
    data = file.file.read(report_storage.max_file_size_bytes() + 1)
    if len(data) > report_storage.max_file_size_bytes():
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            f"File is larger than the {settings.MEDICAL_REPORT_MAX_SIZE_MB} MB limit "
            "for medical reports.",
        )
    if not data:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "The uploaded file is empty.")

    # 2. Content-based MIME validation (declared type is never trusted)
    actual_mime = report_storage.sniff_file_type(data, file.content_type or "")
    if actual_mime is None:
        raise HTTPException(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "Unsupported file type. Supported formats: PDF, plain text, PNG, JPEG "
            "(images are stored and previewable but not text-extracted yet).",
        )

    # 3. Persist securely (opaque name, user-scoped directory)
    file_name = report_storage.sanitize_display_name(file.filename or "report")
    stored_name, stored_path = report_storage.save_report_file(current_user.id, data, actual_mime)

    hint = (report_type_hint or "").upper()
    if hint and hint not in SUPPORTED_REPORT_TYPES:
        hint = None
    parsed_date = None
    if report_date:
        try:
            parsed_date = datetime.fromisoformat(report_date)
        except ValueError:
            parsed_date = None

    report = MedicalReport(
        user_id=current_user.id,
        report_type=hint or REPORT_TYPE_OTHER,
        file_name=file_name,
        stored_name=stored_name,
        file_type=actual_mime,
        file_size=len(data),
        report_date=parsed_date,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    audit.record_audit(
        db,
        action=audit.ACTION_MEDICAL_REPORT_UPLOAD,
        user=current_user,
        resource_type="medical_report",
        resource_id=report.id,
        ip_address=audit.client_ip(request),
        metadata={"file_type": actual_mime, "size": len(data),
                  "report_type_hint": hint or None},
    )

    # 4. Run the synchronous pipeline (extraction -> classification -> analysis)
    _process_report(db, report, data)

    # 5. Timeline events + monitoring/alerts from REAL findings
    _create_timeline_side_effects(db, report, current_user)
    _create_monitoring_side_effects(db, report, current_user)

    return _analysis_payload(report)


# ----------------------------------------------------------------------
# Timeline + monitoring/alert integration (spec sections 17/18)
# ----------------------------------------------------------------------


def _create_timeline_side_effects(db: Session, report: MedicalReport, patient: User) -> None:
    """Specialty timeline events derive from real reports in /timeline (18).

    Here we only raise the ALERTS the configured rules justify (17); the
    timeline endpoint reads MedicalReport rows directly - no duplicate
    event records are stored. 8.5: applies to BOTH implemented
    specialties (CARDIAC / DIABETES) with honest, type-specific wording.
    """
    from specialty_analyzers import IMPLEMENTED_SPECIALTIES

    if report.report_type not in IMPLEMENTED_SPECIALTIES or not report.analysis_json:
        return
    try:
        analysis = json.loads(report.analysis_json)
    except (TypeError, ValueError):
        return

    flag = analysis.get("overall_flag")
    specialty_label = "cardiac" if report.report_type == REPORT_TYPE_CARDIAC else "diabetes"
    alert_rule_version = (
        "cardiac-rules-6.0" if report.report_type == REPORT_TYPE_CARDIAC
        else "diabetes-rules-8.5"
    )
    if flag == "URGENT":
        _raise_report_alert(
            db, patient, report,
            alert_type="emergency",
            severity="critical",
            title=f"Urgent finding in your {specialty_label} report",
            message=(
                f"Analysis of your uploaded {specialty_label} report found information that may "
                "require urgent medical attention. Please contact a qualified "
                "healthcare professional or local emergency service. This alert is "
                "generated from the document you uploaded - it is not a diagnosis."
            ),
        )
    elif flag in ("IMPORTANT_REVIEW", "REVIEW"):
        _raise_report_alert(
            db, patient, report,
            alert_type="medical_report_review",
            severity="high" if flag == "IMPORTANT_REVIEW" else "medium",
            title=f"Your {specialty_label} report has findings for professional review",
            message=(
                f"Analysis of your uploaded {specialty_label} report identified findings that "
                "require professional review. Open Medical Reports to see the details, "
                "and discuss this report with a qualified healthcare professional. "
                "This is not a diagnosis."
            ),
        )


def _raise_report_alert(db: Session, patient: User, report: MedicalReport,
                        *, alert_type: str, severity: str, title: str, message: str,
                        rule_version: str = "cardiac-rules-6.0") -> None:
    """Create one report-sourced alert (dedup per report + type)."""
    existing = (
        db.query(Alert)
        .filter(
            Alert.patient_id == patient.id,
            Alert.medical_report_id == report.id,
            Alert.alert_type == alert_type,
        )
        .first()
    )
    if existing is not None:
        return
    alert = Alert(
        patient_id=patient.id,
        alert_type=alert_type,
        severity=severity,
        title=title,
        message=message,
        source="medical_report_analyzer",
        medical_report_id=report.id,
        # 8.0 §26: full provenance
        source_record_id=report.id,
        rule_code=f"report.{alert_type}",
        rule_version=rule_version,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)


def _create_monitoring_side_effects(db: Session, report: MedicalReport, patient: User) -> None:
    """Values documented in the uploaded report (cardiac or diabetes) may
    become ONE document-sourced MonitoringRecord: clearly labelled, then
    reviewed by the existing Monitoring Agent. Only numeric, in-vocabulary
    vitals are used (8.5: glucose columns exist in monitoring_records).
    """
    from specialty_analyzers import IMPLEMENTED_SPECIALTIES

    if report.report_type not in IMPLEMENTED_SPECIALTIES or not report.extracted_data:
        return
    already = (
        db.query(MonitoringRecord)
        .filter(MonitoringRecord.medical_report_id == report.id)
        .first()
    )
    if already is not None:
        return
    try:
        extracted = json.loads(report.extracted_data)
    except (TypeError, ValueError):
        return

    rows = {row.get("parameter"): row for row in extracted.get("parameters", []) if row.get("parameter")}
    heart_rate = rows.get("heart_rate", {}).get("value")
    systolic = rows.get("systolic_bp", {}).get("value")
    diastolic = rows.get("diastolic_bp", {}).get("value")
    glucose = rows.get("glucose_mg_dl", {}).get("value")
    fasting_glucose = rows.get("fasting_glucose", {}).get("value")
    random_glucose = rows.get("random_glucose", {}).get("value")
    # 8.5: diabetes reports carry glucose under specialty parameters; the
    # structured layer (HISTORY) uses them the same way as cardiac glucose.
    glucose = glucose if isinstance(glucose, (int, float)) else (
        fasting_glucose if isinstance(fasting_glucose, (int, float)) else random_glucose
    )
    unit_ok = all(
        (rows.get(key) or {}).get("unit") in (None, "bpm", "mmHg", "mg/dL", "%")
        for key in ("heart_rate", "systolic_bp", "diastolic_bp", "glucose_mg_dl",
                    "fasting_glucose", "random_glucose")
    )
    if not (heart_rate or systolic or glucose) or not unit_ok:
        return

    if report.report_type == REPORT_TYPE_CARDIAC:
        record_note = (
            f"Values documented in uploaded cardiac report "
            f"({report.file_name}) - recorded automatically; not patient-entered."
        )
        agent_note_tag = "[From uploaded cardiac report]"
    else:
        record_note = (
            f"Values documented in uploaded diabetes report "
            f"({report.file_name}) - recorded automatically; not patient-entered."
        )
        agent_note_tag = "[From uploaded diabetes report]"

    record = MonitoringRecord(
        user_id=patient.id,
        symptom_note=record_note,
        heart_rate=int(heart_rate) if isinstance(heart_rate, (int, float)) else None,
        systolic_bp=int(systolic) if isinstance(systolic, (int, float)) else None,
        diastolic_bp=int(diastolic) if isinstance(diastolic, (int, float)) else None,
        blood_glucose=float(glucose) if isinstance(glucose, (int, float)) else None,
        medical_report_id=report.id,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    # Run the EXISTING Monitoring Agent on the report-sourced record
    from agents.monitoring_agent import MonitoringAgent

    previous = (
        db.query(MonitoringRecord)
        .filter(
            MonitoringRecord.user_id == patient.id,
            MonitoringRecord.id < record.id,
            MonitoringRecord.medical_report_id.is_(None),  # compare vs patient-entered only
        )
        .order_by(MonitoringRecord.created_at.asc())
        .limit(10)
        .all()
    )
    result = MonitoringAgent().analyze(record, previous)
    record.agent_status = result.status
    record.agent_notes = (
        agent_note_tag + " " + " ".join(result.notes)
        if result.notes else agent_note_tag
    )

    from backend.routes.monitoring import _raise_alerts as raise_monitoring_alerts
    raise_monitoring_alerts(db, patient.id, record, result.alerts)
    db.commit()


# ----------------------------------------------------------------------
# Listing / detail / download / delete
# ----------------------------------------------------------------------


@router.get("")
def my_medical_reports(
    report_type: str | None = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_user),
):
    """The caller's own medical reports, newest first."""
    query = db.query(MedicalReport).filter(MedicalReport.user_id == current_user.id)
    if report_type:
        query = query.filter(MedicalReport.report_type == report_type.upper())
    total = query.count()
    rows = (
        query.order_by(MedicalReport.uploaded_at.desc())
        .offset(max(0, skip))
        .limit(min(limit, 100))
        .all()
    )
    cardiac_count = (
        db.query(MedicalReport)
        .filter(MedicalReport.user_id == current_user.id,
                MedicalReport.report_type == REPORT_TYPE_CARDIAC)
        .count()
    )
    diabetes_count = (
        db.query(MedicalReport)
        .filter(MedicalReport.user_id == current_user.id,
                MedicalReport.report_type == REPORT_TYPE_DIABETES)
        .count()
    )
    return {
        "total": total,
        "cardiac_count": cardiac_count,
        "diabetes_count": diabetes_count,
        "reports": [_report_summary(r) for r in rows],
    }


@router.get("/evidence")
def evidence_library(db: Session = Depends(get_db), _user: User = Depends(require_user)):
    """The Medical Evidence Library (metadata only - no patient data)."""
    from medical_rules.evidence import seed_evidence_sources

    seed_evidence_sources(db)
    sources = db.query(EvidenceSource).order_by(EvidenceSource.specialty, EvidenceSource.source_name).all()
    return {
        "total": len(sources),
        "sources": [
            {
                "source_key": s.source_key,
                "source_name": s.source_name,
                "organization": s.organization,
                "document_title": s.document_title,
                "version": s.version,
                "section": s.section,
                "url": s.url,
                "specialty": s.specialty,
            }
            for s in sources
        ],
    }


@router.get("/{report_id}")
def medical_report_detail(
    report_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_user),
):
    """Full authorized report detail (owner, assigned doctor, or admin)."""
    report = _get_authorized_report(db, report_id, current_user)
    if current_user.id != report.user_id:
        audit.record_audit(
            db,
            action=audit.ACTION_MEDICAL_REPORT_ACCESS,
            user=current_user,
            resource_type="medical_report",
            resource_id=report.id,
            ip_address=audit.client_ip(request),
            metadata={"patient_id": report.user_id, "view": "detail"},
        )
    else:
        audit.record_audit(
            db,
            action=audit.ACTION_MEDICAL_REPORT_VIEW,
            user=current_user,
            resource_type="medical_report",
            resource_id=report.id,
            ip_address=audit.client_ip(request),
        )
    return _analysis_payload(report)


@router.get("/{report_id}/download")
def download_medical_report(
    report_id: int,
    request: Request,
    inline: bool = False,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_user),
):
    """Authorized original download (no public URLs - every access audited).

    ``?inline=1`` serves the document inline for the authenticated preview
    (still owner/assignment-scoped and audited - not a public URL).
    """
    report = _get_authorized_report(db, report_id, current_user)
    try:
        data = report_storage.read_report_file(report.user_id, report.stored_name)
    except FileNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "The report file is no longer available.")
    audit.record_audit(
        db,
        action=audit.ACTION_MEDICAL_REPORT_DOWNLOAD,
        user=current_user,
        resource_type="medical_report",
        resource_id=report.id,
        ip_address=audit.client_ip(request),
        metadata={"by_owner": current_user.id == report.user_id, "inline": inline},
    )
    disposition = "inline" if inline else "attachment"
    return StreamingResponse(
        io.BytesIO(data),
        media_type=report.file_type,
        headers={
            "Content-Disposition": f'{disposition}; filename="{report.file_name}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/{report_id}", status_code=status.HTTP_200_OK)
def delete_medical_report(
    report_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_user),
):
    """Owner-only safe delete: file first, then the DB row (cascade)."""
    report = (
        db.query(MedicalReport)
        .filter(MedicalReport.id == report_id, MedicalReport.user_id == current_user.id)
        .first()
    )
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Medical report not found.")

    removed = report_storage.delete_report_file(report.user_id, report.stored_name)
    db.delete(report)
    db.commit()
    audit.record_audit(
        db,
        action=audit.ACTION_MEDICAL_REPORT_DELETE,
        user=current_user,
        resource_type="medical_report",
        resource_id=report_id,
        ip_address=audit.client_ip(request),
        metadata={"file_removed": removed},
    )
    return {"deleted": True, "file_removed": removed}


@router.get("/{report_id}/compare")
def compare_medical_report(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_user),
):
    """Longitudinal comparison of one report against the previous one."""
    report = _get_authorized_report(db, report_id, current_user)
    comparison = _load_json(report.analysis_json or "")
    from specialty_analyzers import IMPLEMENTED_SPECIALTIES

    if report.report_type not in IMPLEMENTED_SPECIALTIES:
        return {"comparison": None, "message": _specialty_unavailable(report)["message"]}
    no_history_word = (
        "cardiac" if report.report_type == REPORT_TYPE_CARDIAC else "diabetes"
    )
    suggestions = (comparison or {}).get("suggestions") or {}
    comparison_data = suggestions.get("comparison")
    if not comparison_data:
        return {
            "comparison": None,
            "message": f"No previous {no_history_word} reports available for comparison.",
        }

    # MediMind 7.0 (§18): attach the cited evidence for each compared
    # parameter so the UI can explain WHAT a value means - without ever
    # labeling a change as "improved" or "worsened" on its own.
    evidence_links: dict[str, dict] = {}
    try:
        from medical_knowledge.knowledge_service import knowledge_service

        for change in comparison_data.get("changes", []):
            parameter = change.get("parameter")
            if not parameter or parameter in evidence_links:
                continue
            source_key = _knowledge_source_for_parameter(parameter)
            if source_key:
                evidence_links[parameter] = knowledge_service.citation_for(source_key)
    except Exception:  # knowledge enrichment must never break comparison
        evidence_links = {}

    return {"comparison": comparison_data, "evidence_links": evidence_links}


# ----------------------------------------------------------------------
# Doctor review (spec section 13)
# ----------------------------------------------------------------------


class MedicalReportReviewRequest(BaseModel):
    review_status: str = Field(pattern="^(PENDING|REVIEWED|FLAGGED)$")
    review_notes: str | None = Field(default=None, max_length=4000)


@doctor_router.get("")
def doctor_medical_reports(
    patient_id: int | None = None,
    db: Session = Depends(get_db),
    doctor: User = Depends(require_doctor),
):
    """Medical reports for the doctor's assigned patients only."""
    assigned_ids = [
        row[0]
        for row in db.query(DoctorAssignment.patient_id)
        .filter(DoctorAssignment.doctor_id == doctor.id)
        .all()
    ]
    if not assigned_ids:
        return {"total": 0, "reports": []}
    query = db.query(MedicalReport).filter(MedicalReport.user_id.in_(assigned_ids))
    if patient_id:
        if patient_id not in assigned_ids:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Patient is not assigned to you.")
        query = query.filter(MedicalReport.user_id == patient_id)
    rows = query.order_by(MedicalReport.uploaded_at.desc()).limit(100).all()

    items = []
    for report in rows:
        item = _report_summary(report)
        item["patient_name"] = report.user.name if report.user else None
        items.append(item)
    return {"total": len(items), "reports": items}


@doctor_router.put("/{report_id}/review")
def review_medical_report(
    report_id: int,
    payload: MedicalReportReviewRequest,
    request: Request,
    db: Session = Depends(get_db),
    doctor: User = Depends(require_doctor),
):
    """Doctor review of an authorized patient's medical report.

    Doctors annotate with their OWN professional conclusion - AI output is
    never modified and never presented as the doctor's words.
    """
    report = _get_authorized_report(db, report_id, doctor)
    report.review_status = payload.review_status
    report.review_notes = payload.review_notes
    report.reviewed_by = doctor.id
    reviewed_at = datetime.now(timezone.utc)
    if _is_sqlite_session(db):
        reviewed_at = reviewed_at.replace(tzinfo=None)
    report.reviewed_at = reviewed_at
    db.commit()

    audit.record_audit(
        db,
        action=audit.ACTION_MEDICAL_REPORT_REVIEW,
        user=doctor,
        resource_type="medical_report",
        resource_id=report.id,
        ip_address=audit.client_ip(request),
        metadata={"review_status": payload.review_status, "patient_id": report.user_id},
    )
    return _report_summary(report)


# ----------------------------------------------------------------------
# Admin analytics (aggregate only - no report content)
# ----------------------------------------------------------------------


@router.get("/admin/analytics")
def admin_report_analytics(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    """Aggregate-only medical report analytics (never raw content)."""
    total = db.query(MedicalReport).count()
    by_type = dict(
        db.query(MedicalReport.report_type, func.count(MedicalReport.id))
        .group_by(MedicalReport.report_type)
        .all()
    )
    by_status = dict(
        db.query(MedicalReport.status, func.count(MedicalReport.id))
        .group_by(MedicalReport.status)
        .all()
    )
    by_specialist_status = dict(
        db.query(MedicalReport.specialist_status, func.count(MedicalReport.id))
        .group_by(MedicalReport.specialist_status)
        .all()
    )
    by_file_type = dict(
        db.query(MedicalReport.file_type, func.count(MedicalReport.id))
        .group_by(MedicalReport.file_type)
        .all()
    )
    avg_ms = db.query(func.avg(MedicalReport.processing_ms)).scalar()
    reviewed = (
        db.query(MedicalReport)
        .filter(MedicalReport.review_status == REVIEW_REVIEWED)
        .count()
    )
    reviewed_by_type = dict(
        db.query(MedicalReport.report_type, func.count(MedicalReport.id))
        .filter(MedicalReport.review_status == REVIEW_REVIEWED)
        .group_by(MedicalReport.report_type)
        .all()
    )
    return {
        "total_reports": total,
        "by_report_type": by_type,
        "by_status": by_status,
        "by_specialist_status": by_specialist_status,
        "by_file_type": by_file_type,
        "average_processing_ms": round(avg_ms) if avg_ms else None,
        "reviewed_count": reviewed,
        "reviewed_by_report_type": reviewed_by_type,
    }


# ----------------------------------------------------------------------
# Controlled report Q&A (spec sections 20/21)
# ----------------------------------------------------------------------


class ReportQuestionRequest(BaseModel):
    question: str = Field(min_length=3, max_length=500)
    report_id: int | None = None
    language: str = Field(default="en", max_length=8)


@qa_router.post("/report-question")
def report_question(
    payload: ReportQuestionRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    """Controlled medical-report assistant.

    Answers ONLY from the patient's authorized report data + the evidence
    library - never from generic knowledge about the patient. Anonymous
    callers receive the generic explanations only.
    """
    if current_user is None:
        return answer_report_question(db, None, payload.question, None, payload.language)
    return answer_report_question(
        db, current_user, payload.question, payload.report_id, payload.language
    )
