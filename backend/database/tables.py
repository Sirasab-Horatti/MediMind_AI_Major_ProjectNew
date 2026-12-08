"""
MediMind backend - database table definitions.

Core (3.0):
    users       - account information (password stored as bcrypt hash, role for RBAC)
    symptoms    - user-submitted symptom records (raw + extracted)
    predictions - ML model outputs linked to a symptom record (+ doctor review state)
    reports     - generated assessment reports linked to a prediction

4.0 additions:
    audit_logs          - security-relevant action trail (never secrets)
    doctor_notes        - clinical review / follow-up notes written by doctors
    doctor_assignments  - which doctor is authorized to see which patient

All child tables use foreign keys with cascade deletes so a user's data
is fully removed when their account is deleted, and indexes are placed
on the columns used for user-scoped queries.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    inspect,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)

# ----------------------------------------------------------------------
# MediMind 8.0 - provenance vocabulary (§17): every clinical datum carries
# its source. AI_DERIVED is NEVER treated as an original measurement.
# ----------------------------------------------------------------------

SOURCE_PATIENT_ENTERED = "PATIENT_ENTERED"
SOURCE_REPORT_EXTRACTED = "REPORT_EXTRACTED"
SOURCE_DOCTOR_ENTERED = "DOCTOR_ENTERED"
SOURCE_MONITORING_DEVICE = "MONITORING_DEVICE"
SOURCE_AI_DERIVED = "AI_DERIVED"
DATA_SOURCES = (
    SOURCE_PATIENT_ENTERED,
    SOURCE_REPORT_EXTRACTED,
    SOURCE_DOCTOR_ENTERED,
    SOURCE_MONITORING_DEVICE,
    SOURCE_AI_DERIVED,
)

# MediMind 8.0 §12: specialty activation requires analyzer+rules+knowledge+tests.
SPECIALTY_ACTIVE = "ACTIVE"
SPECIALTY_PLANNED = "PLANNED"
SPECIALTY_STATUS = (SPECIALTY_ACTIVE, SPECIALTY_PLANNED)

# ----------------------------------------------------------------------
# MediMind 9.0 - Global Clinical Knowledge vocabulary (§1-§21).
# The database is the source of truth for structured clinical knowledge;
# every relationship carries explicit source provenance (§6/§47).
# ----------------------------------------------------------------------

# §1 Source authority hierarchy - Tier 1 outranks Tier 4. Hospital
# patient-education pages are NEVER treated as equivalent to guidelines.
AUTHORITY_TIER_1 = 1  # WHO / national guidelines / ministries (incl. ICMR, NCDC, DGHS)
AUTHORITY_TIER_2 = 2  # specialty professional societies (AHA, ADA, ESC, KDIGO, ...)
AUTHORITY_TIER_3 = 3  # peer-reviewed evidence (systematic reviews, high-quality studies)
AUTHORITY_TIER_4 = 4  # academic/tertiary medical centers - education/terminology only
SUPPORTED_AUTHORITY_TIERS = (
    AUTHORITY_TIER_1,
    AUTHORITY_TIER_2,
    AUTHORITY_TIER_3,
    AUTHORITY_TIER_4,
)

# §2 Source types
SOURCE_TYPE_WHO = "WHO"
SOURCE_TYPE_GOVERNMENT = "GOVERNMENT"
SOURCE_TYPE_NATIONAL_GUIDELINE = "NATIONAL_GUIDELINE"
SOURCE_TYPE_SPECIALTY_SOCIETY = "SPECIALTY_SOCIETY"
SOURCE_TYPE_PEER_REVIEWED = "PEER_REVIEWED"
SOURCE_TYPE_ACADEMIC_HOSPITAL = "ACADEMIC_HOSPITAL"
SOURCE_TYPE_PATIENT_EDUCATION = "PATIENT_EDUCATION"
SOURCE_TYPE_STATISTICS = "STATISTICS"
SOURCE_TYPE_CLASSIFICATION = "CLASSIFICATION"
SUPPORTED_SOURCE_TYPES = (
    SOURCE_TYPE_WHO,
    SOURCE_TYPE_GOVERNMENT,
    SOURCE_TYPE_NATIONAL_GUIDELINE,
    SOURCE_TYPE_SPECIALTY_SOCIETY,
    SOURCE_TYPE_PEER_REVIEWED,
    SOURCE_TYPE_ACADEMIC_HOSPITAL,
    SOURCE_TYPE_PATIENT_EDUCATION,
    SOURCE_TYPE_STATISTICS,
    SOURCE_TYPE_CLASSIFICATION,
)

# §18/§20 lifecycle statuses. New guidance NEVER becomes active directly:
# NEW -> QUALITY_CHECK -> (REVIEW_REQUIRED) -> APPROVED -> ACTIVE.
# RETIRED/OUTDATED rows are kept for history - never deleted.
SOURCE_STATUS_NEW = "NEW"
SOURCE_STATUS_QUALITY_CHECK = "QUALITY_CHECK"
SOURCE_STATUS_REVIEW_REQUIRED = "REVIEW_REQUIRED"
SOURCE_STATUS_APPROVED = "APPROVED"
SOURCE_STATUS_ACTIVE = "ACTIVE"
SOURCE_STATUS_OUTDATED = "OUTDATED"
SOURCE_STATUS_RETIRED = "RETIRED"
SUPPORTED_SOURCE_STATUSES = (
    SOURCE_STATUS_NEW,
    SOURCE_STATUS_QUALITY_CHECK,
    SOURCE_STATUS_REVIEW_REQUIRED,
    SOURCE_STATUS_APPROVED,
    SOURCE_STATUS_ACTIVE,
    SOURCE_STATUS_OUTDATED,
    SOURCE_STATUS_RETIRED,
)

# §17 Jurisdiction (default INDIA per project context; configurable)
JURISDICTION_GLOBAL = "GLOBAL"
JURISDICTION_INDIA = "INDIA"
JURISDICTION_US = "US"
JURISDICTION_UK = "UK"
JURISDICTION_EU = "EU"
SUPPORTED_JURISDICTIONS = (
    JURISDICTION_GLOBAL,
    JURISDICTION_INDIA,
    JURISDICTION_US,
    JURISDICTION_UK,
    JURISDICTION_EU,
)

# §14 Safe recommendation categories - never medication/prescription output.
REC_EDUCATIONAL = "EDUCATIONAL"
REC_MONITORING = "MONITORING"
REC_FOLLOW_UP = "FOLLOW_UP"
REC_PROFESSIONAL_REVIEW = "PROFESSIONAL_REVIEW"
REC_TEST_DISCUSSION = "TEST_DISCUSSION"
REC_SPECIALIST_REFERRAL = "SPECIALIST_REFERRAL"
REC_URGENT_CARE = "URGENT_CARE"
SUPPORTED_RECOMMENDATION_TYPES = (
    REC_EDUCATIONAL,
    REC_MONITORING,
    REC_FOLLOW_UP,
    REC_PROFESSIONAL_REVIEW,
    REC_TEST_DISCUSSION,
    REC_SPECIALIST_REFERRAL,
    REC_URGENT_CARE,
)

# §7 Symptom-disease relationship vocabulary - "possible", never "=".
REL_COMMON = "COMMON"
REL_ASSOCIATED = "ASSOCIATED"
REL_POSSIBLE = "POSSIBLE"
REL_RED_FLAG = "RED_FLAG_ASSOCIATION"
SUPPORTED_RELATIONSHIP_TYPES = (REL_COMMON, REL_ASSOCIATED, REL_POSSIBLE, REL_RED_FLAG)

# §8 Risk-factor categories
RF_DEMOGRAPHIC = "demographic"
RF_LIFESTYLE = "lifestyle"
RF_FAMILY_HISTORY = "family_history"
RF_MEDICAL_HISTORY = "medical_history"
RF_ENVIRONMENTAL = "environmental"
RF_CLINICAL = "clinical"
RF_LABORATORY = "laboratory"
SUPPORTED_RISK_FACTOR_CATEGORIES = (
    RF_DEMOGRAPHIC,
    RF_LIFESTYLE,
    RF_FAMILY_HISTORY,
    RF_MEDICAL_HISTORY,
    RF_ENVIRONMENTAL,
    RF_CLINICAL,
    RF_LABORATORY,
)

# §9 Red-flag actions - never self-treatment instructions.
FLAG_ACTION_URGENT_REVIEW = "URGENT_REVIEW"
FLAG_ACTION_EMERGENCY_CARE = "EMERGENCY_CARE"
FLAG_ACTION_PROMPT_REVIEW = "PROMPT_PROFESSIONAL_REVIEW"
SUPPORTED_FLAG_ACTIONS = (
    FLAG_ACTION_URGENT_REVIEW,
    FLAG_ACTION_EMERGENCY_CARE,
    FLAG_ACTION_PROMPT_REVIEW,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import connection
from backend.database.connection import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------
# Role vocabulary (single source of truth for RBAC)
# ------------------------------------------------------------------

ROLE_PATIENT = "PATIENT"
ROLE_DOCTOR = "DOCTOR"
ROLE_ADMIN = "ADMIN"
ALL_ROLES = (ROLE_PATIENT, ROLE_DOCTOR, ROLE_ADMIN)

# Values a doctor may set on a prediction
REVIEW_PENDING = "PENDING"
REVIEW_REVIEWED = "REVIEWED"
REVIEW_FLAGGED = "FLAGGED"
ALL_REVIEW_STATUSES = (REVIEW_PENDING, REVIEW_REVIEWED, REVIEW_FLAGGED)

# ------------------------------------------------------------------
# MediMind 6.0 - specialized medical report vocabulary
# ------------------------------------------------------------------

REPORT_TYPE_CARDIAC = "CARDIAC"
REPORT_TYPE_DIABETES = "DIABETES"
REPORT_TYPE_RENAL = "RENAL"
REPORT_TYPE_LIVER = "LIVER"
REPORT_TYPE_CBC = "CBC"
REPORT_TYPE_GENERAL_LAB = "GENERAL_LAB"
REPORT_TYPE_OTHER = "OTHER"
SUPPORTED_REPORT_TYPES = (
    REPORT_TYPE_CARDIAC,
    REPORT_TYPE_DIABETES,
    REPORT_TYPE_RENAL,
    REPORT_TYPE_LIVER,
    REPORT_TYPE_CBC,
    REPORT_TYPE_GENERAL_LAB,
    REPORT_TYPE_OTHER,
)

# Overall report lifecycle status
REPORT_STATUS_UPLOADED = "UPLOADED"
REPORT_STATUS_PROCESSING = "PROCESSING"
REPORT_STATUS_ANALYZED = "ANALYZED"
REPORT_STATUS_REVIEW_REQUIRED = "REVIEW_REQUIRED"
REPORT_STATUS_FAILED = "FAILED"
SUPPORTED_REPORT_STATUSES = (
    REPORT_STATUS_UPLOADED,
    REPORT_STATUS_PROCESSING,
    REPORT_STATUS_ANALYZED,
    REPORT_STATUS_REVIEW_REQUIRED,
    REPORT_STATUS_FAILED,
)

# Per-stage statuses (PENDING | DONE | UNAVAILABLE | FAILED)
REPORT_STAGE_PENDING = "PENDING"
REPORT_STAGE_DONE = "DONE"
REPORT_STAGE_UNAVAILABLE = "UNAVAILABLE"
REPORT_STAGE_FAILED = "FAILED"
# Specialist analysis status
SPECIALIST_PENDING = "PENDING"
SPECIALIST_COMPLETED = "COMPLETED"
SPECIALIST_NOT_AVAILABLE = "NOT_AVAILABLE"
SPECIALIST_FAILED = "FAILED"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    # RBAC role: PATIENT (default) | DOCTOR | ADMIN
    role: Mapped[str] = mapped_column(
        String(20), nullable=False, default=ROLE_PATIENT, server_default=ROLE_PATIENT, index=True
    )

    # Optional demographic / health-profile fields (kept minimal by design)
    age: Mapped[int | None] = mapped_column(Integer, nullable=True)
    gender: Mapped[str | None] = mapped_column(String(20), nullable=True)

    # ----------------------------------------------------------------
    # MediMind 5.0 voice preferences (privacy-safe defaults)
    # ----------------------------------------------------------------
    preferred_language: Mapped[str] = mapped_column(
        String(8), nullable=False, default="en", server_default="en"
    )
    voice_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    auto_speak: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    save_voice_messages: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    speech_rate: Mapped[float] = mapped_column(
        Float, nullable=False, default=1.0, server_default=text("1.0")
    )

    # MediMind 9.4 - clinical reviewer qualification (Phase 4).
    # Approving clinical medicine content requires a verified DOCTOR; the
    # platform ADMIN role alone never grants clinical-review authority.
    clinical_credential: Mapped[str | None] = mapped_column(String(160), nullable=True)
    clinical_reviewer_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    clinical_reviewer_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    clinical_reviewer_verified_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    symptom_records: Mapped[list["SymptomRecord"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    predictions: Mapped[list["Prediction"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", foreign_keys="Prediction.user_id"
    )
    reports: Mapped[list["Report"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )

    @property
    def is_patient(self) -> bool:
        return self.role == ROLE_PATIENT

    @property
    def is_doctor(self) -> bool:
        return self.role == ROLE_DOCTOR

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN


class SymptomRecord(Base):
    __tablename__ = "symptoms"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    symptom_text: Mapped[str] = mapped_column(Text, nullable=False)
    extracted_symptoms: Mapped[str] = mapped_column(Text, default="")  # JSON list
    duration: Mapped[str | None] = mapped_column(String(120), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    user: Mapped["User"] = relationship(back_populates="symptom_records")
    predictions: Mapped[list["Prediction"]] = relationship(
        back_populates="symptom_record", cascade="all, delete-orphan"
    )


class Prediction(Base):
    __tablename__ = "predictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    symptom_record_id: Mapped[int] = mapped_column(
        ForeignKey("symptoms.id", ondelete="CASCADE"), nullable=False, index=True
    )

    predicted_condition: Mapped[str] = mapped_column(String(150), nullable=False)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    alternatives: Mapped[str] = mapped_column(Text, default="")  # JSON list
    model_name: Mapped[str] = mapped_column(String(80), nullable=False)
    # 8.0 §19: exact model version that produced this prediction
    model_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("model_versions.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # Doctor review state (4.0) - doctors annotate, they never modify the
    # ML output itself.
    review_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=REVIEW_PENDING, server_default=REVIEW_PENDING, index=True
    )
    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    user: Mapped["User"] = relationship(back_populates="predictions", foreign_keys=[user_id])
    symptom_record: Mapped["SymptomRecord"] = relationship(back_populates="predictions")
    reports: Mapped[list["Report"]] = relationship(
        back_populates="prediction", cascade="all, delete-orphan"
    )
    doctor_notes: Mapped[list["DoctorNote"]] = relationship(
        back_populates="prediction", cascade="all, delete-orphan"
    )


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    prediction_id: Mapped[int] = mapped_column(
        ForeignKey("predictions.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Structured JSON snapshot of the assessment shown in the UI/PDF
    report_content: Mapped[str] = mapped_column(Text, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    user: Mapped["User"] = relationship(back_populates="reports")
    prediction: Mapped["Prediction"] = relationship(back_populates="reports")


class AuditLog(Base):
    """Security-relevant action trail.

    NEVER store passwords, tokens or other secrets here - only opaque
    identifiers and non-sensitive metadata (see backend/utils/audit.py).
    """

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # SET NULL: the log must survive account deletion (audit integrity)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Denormalised actor info so the log stays readable after user deletion
    user_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    user_role: Mapped[str | None] = mapped_column(String(20), nullable=True)

    action: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    resource_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(40), nullable=True)

    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_metadata: Mapped[str | None] = mapped_column("metadata", Text, nullable=True)  # JSON

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )


class Feedback(Base):
    """User feedback about an assessment (reviewed by admins).

    Feedback is NEVER used to automatically retrain the production model;
    it becomes reviewed training/evaluation data only.
    """
    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    prediction_id: Mapped[int | None] = mapped_column(
        ForeignKey("predictions.id", ondelete="SET NULL"), nullable=True, index=True
    )

    rating: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    # HELPFUL | NOT_HELPFUL | INCORRECT | OTHER
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class MonitoringRecord(Base):
    """Patient-entered health observations (manual entry only).

    The platform has NO device/IoT integration - every value here was
    typed in by the patient and is always labelled as patient-entered.
    """

    __tablename__ = "monitoring_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    symptom_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)  # mild/moderate/severe
    duration: Mapped[str | None] = mapped_column(String(120), nullable=True)

    # Optional vitals (patient-entered, all nullable by design)
    temperature_c: Mapped[float | None] = mapped_column(Float, nullable=True)
    heart_rate: Mapped[int | None] = mapped_column(Integer, nullable=True)
    systolic_bp: Mapped[int | None] = mapped_column(Integer, nullable=True)
    diastolic_bp: Mapped[int | None] = mapped_column(Integer, nullable=True)
    blood_glucose: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Outcome of the Monitoring Agent's rule-based review for this record
    agent_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="OK", server_default="OK"
    )  # OK | ATTENTION | URGENT
    agent_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 6.0: record generated from an uploaded medical report's values
    # (clearly labelled in agent_notes; never patient-typed)
    medical_report_id: Mapped[int | None] = mapped_column(
        ForeignKey("medical_reports.id", ondelete="SET NULL"), nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    user: Mapped["User"] = relationship(foreign_keys=[user_id])


class Alert(Base):
    """Health/platform alerts raised by the alert engine.

    Sources: monitoring agent (monitoring_concern), emergency red-flag
    detection (emergency), review workflow (assessment_review) and the
    system itself (system_notification). The engine NEVER diagnoses.
    """

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    patient_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # emergency | abnormal | follow_up | assessment_review | monitoring_concern | system
    alert_type: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    # critical | high | medium | low
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(40), nullable=False, default="system")

    # UNREAD | READ | ACKNOWLEDGED | RESOLVED
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="UNREAD", server_default="UNREAD", index=True
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    monitoring_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("monitoring_records.id", ondelete="SET NULL"), nullable=True
    )
    prediction_id: Mapped[int | None] = mapped_column(
        ForeignKey("predictions.id", ondelete="SET NULL"), nullable=True
    )
    # 6.0: alert raised from a specialized medical report analysis
    medical_report_id: Mapped[int | None] = mapped_column(
        ForeignKey("medical_reports.id", ondelete="SET NULL"), nullable=True
    )
    # 8.0 §26: full provenance - which record and which rule version raised it
    source_record_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    rule_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    rule_version: Mapped[str | None] = mapped_column(String(40), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)

    patient: Mapped["User"] = relationship(foreign_keys=[patient_id])


class ModelVersion(Base):
    """Model version registry (§29, metadata only - never auto-switches).

    The deployed model lives in ml/models/disease_model.pkl and is only
    replaced by an explicit retrain + deployment decision, recorded here.
    8.0: adds training metadata + artifact path + the dataset FK (§30) so
    every prediction can answer 'which model produced this result?'.
    """

    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    version: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(80), nullable=False)
    dataset_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    dataset_id: Mapped[int | None] = mapped_column(
        ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True
    )
    training_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    feature_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    metrics_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON snapshot
    artifact_path: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # ACTIVE | CANDIDATE | RETIRED
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="CANDIDATE")

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class DoctorNote(Base):
    """Professional notes written by doctors about a patient assessment."""

    __tablename__ = "doctor_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    doctor_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    patient_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    prediction_id: Mapped[int | None] = mapped_column(
        ForeignKey("predictions.id", ondelete="CASCADE"), nullable=True, index=True
    )

    note_type: Mapped[str] = mapped_column(
        String(30), nullable=False, default="clinical_review"
    )  # clinical_review | follow_up
    note_text: Mapped[str] = mapped_column(Text, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    doctor: Mapped["User"] = relationship(foreign_keys=[doctor_id])
    patient: Mapped["User"] = relationship(foreign_keys=[patient_id])
    prediction: Mapped["Prediction"] = relationship(back_populates="doctor_notes")


class DoctorAssignment(Base):
    """Authorization link: which doctor may access which patient.

    Doctors can only see patients explicitly assigned here (by an admin
    or through patient consent flows) - never unrelated accounts.
    """

    __tablename__ = "doctor_assignments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    doctor_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    patient_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    doctor: Mapped["User"] = relationship(foreign_keys=[doctor_id])
    patient: Mapped["User"] = relationship(foreign_keys=[patient_id])

    __table_args__ = (
        UniqueConstraint("doctor_id", "patient_id", name="uq_doctor_patient"),
    )


# ----------------------------------------------------------------------
# MediMind 8.0 - clinical data layer (§3-§14)
# ----------------------------------------------------------------------

class Specialty(Base):
    """Specialty registry (§12). A specialty is ACTIVE only when its
    analyzer, rules, knowledge and tests are implemented - the name alone
    never activates anything (no fake analyzers, §25/7.0)."""

    __tablename__ = "specialties"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(30), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=SPECIALTY_ACTIVE, server_default=SPECIALTY_ACTIVE
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)


class ClinicalParameter(Base):
    """Parameter catalog (§11): one framework for every specialty.
    Only parameters actually supported by implemented analyzers are seeded."""

    __tablename__ = "clinical_parameters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(60), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    specialty_code: Mapped[str] = mapped_column(
        String(30), ForeignKey("specialties.code", ondelete="RESTRICT"),
        nullable=False, index=True,
    )
    category: Mapped[str | None] = mapped_column(String(60), nullable=True)
    default_unit: Mapped[str | None] = mapped_column(String(30), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    # MediMind 9.0 (§11): structured parameter definitions - only for
    # parameters backed by an implemented analyzer/rule/source.
    allowed_units_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list
    reference_context: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)


class PatientProfile(Base):
    """Healthcare profile (§4): separated from authentication data.
    Only explicitly provided information is stored - nothing invented."""

    __tablename__ = "patient_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    date_of_birth: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sex: Mapped[str | None] = mapped_column(String(20), nullable=True)
    blood_group: Mapped[str | None] = mapped_column(String(10), nullable=True)
    # Structured snapshots (explicitly entered; see medical_history for the
    # longitudinal record)
    known_conditions: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list
    allergies: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list
    current_medications: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list
    family_history: Mapped[str | None] = mapped_column(Text, nullable=True)
    lifestyle_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class MedicalHistory(Base):
    """Longitudinal medical history (§5). ``source`` distinguishes
    PATIENT_ENTERED / REPORT_EXTRACTED / DOCTOR_ENTERED - patient-entered
    information is never treated as doctor-confirmed."""

    __tablename__ = "medical_history"
    __table_args__ = (
        CheckConstraint(
            "category IN ('condition','allergy','procedure','hospitalization',"
            "'family_history','medication','other')",
            name="ck_history_category",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    patient_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    category: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    start_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # ACTIVE | RESOLVED | ONGOING | UNKNOWN
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="ACTIVE", server_default="ACTIVE")
    source: Mapped[str] = mapped_column(String(30), nullable=False, default=SOURCE_PATIENT_ENTERED, server_default=SOURCE_PATIENT_ENTERED, index=True)
    source_report_id: Mapped[int | None] = mapped_column(
        ForeignKey("medical_reports.id", ondelete="SET NULL"), nullable=True
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class SymptomDictionary(Base):
    """Symptom ontology (§7): canonical concepts + per-language aliases.
    Normalization maps every recognized phrase to its canonical concept
    while the ORIGINAL phrase is preserved on the occurrence row."""

    __tablename__ = "symptom_dictionary"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    canonical_name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    category: Mapped[str | None] = mapped_column(String(60), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    aliases_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # {lang: [aliases]}
    language: Mapped[str] = mapped_column(String(8), nullable=False, default="en", server_default="en")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    # MediMind 9.1 - symptom concept metadata (Phase 3). Values are curated
    # reference descriptors; NULL means "not curated" rather than invented.
    common_names_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    medical_term: Mapped[str | None] = mapped_column(String(160), nullable=True)
    misspellings_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    body_system: Mapped[str | None] = mapped_column(String(40), nullable=True)
    body_location: Mapped[str | None] = mapped_column(String(80), nullable=True)
    severity_hint: Mapped[str | None] = mapped_column(String(40), nullable=True)
    duration_hint: Mapped[str | None] = mapped_column(String(60), nullable=True)
    frequency_hint: Mapped[str | None] = mapped_column(String(40), nullable=True)
    related_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    red_flag: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=text("false"))

    __table_args__ = (
        UniqueConstraint("canonical_name", "language", name="uq_symptom_canonical_lang"),
    )


class SymptomOccurrence(Base):
    """Longitudinal symptom record (§6). One row per recognized symptom
    per assessment - enables 'how often has this patient reported X?'.
    Frequency alone never infers a disease."""

    __tablename__ = "symptom_occurrences"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    patient_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    canonical_symptom: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    original_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    language: Mapped[str] = mapped_column(String(8), nullable=False, default="en", server_default="en")
    onset_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration: Mapped[str | None] = mapped_column(String(120), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    negated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    source: Mapped[str] = mapped_column(String(30), nullable=False, default=SOURCE_PATIENT_ENTERED, server_default=SOURCE_PATIENT_ENTERED)
    assessment_id: Mapped[int | None] = mapped_column(
        ForeignKey("predictions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    symptom_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("symptoms.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class ReportSection(Base):
    """Queryable report sections (§8): a report is more than a PDF."""

    __tablename__ = "report_sections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[int] = mapped_column(
        ForeignKey("medical_reports.id", ondelete="CASCADE"), nullable=False, index=True
    )
    section_code: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    section_order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (
        UniqueConstraint("report_id", "section_code", name="uq_report_section"),
    )


class ReportObservation(Base):
    """Generic clinical observation (§9/§13): one extracted value from a
    report. The ORIGINAL value/unit/reference text is preserved verbatim;
    AI interpretation lives separately (analysis_json), never here (§18)."""

    __tablename__ = "report_observations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[int] = mapped_column(
        ForeignKey("medical_reports.id", ondelete="CASCADE"), nullable=False, index=True
    )
    patient_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    specialty_code: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    parameter_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_parameters.id", ondelete="SET NULL"), nullable=True
    )
    parameter_code: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    parameter_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    value_numeric: Mapped[float | None] = mapped_column(Float, nullable=True)
    value_text: Mapped[str | None] = mapped_column(String(120), nullable=True)
    unit: Mapped[str | None] = mapped_column(String(30), nullable=True)
    # Original reference text (verbatim) + parsed bounds when safe (§10)
    reference_text: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reference_low: Mapped[float | None] = mapped_column(Float, nullable=True)
    reference_high: Mapped[float | None] = mapped_column(Float, nullable=True)
    # NORMAL | HIGH | LOW | REVIEW | URGENT | INFORMATION (from rules)
    status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    source_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    page_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    extraction_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (
        UniqueConstraint("report_id", "parameter_code", name="uq_report_observation"),
    )


class ClinicalMeasurement(Base):
    """Time-series clinical measurement (§15): the longitudinal spine.
    Every value carries patient + parameter + observed_at + provenance, so
    latest/previous/history/trends are pure indexed queries. AI_DERIVED
    rows are flagged and never presented as original measurements."""

    __tablename__ = "clinical_measurements"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    patient_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    parameter_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_parameters.id", ondelete="SET NULL"), nullable=True
    )
    parameter_code: Mapped[str] = mapped_column(String(60), nullable=False)
    value_numeric: Mapped[float | None] = mapped_column(Float, nullable=True)
    value_text: Mapped[str | None] = mapped_column(String(120), nullable=True)
    unit: Mapped[str | None] = mapped_column(String(30), nullable=True)
    # §10: original as-reported values are never discarded
    original_value: Mapped[str | None] = mapped_column(String(120), nullable=True)
    original_unit: Mapped[str | None] = mapped_column(String(30), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    source_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    report_id: Mapped[int | None] = mapped_column(
        ForeignKey("medical_reports.id", ondelete="SET NULL"), nullable=True, index=True
    )
    monitoring_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("monitoring_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (
        Index("ix_measurements_patient_param_time", "patient_id", "parameter_code", "observed_at"),
        Index("ix_measurements_patient_specialty", "patient_id", "parameter_code"),
    )


class ClinicalRule(Base):
    """Versioned medical rules (§27): thresholds are never silently
    changed - each version row records its source and effective dates."""

    __tablename__ = "clinical_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    specialty_code: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    rule_code: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_key: Mapped[str | None] = mapped_column(String(60), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="ACTIVE", server_default="ACTIVE")
    effective_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retired_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (
        UniqueConstraint("specialty_code", "rule_code", "version", name="uq_clinical_rule_version"),
    )


class Dataset(Base):
    """Dataset registry (§30): every trained model knows its dataset."""

    __tablename__ = "datasets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    source: Mapped[str | None] = mapped_column(String(200), nullable=True)
    record_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    features: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list
    checksum: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (
        UniqueConstraint("name", "version", name="uq_dataset_version"),
    )


class KnowledgeDocument(Base):
    """Knowledge documents (§22): a source may have multiple documents."""

    __tablename__ = "knowledge_documents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("knowledge_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    published_on: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class KnowledgeChunk(Base):
    """Persisted knowledge chunks (§22/§23): retrieval keeps source
    provenance. Embedding columns are present but OPTIONAL - semantic
    retrieval can be added later without a heavyweight vector database."""

    __tablename__ = "knowledge_chunks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    document_id: Mapped[int | None] = mapped_column(
        ForeignKey("knowledge_documents.id", ondelete="CASCADE"), nullable=True, index=True
    )
    source_id: Mapped[int] = mapped_column(
        ForeignKey("knowledge_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    section: Mapped[str | None] = mapped_column(String(160), nullable=True)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON
    # §23: semantic-ready (nullable until embeddings are generated)
    embedding: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON vector
    embedding_model: Mapped[str | None] = mapped_column(String(80), nullable=True)
    embedding_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PredictionEvidence(Base):
    """Prediction evidence (§20): what the explanation used, separated
    from the ML output itself."""

    __tablename__ = "prediction_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    prediction_id: Mapped[int] = mapped_column(
        ForeignKey("predictions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_type: Mapped[str] = mapped_column(String(40), nullable=False)
    source_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    relevance: Mapped[float | None] = mapped_column(Float, nullable=True)


class PredictionContext(Base):
    """Prediction context (§21): links a prediction to reports/monitoring
    with EXPLICIT consent (the 6.0 fusion consent stays authoritative)."""

    __tablename__ = "prediction_context"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    prediction_id: Mapped[int] = mapped_column(
        ForeignKey("predictions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_id: Mapped[int | None] = mapped_column(
        ForeignKey("medical_reports.id", ondelete="SET NULL"), nullable=True
    )
    monitoring_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("monitoring_records.id", ondelete="SET NULL"), nullable=True
    )
    use_medical_report: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    context_snapshot_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class EvidenceSource(Base):
    """Medical Evidence Library (6.0) - attribution metadata for rules.

    Every specialized interpretation MediMind produces must cite one of
    these sources (guideline/organization metadata only - the library
    stores NO patient data). Seeded from medical_rules/evidence.py.
    """

    __tablename__ = "evidence_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_key: Mapped[str] = mapped_column(String(60), nullable=False, unique=True, index=True)
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    organization: Mapped[str] = mapped_column(String(160), nullable=False)
    document_title: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    section: Mapped[str | None] = mapped_column(String(160), nullable=True)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    specialty: Mapped[str] = mapped_column(String(30), nullable=False, index=True)


class MedicalReport(Base):
    """An uploaded medical document (6.0) with structured analysis.

    Privacy: the original file lives OUTSIDE the web root under
    uploads/medical_reports/{user_id}/ with an opaque stored_name - it is
    served only through an authorized endpoint to the owner (or a doctor
    with an active assignment), never via a public URL. Every access is
    audited. The extraction stores only structured fields + bounded
    cleaned text; raw OCR dumps are NOT kept.

    6.0 implements CARDIAC specialized analysis. Other report types are
    stored securely and classified, but their specialist_status stays
    NOT_AVAILABLE (the system never fakes specialized analysis).
    """

    __tablename__ = "medical_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Document metadata
    report_type: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)  # sanitized display name
    stored_name: Mapped[str] = mapped_column(String(255), nullable=False)  # opaque on-disk name
    file_type: Mapped[str] = mapped_column(String(100), nullable=False)  # MIME type
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    report_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)

    # Lifecycle: UPLOADED | PROCESSING | ANALYZED | REVIEW_REQUIRED | FAILED
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=REPORT_STATUS_UPLOADED,
        server_default=REPORT_STATUS_UPLOADED, index=True,
    )
    # Stage statuses: PENDING | DONE | UNAVAILABLE | FAILED
    processing_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=REPORT_STAGE_PENDING, server_default=REPORT_STAGE_PENDING
    )
    extraction_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=REPORT_STAGE_PENDING, server_default=REPORT_STAGE_PENDING
    )
    specialist_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=SPECIALIST_PENDING, server_default=SPECIALIST_PENDING
    )

    # Extraction output (bounded, cleaned) + structured JSON
    extracted_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    extracted_data: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON
    # Specialized analysis JSON: findings, suggestions, explanations,
    # evidence citations, risk flag. NULL until analysis completes.
    analysis_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    processing_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    processing_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Doctor review (13) - doctors annotate, they never modify AI output
    review_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=REVIEW_PENDING, server_default=REVIEW_PENDING, index=True
    )
    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 8.0 §32: content hash for duplicate detection (never filename alone)
    file_hash: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    # 8.0 §34: soft delete - privacy job may hard-purge after the horizon
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)

    user: Mapped["User"] = relationship(foreign_keys=[user_id])
    reviewer: Mapped["User"] = relationship(foreign_keys=[reviewed_by])


class KnowledgeSource(Base):
    """Medical knowledge source registry (7.0) - admin-managed metadata.

    The evidence-grounded answer layer may cite ONLY sources registered
    here (status ACTIVE) plus the built-in curated seed sources. There is
    no free-web ingestion: admins register guideline documents explicitly
    with organization/version/specialty metadata.
    """

    __tablename__ = "knowledge_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_key: Mapped[str] = mapped_column(String(60), nullable=False, unique=True, index=True)
    source_name: Mapped[str] = mapped_column(String(200), nullable=False)
    organization: Mapped[str] = mapped_column(String(200), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    specialty: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # Education snippets used for term explanations - written from the
    # source document, stored verbatim, never generated.
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    # ACTIVE | INACTIVE
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="ACTIVE", server_default="ACTIVE", index=True
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class VoiceMessage(Base):
    """Stored voice chat message (ONLY when the user opts in).

    Privacy by default: the frontend discards audio after transcription
    unless save_voice_messages is enabled. When stored, audio is served
    ONLY to its owner through an authorized endpoint - never a public URL.
    Transcripts are kept either way (needed for the medical pipeline and
    the chat history), audio blobs are not.
    """

    __tablename__ = "voice_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    language: Mapped[str] = mapped_column(String(8), nullable=False)
    transcript: Mapped[str] = mapped_column(Text, nullable=False)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    audio_data: Mapped[str | None] = mapped_column(Text, nullable=True)  # base64 blob
    audio_format: Mapped[str | None] = mapped_column(String(20), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    user: Mapped["User"] = relationship(foreign_keys=[user_id])


class AiOperationLog(Base):
    """AI gateway operational log (6.5) - availability telemetry, NOT content.

    Deliberately stores NO message text, NO report content, NO keys or
    tokens - only the metrics needed for the admin reliability dashboard:
    request kind, outcome, latency, error category. The table name uses
    "operation" (not "message") to keep the privacy boundary explicit.
    """

    __tablename__ = "ai_operation_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # SET NULL so the telemetry survives account deletion (aggregate metrics)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # kind: chat | report_qa | health_check | failure_probe
    request_kind: Mapped[str] = mapped_column(String(30), nullable=False)
    # provider: none | primary | fallback | primary+fallback
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    # status: SUCCESS | FALLBACK | FAILED
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    error_category: Mapped[str | None] = mapped_column(String(40), nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fallback_used: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # Presence of an external provider is public; its identity/key is not.
    primary_configured: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )


# ----------------------------------------------------------------------
# MediMind 9.0 - Global Clinical Knowledge & Evidence Recommendation
# (§1-§26, §35, §37, §38). The database is the source of truth for
# structured knowledge; every relationship carries source provenance
# and the LLM is NEVER the source of truth (§23).
# ----------------------------------------------------------------------

ICD11_CODE_SYSTEM = "ICD-11"


class ClinicalSource(Base):
    """Source registry (§2/§39) with the explicit authority hierarchy (§1).

    Tier 1 outranks Tier 4. Academic-hospital patient-education material
    is supplementary (education/terminology) and is NEVER automatically
    equivalent to a formal guideline. Quality components (§21) are
    transparent metadata-derived values - never a fake accuracy score.
    """

    __tablename__ = "clinical_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_key: Mapped[str] = mapped_column(String(60), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    organization: Mapped[str] = mapped_column(String(200), nullable=False)
    country: Mapped[str | None] = mapped_column(String(60), nullable=True)
    source_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    authority_tier: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    specialty: Mapped[str] = mapped_column(
        String(30), nullable=False, default="GENERAL", server_default="GENERAL", index=True
    )
    official_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    license_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    jurisdiction: Mapped[str] = mapped_column(
        String(20), nullable=False, default=JURISDICTION_INDIA, server_default=JURISDICTION_INDIA
    )
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    # NEW -> QUALITY_CHECK -> REVIEW_REQUIRED -> APPROVED -> ACTIVE
    # (-> OUTDATED/RETIRED). Historical rows are never deleted (§18).
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=SOURCE_STATUS_NEW,
        server_default=SOURCE_STATUS_NEW, index=True,
    )
    publication_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_verified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    version: Mapped[str | None] = mapped_column(String(60), nullable=True)

    # §21 knowledge-quality components (0..1, metadata-derived, transparent)
    source_quality: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence_completeness: Mapped[float | None] = mapped_column(Float, nullable=True)
    freshness: Mapped[float | None] = mapped_column(Float, nullable=True)
    applicability: Mapped[float | None] = mapped_column(Float, nullable=True)
    verification_status: Mapped[str | None] = mapped_column(String(40), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


# Tier-derived display priority: lower number = shown first (§1).
TIER_PRIORITY = {1: 10, 2: 30, 3: 50, 4: 70}


class SourceVersion(Base):
    """Source version history (§18) - rows are NEVER deleted, so an older
    guideline version stays auditable after a newer one is verified."""

    __tablename__ = "source_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[str] = mapped_column(String(60), nullable=False)
    publication_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    effective_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retired_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_verified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=SOURCE_STATUS_ACTIVE)
    change_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (
        UniqueConstraint("source_id", "version", name="uq_source_version"),
    )


class HospitalKnowledgeEntry(Base):
    """Leading Medical Center Knowledge Registry (§40) - supplementary
    education/terminology material from named institutions where public
    content is legitimately available. Never claimed to be "all hospitals"
    and never auto-equivalent to a guideline."""

    __tablename__ = "hospital_knowledge"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    institution: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    specialty: Mapped[str] = mapped_column(String(30), nullable=False, default="GENERAL")
    resource_type: Mapped[str] = mapped_column(String(40), nullable=False)  # education|terminology|guideline
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    publication_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    license_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Disease(Base):
    """Disease master database (§5) - CONTROLLED seed batches only, with
    curated descriptions; never bulk-generated low-quality content."""

    __tablename__ = "diseases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    canonical_name: Mapped[str] = mapped_column(String(160), nullable=False, unique=True, index=True)
    common_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    icd11_code: Mapped[str | None] = mapped_column(String(20), nullable=True, index=True)
    specialty_code: Mapped[str | None] = mapped_column(
        String(30), ForeignKey("specialties.code", ondelete="SET NULL"), nullable=True, index=True
    )
    category: Mapped[str | None] = mapped_column(String(60), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)  # curated, short
    # Multilingual search aliases (§42): {lang: [common names]}
    aliases_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # MediMind 9.1 - structured knowledge fields required by the disease
    # knowledge model. JSON lists (curated, source-attributed through the
    # related evidence rows); never auto-generated.
    causes_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    prevention_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    monitoring_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    red_flags_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # ACTIVE | RETIRED | DRAFT
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="ACTIVE", server_default="ACTIVE", index=True
    )
    # MediMind 10.0 - clinical profile review state. A profile can be used for
    # ranking only while status is ACTIVE, but its review state is always
    # surfaced so an unreviewed profile is never presented as signed off.
    # DRAFT | PENDING_REVIEW | APPROVED | RETIRED
    profile_status: Mapped[str | None] = mapped_column(
        String(20), nullable=True, default="PENDING_REVIEW",
        server_default="PENDING_REVIEW", index=True,
    )
    profile_reviewed_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    profile_reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # MediMind 11.0 - measured profile completeness (0..1) and the exact
    # fields that are missing. Computed from stored rows by the audit tool;
    # never an estimate and never filled with invented content.
    profile_completeness: Mapped[float | None] = mapped_column(Float, nullable=True)
    profile_gaps_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class DiseaseCode(Base):
    """Disease classification codes (§4). ICD-11 is the backbone;
    classification is NEVER conflated with treatment guidance."""

    __tablename__ = "disease_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code_system: Mapped[str] = mapped_column(
        String(20), nullable=False, default=ICD11_CODE_SYSTEM, server_default=ICD11_CODE_SYSTEM
    )
    code: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    parent_code: Mapped[str | None] = mapped_column(String(30), nullable=True)
    synonyms_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list
    language: Mapped[str] = mapped_column(String(8), nullable=False, default="en", server_default="en")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))

    __table_args__ = (
        UniqueConstraint("code_system", "code", name="uq_disease_code"),
    )


class DiseaseSymptom(Base):
    """Provenanced symptom-disease knowledge (§6/§7). Relationship types
    keep output a set of POSSIBLE considerations - never "symptom = disease".
    ``symptom_name`` references the canonical symptom concept used by the
    NLP vocabulary / symptom_dictionary."""

    __tablename__ = "disease_symptoms"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    symptom_name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    relationship_type: Mapped[str] = mapped_column(String(30), nullable=False)
    evidence_level: Mapped[str | None] = mapped_column(String(30), nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    population_context: Mapped[str | None] = mapped_column(String(80), nullable=True)
    age_context: Mapped[str | None] = mapped_column(String(40), nullable=True)
    sex_context: Mapped[str | None] = mapped_column(String(20), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # MediMind 13.8 - structured relationship metadata (spec section 3). The
    # clinical significance is what the engine uses to decide whether a
    # reported symptom is characteristic of the condition, merely associated
    # with it, or evidence against it. It is curated per row, never inferred
    # at query time, and every row keeps its own review state.
    clinical_significance: Mapped[str | None] = mapped_column(
        String(40), nullable=True, index=True)
    evidence_category: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # SUPPORTS | WEAKENS. A CONTRADICTING significance is always WEAKENS.
    direction: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # GUIDELINE | SYSTEMATIC_REVIEW | OBSERVATIONAL | EXPERT_CONSENSUS |
    # PATIENT_EDUCATION
    evidence_quality: Mapped[str | None] = mapped_column(String(30), nullable=True)
    review_status: Mapped[str | None] = mapped_column(
        String(20), nullable=True, default="PENDING_REVIEW",
        server_default="PENDING_REVIEW", index=True,
    )
    symptom_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    # EARLY | ESTABLISHED | ADVANCED | ANY - stage at which the feature is
    # typically documented. A feature documented only for advanced disease
    # must not be expected in an early presentation.
    stage: Mapped[str | None] = mapped_column(String(20), nullable=True)
    source_date: Mapped[str | None] = mapped_column(String(20), nullable=True)

    __table_args__ = (
        UniqueConstraint("disease_id", "symptom_name", "relationship_type",
                         name="uq_disease_symptom"),
    )


class DiseaseRiskFactor(Base):
    """Structured risk factors (§8) with a category vocabulary and
    mandatory provenance."""

    __tablename__ = "disease_risk_factors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    factor: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(30), nullable=False)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("disease_id", "factor", "category", name="uq_disease_risk_factor"),
    )


class DiseaseFinding(Base):
    """Clinical findings associated with a disease (§6), provenanced."""

    __tablename__ = "disease_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding: Mapped[str] = mapped_column(String(200), nullable=False)
    parameter_code: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("disease_id", "finding", name="uq_disease_finding"),
    )


class DiseaseTest(Base):
    """Investigations commonly discussed for a disease (§6) - framed as
    TEST_DISCUSSION material for a professional, never as an order."""

    __tablename__ = "disease_tests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    test_name: Mapped[str] = mapped_column(String(200), nullable=False)
    parameter_code: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)
    purpose: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    # MediMind 10.0 - diagnostic test integration. Timing, interpretation and
    # the limits of a negative result are stored explicitly so the engine never
    # treats an unverified/poorly timed negative result as proof of absence.
    clinical_context: Mapped[str | None] = mapped_column(Text, nullable=True)
    timing_window: Mapped[str | None] = mapped_column(String(200), nullable=True)
    positive_interpretation: Mapped[str | None] = mapped_column(Text, nullable=True)
    negative_limitation: Mapped[str | None] = mapped_column(Text, nullable=True)
    # MediMind 11.0 - what a negative result does and does not mean, and the
    # factors that change interpretation (timing, specimen, prior treatment).
    negative_interpretation: Mapped[str | None] = mapped_column(Text, nullable=True)
    factors_affecting: Mapped[str | None] = mapped_column(Text, nullable=True)
    # DRAFT | PENDING_REVIEW | APPROVED | RETIRED
    review_status: Mapped[str | None] = mapped_column(
        String(20), nullable=True, default="PENDING_REVIEW"
    )
    # Stable key used when a patient reports a test result (10.0).
    test_key: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)

    __table_args__ = (
        UniqueConstraint("disease_id", "test_name", name="uq_disease_test"),
    )


class DiseaseComplication(Base):
    """Known complications of a disease (§6), provenanced."""

    __tablename__ = "disease_complications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    complication: Mapped[str] = mapped_column(String(200), nullable=False)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)

    __table_args__ = (
        UniqueConstraint("disease_id", "complication", name="uq_disease_complication"),
    )


class ClinicalRedFlag(Base):
    """Red-flag database (§9). ``action`` uses the safe vocabulary
    (URGENT_REVIEW / EMERGENCY_CARE / PROMPT_PROFESSIONAL_REVIEW) - the
    system never gives self-treatment instructions."""

    __tablename__ = "clinical_red_flags"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    condition_context: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    symptom: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    finding: Mapped[str | None] = mapped_column(String(200), nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="high")
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)  # safe wording shown to users
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    jurisdiction: Mapped[str] = mapped_column(
        String(20), nullable=False, default=JURISDICTION_INDIA, server_default=JURISDICTION_INDIA
    )
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class DiseaseDifferential(Base):
    """Differential knowledge (§10): alternative conditions to consider.
    Output wording stays "possible conditions associated with the available
    information" - never "you have X"."""

    __tablename__ = "disease_differentials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    alternative_disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    supporting_features: Mapped[str | None] = mapped_column(Text, nullable=True)
    distinguishing_features: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)

    __table_args__ = (
        UniqueConstraint("disease_id", "alternative_disease_id", name="uq_disease_differential"),
    )


# MediMind 10.0 - structured discrimination rules.
#
# A rule answers "does this finding count for, against, or require
# investigation for this condition?". Direction is never inferred from
# wording; it is stored. Rules seeded from official guidance start as
# PENDING_REVIEW: they may inform and select questions, but only an
# APPROVED rule (verified clinician) can support a leading consideration.
DIRECTION_SUPPORTS = "SUPPORTS"
DIRECTION_WEAKENS = "WEAKENS"
DIRECTION_EXCLUDES = "EXCLUDES"
DIRECTION_REQUIRES = "REQUIRES_INVESTIGATION"
DISCRIMINATOR_DIRECTIONS = (
    DIRECTION_SUPPORTS, DIRECTION_WEAKENS, DIRECTION_EXCLUDES, DIRECTION_REQUIRES,
)
RULE_REVIEW_PENDING = "PENDING_REVIEW"
RULE_REVIEW_APPROVED = "APPROVED"
# 13.0 - a rejected rule is a clinical decision ("this relationship is not
# supported"), distinct from a retired rule ("withdrawn from use"). Neither
# is evidence, and neither is deleted.
RULE_REVIEW_REJECTED = "REJECTED"
RULE_REVIEW_RETIRED = "RETIRED"
# 13.1 - the reviewer agrees the relationship may matter but the rule as
# written (finding key, direction, source or rationale) must be corrected.
# It is not evidence in the meantime.
RULE_REVIEW_NEEDS_REVISION = "NEEDS_REVISION"
RULE_REVIEW_STATES = (
    RULE_REVIEW_PENDING, RULE_REVIEW_APPROVED,
    RULE_REVIEW_REJECTED, RULE_REVIEW_RETIRED, RULE_REVIEW_NEEDS_REVISION,
)


class DiseaseDiscriminator(Base):
    """Finding -> direction rule for one condition (10.0).

    ``finding_key`` is a normalized concept: a canonical symptom
    (``fever``), an absence (``absent:rash``), an exposure
    (``exposure:mosquito``), a duration band (``duration:3-7d``), an age
    band (``age:<5``) or a test result (``test:malaria_rdt:positive``).
    """

    __tablename__ = "disease_discriminators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_key: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    finding_label: Mapped[str] = mapped_column(String(200), nullable=False)
    direction: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    # DRAFT | PENDING_REVIEW | APPROVED | RETIRED
    review_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=RULE_REVIEW_PENDING,
        server_default=RULE_REVIEW_PENDING, index=True,
    )
    # MediMind 11.0 - each rule is versioned; approval history is kept in the
    # audit log together with reviewer id and timestamp.
    version: Mapped[str] = mapped_column(
        String(20), nullable=False, default="1.0", server_default="1.0"
    )
    reviewed_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (
        UniqueConstraint("disease_id", "finding_key", "direction",
                         name="uq_disease_discriminator"),
    )


class DiseaseGuideline(Base):
    """Guideline linkage per disease (§6/§16/§17) with jurisdiction and
    dates so conflicts and freshness are explicit."""

    __tablename__ = "disease_guidelines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    jurisdiction: Mapped[str] = mapped_column(
        String(20), nullable=False, default=JURISDICTION_INDIA, server_default=JURISDICTION_INDIA
    )
    publication_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=SOURCE_STATUS_ACTIVE)


class DiseaseEvidenceLink(Base):
    """Disease-evidence linkage (§6): which evidence source supports
    knowledge about this disease (metadata only, no content copies)."""

    __tablename__ = "disease_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    topic: Mapped[str | None] = mapped_column(String(160), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("disease_id", "source_id", "topic", name="uq_disease_evidence"),
    )


class DiseaseSpecialtyLink(Base):
    """Disease-specialty mapping (§6): a disease can span specialties
    (e.g. diabetes -> endocrinology + cardiology complications)."""

    __tablename__ = "disease_specialties"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    specialty_code: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    role: Mapped[str | None] = mapped_column(String(40), nullable=True)  # primary|complication|referral

    __table_args__ = (
        UniqueConstraint("disease_id", "specialty_code", "role", name="uq_disease_specialty"),
    )


class ClinicalReferenceRange(Base):
    """Context-specific reference ranges (§12). There is NO universal
    range: population/age/sex/pregnancy context is part of the row. When
    no row matches a value's context the engine says "Context-specific
    reference information may apply." - never pretends universality."""

    __tablename__ = "clinical_reference_ranges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    parameter_id: Mapped[int] = mapped_column(
        ForeignKey("clinical_parameters.id", ondelete="CASCADE"), nullable=False, index=True
    )
    population: Mapped[str] = mapped_column(
        String(40), nullable=False, default="general_adult", server_default="general_adult"
    )
    age_min: Mapped[int | None] = mapped_column(Integer, nullable=True)
    age_max: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sex: Mapped[str] = mapped_column(String(10), nullable=False, default="ANY", server_default="ANY")
    pregnancy_context: Mapped[str | None] = mapped_column(String(40), nullable=True)
    unit: Mapped[str] = mapped_column(String(30), nullable=False)
    low: Mapped[float | None] = mapped_column(Float, nullable=True)
    high: Mapped[float | None] = mapped_column(Float, nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    effective_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retired_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    jurisdiction: Mapped[str] = mapped_column(
        String(20), nullable=False, default=JURISDICTION_GLOBAL, server_default=JURISDICTION_GLOBAL
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PopulationHealthStatistic(Base):
    """WHO/population-health data layer (§3/§41). Population-level values
    are ALWAYS labelled POPULATION STATISTICS and are never used as
    individual patient measurements or personal risk calculations.
    WHO metadata/methodology notes are preserved."""

    __tablename__ = "population_health_statistics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator: Mapped[str] = mapped_column(String(200), nullable=False)
    indicator_code: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    country: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    region: Mapped[str | None] = mapped_column(String(80), nullable=True)
    year: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    value: Mapped[float | None] = mapped_column(Float, nullable=True)
    unit: Mapped[str | None] = mapped_column(String(60), nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    methodology_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    retrieved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


# WHO GHO indicators MediMind may fetch (§3) - metadata curated, values
# only ever stored when actually retrieved from the API.
WHO_GHO_INDICATORS = {
    "NCD_BMI_30C": "Prevalence of obesity among adults, BMI >= 30 (crude estimate)",
    "NCD_GLUC_03": "Raised blood glucose among adults (fasting >= 7.0 mmol/L, crude estimate)",
    "NCD_RAISE_BP": "Raised blood pressure among adults (SBP >= 140 and/or DBP >= 90, crude estimate)",
    "MORT_100": "NCD mortality rate per 100,000 (age-standardized estimate)",
}


class GuidelineConflict(Base):
    """Conflicting guidance register (§16). Conflicting recommendations
    are NEVER silently merged - the difference is displayed and the latest
    applicable jurisdiction guideline is preferred while the alternative
    stays preserved."""

    __tablename__ = "guideline_conflicts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    topic: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    source_a_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_b_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    difference: Mapped[str] = mapped_column(Text, nullable=False)
    date_a: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    date_b: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    jurisdiction: Mapped[str] = mapped_column(
        String(20), nullable=False, default=JURISDICTION_INDIA, server_default=JURISDICTION_INDIA
    )
    # OPEN | RESOLVED_LATEST | RESOLVED_JURISDICTION
    resolution_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="OPEN", server_default="OPEN"
    )
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ClinicalRecommendation(Base):
    """Structured recommendation output (§13/§14) - safe categories only,
    never medication changes or prescriptions. Linked to the assessment
    that produced it so "Why did MediMind recommend this?" is answerable."""

    __tablename__ = "clinical_recommendations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # SET NULL: aggregate learning value survives account deletion
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    prediction_id: Mapped[int | None] = mapped_column(
        ForeignKey("predictions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Opaque correlation id for anonymous (demo) assessments
    session_id: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)

    recommendation_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    jurisdiction: Mapped[str] = mapped_column(
        String(20), nullable=False, default=JURISDICTION_INDIA, server_default=JURISDICTION_INDIA
    )
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    limitations: Mapped[str | None] = mapped_column(Text, nullable=True)
    specialty: Mapped[str | None] = mapped_column(String(30), nullable=True)
    # Structured snapshot: considerations, red flags, sources, limitations
    payload_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class RecommendationEvidence(Base):
    """Evidence-constrained provenance chain (§15/§45):
    Recommendation <- Clinical rule <- Evidence source <- Source version
    <- Relevant patient data. Powers "Why this recommendation?" and
    "Evidence used" in the UI."""

    __tablename__ = "recommendation_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    recommendation_id: Mapped[int] = mapped_column(
        ForeignKey("clinical_recommendations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # PATIENT_DATA | REPORT_DATA | MEASUREMENT | CLINICAL_RULE |
    # DISEASE_KNOWLEDGE | EVIDENCE_SOURCE | MODEL
    evidence_type: Mapped[str] = mapped_column(String(40), nullable=False)
    ref_key: Mapped[str | None] = mapped_column(String(80), nullable=True)
    ref_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    relevance: Mapped[float | None] = mapped_column(Float, nullable=True)

    __table_args__ = (
        Index("ix_rec_evidence_rec", "recommendation_id", "evidence_type"),
    )


class IngestionDocument(Base):
    """Knowledge ingestion pipeline record (§19/§20). New clinical
    guidance NEVER becomes active directly:
    NEW -> QUALITY_CHECK -> REVIEW_REQUIRED -> APPROVED -> ACTIVE.
    Admins approve/retire - they never silently edit source documents."""

    __tablename__ = "ingestion_documents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    document_type: Mapped[str] = mapped_column(String(40), nullable=False, default="guideline")
    # NEW | QUALITY_CHECK | REVIEW_REQUIRED | APPROVED | ACTIVE | REJECTED | RETIRED
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=SOURCE_STATUS_NEW,
        server_default=SOURCE_STATUS_NEW, index=True,
    )
    checksum: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    quality_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # pipeline checks
    version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    submitted_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    review_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class EvaluationRun(Base):
    """Capability-level evaluation records (§25/§44). Metrics are stored
    PER CAPABILITY - they are never combined into one meaningless
    "AI accuracy" number."""

    __tablename__ = "evaluation_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # DISEASE_CLASSIFICATION | SYMPTOM_EXTRACTION | REPORT_EXTRACTION |
    # RECOMMENDATION_RETRIEVAL | RED_FLAG_DETECTION | EVIDENCE_RETRIEVAL |
    # MULTILINGUAL_NORMALIZATION | RETRIEVAL_KEYWORD | RETRIEVAL_HYBRID
    capability: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    dataset_ref: Mapped[str | None] = mapped_column(String(120), nullable=True)
    metrics_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ClinicalEvaluationCase(Base):
    """Versioned evaluation datasets (§26). Production patient data is
    NEVER used as test data without governance - cases are curated."""

    __tablename__ = "clinical_evaluation_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(String(60), nullable=False, unique=True, index=True)
    split: Mapped[str] = mapped_column(String(20), nullable=False)  # TRAIN | VALIDATION | TEST
    symptoms_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    history_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    report_values_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    expected_entities_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    expected_red_flags_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    expected_recommendation_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    expected_evidence_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class RecommendationReview(Base):
    """Doctor review of a generated recommendation (§35): AGREE / DISAGREE
    / MODIFY / ADD_NOTE. Feedback feeds the reviewed-learning dataset
    (§36) only - NEVER automatic production retraining."""

    __tablename__ = "recommendation_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    recommendation_id: Mapped[int] = mapped_column(
        ForeignKey("clinical_recommendations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    doctor_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    patient_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    verdict: Mapped[str] = mapped_column(String(20), nullable=False)  # AGREE|DISAGREE|MODIFY|ADD_NOTE
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


# ----------------------------------------------------------------------
# MediMind 9.2 - Safe Medicine & Healthcare Guidance
#
# Additive layer over the existing disease/clinical knowledge. Only the five
# explicitly supported common conditions receive guidance, and medicine
# entries become patient-visible ONLY after a doctor/admin review. Dosage is
# never generated: it is shown only when verified against a source AND
# approved by an authorised professional.
# ----------------------------------------------------------------------

# Medicine approval workflow (spec 9.2 §6)
MEDICINE_STATUS_DRAFT = "DRAFT"
MEDICINE_STATUS_PENDING = "PENDING_CLINICAL_REVIEW"
MEDICINE_STATUS_APPROVED = "APPROVED"
MEDICINE_STATUS_REJECTED = "REJECTED"
MEDICINE_STATUS_RETIRED = "RETIRED"
SUPPORTED_MEDICINE_STATUSES = (
    MEDICINE_STATUS_DRAFT,
    MEDICINE_STATUS_PENDING,
    MEDICINE_STATUS_APPROVED,
    MEDICINE_STATUS_REJECTED,
    MEDICINE_STATUS_RETIRED,
)
MEDICINE_REVIEW_DECISIONS = (
    MEDICINE_STATUS_APPROVED,
    MEDICINE_STATUS_REJECTED,
    MEDICINE_STATUS_RETIRED,
)

# Guidance item categories (healthcare suggestions come FIRST)
GUIDANCE_SELF_CARE = "SELF_CARE"
GUIDANCE_MONITORING = "MONITORING"
GUIDANCE_WHEN_TO_SEEK = "WHEN_TO_SEEK"
SUPPORTED_GUIDANCE_CATEGORIES = (
    GUIDANCE_SELF_CARE,
    GUIDANCE_MONITORING,
    GUIDANCE_WHEN_TO_SEEK,
)

# Safety-check kinds
MEDICINE_CHECK_ALLERGY = "ALLERGY"
MEDICINE_CHECK_CONDITION = "CONDITION"
MEDICINE_CHECK_PREGNANCY = "PREGNANCY"
MEDICINE_CHECK_BREASTFEEDING = "BREASTFEEDING"
MEDICINE_CHECK_AGE = "AGE"
MEDICINE_CHECK_OTHER = "OTHER"


class SupportedCondition(Base):
    """The controlled list of common conditions enabled for guidance (9.2 §1).

    A condition is enabled HERE, never inferred from the whole disease
    database. ``disease_id`` links to the existing disease record when one
    genuinely represents the same concept (e.g. allergic rhinitis); a
    symptom such as fever is deliberately NOT linked to a standalone
    disease record.
    """

    __tablename__ = "supported_conditions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    condition_key: Mapped[str] = mapped_column(
        String(40), nullable=False, unique=True, index=True
    )
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Link to the existing disease master ONLY when the concept is identical.
    disease_id: Mapped[int | None] = mapped_column(
        ForeignKey("diseases.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Canonical symptom concepts that enable this condition (curated)
    trigger_symptoms_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Minimum number of distinct trigger concepts required (e.g. cold = 2)
    min_match_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    # Fever is a symptom requiring cause assessment, not a disease (§1)
    is_symptom_not_disease: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class HealthcareGuidanceItem(Base):
    """Non-medicine healthcare advice, always displayed before medicine info.

    Every item cites the source it was curated from; nothing is generated by
    an LLM and no item is a prescription.
    """

    __tablename__ = "healthcare_guidance_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    condition_id: Mapped[int] = mapped_column(
        ForeignKey("supported_conditions.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    category: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    # Named advice_text (not ``text``) to avoid shadowing sqlalchemy.text here.
    advice_text: Mapped[str] = mapped_column(Text, nullable=False)
    sort_order: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (
        UniqueConstraint("condition_id", "advice_text", name="uq_guidance_condition_text"),
    )


class MedicineEntry(Base):
    """Structured generic-medicine information (§3) with review provenance.

    NO brand promotion: entries are generic names. ``approval_status`` is the
    gate - only APPROVED rows may appear in patient-facing output. Dosage
    fields exist for a future clinically approved dose, but the service
    returns them ONLY when ``dosage_verified`` AND a dosage source AND a
    professional approver are all present.
    """

    __tablename__ = "medicines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    medicine_id: Mapped[str] = mapped_column(
        String(60), nullable=False, unique=True, index=True
    )
    generic_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    active_ingredient: Mapped[str] = mapped_column(String(200), nullable=False)
    symptoms_relieved_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    intended_population: Mapped[str | None] = mapped_column(String(400), nullable=True)
    approved_usage: Mapped[str | None] = mapped_column(Text, nullable=True)
    contraindications_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    side_effects_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    allergy_warnings_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    interaction_warnings_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    pregnancy_precaution: Mapped[str | None] = mapped_column(Text, nullable=True)
    breastfeeding_precaution: Mapped[str | None] = mapped_column(Text, nullable=True)
    liver_precaution: Mapped[str | None] = mapped_column(Text, nullable=True)
    kidney_precaution: Mapped[str | None] = mapped_column(Text, nullable=True)
    age_restriction: Mapped[str | None] = mapped_column(String(400), nullable=True)
    min_age_years: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_age_years: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Provenance (§3/§9)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_organization: Mapped[str | None] = mapped_column(String(200), nullable=True)
    official_source_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    evidence_publication_date: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Review workflow (§6)
    approval_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default=MEDICINE_STATUS_DRAFT,
        server_default=MEDICINE_STATUS_DRAFT, index=True,
    )
    last_reviewed_date: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    review_comments: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Dosage safety (§5) - never generated, only verified + approved content
    dosage_information: Mapped[str | None] = mapped_column(Text, nullable=True)
    dosage_source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    dosage_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    dosage_approved_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    prescription_required: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    is_antibiotic: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # Context fields the reviewer requires before suitability can be assessed
    required_context_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class MedicineConditionLink(Base):
    """Which of the supported conditions a medicine entry relates to."""

    __tablename__ = "medicine_conditions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    medicine_id: Mapped[int] = mapped_column(
        ForeignKey("medicines.id", ondelete="CASCADE"), nullable=False, index=True
    )
    condition_id: Mapped[int] = mapped_column(
        ForeignKey("supported_conditions.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    note: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("medicine_id", "condition_id", name="uq_medicine_condition"),
    )


class MedicineContraindication(Base):
    """Structured contraindication / caution used for deterministic checks.

    ``term`` is matched against explicitly provided patient information only;
    absence of information is reported as a gap, never treated as "safe".
    """

    __tablename__ = "medicine_contraindications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    medicine_id: Mapped[int] = mapped_column(
        ForeignKey("medicines.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    term: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, default="high", server_default="high"
    )
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)

    __table_args__ = (
        UniqueConstraint("medicine_id", "kind", "term", name="uq_medicine_contraindication"),
    )


class MedicineInteraction(Base):
    """Potential drug interaction warning, matched against current medicines."""

    __tablename__ = "medicine_interactions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    medicine_id: Mapped[int] = mapped_column(
        ForeignKey("medicines.id", ondelete="CASCADE"), nullable=False, index=True
    )
    interacting_substance: Mapped[str] = mapped_column(String(200), nullable=False)
    warning: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, default="moderate", server_default="moderate"
    )
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)

    __table_args__ = (
        UniqueConstraint("medicine_id", "interacting_substance",
                         name="uq_medicine_interaction"),
    )


class MedicineReview(Base):
    """Immutable review history for a medicine entry (§6 audit trail)."""

    __tablename__ = "medicine_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    medicine_id: Mapped[int] = mapped_column(
        ForeignKey("medicines.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reviewer_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    reviewer_role: Mapped[str | None] = mapped_column(String(20), nullable=True)
    previous_status: Mapped[str] = mapped_column(String(30), nullable=False)
    new_status: Mapped[str] = mapped_column(String(30), nullable=False)
    decision: Mapped[str] = mapped_column(String(30), nullable=False)
    comments: Mapped[str | None] = mapped_column(Text, nullable=True)
    review_date: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


# Composite index for the most common query: latest records for a user
Index("ix_symptoms_user_created", SymptomRecord.user_id, SymptomRecord.created_at)
Index("ix_predictions_user_created", Prediction.user_id, Prediction.created_at)
Index("ix_reports_user_created", Report.user_id, Report.created_at)
Index("ix_audit_user_timestamp", AuditLog.user_id, AuditLog.timestamp)
Index("ix_doctor_notes_patient", DoctorNote.patient_id, DoctorNote.created_at)
Index("ix_voice_user_created", VoiceMessage.user_id, VoiceMessage.created_at)
Index("ix_medical_reports_user_uploaded", MedicalReport.user_id, MedicalReport.uploaded_at)
Index("ix_medical_reports_type", MedicalReport.report_type, MedicalReport.uploaded_at)
Index("ix_ai_operation_logs_created", AiOperationLog.created_at)
Index("ix_ai_operation_logs_kind_created", AiOperationLog.request_kind, AiOperationLog.created_at)

# 8.0 §33: purposeful composite indexes for the clinical data layer
Index("ix_history_patient_category", MedicalHistory.patient_id, MedicalHistory.category)
Index("ix_occurrences_patient_symptom", SymptomOccurrence.patient_id, SymptomOccurrence.canonical_symptom, SymptomOccurrence.created_at)
Index("ix_observations_patient_specialty", ReportObservation.patient_id, ReportObservation.specialty_code)
Index("ix_observations_parameter", ReportObservation.parameter_code, ReportObservation.report_id)
Index("ix_measurements_patient_time", ClinicalMeasurement.patient_id, ClinicalMeasurement.observed_at)
Index("ix_sections_report_order", ReportSection.report_id, ReportSection.section_order)
Index("ix_chunks_source", KnowledgeChunk.source_id)
Index("ix_prediction_evidence_prediction", PredictionEvidence.prediction_id)
Index("ix_alerts_patient_created", Alert.patient_id, Alert.created_at)
Index("ix_knowledge_specialty", Specialty.code)


# ------------------------------------------------------------------
# Safe schema migration (dialect-aware ADD COLUMN - never destroys data)
# ------------------------------------------------------------------

def _column_exists(conn, table: str, column: str) -> bool:
    """Return whether a column exists, independent of the SQL dialect."""
    inspector = inspect(conn)
    if not inspector.has_table(table):
        return False
    return any(col["name"] == column for col in inspector.get_columns(table))


def _table_exists(conn, table: str) -> bool:
    """Return whether a table exists, independent of the SQL dialect."""
    return inspect(conn).has_table(table)


# ----------------------------------------------------------------------
# MediMind 12.0 - guided assessment sessions
# ----------------------------------------------------------------------

STAGE_SYMPTOMS = "SYMPTOMS"
STAGE_QUESTIONS = "QUESTIONS"
STAGE_REPORTS = "REPORTS"
STAGE_REVIEW = "REVIEW"
STAGE_ASSESSMENT = "ASSESSMENT"


# ----------------------------------------------------------------------
# MediMind 13.8 - structured disease profile sections.
#
# The 20-field disease knowledge model needs narrative fields that do not fit
# a symptom/finding/test row: early versus advanced presentation, typical
# duration and progression, age considerations, environmental/travel
# exposures, and documented contradictory findings. Each section is stored
# separately so it carries its own source, evidence quality and review state,
# and so a missing section is visible as a gap instead of being silently
# absent. Nothing here is auto-generated.
# ----------------------------------------------------------------------

SIGNIFICANCE_HIGHLY_DISCRIMINATING = "HIGHLY_DISCRIMINATING"
SIGNIFICANCE_CHARACTERISTIC = "CHARACTERISTIC"
SIGNIFICANCE_COMMON = "COMMON"
SIGNIFICANCE_ASSOCIATED = "ASSOCIATED"
SIGNIFICANCE_POSSIBLE = "POSSIBLE"
SIGNIFICANCE_CONTRADICTING = "CONTRADICTING"
SIGNIFICANCE_LEVELS = (
    SIGNIFICANCE_HIGHLY_DISCRIMINATING, SIGNIFICANCE_CHARACTERISTIC,
    SIGNIFICANCE_COMMON, SIGNIFICANCE_ASSOCIATED, SIGNIFICANCE_POSSIBLE,
    SIGNIFICANCE_CONTRADICTING,
)
CHARACTERISTIC_SIGNIFICANCES = (
    SIGNIFICANCE_HIGHLY_DISCRIMINATING, SIGNIFICANCE_CHARACTERISTIC,
    SIGNIFICANCE_COMMON,
)

STAGE_EARLY = "EARLY"
STAGE_ESTABLISHED = "ESTABLISHED"
STAGE_ADVANCED = "ADVANCED"
STAGE_ANY = "ANY"
STAGES = (STAGE_EARLY, STAGE_ESTABLISHED, STAGE_ADVANCED, STAGE_ANY)

EVIDENCE_QUALITY_GUIDELINE = "GUIDELINE_RECOMMENDATION"
EVIDENCE_QUALITY_REVIEW = "SYSTEMATIC_REVIEW"
EVIDENCE_QUALITY_OBSERVATIONAL = "OBSERVATIONAL"
EVIDENCE_QUALITY_CONSENSUS = "EXPERT_CONSENSUS"
EVIDENCE_QUALITY_EDUCATION = "PATIENT_EDUCATION"
EVIDENCE_QUALITIES = (
    EVIDENCE_QUALITY_GUIDELINE, EVIDENCE_QUALITY_REVIEW,
    EVIDENCE_QUALITY_OBSERVATIONAL, EVIDENCE_QUALITY_CONSENSUS,
    EVIDENCE_QUALITY_EDUCATION,
)

SECTION_EARLY_SYMPTOMS = "EARLY_SYMPTOMS"
SECTION_ADVANCED_SYMPTOMS = "ADVANCED_SYMPTOMS"
SECTION_DURATION_PROGRESSION = "DURATION_PROGRESSION"
SECTION_AGE_CONSIDERATIONS = "AGE_CONSIDERATIONS"
SECTION_EXPOSURES = "EXPOSURES"
SECTION_CONTRADICTORY_FINDINGS = "CONTRADICTORY_FINDINGS"
PROFILE_SECTION_KEYS = (
    SECTION_EARLY_SYMPTOMS, SECTION_ADVANCED_SYMPTOMS,
    SECTION_DURATION_PROGRESSION, SECTION_AGE_CONSIDERATIONS,
    SECTION_EXPOSURES, SECTION_CONTRADICTORY_FINDINGS,
)


class DiseaseProfileSection(Base):
    """One provenanced, reviewable section of a disease profile."""

    __tablename__ = "disease_profile_sections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    disease_id: Mapped[int] = mapped_column(
        ForeignKey("diseases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    section_key: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    # JSON list for symptom/exposure/contradiction sections; JSON object with
    # a "summary" string for narrative sections. Never free-text HTML.
    content_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("clinical_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    evidence_quality: Mapped[str | None] = mapped_column(String(30), nullable=True)
    review_status: Mapped[str | None] = mapped_column(
        String(20), nullable=True, default=RULE_REVIEW_PENDING,
        server_default=RULE_REVIEW_PENDING, index=True,
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )

    __table_args__ = (
        UniqueConstraint("disease_id", "section_key",
                         name="uq_disease_profile_section"),
    )


class AssessmentSession(Base):
    """One resumable, multi-stage patient assessment (12.0).

    The session stores the structured state only: the symptoms the patient
    entered, the follow-up answers (skipped questions are recorded separately
    and never as negatives), a snapshot of any linked report's extracted
    findings, and the final gated assessment. The uploaded document itself
    stays in medical_reports under its own access rules - this row only
    references it, so nothing sensitive is duplicated.

    Access is owner-only. Another patient, a doctor or an admin receives the
    same 404 as a non-existent session, so the id cannot be used to probe.
    """

    __tablename__ = "assessment_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(36), nullable=False, unique=True, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # SYMPTOMS | QUESTIONS | REPORTS | REVIEW | ASSESSMENT
    stage: Mapped[str] = mapped_column(
        String(20), nullable=False, default=STAGE_QUESTIONS,
        server_default=STAGE_QUESTIONS, index=True,
    )
    # Completed ordinary follow-up rounds (max two, six questions each).
    question_round: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    symptoms_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="[]", server_default="[]"
    )
    context_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="{}", server_default="{}"
    )
    answers_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="{}", server_default="{}"
    )
    skipped_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="[]", server_default="[]"
    )
    # Extracted report snapshot + whether the patient confirmed it as theirs.
    report_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The final gate block shown to the patient (never a raw model output).
    assessment_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    engine_version: Mapped[str] = mapped_column(
        String(40), nullable=False, default="assessment-12.0",
        server_default="assessment-12.0",
    )
    prediction_id: Mapped[int | None] = mapped_column(
        ForeignKey("predictions.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    user: Mapped["User"] = relationship(foreign_keys=[user_id])


def run_safe_migrations() -> list[str]:
    """Add columns/tables introduced after 3.0 without touching existing data.

    Uses SQLite ``ALTER TABLE ... ADD COLUMN`` (supported) with defaults so
    every pre-existing row is automatically backfilled. New tables are
    created by ``create_all``. Safe to call repeatedly (idempotent).
    """
    applied: list[str] = []
    # Resolve the engine at call time (tests may swap connection.engine)
    with connection.engine.begin() as conn:
        # PostgreSQL needs TIMESTAMPTZ for model columns declared with
        # DateTime(timezone=True). SQLite keeps its existing TIMESTAMP form.
        timestamp_type = (
            "TIMESTAMP WITH TIME ZONE"
            if conn.dialect.name == "postgresql"
            else "TIMESTAMP"
        )
        if _table_exists(conn, "users") and not _column_exists(conn, "users", "role"):
            conn.execute(
                text("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'PATIENT'")
            )
            applied.append("users.role")

        # MediMind 9.4: clinical reviewer qualification (additive only)
        if _table_exists(conn, "users"):
            if not _column_exists(conn, "users", "clinical_credential"):
                conn.execute(text("ALTER TABLE users ADD COLUMN clinical_credential VARCHAR(160)"))
                applied.append("users.clinical_credential")
            if not _column_exists(conn, "users", "clinical_reviewer_verified"):
                conn.execute(
                    text("ALTER TABLE users ADD COLUMN clinical_reviewer_verified "
                         "BOOLEAN NOT NULL DEFAULT FALSE")
                )
                applied.append("users.clinical_reviewer_verified")
            if not _column_exists(conn, "users", "clinical_reviewer_verified_at"):
                conn.execute(
                    text(
                        "ALTER TABLE users ADD COLUMN clinical_reviewer_verified_at "
                        f"{timestamp_type}"
                    )
                )
                applied.append("users.clinical_reviewer_verified_at")
            if not _column_exists(conn, "users", "clinical_reviewer_verified_by"):
                conn.execute(
                    text("ALTER TABLE users ADD COLUMN clinical_reviewer_verified_by INTEGER")
                )
                applied.append("users.clinical_reviewer_verified_by")

        if _table_exists(conn, "predictions"):
            if not _column_exists(conn, "predictions", "review_status"):
                conn.execute(
                    text(
                        "ALTER TABLE predictions ADD COLUMN review_status VARCHAR(20) "
                        "NOT NULL DEFAULT 'PENDING'"
                    )
                )
                applied.append("predictions.review_status")
            if not _column_exists(conn, "predictions", "reviewed_by"):
                conn.execute(text("ALTER TABLE predictions ADD COLUMN reviewed_by INTEGER"))
                applied.append("predictions.reviewed_by")
            if not _column_exists(conn, "predictions", "reviewed_at"):
                conn.execute(text(
                    f"ALTER TABLE predictions ADD COLUMN reviewed_at {timestamp_type}"
                ))
                applied.append("predictions.reviewed_at")

        if _table_exists(conn, "users"):
            if not _column_exists(conn, "users", "preferred_language"):
                conn.execute(
                    text("ALTER TABLE users ADD COLUMN preferred_language VARCHAR(8) NOT NULL DEFAULT 'en'")
                )
                applied.append("users.preferred_language")
            if not _column_exists(conn, "users", "voice_enabled"):
                conn.execute(
                    text("ALTER TABLE users ADD COLUMN voice_enabled BOOLEAN NOT NULL DEFAULT FALSE")
                )
                applied.append("users.voice_enabled")
            if not _column_exists(conn, "users", "auto_speak"):
                conn.execute(
                    text("ALTER TABLE users ADD COLUMN auto_speak BOOLEAN NOT NULL DEFAULT FALSE")
                )
                applied.append("users.auto_speak")
            if not _column_exists(conn, "users", "save_voice_messages"):
                conn.execute(
                    text("ALTER TABLE users ADD COLUMN save_voice_messages BOOLEAN NOT NULL DEFAULT FALSE")
                )
                applied.append("users.save_voice_messages")
            if not _column_exists(conn, "users", "speech_rate"):
                conn.execute(
                    text("ALTER TABLE users ADD COLUMN speech_rate FLOAT NOT NULL DEFAULT 1.0")
                )
                applied.append("users.speech_rate")

        # MediMind 6.0: alerts may reference a medical report (medical_reports
        # itself is a NEW table, created by create_all - only the alert column
        # needs a safe migration for databases created before 6.0).
        if _table_exists(conn, "alerts") and not _column_exists(conn, "alerts", "medical_report_id"):
            conn.execute(text("ALTER TABLE alerts ADD COLUMN medical_report_id INTEGER"))
            applied.append("alerts.medical_report_id")

        if _table_exists(conn, "monitoring_records") and not _column_exists(
            conn, "monitoring_records", "medical_report_id"
        ):
            conn.execute(text("ALTER TABLE monitoring_records ADD COLUMN medical_report_id INTEGER"))
            applied.append("monitoring_records.medical_report_id")

        # MediMind 8.0 - clinical data layer (§3-§33). ADD COLUMN only;
        # new tables are created by create_all above.
        if _table_exists(conn, "medical_reports"):
            if not _column_exists(conn, "medical_reports", "file_hash"):
                conn.execute(text("ALTER TABLE medical_reports ADD COLUMN file_hash VARCHAR(80)"))
                applied.append("medical_reports.file_hash")
            if not _column_exists(conn, "medical_reports", "deleted_at"):
                conn.execute(text(
                    f"ALTER TABLE medical_reports ADD COLUMN deleted_at {timestamp_type}"
                ))
                applied.append("medical_reports.deleted_at")

        if _table_exists(conn, "alerts"):
            if not _column_exists(conn, "alerts", "source_record_id"):
                conn.execute(text("ALTER TABLE alerts ADD COLUMN source_record_id INTEGER"))
                applied.append("alerts.source_record_id")
            if not _column_exists(conn, "alerts", "rule_code"):
                conn.execute(text("ALTER TABLE alerts ADD COLUMN rule_code VARCHAR(80)"))
                applied.append("alerts.rule_code")
            if not _column_exists(conn, "alerts", "rule_version"):
                conn.execute(text("ALTER TABLE alerts ADD COLUMN rule_version VARCHAR(40)"))
                applied.append("alerts.rule_version")

        if _table_exists(conn, "predictions") and not _column_exists(conn, "predictions", "model_version_id"):
            conn.execute(text("ALTER TABLE predictions ADD COLUMN model_version_id INTEGER"))
            applied.append("predictions.model_version_id")

        if _table_exists(conn, "model_versions") and not _column_exists(conn, "model_versions", "model_name"):
            conn.execute(text("ALTER TABLE model_versions ADD COLUMN model_name VARCHAR(120)"))
            applied.append("model_versions.model_name")
        if _table_exists(conn, "model_versions") and not _column_exists(conn, "model_versions", "dataset_id"):
            conn.execute(text("ALTER TABLE model_versions ADD COLUMN dataset_id INTEGER"))
            applied.append("model_versions.dataset_id")
        if _table_exists(conn, "model_versions") and not _column_exists(conn, "model_versions", "training_date"):
            conn.execute(text(
                f"ALTER TABLE model_versions ADD COLUMN training_date {timestamp_type}"
            ))
            applied.append("model_versions.training_date")
        if _table_exists(conn, "model_versions") and not _column_exists(conn, "model_versions", "artifact_path"):
            conn.execute(text("ALTER TABLE model_versions ADD COLUMN artifact_path VARCHAR(300)"))
            applied.append("model_versions.artifact_path")

        # MediMind 9.1 - structured disease knowledge + symptom concept
        # metadata. ADD COLUMN only, all nullable (no rewrite, no defaults
        # that would imply curated data).
        if _table_exists(conn, "diseases"):
            for col in ("causes_json", "prevention_json", "monitoring_json",
                        "red_flags_json"):
                if not _column_exists(conn, "diseases", col):
                    conn.execute(text(f"ALTER TABLE diseases ADD COLUMN {col} TEXT"))
                    applied.append(f"diseases.{col}")

        if _table_exists(conn, "symptom_dictionary"):
            for col, ddl in (
                ("common_names_json", "TEXT"),
                ("medical_term", "VARCHAR(160)"),
                ("misspellings_json", "TEXT"),
                ("body_system", "VARCHAR(40)"),
                ("body_location", "VARCHAR(80)"),
                ("severity_hint", "VARCHAR(40)"),
                ("duration_hint", "VARCHAR(60)"),
                ("frequency_hint", "VARCHAR(40)"),
                ("related_json", "TEXT"),
                ("red_flag", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ):
                if not _column_exists(conn, "symptom_dictionary", col):
                    conn.execute(text(
                        f"ALTER TABLE symptom_dictionary ADD COLUMN {col} {ddl}"))
                    applied.append(f"symptom_dictionary.{col}")

        # MediMind 9.0 - clinical knowledge layer (§11): parameter catalog
        # gains allowed-units/reference-context/source columns.
        if _table_exists(conn, "clinical_parameters"):
            for col, ddl in (
                ("allowed_units_json", "TEXT"),
                ("reference_context", "TEXT"),
                ("source_id", "INTEGER"),
                ("source_version", "VARCHAR(60)"),
            ):
                if not _column_exists(conn, "clinical_parameters", col):
                    conn.execute(text(f"ALTER TABLE clinical_parameters ADD COLUMN {col} {ddl}"))
                    applied.append(f"clinical_parameters.{col}")

        # MediMind 10.0 - evidence-based clinical intelligence. ADD COLUMN only;
        # disease_discriminators is a NEW table created by create_all.
        if _table_exists(conn, "diseases"):
            for col, ddl in (
                ("profile_status", "VARCHAR(20) NOT NULL DEFAULT 'PENDING_REVIEW'"),
                ("profile_reviewed_by", "INTEGER"),
                ("profile_reviewed_at", timestamp_type),
            ):
                if not _column_exists(conn, "diseases", col):
                    conn.execute(text(f"ALTER TABLE diseases ADD COLUMN {col} {ddl}"))
                    applied.append(f"diseases.{col}")

        if _table_exists(conn, "disease_tests"):
            for col, ddl in (
                ("clinical_context", "TEXT"),
                ("timing_window", "VARCHAR(200)"),
                ("positive_interpretation", "TEXT"),
                ("negative_limitation", "TEXT"),
                ("review_status", "VARCHAR(20) DEFAULT 'PENDING_REVIEW'"),
                ("test_key", "VARCHAR(60)"),
            ):
                if not _column_exists(conn, "disease_tests", col):
                    conn.execute(text(f"ALTER TABLE disease_tests ADD COLUMN {col} {ddl}"))
                    applied.append(f"disease_tests.{col}")

        # MediMind 11.0 - measured profile completeness + richer test
        # interpretation + rule version. ADD COLUMN only, all nullable or
        # defaulted (no rewrite of existing curated content).
        if _table_exists(conn, "diseases"):
            for col, ddl in (
                ("profile_completeness", "FLOAT"),
                ("profile_gaps_json", "TEXT"),
            ):
                if not _column_exists(conn, "diseases", col):
                    conn.execute(text(f"ALTER TABLE diseases ADD COLUMN {col} {ddl}"))
                    applied.append(f"diseases.{col}")

        if _table_exists(conn, "disease_tests"):
            for col, ddl in (
                ("negative_interpretation", "TEXT"),
                ("factors_affecting", "TEXT"),
            ):
                if not _column_exists(conn, "disease_tests", col):
                    conn.execute(text(f"ALTER TABLE disease_tests ADD COLUMN {col} {ddl}"))
                    applied.append(f"disease_tests.{col}")

        if _table_exists(conn, "disease_discriminators") and not _column_exists(
                conn, "disease_discriminators", "version"):
            conn.execute(text(
                "ALTER TABLE disease_discriminators ADD COLUMN version VARCHAR(20) "
                "NOT NULL DEFAULT '1.0'"))
            applied.append("disease_discriminators.version")

        # MediMind 13.8 - structured symptom-disease relationship metadata.
        # ADD COLUMN only; existing curated relationships are backfilled by
        # clinical_seed_13_8 (significance derived from the stored relationship
        # type, never invented). disease_profile_sections is a NEW table
        # created by create_all.
        if _table_exists(conn, "disease_symptoms"):
            for col, ddl in (
                ("clinical_significance", "VARCHAR(40)"),
                ("evidence_category", "VARCHAR(40)"),
                ("direction", "VARCHAR(20)"),
                ("evidence_quality", "VARCHAR(30)"),
                ("review_status", "VARCHAR(20) DEFAULT 'PENDING_REVIEW'"),
                ("symptom_id", "INTEGER"),
                ("stage", "VARCHAR(20)"),
                ("source_date", "VARCHAR(20)"),
            ):
                if not _column_exists(conn, "disease_symptoms", col):
                    conn.execute(text(
                        f"ALTER TABLE disease_symptoms ADD COLUMN {col} {ddl}"))
                    applied.append(f"disease_symptoms.{col}")

        if applied:
            conn.commit()
    return applied
