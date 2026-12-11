"""
PayGuardX - SQLAlchemy Database Layer (MySQL)
Defines relational tables, indexes, foreign keys, and session helpers.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Generator, Optional

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Session, relationship, sessionmaker

from config import Config


def utc_now_naive() -> datetime:
    """UTC timestamp without tzinfo for consistent MySQL DATETIME storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(160), nullable=False, unique=True)
    phone_number = Column(String(20), nullable=False, unique=True, index=True)
    upi_id = Column(String(120), nullable=False, unique=True, index=True)
    password_hash = Column(String(255), nullable=False)
    tx_pin_hash = Column(String(255), nullable=False)
    balance = Column(Numeric(14, 2), nullable=False, default=50000.00)
    home_city = Column(String(80), nullable=False, default="Karimnagar")
    home_state = Column(String(80), nullable=False, default="Telangana")
    home_country = Column(String(80), nullable=False, default="India")
    role = Column(Enum("CUSTOMER", "DEVELOPER", name="user_role_enum"), nullable=False, default="CUSTOMER")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=utc_now_naive)
    updated_at = Column(DateTime, nullable=False, default=utc_now_naive, onupdate=utc_now_naive)

    beneficiaries = relationship("Beneficiary", back_populates="user", cascade="all, delete-orphan")
    transactions = relationship("Transaction", back_populates="user", cascade="all, delete-orphan")
    devices = relationship("DeviceHistory", back_populates="user", cascade="all, delete-orphan")
    locations = relationship("LocationHistory", back_populates="user", cascade="all, delete-orphan")
    behaviour_profile = relationship("BehaviourProfile", back_populates="user", uselist=False, cascade="all, delete-orphan")
    alerts = relationship("FraudAlert", back_populates="user", cascade="all, delete-orphan")

    def to_safe_dict(self) -> dict:
        return {
            "id": int(self.id),
            "full_name": self.full_name,
            "email": self.email,
            "phone_number": self.phone_number,
            "upi_id": self.upi_id,
            "balance": float(self.balance),
            "home_city": self.home_city,
            "home_state": self.home_state,
            "home_country": self.home_country,
            "role": self.role or "CUSTOMER",
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Beneficiary(Base):
    __tablename__ = "beneficiaries"
    __table_args__ = (
        UniqueConstraint("user_id", "upi_id", name="uq_user_beneficiary_upi"),
        Index("idx_beneficiaries_user", "user_id"),
    )

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    user_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(120), nullable=False)
    upi_id = Column(String(120), nullable=False)
    phone_number = Column(String(20), nullable=True)
    bank_account = Column(String(40), nullable=True)
    beneficiary_type = Column(Enum("PERSON", "MERCHANT", name="beneficiary_type_enum"), nullable=False, default="PERSON")
    trust_status = Column(Enum("NEW", "ESTABLISHED", "TRUSTED", "FLAGGED", name="trust_status_enum"), nullable=False, default="NEW")
    successful_tx_count = Column(Integer, nullable=False, default=0)
    total_transferred = Column(Numeric(14, 2), nullable=False, default=0.00)
    last_tx_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now_naive)
    updated_at = Column(DateTime, nullable=False, default=utc_now_naive, onupdate=utc_now_naive)

    user = relationship("User", back_populates="beneficiaries")

    def to_dict(self) -> dict:
        return {
            "id": int(self.id),
            "name": self.name,
            "upi_id": self.upi_id,
            "phone_number": self.phone_number,
            "bank_account": self.bank_account,
            "beneficiary_type": self.beneficiary_type,
            "trust_status": self.trust_status,
            "successful_tx_count": int(self.successful_tx_count),
            "total_transferred": float(self.total_transferred),
            "last_tx_at": self.last_tx_at.isoformat() if self.last_tx_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Transaction(Base):
    __tablename__ = "transactions"
    __table_args__ = (
        Index("idx_tx_user_created", "user_id", "created_at"),
        Index("idx_tx_status", "status"),
        Index("idx_tx_risk_level", "risk_level"),
    )

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    tx_reference = Column(String(40), nullable=False, unique=True)
    idempotency_key = Column(String(80), nullable=False, unique=True)
    analysis_id = Column(String(64), nullable=True, unique=True)
    user_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    beneficiary_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("beneficiaries.id", ondelete="SET NULL"), nullable=True)
    receiver_name = Column(String(120), nullable=False)
    receiver_upi = Column(String(120), nullable=False)
    tx_type = Column(Enum("TRANSFER", "PAYMENT", "CASH_OUT", "CASH_IN", "DEBIT", name="tx_type_enum"), nullable=False, default="TRANSFER")
    amount = Column(Numeric(14, 2), nullable=False)
    old_balance_orig = Column(Numeric(14, 2), nullable=False)
    new_balance_orig = Column(Numeric(14, 2), nullable=False)
    device_label = Column(String(120), nullable=True)
    device_fingerprint_hash = Column(String(128), nullable=True)
    location_label = Column(String(120), nullable=True)
    location_source = Column(String(32), nullable=True)
    location_accuracy_m = Column(Float, nullable=True)
    is_simulated_context = Column(Boolean, nullable=False, default=False)
    simulated_hour = Column(Integer, nullable=True)
    tx_hour_local = Column(Integer, nullable=True)
    timezone_name = Column(String(64), nullable=True)
    telemetry_metadata_json = Column(JSON, nullable=True)
    xgb_fraud_prob = Column(Numeric(7, 6), nullable=False, default=0.0)
    iso_anomaly_score = Column(Numeric(6, 2), nullable=False, default=0.0)
    behaviour_score = Column(Numeric(6, 2), nullable=False, default=0.0)
    location_device_score = Column(Numeric(6, 2), nullable=False, default=0.0)
    beneficiary_score = Column(Numeric(6, 2), nullable=False, default=0.0)
    velocity_score = Column(Numeric(6, 2), nullable=False, default=0.0)
    risk_score = Column(Numeric(6, 2), nullable=False, default=0.0)
    risk_level = Column(
        Enum("LOW RISK", "MEDIUM RISK", "HIGH RISK", "VERY HIGH RISK", name="risk_level_enum"),
        nullable=False,
        default="LOW RISK",
    )
    recommended_action = Column(
        Enum(
            "ALLOW",
            "ADDITIONAL_VERIFICATION",
            "STRONG_VERIFICATION",
            "MANUAL_REVIEW_OR_STRONG_VERIFICATION",
            name="rec_action_enum",
        ),
        nullable=False,
        default="ALLOW",
    )
    status = Column(
        Enum("SUCCESS", "PENDING_VERIFICATION", "UNDER_REVIEW", "BLOCKED", "FAILED", name="tx_status_enum"),
        nullable=False,
        default="PENDING_VERIFICATION",
    )
    explanation_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now_naive)
    completed_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="transactions")

    def to_dict(self) -> dict:
        return {
            "id": int(self.id),
            "tx_reference": self.tx_reference,
            "idempotency_key": self.idempotency_key,
            "analysis_id": self.analysis_id,
            "beneficiary_id": int(self.beneficiary_id) if self.beneficiary_id is not None else None,
            "receiver_name": self.receiver_name,
            "receiver_upi": self.receiver_upi,
            "tx_type": self.tx_type,
            "amount": float(self.amount),
            "old_balance_orig": float(self.old_balance_orig),
            "new_balance_orig": float(self.new_balance_orig),
            "device_label": self.device_label,
            "location_label": self.location_label,
            "location_source": self.location_source,
            "location_accuracy_m": self.location_accuracy_m,
            "is_simulated_context": bool(self.is_simulated_context),
            "tx_hour_local": self.tx_hour_local if self.tx_hour_local is not None else self.simulated_hour,
            "timezone_name": self.timezone_name,
            "xgb_fraud_prob": float(self.xgb_fraud_prob),
            "iso_anomaly_score": float(self.iso_anomaly_score),
            "behaviour_score": float(self.behaviour_score),
            "location_device_score": float(self.location_device_score),
            "beneficiary_score": float(self.beneficiary_score),
            "velocity_score": float(self.velocity_score),
            "risk_score": float(self.risk_score),
            "risk_level": self.risk_level,
            "recommended_action": self.recommended_action,
            "status": self.status,
            "explanation": self.explanation_json or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }


class DeviceHistory(Base):
    __tablename__ = "device_history"
    __table_args__ = (
        UniqueConstraint("user_id", "device_fingerprint", name="uq_user_device_fp"),
        Index("idx_device_user", "user_id"),
    )

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    user_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_fingerprint = Column(String(128), nullable=False)
    device_label = Column(String(120), nullable=False)
    device_type = Column(Enum("MOBILE", "LAPTOP", "DESKTOP", "OTHER", name="device_type_enum"), nullable=False, default="MOBILE")
    os_browser = Column(String(160), nullable=True)
    is_trusted = Column(Boolean, nullable=False, default=False)
    is_simulated = Column(Boolean, nullable=False, default=False)
    first_seen_at = Column(DateTime, nullable=False, default=utc_now_naive)
    last_seen_at = Column(DateTime, nullable=False, default=utc_now_naive)

    user = relationship("User", back_populates="devices")

    def to_dict(self) -> dict:
        return {
            "id": int(self.id),
            "device_fingerprint_masked": f"...{self.device_fingerprint[-8:]}" if self.device_fingerprint else "",
            "device_label": self.device_label,
            "device_type": self.device_type,
            "os_browser": self.os_browser,
            "is_trusted": bool(self.is_trusted),
            "is_simulated": bool(self.is_simulated),
            "first_seen_at": self.first_seen_at.isoformat() if self.first_seen_at else None,
            "last_seen_at": self.last_seen_at.isoformat() if self.last_seen_at else None,
        }


class LocationHistory(Base):
    __tablename__ = "location_history"
    __table_args__ = (Index("idx_loc_user_time", "user_id", "observed_at"),)

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    user_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    city = Column(String(80), nullable=True)
    state = Column(String(80), nullable=True)
    country = Column(String(80), nullable=True)
    latitude = Column(Numeric(9, 6), nullable=True)
    longitude = Column(Numeric(9, 6), nullable=True)
    accuracy_meters = Column(Float, nullable=True)
    telemetry_status = Column(String(40), nullable=True)
    ip_address = Column(String(64), nullable=True)
    is_vpn_suspected = Column(Boolean, nullable=False, default=False)
    source_type = Column(
        Enum("GPS", "IP_APPROX", "USER_PROVIDED", "SIMULATED", "UNAVAILABLE", name="loc_source_enum"),
        nullable=False,
        default="GPS",
    )
    observed_at = Column(DateTime, nullable=False, default=utc_now_naive)

    user = relationship("User", back_populates="locations")

    def to_dict(self) -> dict:
        return {
            "id": int(self.id),
            "city": self.city,
            "state": self.state,
            "country": self.country,
            "accuracy_meters": self.accuracy_meters,
            "telemetry_status": self.telemetry_status,
            "is_vpn_suspected": bool(self.is_vpn_suspected),
            "source_type": self.source_type,
            "observed_at": self.observed_at.isoformat() if self.observed_at else None,
        }


class BehaviourProfile(Base):
    __tablename__ = "behaviour_profiles"

    user_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    tx_count = Column(Integer, nullable=False, default=0)
    avg_amount = Column(Numeric(14, 2), nullable=False, default=0.00)
    std_amount = Column(Numeric(14, 2), nullable=False, default=0.00)
    max_usual_amount = Column(Numeric(14, 2), nullable=False, default=0.00)
    avg_daily_tx = Column(Numeric(8, 2), nullable=False, default=0.00)
    typical_hours_json = Column(JSON, nullable=True)
    preferred_types_json = Column(JSON, nullable=True)
    suspicious_tx_count = Column(Integer, nullable=False, default=0)
    updated_at = Column(DateTime, nullable=False, default=utc_now_naive, onupdate=utc_now_naive)

    user = relationship("User", back_populates="behaviour_profile")

    def to_dict(self) -> dict:
        return {
            "user_id": int(self.user_id),
            "tx_count": int(self.tx_count),
            "avg_amount": float(self.avg_amount),
            "std_amount": float(self.std_amount),
            "max_usual_amount": float(self.max_usual_amount),
            "avg_daily_tx": float(self.avg_daily_tx),
            "typical_hours": self.typical_hours_json or {},
            "preferred_types": self.preferred_types_json or {},
            "suspicious_tx_count": int(self.suspicious_tx_count),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class FraudAlert(Base):
    __tablename__ = "fraud_alerts"
    __table_args__ = (
        Index("idx_alerts_user_status", "user_id", "status"),
        Index("idx_alerts_created", "created_at"),
    )

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    user_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    transaction_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False)
    severity = Column(Enum("LOW", "MEDIUM", "HIGH", "CRITICAL", name="alert_sev_enum"), nullable=False, default="MEDIUM")
    alert_type = Column(String(60), nullable=False)
    title = Column(String(160), nullable=False)
    description = Column(Text, nullable=False)
    status = Column(Enum("OPEN", "VERIFIED_SAFE", "DISMISSED", "CONFIRMED_FRAUD", name="alert_status_enum"), nullable=False, default="OPEN")
    created_at = Column(DateTime, nullable=False, default=utc_now_naive)
    resolved_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="alerts")

    def to_dict(self) -> dict:
        return {
            "id": int(self.id),
            "transaction_id": int(self.transaction_id),
            "severity": self.severity,
            "alert_type": self.alert_type,
            "title": self.title,
            "description": self.description,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }


class VerificationLog(Base):
    __tablename__ = "verification_logs"
    __table_args__ = (
        Index("idx_verif_tx", "transaction_id"),
        Index("idx_verif_user_status", "user_id", "status"),
    )

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    challenge_id = Column(String(64), nullable=False, unique=True)
    user_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    transaction_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False)
    challenge_type = Column(Enum("OTP_OR_PIN", "STRONG_VERIFICATION", "MANUAL_REVIEW", name="challenge_type_enum"), nullable=False, default="OTP_OR_PIN")
    otp_hash = Column(String(255), nullable=False)
    attempts = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    expires_at = Column(DateTime, nullable=False)
    status = Column(Enum("PENDING", "PASSED", "FAILED", "EXPIRED", name="verif_status_enum"), nullable=False, default="PENDING")
    verified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now_naive)


class AnalysisSnapshot(Base):
    """Short-lived snapshot binding analyzed telemetry & context to confirmation."""

    __tablename__ = "analysis_snapshots"
    __table_args__ = (Index("idx_snap_user_exp", "user_id", "expires_at"),)

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    analysis_id = Column(String(64), nullable=False, unique=True)
    user_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    beneficiary_id = Column(BigInteger().with_variant(Integer, "sqlite"), ForeignKey("beneficiaries.id", ondelete="SET NULL"), nullable=True)
    receiver_name = Column(String(120), nullable=False)
    receiver_upi = Column(String(120), nullable=False)
    tx_type = Column(Enum("TRANSFER", "PAYMENT", "CASH_OUT", "CASH_IN", "DEBIT", name="snap_tx_type_enum"), nullable=False, default="TRANSFER")
    amount = Column(Numeric(14, 2), nullable=False)
    server_timestamp_utc = Column(DateTime, nullable=False)
    local_hour = Column(Integer, nullable=False)
    timezone_name = Column(String(64), nullable=False)
    device_fingerprint_hash = Column(String(128), nullable=False)
    device_type = Column(Enum("MOBILE", "LAPTOP", "DESKTOP", "OTHER", name="snap_device_type_enum"), nullable=False, default="OTHER")
    device_label = Column(String(120), nullable=False)
    os_browser = Column(String(160), nullable=True)
    gps_lat = Column(Numeric(9, 6), nullable=True)
    gps_lng = Column(Numeric(9, 6), nullable=True)
    gps_accuracy_m = Column(Float, nullable=True)
    gps_status = Column(String(40), nullable=False)
    resolved_city = Column(String(80), nullable=True)
    resolved_state = Column(String(80), nullable=True)
    resolved_country = Column(String(80), nullable=True)
    location_source = Column(String(32), nullable=False)
    telemetry_json = Column(JSON, nullable=True)
    analysis_result_json = Column(JSON, nullable=True)
    is_consumed = Column(Boolean, nullable=False, default=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, nullable=False, default=utc_now_naive)


class DatabaseManager:
    """Manages SQLAlchemy engine and scoped sessions."""

    def __init__(self, database_uri: Optional[str] = None):
        self.database_uri = database_uri or Config.get_database_uri()
        kwargs = {"pool_pre_ping": True, "future": True}
        if not self.database_uri.startswith("sqlite"):
            kwargs["pool_recycle"] = 1800
            kwargs["pool_size"] = 5
            kwargs["max_overflow"] = 10
        self.engine = create_engine(self.database_uri, **kwargs)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False)

    def init_tables(self) -> None:
        Base.metadata.create_all(bind=self.engine)

    def check_connection(self) -> bool:
        with self.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True

    @contextmanager
    def session_scope(self) -> Generator[Session, None, None]:
        session = self.SessionLocal()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="PayGuardX MySQL Database Utility")
    parser.add_argument("--init", action="store_true", help="Create missing tables in configured MySQL database")
    parser.add_argument("--check", action="store_true", help="Test MySQL connectivity")
    parser.add_argument("--grant-dev", metavar="EMAIL", help="Grant DEVELOPER role to an existing user email")
    args = parser.parse_args()

    mgr = DatabaseManager()
    if args.check:
        mgr.check_connection()
        print("MySQL connection successful.")
    if args.init:
        mgr.init_tables()
        print("PayGuardX tables initialized in MySQL.")
    if args.grant_dev:
        with mgr.session_scope() as db:
            u = db.query(User).filter(User.email == args.grant_dev.strip().lower()).first()
            if not u:
                print(f"User not found: {args.grant_dev}")
            else:
                u.role = "DEVELOPER"
                print(f"Granted DEVELOPER role to user id={u.id}.")
