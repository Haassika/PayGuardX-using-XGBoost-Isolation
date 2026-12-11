"""
PayGuardX - Main Flask Application & REST API Server
Serves HTML/CSS/Vanilla JS pages and JSON REST APIs backed by MySQL (SQLAlchemy),
automatic browser GPS/device telemetry, server-authoritative timestamps,
short-lived AnalysisSnapshot validation, and the PaySim ML + Contextual Risk Engine.
"""

from __future__ import annotations

import logging
import secrets
import uuid
from datetime import timedelta
from typing import Optional

from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError

from authentication import (
    PIN_RE,
    csrf_protected,
    developer_required_api,
    developer_required_page,
    get_csrf_token,
    get_current_user_id,
    hash_secret,
    login_rate_limiter,
    login_required_api,
    login_required_page,
    register_new_user,
    validate_registration_payload,
    verify_secret,
)
from behavior_analyzer import update_behaviour_profile_after_tx
from beneficiary_analyzer import update_beneficiary_after_success
from config import Config
from database import (
    AnalysisSnapshot,
    BehaviourProfile,
    Beneficiary,
    DatabaseManager,
    DeviceHistory,
    FraudAlert,
    LocationHistory,
    Transaction,
    User,
    VerificationLog,
    utc_now_naive,
)
from location_analyzer import (
    parse_and_validate_device,
    record_location_and_device,
    validate_gps_payload,
)
from risk_engine import RiskEngine, server_time_context

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("payguardx")

VALID_TX_TYPES = {"TRANSFER", "PAYMENT", "CASH_OUT", "CASH_IN", "DEBIT"}


def _customer_safe_analysis_view(analysis: dict) -> dict:
    """Strip raw GPS latitude/longitude coordinates from customer-facing JSON responses."""
    loc_dev = analysis["context_details"]["location_device"]
    cur_loc = loc_dev["current_location"]
    prev_loc = loc_dev["previous_location"]

    return {
        "server_time": analysis["server_time"],
        "xgboost_fraud_signal": analysis["xgboost_fraud_signal"],
        "isolation_forest_anomaly": analysis["isolation_forest_anomaly"],
        "final_risk_score": analysis["final_risk_score"],
        "risk_level": analysis["risk_level"],
        "recommended_action": analysis["recommended_action"],
        "summary": analysis["summary"],
        "component_scores": analysis["component_scores"],
        "corroborating_signals": analysis["corroborating_signals"],
        "detected_risk_factors": analysis["detected_risk_factors"],
        "context_status": {
            "location_status": cur_loc["status"],
            "location_label": cur_loc["label"],
            "location_source": cur_loc["source_type"],
            "location_confidence": cur_loc["confidence"],
            "travel_status": loc_dev["travel_status"],
            "previous_location_label": prev_loc["label"],
            "device_status": "NEW_DEVICE" if loc_dev["is_new_device"] else ("TRUSTED_DEVICE" if loc_dev["is_trusted_device"] else "RECOGNIZED_DEVICE"),
            "device_label": loc_dev["device_label"],
            "device_type": loc_dev["device_type"],
            "history_tx_count": analysis["context_details"]["behaviour"]["tx_count"],
            "beneficiary_status": analysis["context_details"]["beneficiary"]["trust_status"],
            "velocity_5m": analysis["context_details"]["velocity"]["count_5m"],
        },
    }


def create_app(
    database_uri: Optional[str] = None,
    testing_disable_csrf: bool = False,
    risk_engine: Optional[RiskEngine] = None,
) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = Config.SECRET_KEY
    app.config["SESSION_COOKIE_HTTPONLY"] = Config.SESSION_COOKIE_HTTPONLY
    app.config["SESSION_COOKIE_SAMESITE"] = Config.SESSION_COOKIE_SAMESITE
    app.config["SESSION_COOKIE_SECURE"] = Config.SESSION_COOKIE_SECURE
    app.config["TESTING_DISABLE_CSRF"] = testing_disable_csrf

    db_manager = DatabaseManager(database_uri=database_uri)
    app.extensions["db_manager"] = db_manager
    app.extensions["risk_engine"] = risk_engine or RiskEngine()

    @app.context_processor
    def inject_globals():
        uid = get_current_user_id()
        current_user = None
        if uid is not None:
            try:
                with db_manager.session_scope() as db:
                    u = db.get(User, uid)
                    if u and u.is_active:
                        current_user = u.to_safe_dict()
            except Exception:
                current_user = None
        return {
            "csrf_token": get_csrf_token(),
            "current_user": current_user,
            "simulated_locations": list(Config.SIMULATED_LOCATIONS.keys()),
            "app_name": Config.APP_NAME,
            "dev_testing_enabled": bool(current_user and current_user.get("role") == "DEVELOPER"),
        }

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------
    @app.errorhandler(404)
    def handle_404(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint not found."}), 404
        return redirect(url_for("page_dashboard"))

    @app.errorhandler(500)
    def handle_500(err):
        logger.error("Internal server error on %s", request.path)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return "Internal server error", 500

    # ------------------------------------------------------------------
    # Frontend HTML Pages
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        if get_current_user_id() is not None:
            return redirect(url_for("page_dashboard"))
        return redirect(url_for("page_login"))

    @app.route("/login")
    def page_login():
        if get_current_user_id() is not None:
            return redirect(url_for("page_dashboard"))
        return render_template("login.html", active_page="login")

    @app.route("/register")
    def page_register():
        if get_current_user_id() is not None:
            return redirect(url_for("page_dashboard"))
        return render_template("register.html", active_page="register")

    @app.route("/dashboard")
    @login_required_page
    def page_dashboard():
        return render_template("dashboard.html", active_page="dashboard")

    @app.route("/send-money")
    @login_required_page
    def page_send_money():
        return render_template("send_money.html", active_page="send_money")

    @app.route("/transactions")
    @login_required_page
    def page_transactions():
        return render_template("transactions.html", active_page="transactions")

    @app.route("/risk-analysis")
    @login_required_page
    def page_risk_analysis():
        return render_template("risk_analysis.html", active_page="risk_analysis")

    @app.route("/beneficiaries")
    @login_required_page
    def page_beneficiaries():
        return render_template("beneficiaries.html", active_page="beneficiaries")

    @app.route("/behavior-profile")
    @login_required_page
    def page_behavior_profile():
        return render_template("behavior_profile.html", active_page="behavior_profile")

    @app.route("/alerts")
    @login_required_page
    def page_alerts():
        return render_template("alerts.html", active_page="alerts")

    @app.route("/settings")
    @login_required_page
    def page_settings():
        return render_template("settings.html", active_page="settings")

    @app.route("/developer-testing")
    @login_required_page
    @developer_required_page
    def page_developer_testing():
        return render_template("dev_testing.html", active_page="dev_testing")

    # ------------------------------------------------------------------
    # Health Check
    # ------------------------------------------------------------------
    @app.route("/api/health", methods=["GET"])
    def api_health():
        db_ok = False
        db_err = None
        try:
            db_manager.check_connection()
            db_ok = True
        except Exception as exc:
            db_err = type(exc).__name__
        return jsonify({
            "status": "ok" if db_ok else "degraded",
            "database_connected": db_ok,
            "database_error": db_err,
            "ml_models_loaded": True,
        }), 200 if db_ok else 503

    # ------------------------------------------------------------------
    # Authentication APIs
    # ------------------------------------------------------------------
    @app.route("/api/register", methods=["POST"])
    @csrf_protected
    def api_register():
        data = request.get_json(silent=True) or {}
        err, cleaned = validate_registration_payload(data)
        if err:
            return jsonify({"error": err}), 400

        with db_manager.session_scope() as db:
            user, reg_err = register_new_user(db, cleaned)
            if reg_err:
                return jsonify({"error": reg_err}), 409
            db.flush()
            session.clear()
            session["user_id"] = int(user.id)
            csrf = get_csrf_token()
            return jsonify({
                "message": "Registration successful.",
                "user": user.to_safe_dict(),
                "csrf_token": csrf,
            }), 201

    @app.route("/api/login", methods=["POST"])
    @csrf_protected
    def api_login():
        data = request.get_json(silent=True) or {}
        identifier = str(data.get("identifier", "")).strip().lower()
        password = str(data.get("password", ""))

        if not identifier or not password:
            return jsonify({"error": "Email/phone and password are required."}), 400

        client_ip = request.remote_addr or "unknown"
        rate_key = f"{client_ip}:{identifier}"
        blocked, retry_after = login_rate_limiter.is_blocked(rate_key)
        if blocked:
            return jsonify({
                "error": f"Too many failed login attempts. Try again in {retry_after} seconds."
            }), 429

        with db_manager.session_scope() as db:
            user = (
                db.query(User)
                .filter((User.email == identifier) | (User.phone_number == identifier))
                .first()
            )
            if not user or not verify_secret(password, user.password_hash):
                login_rate_limiter.record_failure(rate_key)
                return jsonify({"error": "Invalid credentials."}), 401
            if not user.is_active:
                return jsonify({"error": "Account is disabled."}), 403

            login_rate_limiter.reset(rate_key)
            session.clear()
            session["user_id"] = int(user.id)
            csrf = get_csrf_token()
            logger.info("User id=%s logged in", user.id)
            return jsonify({
                "message": "Login successful.",
                "user": user.to_safe_dict(),
                "csrf_token": csrf,
            }), 200

    @app.route("/api/logout", methods=["POST"])
    @csrf_protected
    def api_logout():
        session.clear()
        csrf = get_csrf_token()
        return jsonify({"message": "Logged out.", "csrf_token": csrf}), 200

    # ------------------------------------------------------------------
    # Dashboard API
    # ------------------------------------------------------------------
    @app.route("/api/dashboard", methods=["GET"])
    @login_required_api
    def api_dashboard():
        uid = g.current_user_id
        engine: RiskEngine = app.extensions["risk_engine"]

        with db_manager.session_scope() as db:
            user = db.get(User, uid)
            txs = (
                db.query(Transaction)
                .filter(Transaction.user_id == uid)
                .order_by(Transaction.created_at.desc())
                .all()
            )

            total_tx = len(txs)
            genuine_tx = sum(1 for t in txs if t.risk_level == "LOW RISK" and t.status == "SUCCESS")
            suspicious_tx = sum(
                1 for t in txs if t.risk_level in ("MEDIUM RISK", "HIGH RISK") or t.status == "PENDING_VERIFICATION"
            )
            fraudulent_tx = sum(
                1 for t in txs if t.risk_level == "VERY HIGH RISK" or t.status in ("BLOCKED", "UNDER_REVIEW")
            )
            total_amount = round(sum(float(t.amount) for t in txs if t.status == "SUCCESS"), 2)
            flagged_or_blocked = sum(
                1 for t in txs if t.risk_level != "LOW RISK" or t.status in ("BLOCKED", "UNDER_REVIEW", "PENDING_VERIFICATION")
            )
            detection_rate = round((flagged_or_blocked / total_tx) * 100.0, 2) if total_tx > 0 else 0.0

            risk_distribution = {
                "LOW RISK": sum(1 for t in txs if t.risk_level == "LOW RISK"),
                "MEDIUM RISK": sum(1 for t in txs if t.risk_level == "MEDIUM RISK"),
                "HIGH RISK": sum(1 for t in txs if t.risk_level == "HIGH RISK"),
                "VERY HIGH RISK": sum(1 for t in txs if t.risk_level == "VERY HIGH RISK"),
            }

            trend_slice = list(reversed(txs[:15]))
            activity_trend = [
                {
                    "label": t.created_at.strftime("%d %b %H:%M") if t.created_at else t.tx_reference[-6:],
                    "amount": float(t.amount),
                    "risk_score": float(t.risk_score),
                    "status": t.status,
                }
                for t in trend_slice
            ]

            open_alerts = (
                db.query(FraudAlert)
                .filter(FraudAlert.user_id == uid, FraudAlert.status == "OPEN")
                .count()
            )

            return jsonify({
                "user": user.to_safe_dict(),
                "application_stats": {
                    "total_transactions": total_tx,
                    "genuine_transactions": genuine_tx,
                    "suspicious_transactions": suspicious_tx,
                    "fraudulent_transactions": fraudulent_tx,
                    "total_amount": total_amount,
                    "fraud_detection_rate_percent": detection_rate,
                    "open_alerts": open_alerts,
                    "risk_distribution": risk_distribution,
                    "activity_trend": activity_trend,
                },
                "recent_transactions": [t.to_dict() for t in txs[:10]],
                "paysim_reference_summary": {
                    "note": "PaySim dataset metrics come from offline training/testing (6,362,620 rows) and are separate from your live application transactions above.",
                    "total_records": engine.model_metrics["dataset"]["total_rows"],
                    "test_pr_auc": engine.model_metrics["xgboost"]["test_calibrated_optimal_threshold"]["pr_auc"],
                    "test_f1": engine.model_metrics["xgboost"]["test_calibrated_optimal_threshold"]["f1_score"],
                },
            }), 200

    # ------------------------------------------------------------------
    # Payment Payload Helper (Customer vs Developer separation)
    # ------------------------------------------------------------------
    def _parse_core_payment_fields(data: dict):
        tx_type = str(data.get("tx_type", "TRANSFER")).strip().upper()
        if tx_type not in VALID_TX_TYPES:
            return "Unsupported transaction type.", None
        try:
            amount = round(float(data.get("amount", 0)), 2)
        except (TypeError, ValueError):
            return "Invalid transaction amount.", None
        if amount <= 0 or amount > 10_000_000:
            return "Amount must be greater than 0 and at most ₹1,00,00,000.", None

        beneficiary_id = data.get("beneficiary_id")
        if beneficiary_id not in (None, ""):
            try:
                beneficiary_id = int(beneficiary_id)
            except (TypeError, ValueError):
                return "Invalid beneficiary ID.", None
        else:
            beneficiary_id = None

        receiver_name = str(data.get("receiver_name", "")).strip()[:120]
        receiver_upi = str(data.get("receiver_upi", "")).strip().lower()[:120]
        return None, {
            "tx_type": tx_type,
            "amount": amount,
            "beneficiary_id": beneficiary_id,
            "receiver_name": receiver_name,
            "receiver_upi": receiver_upi,
        }

    # ------------------------------------------------------------------
    # Transactions APIs (Automatic Telemetry + Snapshot Binding)
    # ------------------------------------------------------------------
    @app.route("/api/transactions/analyze", methods=["POST"])
    @login_required_api
    @csrf_protected
    def api_transactions_analyze():
        data = request.get_json(silent=True) or {}
        err, parsed = _parse_core_payment_fields(data)
        if err:
            return jsonify({"error": err}), 400

        uid = g.current_user_id
        dev_err, device_info = parse_and_validate_device(
            uid, data.get("device"), request.headers.get("User-Agent", "")
        )
        if dev_err:
            return jsonify({"error": dev_err}), 400

        # Validate automatic GPS payload (no home-city fallback, no fabricated coordinates)
        gps_validated = validate_gps_payload(data.get("gps"))

        # Server-authoritative timestamp & local hour (browser hour/timestamp ignored)
        tctx = server_time_context()
        now_utc = tctx["utc_dt"]
        engine: RiskEngine = app.extensions["risk_engine"]

        with db_manager.session_scope() as db:
            user = db.get(User, uid)
            ben = None
            if parsed["beneficiary_id"] is not None:
                ben = (
                    db.query(Beneficiary)
                    .filter(Beneficiary.id == parsed["beneficiary_id"], Beneficiary.user_id == uid)
                    .first()
                )
                if ben is None:
                    return jsonify({"error": "Beneficiary not found for this account."}), 404
                parsed["receiver_name"] = ben.name
                parsed["receiver_upi"] = ben.upi_id
                if ben.beneficiary_type == "MERCHANT" and parsed["tx_type"] == "TRANSFER":
                    parsed["tx_type"] = "PAYMENT"

            if not parsed["receiver_name"] or not parsed["receiver_upi"]:
                return jsonify({"error": "Recipient name and UPI ID (or beneficiary_id) are required."}), 400

            if parsed["tx_type"] != "CASH_IN" and parsed["amount"] > float(user.balance):
                return jsonify({"error": f"Insufficient balance (available ₹{float(user.balance):,.2f})."}), 400

            analysis = engine.evaluate_transaction(
                db=db,
                user=user,
                amount=parsed["amount"],
                tx_type=parsed["tx_type"],
                receiver_name=parsed["receiver_name"],
                receiver_upi=parsed["receiver_upi"],
                device_info=device_info,
                gps_validated=gps_validated,
                beneficiary_id=parsed["beneficiary_id"],
                now_utc=now_utc,
                is_simulated_mode=False,
            )

            # Create short-lived AnalysisSnapshot bound to authenticated user (do NOT store in location_history yet!)
            analysis_id = f"ANL-{uuid.uuid4().hex[:16].upper()}"
            cur_loc = analysis["context_details"]["location_device"]["current_location"]
            safe_view = _customer_safe_analysis_view(analysis)

            snap = AnalysisSnapshot(
                analysis_id=analysis_id,
                user_id=uid,
                beneficiary_id=ben.id if ben else None,
                receiver_name=parsed["receiver_name"],
                receiver_upi=parsed["receiver_upi"],
                tx_type=parsed["tx_type"],
                amount=parsed["amount"],
                server_timestamp_utc=now_utc,
                local_hour=tctx["local_hour"],
                timezone_name=tctx["timezone_name"],
                device_fingerprint_hash=device_info["device_fingerprint_hash"],
                device_type=device_info["device_type"],
                device_label=device_info["device_label"],
                os_browser=device_info["os_browser"],
                gps_lat=cur_loc["lat"],
                gps_lng=cur_loc["lng"],
                gps_accuracy_m=cur_loc["accuracy_m"],
                gps_status=cur_loc["status"],
                resolved_city=cur_loc["city"],
                resolved_state=cur_loc["state"],
                resolved_country=cur_loc["country"],
                location_source=cur_loc["source_type"],
                telemetry_json={
                    "geocode_status": cur_loc["geocode_status"],
                    "confidence": cur_loc["confidence"],
                },
                analysis_result_json=safe_view,
                is_consumed=False,
                expires_at=now_utc + timedelta(seconds=Config.ANALYSIS_SNAPSHOT_TTL_SEC),
                created_at=now_utc,
            )
            db.add(snap)

            return jsonify({
                "simulation_notice": "Academic simulation only — no real bank or UPI transfer is performed.",
                "analysis_id": analysis_id,
                "expires_in_seconds": Config.ANALYSIS_SNAPSHOT_TTL_SEC,
                "analysis": safe_view,
            }), 200

    @app.route("/api/transactions/confirm", methods=["POST"])
    @login_required_api
    @csrf_protected
    def api_transactions_confirm():
        data = request.get_json(silent=True) or {}
        idempotency_key = str(data.get("idempotency_key", "")).strip()
        analysis_id = str(data.get("analysis_id", "")).strip()
        if not idempotency_key or len(idempotency_key) < 8 or len(idempotency_key) > 80:
            return jsonify({"error": "A valid idempotency_key (8-80 chars) is required."}), 400
        if not analysis_id:
            return jsonify({"error": "analysis_id from transaction analysis is required."}), 400

        err, parsed = _parse_core_payment_fields(data)
        if err:
            return jsonify({"error": err}), 400

        uid = g.current_user_id
        now_utc = utc_now_naive()
        engine: RiskEngine = app.extensions["risk_engine"]

        with db_manager.session_scope() as db:
            # 1. Idempotency replay protection (user-isolated)
            existing_tx = db.query(Transaction).filter(Transaction.idempotency_key == idempotency_key).first()
            if existing_tx is not None:
                if int(existing_tx.user_id) != uid:
                    return jsonify({"error": "Idempotency key conflict."}), 409
                pending_verif = (
                    db.query(VerificationLog)
                    .filter(VerificationLog.transaction_id == existing_tx.id, VerificationLog.status == "PENDING")
                    .first()
                )
                return jsonify({
                    "idempotent_replay": True,
                    "transaction": existing_tx.to_dict(),
                    "verification_required": existing_tx.status == "PENDING_VERIFICATION",
                    "challenge_id": pending_verif.challenge_id if pending_verif else None,
                    "challenge_type": pending_verif.challenge_type if pending_verif else None,
                }), 200

            # 2. Validate short-lived AnalysisSnapshot (ownership, expiry, immutability)
            snap: Optional[AnalysisSnapshot] = (
                db.query(AnalysisSnapshot)
                .filter(AnalysisSnapshot.analysis_id == analysis_id)
                .first()
            )
            if snap is None or int(snap.user_id) != uid:
                return jsonify({"error": "Analysis snapshot not found or unauthorized."}), 403
            if snap.is_consumed:
                return jsonify({"error": "Analysis snapshot has already been used. Please re-analyze."}), 409
            if now_utc > snap.expires_at:
                return jsonify({"error": "Analysis snapshot expired. Please re-analyze the transaction."}), 410

            user = db.get(User, uid)
            ben = None
            if parsed["beneficiary_id"] is not None:
                ben = (
                    db.query(Beneficiary)
                    .filter(Beneficiary.id == parsed["beneficiary_id"], Beneficiary.user_id == uid)
                    .first()
                )
                if ben is None:
                    return jsonify({"error": "Beneficiary not found for this account."}), 404
                parsed["receiver_name"] = ben.name
                parsed["receiver_upi"] = ben.upi_id
                if ben.beneficiary_type == "MERCHANT" and parsed["tx_type"] == "TRANSFER":
                    parsed["tx_type"] = "PAYMENT"

            # Verify immutable payment details match the snapshot
            if (
                round(float(snap.amount), 2) != round(float(parsed["amount"]), 2)
                or snap.tx_type != parsed["tx_type"]
                or snap.receiver_upi.lower() != parsed["receiver_upi"].lower()
                or snap.beneficiary_id != parsed["beneficiary_id"]
            ):
                return jsonify({"error": "Transaction details do not match analyzed snapshot. Please re-analyze."}), 400

            old_bal = float(user.balance)
            if parsed["tx_type"] != "CASH_IN" and parsed["amount"] > old_bal:
                return jsonify({"error": f"Insufficient balance (available ₹{old_bal:,.2f})."}), 400

            snap.is_consumed = True

            # Recompute risk on backend using preserved snapshot telemetry + fresh DB history
            preserved_device = {
                "device_fingerprint_hash": snap.device_fingerprint_hash,
                "device_type": snap.device_type,
                "device_label": snap.device_label,
                "os_browser": snap.os_browser,
            }
            preserved_gps = {
                "status": snap.gps_status,
                "available": snap.gps_lat is not None and snap.gps_lng is not None,
                "lat": float(snap.gps_lat) if snap.gps_lat is not None else None,
                "lng": float(snap.gps_lng) if snap.gps_lng is not None else None,
                "accuracy_m": snap.gps_accuracy_m,
                "poor_accuracy": snap.gps_status == "POOR_ACCURACY",
                "source_type": snap.location_source,
            }
            cached_geo = {
                "city": snap.resolved_city,
                "state": snap.resolved_state,
                "country": snap.resolved_country,
                "geocode_status": (snap.telemetry_json or {}).get("geocode_status", "CACHED_SNAPSHOT"),
            }

            analysis = engine.evaluate_transaction(
                db=db,
                user=user,
                amount=float(snap.amount),
                tx_type=snap.tx_type,
                receiver_name=snap.receiver_name,
                receiver_upi=snap.receiver_upi,
                device_info=preserved_device,
                gps_validated=preserved_gps,
                beneficiary_id=snap.beneficiary_id,
                now_utc=snap.server_timestamp_utc,
                reverse_geocode_fn=lambda _lat, _lng: cached_geo,
                is_simulated_mode=False,
            )

            rec_action = analysis["recommended_action"]
            risk_score = analysis["final_risk_score"]
            risk_level = analysis["risk_level"]
            cur_loc = analysis["context_details"]["location_device"]["current_location"]
            safe_view = _customer_safe_analysis_view(analysis)

            tx_ref = f"PGX-{uuid.uuid4().hex[:10].upper()}"
            if rec_action == "ALLOW":
                new_bal = (
                    round(old_bal + float(snap.amount), 2)
                    if snap.tx_type == "CASH_IN"
                    else round(old_bal - float(snap.amount), 2)
                )
                user.balance = new_bal
                tx_status = "SUCCESS"
                completed_at = now_utc
            else:
                new_bal = old_bal
                tx_status = "PENDING_VERIFICATION"
                completed_at = None

            preserved_telemetry_meta = {
                "location_snapshot": {
                    "city": cur_loc["city"],
                    "state": cur_loc["state"],
                    "country": cur_loc["country"],
                    "lat": cur_loc["lat"],
                    "lng": cur_loc["lng"],
                    "accuracy_m": cur_loc["accuracy_m"],
                    "status": cur_loc["status"],
                    "source_type": cur_loc["source_type"],
                    "is_vpn_simulated": False,
                },
                "device_snapshot": preserved_device,
                "observed_at_utc": snap.server_timestamp_utc.isoformat(),
            }

            tx = Transaction(
                tx_reference=tx_ref,
                idempotency_key=idempotency_key,
                analysis_id=analysis_id,
                user_id=uid,
                beneficiary_id=ben.id if ben else None,
                receiver_name=snap.receiver_name,
                receiver_upi=snap.receiver_upi,
                tx_type=snap.tx_type,
                amount=float(snap.amount),
                old_balance_orig=old_bal,
                new_balance_orig=new_bal,
                device_label=snap.device_label,
                device_fingerprint_hash=snap.device_fingerprint_hash,
                location_label=cur_loc["label"],
                location_source=cur_loc["source_type"],
                location_accuracy_m=cur_loc["accuracy_m"],
                is_simulated_context=False,
                simulated_hour=snap.local_hour,
                tx_hour_local=snap.local_hour,
                timezone_name=snap.timezone_name,
                telemetry_metadata_json=preserved_telemetry_meta,
                xgb_fraud_prob=analysis["xgboost_fraud_signal"]["calibrated_probability"],
                iso_anomaly_score=analysis["isolation_forest_anomaly"]["normalized_score_0_100"],
                behaviour_score=analysis["component_scores"]["behaviour"],
                location_device_score=analysis["component_scores"]["location_device"],
                beneficiary_score=analysis["component_scores"]["beneficiary"],
                velocity_score=analysis["component_scores"]["velocity"],
                risk_score=risk_score,
                risk_level=risk_level,
                recommended_action=rec_action,
                status=tx_status,
                explanation_json={
                    "summary": analysis["summary"],
                    "detected_risk_factors": analysis["detected_risk_factors"],
                    "xgboost_fraud_signal": analysis["xgboost_fraud_signal"],
                    "isolation_forest_anomaly": analysis["isolation_forest_anomaly"],
                    "component_scores": analysis["component_scores"],
                },
                created_at=snap.server_timestamp_utc,
                completed_at=completed_at,
            )
            db.add(tx)
            try:
                db.flush()
            except IntegrityError:
                db.rollback()
                return jsonify({"error": "Duplicate transaction submission detected."}), 409

            challenge_id = None
            challenge_type = None

            if tx_status == "SUCCESS":
                # Record history ONLY on completed transaction
                update_behaviour_profile_after_tx(
                    db, uid, float(snap.amount), snap.tx_type, snap.local_hour, True, False
                )
                update_beneficiary_after_success(db, ben.id if ben else None, uid, float(snap.amount))
                record_location_and_device(
                    db=db,
                    user_id=uid,
                    loc_snapshot=preserved_telemetry_meta["location_snapshot"],
                    device_snapshot=preserved_device,
                    observed_at_utc=snap.server_timestamp_utc,
                    ip_address=request.remote_addr or "127.0.0.1",
                    trust_device_on_verified_success=False,  # Low-risk initiation alone never auto-trusts a brand-new device
                    is_simulated=False,
                )
            else:
                # Pending verification: do NOT write location/device/behaviour history until verification succeeds
                dynamic_otp = f"{secrets.randbelow(900000) + 100000}"
                challenge_id = f"CHG-{uuid.uuid4().hex[:12].upper()}"
                challenge_type = (
                    "OTP_OR_PIN"
                    if rec_action == "ADDITIONAL_VERIFICATION"
                    else ("STRONG_VERIFICATION" if rec_action == "STRONG_VERIFICATION" else "MANUAL_REVIEW")
                )
                db.add(
                    VerificationLog(
                        challenge_id=challenge_id,
                        user_id=uid,
                        transaction_id=tx.id,
                        challenge_type=challenge_type,
                        otp_hash=hash_secret(dynamic_otp),
                        attempts=0,
                        max_attempts=Config.OTP_MAX_ATTEMPTS,
                        expires_at=now_utc + timedelta(seconds=Config.OTP_EXPIRY_SECONDS),
                        status="PENDING",
                        created_at=now_utc,
                    )
                )

                sev = "MEDIUM" if risk_level == "MEDIUM RISK" else ("HIGH" if risk_level == "HIGH RISK" else "CRITICAL")
                db.add(
                    FraudAlert(
                        user_id=uid,
                        transaction_id=tx.id,
                        severity=sev,
                        alert_type=rec_action,
                        title=f"{risk_level} ({risk_score:.0f}/100) on ₹{float(snap.amount):,.0f} to {snap.receiver_name}",
                        description="; ".join(analysis["detected_risk_factors"][:4]),
                        status="OPEN",
                        created_at=now_utc,
                    )
                )

            return jsonify({
                "idempotent_replay": False,
                "simulation_notice": "Academic simulation only — no real bank or UPI transfer occurred.",
                "transaction": tx.to_dict(),
                "analysis": safe_view,
                "verification_required": tx_status == "PENDING_VERIFICATION",
                "challenge_id": challenge_id,
                "challenge_type": challenge_type,
                "expires_in_seconds": Config.OTP_EXPIRY_SECONDS if challenge_id else 0,
            }), 201

    @app.route("/api/transactions/verify-otp", methods=["POST"])
    @login_required_api
    @csrf_protected
    def api_transactions_verify_otp():
        data = request.get_json(silent=True) or {}
        challenge_id = str(data.get("challenge_id", "")).strip()
        action = str(data.get("action", "VERIFY")).strip().upper()
        otp_or_pin = str(data.get("otp_or_pin", data.get("otp", ""))).strip()
        account_password = str(data.get("account_password", ""))

        if not challenge_id:
            return jsonify({"error": "challenge_id is required."}), 400

        uid = g.current_user_id
        now_utc = utc_now_naive()

        with db_manager.session_scope() as db:
            verif = (
                db.query(VerificationLog)
                .filter(VerificationLog.challenge_id == challenge_id, VerificationLog.user_id == uid)
                .first()
            )
            if verif is None:
                return jsonify({"error": "Verification challenge not found."}), 404

            tx = db.query(Transaction).filter(Transaction.id == verif.transaction_id, Transaction.user_id == uid).first()
            user = db.get(User, uid)
            if tx is None:
                return jsonify({"error": "Associated transaction not found."}), 404

            if verif.status != "PENDING":
                return jsonify({"error": f"Challenge already {verif.status.lower()}.", "transaction": tx.to_dict()}), 400

            tx_hour_eff = tx.tx_hour_local if tx.tx_hour_local is not None else (tx.simulated_hour or now_utc.hour)

            if now_utc > verif.expires_at:
                verif.status = "EXPIRED"
                tx.status = "FAILED"
                update_behaviour_profile_after_tx(db, uid, float(tx.amount), tx.tx_type, tx_hour_eff, False, True)
                return jsonify({"error": "Verification challenge expired. Transaction cancelled.", "transaction": tx.to_dict()}), 410

            if action == "CANCEL":
                verif.status = "FAILED"
                tx.status = "BLOCKED"
                update_behaviour_profile_after_tx(db, uid, float(tx.amount), tx.tx_type, tx_hour_eff, False, True)
                return jsonify({"message": "Transaction cancelled by user.", "transaction": tx.to_dict()}), 200

            if not otp_or_pin:
                return jsonify({"error": "Please enter your OTP or Transaction Security PIN."}), 400

            pin_or_otp_ok = verify_secret(otp_or_pin, verif.otp_hash) or verify_secret(otp_or_pin, user.tx_pin_hash)
            requires_password = verif.challenge_type in ("STRONG_VERIFICATION", "MANUAL_REVIEW")
            password_ok = True if not requires_password else verify_secret(account_password, user.password_hash)

            if not (pin_or_otp_ok and password_ok):
                verif.attempts = int(verif.attempts) + 1
                remaining = max(0, int(verif.max_attempts) - int(verif.attempts))
                if verif.attempts >= verif.max_attempts:
                    verif.status = "FAILED"
                    tx.status = "BLOCKED"
                    update_behaviour_profile_after_tx(db, uid, float(tx.amount), tx.tx_type, tx_hour_eff, False, True)
                    return jsonify({
                        "error": "Maximum verification attempts exceeded. Transaction blocked for security.",
                        "transaction": tx.to_dict(),
                    }), 403
                msg = (
                    "Invalid PIN/OTP or account password (strong verification required)."
                    if requires_password and not password_ok
                    else "Invalid OTP or Transaction Security PIN."
                )
                return jsonify({"error": f"{msg} Attempts remaining: {remaining}."}), 401

            amt = float(tx.amount)
            cur_bal = float(user.balance)
            if tx.tx_type != "CASH_IN" and amt > cur_bal:
                verif.status = "FAILED"
                tx.status = "FAILED"
                return jsonify({"error": "Insufficient balance to complete transaction.", "transaction": tx.to_dict()}), 400

            new_bal = round(cur_bal + amt, 2) if tx.tx_type == "CASH_IN" else round(cur_bal - amt, 2)
            tx.old_balance_orig = cur_bal
            tx.new_balance_orig = new_bal
            user.balance = new_bal
            tx.status = "SUCCESS"
            tx.completed_at = now_utc
            verif.status = "PASSED"
            verif.verified_at = now_utc

            open_alert = (
                db.query(FraudAlert)
                .filter(FraudAlert.transaction_id == tx.id, FraudAlert.user_id == uid, FraudAlert.status == "OPEN")
                .first()
            )
            if open_alert:
                open_alert.status = "VERIFIED_SAFE"
                open_alert.resolved_at = now_utc

            update_behaviour_profile_after_tx(db, uid, amt, tx.tx_type, tx_hour_eff, True, False)
            update_beneficiary_after_success(db, tx.beneficiary_id, uid, amt)

            # Record preserved location & device snapshot ONLY now that verification succeeded
            tmeta = tx.telemetry_metadata_json or {}
            loc_snap = tmeta.get("location_snapshot") or {
                "city": None, "state": None, "country": None,
                "lat": None, "lng": None, "accuracy_m": None,
                "status": "UNAVAILABLE", "source_type": "UNAVAILABLE", "is_vpn_simulated": False,
            }
            dev_snap = tmeta.get("device_snapshot") or {
                "device_fingerprint_hash": tx.device_fingerprint_hash or "UNKNOWN",
                "device_type": "OTHER",
                "device_label": tx.device_label or "Verified Device",
                "os_browser": "Browser Client",
            }
            record_location_and_device(
                db=db,
                user_id=uid,
                loc_snapshot=loc_snap,
                device_snapshot=dev_snap,
                observed_at_utc=tx.created_at or now_utc,
                ip_address=request.remote_addr or "127.0.0.1",
                trust_device_on_verified_success=True,  # Verified step-up workflow explicitly trusts this device
                is_simulated=False,
            )

            return jsonify({
                "message": "Verification successful. Simulated payment completed.",
                "transaction": tx.to_dict(),
                "new_balance": float(user.balance),
            }), 200

    # ------------------------------------------------------------------
    # Developer-Only Testing API (Protected by DEVELOPER role, never touches live history)
    # ------------------------------------------------------------------
    @app.route("/api/dev/simulate-analyze", methods=["POST"])
    @login_required_api
    @developer_required_api
    @csrf_protected
    def api_dev_simulate_analyze():
        data = request.get_json(silent=True) or {}
        err, parsed = _parse_core_payment_fields(data)
        if err:
            return jsonify({"error": err}), 400

        uid = g.current_user_id
        engine: RiskEngine = app.extensions["risk_engine"]

        cur_city_key = str(data.get("simulated_location", "Karimnagar, Telangana")).strip()
        cur_info = Config.SIMULATED_LOCATIONS.get(cur_city_key) or Config.SIMULATED_LOCATIONS["Karimnagar, Telangana"]
        prev_city_key = str(data.get("simulated_prev_location", "")).strip()
        prev_info = Config.SIMULATED_LOCATIONS.get(prev_city_key) if prev_city_key else None

        dev_type = str(data.get("simulated_device_type", "MOBILE")).strip().upper()
        if dev_type not in {"MOBILE", "LAPTOP", "DESKTOP", "OTHER"}:
            dev_type = "MOBILE"
        sim_dev_id = str(data.get("simulated_device_id", f"SIM_{dev_type}_00000001")).strip()[:64]
        if len(sim_dev_id) < 16:
            sim_dev_id = sim_dev_id.ljust(16, "0")

        dev_err, device_info = parse_and_validate_device(
            uid,
            {
                "device_id": sim_dev_id,
                "device_type": dev_type,
                "device_label": f"SIMULATED {dev_type.title()}",
                "os_browser": "Developer Simulator",
            },
        )
        if dev_err:
            return jsonify({"error": dev_err}), 400

        gps_sim = {
            "status": "GPS_GRANTED",
            "available": True,
            "lat": float(cur_info["lat"]),
            "lng": float(cur_info["lng"]),
            "accuracy_m": 25.0,
            "poor_accuracy": False,
            "source_type": "SIMULATED",
            "city": cur_info["city"],
            "state": cur_info["state"],
            "country": cur_info["country"],
        }

        sim_hour = data.get("simulated_hour")
        sim_hour_int = int(sim_hour) % 24 if sim_hour not in (None, "") else None
        sim_travel_h = data.get("simulated_travel_hours")
        sim_travel_f = max(0.05, float(sim_travel_h)) if sim_travel_h not in (None, "") else None
        is_vpn_sim = bool(data.get("is_vpn_simulated", False))

        with db_manager.session_scope() as db:
            user = db.get(User, uid)
            if parsed["beneficiary_id"] is not None:
                ben = db.query(Beneficiary).filter(Beneficiary.id == parsed["beneficiary_id"], Beneficiary.user_id == uid).first()
                if ben:
                    parsed["receiver_name"] = ben.name
                    parsed["receiver_upi"] = ben.upi_id
            if not parsed["receiver_name"]:
                parsed["receiver_name"] = "Simulated Recipient"
            if not parsed["receiver_upi"]:
                parsed["receiver_upi"] = "sim@payguard"

            analysis = engine.evaluate_transaction(
                db=db,
                user=user,
                amount=parsed["amount"],
                tx_type=parsed["tx_type"],
                receiver_name=parsed["receiver_name"],
                receiver_upi=parsed["receiver_upi"],
                device_info=device_info,
                gps_validated=gps_sim,
                beneficiary_id=parsed["beneficiary_id"],
                local_hour_override=sim_hour_int,
                simulated_prev_location=prev_info,
                simulated_travel_hours=sim_travel_f,
                is_vpn_simulated=is_vpn_sim,
                is_simulated_mode=True,
            )
            return jsonify({
                "simulated_only": True,
                "notice": "SIMULATED Developer Testing output — NOT persisted to customer history.",
                "analysis": analysis,
            }), 200

    @app.route("/api/transactions", methods=["GET"])
    @login_required_api
    def api_transactions_list():
        uid = g.current_user_id
        status_filter = request.args.get("status", "").strip().upper()
        risk_filter = request.args.get("risk_level", "").strip().upper()

        with db_manager.session_scope() as db:
            q = db.query(Transaction).filter(Transaction.user_id == uid)
            if status_filter:
                q = q.filter(Transaction.status == status_filter)
            if risk_filter:
                q = q.filter(Transaction.risk_level == risk_filter)
            txs = q.order_by(Transaction.created_at.desc()).all()
            return jsonify({"transactions": [t.to_dict() for t in txs]}), 200

    # ------------------------------------------------------------------
    # Beneficiaries APIs
    # ------------------------------------------------------------------
    @app.route("/api/beneficiaries", methods=["GET"])
    @login_required_api
    def api_beneficiaries_list():
        uid = g.current_user_id
        with db_manager.session_scope() as db:
            bens = (
                db.query(Beneficiary)
                .filter(Beneficiary.user_id == uid)
                .order_by(Beneficiary.successful_tx_count.desc(), Beneficiary.created_at.desc())
                .all()
            )
            return jsonify({"beneficiaries": [b.to_dict() for b in bens]}), 200

    @app.route("/api/beneficiaries", methods=["POST"])
    @login_required_api
    @csrf_protected
    def api_beneficiaries_add():
        data = request.get_json(silent=True) or {}
        name = str(data.get("name", "")).strip()
        upi_id = str(data.get("upi_id", "")).strip().lower()
        phone_number = str(data.get("phone_number", "")).strip() or None
        bank_account = str(data.get("bank_account", "")).strip() or None
        btype = str(data.get("beneficiary_type", "PERSON")).strip().upper()
        if btype not in ("PERSON", "MERCHANT"):
            btype = "PERSON"

        if len(name) < 2 or len(name) > 120:
            return jsonify({"error": "Beneficiary name must be 2-120 characters."}), 400
        if not upi_id or "@" not in upi_id:
            return jsonify({"error": "Valid beneficiary UPI ID is required (e.g., name@upi)."}), 400

        uid = g.current_user_id
        with db_manager.session_scope() as db:
            existing = (
                db.query(Beneficiary)
                .filter(Beneficiary.user_id == uid, Beneficiary.upi_id == upi_id)
                .first()
            )
            if existing:
                return jsonify({"error": "This beneficiary UPI ID is already saved."}), 409
            ben = Beneficiary(
                user_id=uid,
                name=name,
                upi_id=upi_id,
                phone_number=phone_number,
                bank_account=bank_account,
                beneficiary_type=btype,
                trust_status="NEW",
                successful_tx_count=0,
                total_transferred=0.0,
            )
            db.add(ben)
            db.flush()
            return jsonify({"message": "Beneficiary added.", "beneficiary": ben.to_dict()}), 201

    @app.route("/api/beneficiaries/<int:beneficiary_id>", methods=["DELETE"])
    @login_required_api
    @csrf_protected
    def api_beneficiaries_delete(beneficiary_id: int):
        uid = g.current_user_id
        with db_manager.session_scope() as db:
            ben = (
                db.query(Beneficiary)
                .filter(Beneficiary.id == beneficiary_id, Beneficiary.user_id == uid)
                .first()
            )
            if not ben:
                return jsonify({"error": "Beneficiary not found."}), 404
            db.delete(ben)
            return jsonify({"message": "Beneficiary removed."}), 200

    # ------------------------------------------------------------------
    # Behaviour Profile API
    # ------------------------------------------------------------------
    @app.route("/api/behavior/profile", methods=["GET"])
    @login_required_api
    def api_behavior_profile():
        uid = g.current_user_id
        with db_manager.session_scope() as db:
            user = db.get(User, uid)
            profile = db.get(BehaviourProfile, uid)
            devices = (
                db.query(DeviceHistory)
                .filter(DeviceHistory.user_id == uid)
                .order_by(DeviceHistory.last_seen_at.desc())
                .all()
            )
            locations = (
                db.query(LocationHistory)
                .filter(LocationHistory.user_id == uid)
                .order_by(LocationHistory.observed_at.desc())
                .limit(15)
                .all()
            )
            top_bens = (
                db.query(Beneficiary)
                .filter(Beneficiary.user_id == uid)
                .order_by(Beneficiary.successful_tx_count.desc())
                .limit(5)
                .all()
            )
            return jsonify({
                "user": user.to_safe_dict(),
                "profile": profile.to_dict() if profile else None,
                "devices": [d.to_dict() for d in devices],
                "recent_locations": [l.to_dict() for l in locations],
                "top_beneficiaries": [b.to_dict() for b in top_bens],
            }), 200

    # ------------------------------------------------------------------
    # Security Alerts APIs
    # ------------------------------------------------------------------
    @app.route("/api/alerts", methods=["GET"])
    @login_required_api
    def api_alerts_list():
        uid = g.current_user_id
        with db_manager.session_scope() as db:
            alerts = (
                db.query(FraudAlert)
                .filter(FraudAlert.user_id == uid)
                .order_by(FraudAlert.created_at.desc())
                .all()
            )
            return jsonify({"alerts": [a.to_dict() for a in alerts]}), 200

    @app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
    @login_required_api
    @csrf_protected
    def api_alerts_resolve(alert_id: int):
        uid = g.current_user_id
        data = request.get_json(silent=True) or {}
        new_status = str(data.get("status", "VERIFIED_SAFE")).strip().upper()
        if new_status not in ("VERIFIED_SAFE", "DISMISSED", "CONFIRMED_FRAUD"):
            return jsonify({"error": "Invalid alert resolution status."}), 400

        with db_manager.session_scope() as db:
            alert = (
                db.query(FraudAlert)
                .filter(FraudAlert.id == alert_id, FraudAlert.user_id == uid)
                .first()
            )
            if not alert:
                return jsonify({"error": "Alert not found."}), 404
            alert.status = new_status
            alert.resolved_at = utc_now_naive()
            return jsonify({"message": "Alert updated.", "alert": alert.to_dict()}), 200

    # ------------------------------------------------------------------
    # Model Metrics API
    # ------------------------------------------------------------------
    @app.route("/api/model/metrics", methods=["GET"])
    @login_required_api
    def api_model_metrics():
        engine: RiskEngine = app.extensions["risk_engine"]
        return jsonify({
            "source": "PaySim Offline Evaluation (Chronological Split)",
            "metrics": engine.model_metrics,
            "feature_config": engine.feature_config,
        }), 200

    # ------------------------------------------------------------------
    # Settings APIs
    # ------------------------------------------------------------------
    @app.route("/api/settings", methods=["GET"])
    @login_required_api
    def api_settings_get():
        uid = g.current_user_id
        with db_manager.session_scope() as db:
            user = db.get(User, uid)
            devices = (
                db.query(DeviceHistory)
                .filter(DeviceHistory.user_id == uid)
                .order_by(DeviceHistory.last_seen_at.desc())
                .all()
            )
            return jsonify({
                "user": user.to_safe_dict(),
                "devices": [d.to_dict() for d in devices],
                "available_locations": list(Config.SIMULATED_LOCATIONS.keys()),
            }), 200

    @app.route("/api/settings", methods=["POST"])
    @login_required_api
    @csrf_protected
    def api_settings_update():
        uid = g.current_user_id
        data = request.get_json(silent=True) or {}
        action = str(data.get("action", "UPDATE_PROFILE")).strip().upper()

        with db_manager.session_scope() as db:
            user = db.get(User, uid)

            if action == "UPDATE_PROFILE":
                full_name = str(data.get("full_name", user.full_name)).strip()
                home_loc = str(data.get("home_location", "")).strip()
                if len(full_name) < 2 or len(full_name) > 120:
                    return jsonify({"error": "Full name must be 2-120 characters."}), 400
                user.full_name = full_name
                if home_loc in Config.SIMULATED_LOCATIONS:
                    loc = Config.SIMULATED_LOCATIONS[home_loc]
                    user.home_city = loc["city"]
                    user.home_state = loc["state"]
                    user.home_country = loc["country"]
                return jsonify({"message": "Profile updated.", "user": user.to_safe_dict()}), 200

            if action == "UPDATE_PIN":
                current_pwd = str(data.get("current_password", ""))
                new_pin = str(data.get("new_tx_pin", "")).strip()
                if not verify_secret(current_pwd, user.password_hash):
                    return jsonify({"error": "Current password is incorrect."}), 401
                if not PIN_RE.match(new_pin):
                    return jsonify({"error": "New Transaction PIN must be 4 to 6 digits."}), 400
                user.tx_pin_hash = hash_secret(new_pin)
                return jsonify({"message": "Transaction Security PIN updated."}), 200

            if action == "CHANGE_PASSWORD":
                current_pwd = str(data.get("current_password", ""))
                new_pwd = str(data.get("new_password", ""))
                if not verify_secret(current_pwd, user.password_hash):
                    return jsonify({"error": "Current password is incorrect."}), 401
                if len(new_pwd) < 8:
                    return jsonify({"error": "New password must be at least 8 characters."}), 400
                user.password_hash = hash_secret(new_pwd)
                return jsonify({"message": "Password updated successfully."}), 200

            if action == "TOGGLE_DEVICE_TRUST":
                try:
                    dev_id = int(data.get("device_id"))
                except (TypeError, ValueError):
                    return jsonify({"error": "Invalid device_id."}), 400
                dev = (
                    db.query(DeviceHistory)
                    .filter(DeviceHistory.id == dev_id, DeviceHistory.user_id == uid)
                    .first()
                )
                if not dev:
                    return jsonify({"error": "Device not found."}), 404
                dev.is_trusted = not bool(dev.is_trusted)
                return jsonify({"message": "Device trust status updated.", "device": dev.to_dict()}), 200

            return jsonify({"error": "Unsupported settings action."}), 400

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG,
    )
