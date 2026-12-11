"""
PayGuardX - Authentication, Authorization, Password Hashing, CSRF & Rate Limiting
"""

from __future__ import annotations

import hmac
import re
import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from typing import Callable, Optional, Tuple

from flask import current_app, g, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config
from database import BehaviourProfile, User

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?[0-9]{10,15}$")
UPI_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")
PIN_RE = re.compile(r"^[0-9]{4,6}$")


class LoginRateLimiter:
    """In-memory sliding-window rate limiter keyed by (client_ip, identifier)."""

    def __init__(self, max_attempts: int = Config.LOGIN_MAX_ATTEMPTS, window_seconds: int = Config.LOGIN_LOCKOUT_SECONDS):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> None:
        dq = self._failures[key]
        cutoff = now - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()

    def is_blocked(self, key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        self._prune(key, now)
        dq = self._failures[key]
        if len(dq) >= self.max_attempts:
            retry_after = max(1, int(self.window_seconds - (now - dq[0])))
            return True, retry_after
        return False, 0

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        self._prune(key, now)
        self._failures[key].append(now)

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


login_rate_limiter = LoginRateLimiter()


def hash_secret(plain_value: str) -> str:
    """Hash password or PIN using Werkzeug PBKDF2-SHA256 with salt."""
    return generate_password_hash(plain_value, method="pbkdf2:sha256", salt_length=16)


def verify_secret(plain_value: str, hashed_value: str) -> bool:
    if not plain_value or not hashed_value:
        return False
    return check_password_hash(hashed_value, plain_value)


def get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf() -> bool:
    session_token = session.get("_csrf_token")
    if not session_token:
        return False
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not provided and request.is_json:
        body = request.get_json(silent=True) or {}
        provided = body.get("csrf_token")
    if not provided or not isinstance(provided, str):
        return False
    return hmac.compare_digest(session_token, provided)


def csrf_protected(fn: Callable) -> Callable:
    """Enforce CSRF token verification on state-changing requests."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if not current_app.config.get("TESTING_DISABLE_CSRF", False):
                if not validate_csrf():
                    return jsonify({"error": "Invalid or missing CSRF token."}), 403
        return fn(*args, **kwargs)

    return wrapper


def get_current_user_id() -> Optional[int]:
    uid = session.get("user_id")
    return int(uid) if uid is not None else None


def login_required_api(fn: Callable) -> Callable:
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uid = get_current_user_id()
        if uid is None:
            return jsonify({"error": "Authentication required."}), 401
        db_mgr = current_app.extensions["db_manager"]
        with db_mgr.session_scope() as db:
            user = db.get(User, uid)
            if not user or not user.is_active:
                session.clear()
                return jsonify({"error": "Session invalid or user disabled."}), 401
            g.current_user_id = int(user.id)
            g.current_user_role = user.role or "CUSTOMER"
        return fn(*args, **kwargs)

    return wrapper


def login_required_page(fn: Callable) -> Callable:
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uid = get_current_user_id()
        if uid is None:
            return redirect(url_for("page_login"))
        return fn(*args, **kwargs)

    return wrapper


def developer_required_api(fn: Callable) -> Callable:
    """Restrict developer testing APIs strictly to authenticated DEVELOPER accounts."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if getattr(g, "current_user_role", "CUSTOMER") != "DEVELOPER":
            return jsonify({"error": "Developer access required."}), 403
        return fn(*args, **kwargs)

    return wrapper


def developer_required_page(fn: Callable) -> Callable:
    """Restrict developer testing UI page to authenticated DEVELOPER accounts."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        uid = get_current_user_id()
        if uid is None:
            return redirect(url_for("page_login"))
        db_mgr = current_app.extensions["db_manager"]
        with db_mgr.session_scope() as db:
            user = db.get(User, uid)
            if not user or not user.is_active or (user.role or "CUSTOMER") != "DEVELOPER":
                return redirect(url_for("page_dashboard"))
        return fn(*args, **kwargs)

    return wrapper


def validate_registration_payload(data: dict) -> Tuple[Optional[str], Optional[dict]]:
    full_name = str(data.get("full_name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    phone = re.sub(r"[\s-]", "", str(data.get("phone_number", "")).strip())
    upi_id = str(data.get("upi_id", "")).strip().lower()
    password = str(data.get("password", ""))
    tx_pin = str(data.get("tx_pin", "")).strip()
    home_loc = str(data.get("home_location", "Karimnagar, Telangana")).strip()

    if len(full_name) < 2 or len(full_name) > 120:
        return "Full name must be between 2 and 120 characters.", None
    if not EMAIL_RE.match(email):
        return "Please enter a valid email address.", None
    if not PHONE_RE.match(phone):
        return "Phone number must be 10 to 15 digits (optional leading +).", None
    if not upi_id:
        upi_id = f"{phone[-10:]}@payguard"
    if not UPI_RE.match(upi_id):
        return "Invalid UPI ID format (e.g., name@payguard).", None
    if len(password) < 8:
        return "Password must be at least 8 characters long.", None
    if not PIN_RE.match(tx_pin):
        return "Transaction security PIN must be 4 to 6 digits.", None

    loc_info = Config.SIMULATED_LOCATIONS.get(home_loc)
    if not loc_info:
        loc_info = {"city": "Karimnagar", "state": "Telangana", "country": "India"}

    return None, {
        "full_name": full_name,
        "email": email,
        "phone_number": phone,
        "upi_id": upi_id,
        "password": password,
        "tx_pin": tx_pin,
        "loc_info": loc_info,
    }


def register_new_user(db, cleaned: dict, initial_balance: float = 50000.0) -> Tuple[Optional[User], Optional[str]]:
    existing = (
        db.query(User)
        .filter(
            (User.email == cleaned["email"])
            | (User.phone_number == cleaned["phone_number"])
            | (User.upi_id == cleaned["upi_id"])
        )
        .first()
    )
    if existing:
        return None, "An account with this email, phone number, or UPI ID already exists."

    loc = cleaned["loc_info"]
    user = User(
        full_name=cleaned["full_name"],
        email=cleaned["email"],
        phone_number=cleaned["phone_number"],
        upi_id=cleaned["upi_id"],
        password_hash=hash_secret(cleaned["password"]),
        tx_pin_hash=hash_secret(cleaned["tx_pin"]),
        balance=round(float(initial_balance), 2),
        home_city=loc["city"],
        home_state=loc["state"],
        home_country=loc["country"],
        role="CUSTOMER",
    )
    db.add(user)
    db.flush()

    # Cold-start user: initialize empty BehaviourProfile only.
    # Do NOT fabricate initial GPS location_history or device_history rows.
    db.add(
        BehaviourProfile(
            user_id=user.id,
            tx_count=0,
            avg_amount=0.0,
            std_amount=0.0,
            max_usual_amount=0.0,
            avg_daily_tx=0.0,
            typical_hours_json={},
            preferred_types_json={},
            suspicious_tx_count=0,
        )
    )
    return user, None
