"""
PayGuardX - User Behaviour Analyzer
Automatically retrieves the authenticated user's historical transactions and
BehaviourProfile from MySQL and compares the candidate transaction against it.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Dict, List, Optional

from database import BehaviourProfile, Transaction, utc_now_naive


def analyze_user_behaviour(
    db,
    user_id: int,
    amount: float,
    tx_type: str,
    tx_hour: int,
    beneficiary_id: int | None = None,
    now_utc: Optional[datetime] = None,
) -> Dict:
    """Compare candidate transaction against this user's historical MySQL BehaviourProfile & transactions."""
    now = now_utc or utc_now_naive()
    profile: BehaviourProfile | None = db.get(BehaviourProfile, user_id)

    # Retrieve latest successful transaction timestamp & recent completed amounts strictly for this user
    last_success_tx: Optional[Transaction] = (
        db.query(Transaction)
        .filter(Transaction.user_id == user_id, Transaction.status == "SUCCESS")
        .order_by(Transaction.completed_at.desc(), Transaction.created_at.desc())
        .first()
    )
    recent_success_amounts = [
        float(r[0])
        for r in db.query(Transaction.amount)
        .filter(Transaction.user_id == user_id, Transaction.status == "SUCCESS")
        .order_by(Transaction.created_at.desc())
        .limit(20)
        .all()
    ]

    last_tx_at = (last_success_tx.completed_at or last_success_tx.created_at) if last_success_tx else None
    hours_since_last_tx = round(max(0.0, (now - last_tx_at).total_seconds() / 3600.0), 3) if last_tx_at else None

    tx_count = int(profile.tx_count) if profile else 0
    avg_amount = float(profile.avg_amount) if profile else 0.0
    std_amount = float(profile.std_amount) if profile else 0.0
    max_usual = float(profile.max_usual_amount) if profile else 0.0
    typical_hours: Dict[str, int] = dict(profile.typical_hours_json or {}) if profile else {}
    preferred_types: Dict[str, int] = dict(profile.preferred_types_json or {}) if profile else {}
    suspicious_count = int(profile.suspicious_tx_count) if profile else 0

    factors: List[str] = []
    score = 0.0

    # Cold-start user (< 3 completed transactions): safe baseline without blocking legitimate first payments
    if tx_count < 3:
        if amount > 25000:
            score += 8.0
            factors.append("Limited user history (<3 completed tx) with high transaction amount.")
        elif amount > 10000:
            score += 4.0
            factors.append("New account spending baseline still forming.")
        return {
            "score": round(min(20.0, score), 2),
            "tx_count": tx_count,
            "avg_amount": round(avg_amount, 2),
            "std_amount": round(std_amount, 2),
            "max_usual_amount": round(max_usual, 2),
            "recent_amounts_count": len(recent_success_amounts),
            "last_success_tx_at": last_tx_at.isoformat() if last_tx_at else None,
            "hours_since_last_tx": hours_since_last_tx,
            "amount_ratio_vs_avg": 1.0,
            "amount_zscore": 0.0,
            "is_unusual_amount": amount > 25000,
            "is_unusual_hour": False,
            "is_unusual_type": False,
            "suspicious_tx_count": suspicious_count,
            "typical_hours": typical_hours,
            "preferred_types": preferred_types,
            "factors": factors,
        }

    # 1. Amount deviation relative to user's own baseline
    effective_std = max(std_amount, avg_amount * 0.35, 250.0)
    z_score = (amount - avg_amount) / effective_std
    ratio_vs_avg = amount / max(avg_amount, 1.0)
    ratio_vs_max = amount / max(max_usual, avg_amount, 1.0)

    is_unusual_amount = False
    if ratio_vs_max >= 10.0 or (z_score >= 6.0 and amount > max_usual * 3.0):
        score += 18.0
        is_unusual_amount = True
        factors.append(
            f"Amount (₹{amount:,.0f}) is {ratio_vs_avg:.1f}x your average (₹{avg_amount:,.0f}) "
            f"and drastically exceeds your usual max (₹{max_usual:,.0f})."
        )
    elif ratio_vs_max >= 4.0 or (z_score >= 4.0 and amount > max_usual * 1.5):
        score += 14.0
        is_unusual_amount = True
        factors.append(
            f"Amount (₹{amount:,.0f}) is {ratio_vs_avg:.1f}x your average (₹{avg_amount:,.0f}) "
            f"and well above your usual max (₹{max_usual:,.0f})."
        )
    elif ratio_vs_max >= 2.0 or z_score >= 2.5:
        score += 8.0
        is_unusual_amount = True
        factors.append(
            f"Amount (₹{amount:,.0f}) exceeds your usual spending range (avg ₹{avg_amount:,.0f}, max ₹{max_usual:,.0f})."
        )
    elif ratio_vs_max > 1.25:
        score += 3.0
        factors.append(f"Amount slightly above prior personal maximum (₹{max_usual:,.0f}).")

    # 2. Time-of-day deviation relative to THIS user's active hours
    hour_key = str(int(tx_hour) % 24)
    total_hour_obs = sum(typical_hours.values()) or 1
    hour_freq = typical_hours.get(hour_key, 0) / total_hour_obs
    is_unusual_hour = False
    if total_hour_obs >= 5 and hour_freq == 0.0:
        prev_h = str((int(tx_hour) - 1) % 24)
        next_h = str((int(tx_hour) + 1) % 24)
        if typical_hours.get(prev_h, 0) == 0 and typical_hours.get(next_h, 0) == 0:
            is_unusual_hour = True
            score += 4.0 if (0 <= tx_hour <= 5) else 2.0
            factors.append(f"Transaction hour ({tx_hour:02d}:00) differs from your usual active hours.")

    # 3. Transaction type familiarity
    total_type_obs = sum(preferred_types.values()) or 1
    type_share = preferred_types.get(tx_type, 0) / total_type_obs
    is_unusual_type = False
    if total_type_obs >= 5 and type_share < 0.05:
        is_unusual_type = True
        score += 2.0
        factors.append(f"Uncommon transaction type ({tx_type}) for your account.")

    # 4. Prior suspicious activity history
    if suspicious_count >= 2:
        score += min(3.0, float(suspicious_count))
        factors.append(f"Account has {suspicious_count} prior flagged/suspicious transactions.")

    return {
        "score": round(min(20.0, score), 2),
        "tx_count": tx_count,
        "avg_amount": round(avg_amount, 2),
        "std_amount": round(std_amount, 2),
        "max_usual_amount": round(max_usual, 2),
        "recent_amounts_count": len(recent_success_amounts),
        "last_success_tx_at": last_tx_at.isoformat() if last_tx_at else None,
        "hours_since_last_tx": hours_since_last_tx,
        "amount_ratio_vs_avg": round(ratio_vs_avg, 2),
        "amount_zscore": round(z_score, 2),
        "is_unusual_amount": is_unusual_amount,
        "is_unusual_hour": is_unusual_hour,
        "is_unusual_type": is_unusual_type,
        "suspicious_tx_count": suspicious_count,
        "typical_hours": typical_hours,
        "preferred_types": preferred_types,
        "factors": factors,
    }


def update_behaviour_profile_after_tx(
    db,
    user_id: int,
    amount: float,
    tx_type: str,
    tx_hour: int,
    was_successful: bool,
    was_suspicious: bool,
) -> BehaviourProfile:
    """Incrementally update user's BehaviourProfile only after completion/resolution."""
    profile = db.get(BehaviourProfile, user_id)
    if profile is None:
        profile = BehaviourProfile(user_id=user_id, typical_hours_json={}, preferred_types_json={})
        db.add(profile)

    if was_suspicious:
        profile.suspicious_tx_count = int(profile.suspicious_tx_count or 0) + 1

    if was_successful:
        n = int(profile.tx_count or 0)
        old_avg = float(profile.avg_amount or 0.0)
        old_std = float(profile.std_amount or 0.0)
        new_n = n + 1
        new_avg = old_avg + (amount - old_avg) / new_n
        if new_n > 1:
            old_m2 = (old_std ** 2) * max(1, n - 1)
            new_m2 = old_m2 + (amount - old_avg) * (amount - new_avg)
            new_std = math.sqrt(max(0.0, new_m2 / (new_n - 1)))
        else:
            new_std = 0.0

        old_max = float(profile.max_usual_amount or 0.0)
        new_max = max(old_max, amount) if n < 5 else max(old_max, min(amount, max(old_max * 1.5, new_avg * 2.5)))

        hours = dict(profile.typical_hours_json or {})
        h_key = str(int(tx_hour) % 24)
        hours[h_key] = int(hours.get(h_key, 0)) + 1

        types = dict(profile.preferred_types_json or {})
        types[tx_type] = int(types.get(tx_type, 0)) + 1

        recent_count = (
            db.query(Transaction)
            .filter(Transaction.user_id == user_id, Transaction.status == "SUCCESS")
            .count()
        )
        profile.tx_count = new_n
        profile.avg_amount = round(new_avg, 2)
        profile.std_amount = round(new_std, 2)
        profile.max_usual_amount = round(new_max, 2)
        profile.typical_hours_json = hours
        profile.preferred_types_json = types
        profile.avg_daily_tx = round(max(1.0, float(recent_count) / 7.0), 2)

    profile.updated_at = utc_now_naive()
    return profile
