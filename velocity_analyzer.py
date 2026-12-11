"""
PayGuardX - Transaction Velocity Analyzer
Automatically computes rolling 5-minute, 1-hour, and 24-hour counts from MySQL
using the authoritative server UTC timestamp and strictly excluding the current transaction.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Dict, List, Optional

from database import BehaviourProfile, Transaction, utc_now_naive


def analyze_velocity(
    db,
    user_id: int,
    amount: float,
    receiver_upi: str,
    now_utc: Optional[datetime] = None,
    exclude_tx_id: Optional[int] = None,
) -> Dict:
    """Evaluate 5-minute, 1-hour, and 24-hour transfer velocity from MySQL history."""
    now = now_utc or utc_now_naive()
    t_5m = now - timedelta(minutes=5)
    t_1h = now - timedelta(hours=1)
    t_24h = now - timedelta(hours=24)

    query = db.query(Transaction).filter(
        Transaction.user_id == user_id,
        Transaction.created_at >= t_24h,
        Transaction.created_at <= now,
        Transaction.status.in_(["SUCCESS", "PENDING_VERIFICATION", "UNDER_REVIEW"]),
    )
    if exclude_tx_id is not None:
        query = query.filter(Transaction.id != exclude_tx_id)

    recent_24h = query.order_by(Transaction.created_at.desc()).all()

    tx_5m = [tx for tx in recent_24h if tx.created_at >= t_5m]
    tx_1h = [tx for tx in recent_24h if tx.created_at >= t_1h]

    same_recipient_10m = [
        tx
        for tx in tx_1h
        if tx.created_at >= (now - timedelta(minutes=10))
        and (tx.receiver_upi or "").lower() == (receiver_upi or "").lower()
    ]
    near_identical_repeats = [
        tx for tx in same_recipient_10m if abs(float(tx.amount) - float(amount)) <= max(1.0, float(amount) * 0.02)
    ]

    profile = db.get(BehaviourProfile, user_id)
    baseline_daily = float(profile.avg_daily_tx) if (profile and float(profile.avg_daily_tx or 0) > 0) else 3.0

    score = 0.0
    factors: List[str] = []

    if len(tx_5m) >= 4:
        score += 10.0
        factors.append(f"High 5-minute transfer burst: {len(tx_5m)} prior transactions in last 5 minutes.")
    elif len(tx_5m) >= 2:
        score += 5.0
        factors.append(f"Elevated short-window activity: {len(tx_5m)} prior transactions in last 5 minutes.")

    if len(tx_1h) >= 6:
        score += 4.0
        factors.append(f"Frequent hourly activity: {len(tx_1h)} prior transactions in last hour.")

    if len(near_identical_repeats) >= 2:
        score += 5.0
        factors.append(
            f"Rapid repeated transfer pattern: {len(near_identical_repeats)} near-identical transfers "
            f"to {receiver_upi} within 10 minutes."
        )
    elif len(same_recipient_10m) >= 3:
        score += 3.0
        factors.append(f"Multiple transfers ({len(same_recipient_10m)}) to same recipient within 10 minutes.")

    if len(recent_24h) > max(8.0, baseline_daily * 3.0):
        score += 3.0
        factors.append(
            f"24-hour count ({len(recent_24h)}) exceeds user baseline (~{baseline_daily:.1f}/day)."
        )

    return {
        "score": round(min(15.0, score), 2),
        "count_5m": len(tx_5m),
        "count_1h": len(tx_1h),
        "count_24h": len(recent_24h),
        "same_recipient_10m": len(same_recipient_10m),
        "near_identical_repeats_10m": len(near_identical_repeats),
        "baseline_daily_tx": round(baseline_daily, 2),
        "factors": factors,
    }
