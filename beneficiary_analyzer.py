"""
PayGuardX - Beneficiary Analyzer
Retrieves recipient history strictly from the logged-in user's MySQL beneficiary
records. A first-time beneficiary alone never automatically blocks a transaction.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from database import Beneficiary, utc_now_naive


def analyze_beneficiary(
    db,
    user_id: int,
    beneficiary_id: Optional[int],
    receiver_upi: str,
    receiver_name: str,
) -> Dict:
    """Assess beneficiary familiarity and history for this user."""
    ben: Optional[Beneficiary] = None
    if beneficiary_id is not None:
        ben = (
            db.query(Beneficiary)
            .filter(Beneficiary.id == beneficiary_id, Beneficiary.user_id == user_id)
            .first()
        )
    elif receiver_upi:
        ben = (
            db.query(Beneficiary)
            .filter(Beneficiary.user_id == user_id, Beneficiary.upi_id == receiver_upi.strip().lower())
            .first()
        )

    factors: List[str] = []
    if ben is None:
        return {
            "score": 7.0,
            "beneficiary_id": None,
            "is_saved": False,
            "is_new_beneficiary": True,
            "is_merchant": False,
            "trust_status": "UNSAVED_NEW",
            "successful_tx_count": 0,
            "total_transferred": 0.0,
            "avg_transferred": 0.0,
            "last_tx_at": None,
            "factors": [f"First-time transfer to unsaved recipient ({receiver_name}); treated as moderate novelty only."],
        }

    succ_count = int(ben.successful_tx_count or 0)
    total_amt = float(ben.total_transferred or 0.0)
    avg_amt = (total_amt / succ_count) if succ_count > 0 else 0.0
    is_merchant = ben.beneficiary_type == "MERCHANT"
    now = utc_now_naive()
    age_hours = (now - ben.created_at).total_seconds() / 3600.0 if ben.created_at else 999.0

    score = 0.0
    is_new = succ_count == 0
    if ben.trust_status == "FLAGGED":
        score = 10.0
        factors.append(f"Beneficiary '{ben.name}' was previously flagged.")
    elif is_new:
        score = 6.0 if age_hours < 24.0 else 4.5
        factors.append(f"Newly added beneficiary '{ben.name}' with 0 prior successful transfers.")
    elif succ_count == 1:
        score = 2.0
        factors.append(f"Beneficiary '{ben.name}' has 1 prior successful transfer.")
    else:
        score = 0.0

    return {
        "score": round(min(10.0, score), 2),
        "beneficiary_id": int(ben.id),
        "is_saved": True,
        "is_new_beneficiary": is_new,
        "is_merchant": is_merchant,
        "trust_status": ben.trust_status,
        "successful_tx_count": succ_count,
        "total_transferred": round(total_amt, 2),
        "avg_transferred": round(avg_amt, 2),
        "last_tx_at": ben.last_tx_at.isoformat() if ben.last_tx_at else None,
        "factors": factors,
    }


def update_beneficiary_after_success(db, beneficiary_id: Optional[int], user_id: int, amount: float) -> None:
    if beneficiary_id is None:
        return
    ben = (
        db.query(Beneficiary)
        .filter(Beneficiary.id == beneficiary_id, Beneficiary.user_id == user_id)
        .first()
    )
    if ben is None:
        return
    ben.successful_tx_count = int(ben.successful_tx_count or 0) + 1
    ben.total_transferred = round(float(ben.total_transferred or 0.0) + float(amount), 2)
    ben.last_tx_at = utc_now_naive()
    if ben.trust_status != "FLAGGED":
        if ben.successful_tx_count >= 3:
            ben.trust_status = "TRUSTED"
        elif ben.successful_tx_count >= 1:
            ben.trust_status = "ESTABLISHED"
