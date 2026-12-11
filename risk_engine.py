"""
PayGuardX - Central Smart Risk Engine
Combines:
1. Calibrated PaySim XGBoost fraud signal (20-feature pipeline; NO GPS/device features)
2. PaySim Isolation Forest anomaly score (percentile-normalized 0-100)
3. User Behaviour Analyzer (MySQL history)
4. Location & Device Analyzer (automatic GPS + persistent device hash)
5. Beneficiary Analyzer (MySQL beneficiary history)
6. Transaction Velocity Analyzer (server UTC rolling windows)
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Dict, List, Optional
from zoneinfo import ZoneInfo

import joblib
import numpy as np

from behavior_analyzer import analyze_user_behaviour
from beneficiary_analyzer import analyze_beneficiary
from config import Config
from database import utc_now_naive
from location_analyzer import analyze_location_and_device
from model_trainer import build_single_feature_vector
from velocity_analyzer import analyze_velocity


def server_time_context(now_utc: Optional[datetime] = None) -> Dict:
    """Return authoritative server UTC timestamp and converted local hour/timezone."""
    utc_dt = now_utc or utc_now_naive()
    try:
        tz = ZoneInfo(Config.APP_TIMEZONE)
    except Exception:
        tz = ZoneInfo("UTC")
    aware_utc = utc_dt.replace(tzinfo=ZoneInfo("UTC"))
    local_dt = aware_utc.astimezone(tz)
    return {
        "utc_dt": utc_dt,
        "local_hour": int(local_dt.hour),
        "timezone_name": str(tz),
        "local_iso": local_dt.isoformat(),
    }


class RiskEngine:
    """Loads Phase 2 ML artifacts once and evaluates transactions."""

    def __init__(self) -> None:
        self.xgb_model = joblib.load(Config.XGB_MODEL_PATH)
        self.xgb_calibrator = joblib.load(Config.XGB_CALIBRATOR_PATH)
        self.iso_forest = joblib.load(Config.ISO_FOREST_PATH)
        self.scaler = joblib.load(Config.SCALER_PATH)

        with open(Config.FEATURE_CONFIG_PATH, "r", encoding="utf-8") as f:
            self.feature_config = json.load(f)
        with open(Config.MODEL_METRICS_PATH, "r", encoding="utf-8") as f:
            self.model_metrics = json.load(f)

        self.anom_quantiles = self.feature_config["anomaly_reference_quantiles"]

    def normalize_isolation_forest_score(self, raw_anom: float) -> Dict:
        """Map -decision_function(X) monotonically to 0-100 using validation genuine quantiles."""
        q = self.anom_quantiles
        p50 = float(q["p50_genuine"])
        p95 = float(q["p95_genuine"])
        p99 = float(q["p99_genuine"])
        p999 = float(q["p999_genuine"])

        if raw_anom <= p50:
            norm = max(0.0, 15.0 * (raw_anom - (p50 - 0.15)) / 0.15)
            band = "NORMAL (<=p50)"
        elif raw_anom <= p95:
            norm = 15.0 + 40.0 * (raw_anom - p50) / max(1e-6, p95 - p50)
            band = "MILD_TAIL (p50-p95)"
        elif raw_anom <= p99:
            norm = 55.0 + 25.0 * (raw_anom - p95) / max(1e-6, p99 - p95)
            band = "ELEVATED_ANOMALY (p95-p99)"
        elif raw_anom <= p999:
            norm = 80.0 + 15.0 * (raw_anom - p99) / max(1e-6, p999 - p99)
            band = "HIGH_ANOMALY (p99-p99.9)"
        else:
            norm = min(100.0, 95.0 + 5.0 * (raw_anom - p999) / max(1e-6, p999 - p99))
            band = "EXTREME_ANOMALY (>p99.9)"

        return {
            "raw_score": round(float(raw_anom), 6),
            "normalized_score_0_100": round(float(norm), 2),
            "percentile_band": band,
            "is_outlier": raw_anom >= p99,
        }

    def evaluate_transaction(
        self,
        db,
        user,
        amount: float,
        tx_type: str,
        receiver_name: str,
        receiver_upi: str,
        device_info: Dict,
        gps_validated: Dict,
        beneficiary_id: Optional[int] = None,
        now_utc: Optional[datetime] = None,
        local_hour_override: Optional[int] = None,
        reverse_geocode_fn=None,
        simulated_prev_location: Optional[Dict] = None,
        simulated_travel_hours: Optional[float] = None,
        is_vpn_simulated: bool = False,
        is_simulated_mode: bool = False,
        exclude_tx_id: Optional[int] = None,
        old_balance_dest: float = 0.0,
    ) -> Dict:
        """Run 20-feature PaySim ML models + all MySQL contextual analyzers."""
        tctx = server_time_context(now_utc)
        eff_utc = tctx["utc_dt"]
        hour = int(local_hour_override) % 24 if (is_simulated_mode and local_hour_override is not None) else tctx["local_hour"]
        old_bal_orig = float(user.balance)

        # 1. Contextual Analyzers (strictly scoped to user.id)
        ben_res = analyze_beneficiary(db, user.id, beneficiary_id, receiver_upi, receiver_name)
        beh_res = analyze_user_behaviour(
            db, user.id, amount, tx_type, hour, ben_res.get("beneficiary_id"), now_utc=eff_utc
        )
        loc_res = analyze_location_and_device(
            db=db,
            user_id=user.id,
            device_info=device_info,
            gps_validated=gps_validated,
            now_utc=eff_utc,
            reverse_geocode_fn=reverse_geocode_fn,
            simulated_prev_location=simulated_prev_location,
            simulated_travel_hours=simulated_travel_hours,
            is_vpn_simulated=is_vpn_simulated,
            is_simulated_mode=is_simulated_mode,
        )
        vel_res = analyze_velocity(
            db, user.id, amount, receiver_upi, now_utc=eff_utc, exclude_tx_id=exclude_tx_id
        )

        # 2. PaySim ML Inference (exact 20-feature pipeline; GPS/device excluded)
        vec = build_single_feature_vector(
            tx_type=tx_type,
            amount=amount,
            old_balance_orig=old_bal_orig,
            old_balance_dest=old_balance_dest,
            hour_of_day=hour,
            is_dest_merchant=bool(ben_res["is_merchant"] or tx_type.upper() == "PAYMENT"),
            dest_prev_tx_count=int(ben_res["successful_tx_count"]),
            dest_prev_avg_amount=float(ben_res["avg_transferred"]),
        )
        vec_scaled = self.scaler.transform(vec).astype(np.float32)

        raw_xgb_prob = float(self.xgb_model.predict_proba(vec_scaled)[0, 1])
        cal_xgb_prob = float(self.xgb_calibrator.predict_proba(vec_scaled)[0, 1])
        raw_iso_score = float(-self.iso_forest.decision_function(vec_scaled)[0])
        iso_info = self.normalize_isolation_forest_score(raw_iso_score)
        iso_norm = iso_info["normalized_score_0_100"]

        is_full_drain = bool(old_bal_orig > 0 and amount >= old_bal_orig * 0.99 and tx_type.upper() != "CASH_IN")

        # 3. Corroboration & Full-Balance Drain Attenuation Safeguard
        corroborating_signals = 0
        if iso_norm >= 60.0 and beh_res["tx_count"] >= 3:
            corroborating_signals += 1
        if beh_res["score"] >= 8.0:
            corroborating_signals += 1
        if loc_res["score"] >= 9.0:
            corroborating_signals += 1
        if ben_res["score"] >= 6.0 and beh_res["tx_count"] >= 3:
            corroborating_signals += 1
        if vel_res["score"] >= 5.0:
            corroborating_signals += 1

        xgb_component = cal_xgb_prob * 26.0
        iso_component = (iso_norm / 100.0) * 18.0
        # Cold-start softening: PaySim Isolation Forest treats unseen small balances/dests conservatively
        if beh_res["tx_count"] == 0 and amount <= 5000.0 and not loc_res["impossible_travel"]:
            iso_component = min(iso_component, 12.0)

        attenuated = False
        attenuation_note = None
        if is_full_drain and cal_xgb_prob >= 0.5:
            small_or_normal_amount = (
                (beh_res["tx_count"] >= 3 and amount <= max(beh_res["max_usual_amount"] * 1.25, beh_res["avg_amount"] * 1.5))
                or (beh_res["tx_count"] < 3 and amount <= 5000.0)
            )
            if corroborating_signals == 0 and (small_or_normal_amount or not ben_res["is_new_beneficiary"]):
                attenuated = True
                xgb_component = min(xgb_component, 12.0)
                attenuation_note = (
                    "XGBoost flagged a PaySim full-balance depletion pattern; attenuated because amount, "
                    "device, location, velocity, and beneficiary history show no independent fraud signals."
                )
            elif corroborating_signals == 1 and not loc_res["impossible_travel"] and not loc_res["is_new_device"]:
                attenuated = True
                xgb_component = min(xgb_component, 16.0)
                attenuation_note = (
                    "Full-balance depletion pattern partially attenuated due to limited independent risk corroboration."
                )

        ml_pattern_score = round(min(35.0, xgb_component + iso_component), 2)

        # Combine orthogonal signals
        combined_score = (
            ml_pattern_score
            + beh_res["score"]
            + loc_res["score"]
            + ben_res["score"]
            + vel_res["score"]
        )

        # Safeguard: Physically impossible travel requires verification (never auto-blocks alone)
        if loc_res["impossible_travel"] and not is_vpn_simulated:
            combined_score = max(combined_score, 42.0 if loc_res["is_new_device"] else 33.0)

        # Multi-signal critical escalation when full-drain + 3+ independent anomalies align
        if is_full_drain and corroborating_signals >= 3:
            combined_score = max(combined_score, 80.0)

        final_risk_score = round(min(100.0, max(0.0, combined_score)), 2)

        # Decision categories
        if final_risk_score <= Config.RISK_LOW_MAX:
            risk_level = "LOW RISK"
            recommended_action = "ALLOW"
            summary = "Transaction aligns with normal behaviour and context. Safe to proceed."
        elif final_risk_score <= Config.RISK_MEDIUM_MAX:
            risk_level = "MEDIUM RISK"
            recommended_action = "ADDITIONAL_VERIFICATION"
            summary = "Moderate anomalies detected. Additional backend verification (PIN/OTP) is required."
        elif final_risk_score <= Config.RISK_HIGH_MAX:
            risk_level = "HIGH RISK"
            recommended_action = "STRONG_VERIFICATION"
            summary = "Multiple elevated risk signals detected. Stronger verification is required before proceeding."
        else:
            risk_level = "VERY HIGH RISK"
            recommended_action = "MANUAL_REVIEW_OR_STRONG_VERIFICATION"
            summary = "Critical multi-signal risk detected. Strong verification and security review required."

        # Explanations
        risk_factors: List[str] = []
        if cal_xgb_prob >= 0.5:
            if attenuated and attenuation_note:
                risk_factors.append(attenuation_note)
            else:
                risk_factors.append(
                    f"PaySim XGBoost pattern signal elevated ({cal_xgb_prob * 100:.1f}% model score; "
                    f"synthetic dataset reference, not standalone real-world proof)."
                )
        if iso_norm >= 55.0:
            risk_factors.append(
                f"Isolation Forest detected an unusual transaction pattern ({iso_norm:.1f}/100, {iso_info['percentile_band']})."
            )
        risk_factors.extend(beh_res["factors"])
        risk_factors.extend(loc_res["factors"])
        risk_factors.extend(ben_res["factors"])
        risk_factors.extend(vel_res["factors"])
        if not risk_factors:
            risk_factors.append("All ML, behavioural, location, device, velocity, and beneficiary checks look normal.")

        return {
            "server_time": {
                "utc_iso": eff_utc.isoformat() + "Z",
                "local_hour": hour,
                "timezone_name": tctx["timezone_name"],
                "local_iso": tctx["local_iso"],
            },
            "xgboost_fraud_signal": {
                "raw_probability": round(raw_xgb_prob, 6),
                "calibrated_probability": round(cal_xgb_prob, 6),
                "calibrated_percent": round(cal_xgb_prob * 100.0, 2),
                "is_full_balance_drain": is_full_drain,
                "attenuated": attenuated,
                "note": attenuation_note or "Calibrated on PaySim chronological validation split (academic model signal).",
            },
            "isolation_forest_anomaly": iso_info,
            "final_risk_score": final_risk_score,
            "risk_level": risk_level,
            "recommended_action": recommended_action,
            "summary": summary,
            "component_scores": {
                "ml_pattern": ml_pattern_score,
                "behaviour": beh_res["score"],
                "location_device": loc_res["score"],
                "beneficiary": ben_res["score"],
                "velocity": vel_res["score"],
            },
            "corroborating_signals": corroborating_signals,
            "detected_risk_factors": risk_factors,
            "context_details": {
                "behaviour": beh_res,
                "location_device": loc_res,
                "beneficiary": ben_res,
                "velocity": vel_res,
            },
        }
