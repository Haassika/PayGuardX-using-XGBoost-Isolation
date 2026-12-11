"""
PayGuardX - Automatic Location, Reverse Geocoding & Device Analyzer
Evaluates live browser GPS coordinates (when granted) or unavailable GPS states,
compares against previous valid MySQL LocationHistory via Haversine speed, and
assesses application-specific persistent device identifiers stored as hashes.

NOTE: PaySim contains NO GPS, device, or real-world timestamp data.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from config import Config
from database import DeviceHistory, LocationHistory, User, utc_now_naive

DEVICE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{16,64}$")
VALID_DEVICE_TYPES = {"MOBILE", "LAPTOP", "DESKTOP", "OTHER"}

# Privacy-conscious in-memory reverse-geocode cache: (lat_2dp, lng_2dp) -> (expires_at_mono, result_dict)
_GEOCODE_CACHE: Dict[Tuple[float, float], Tuple[float, Dict]] = {}


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two coordinates in kilometers."""
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))


def hash_device_identifier(user_id: int, raw_device_id: str) -> str:
    """Create a stable user-scoped SHA-256 fingerprint hash without storing raw browser UUIDs."""
    return hashlib.sha256(f"pgx_dev_v1:{int(user_id)}:{raw_device_id}".encode("utf-8")).hexdigest()


def parse_and_validate_device(user_id: int, device_payload: dict | None, user_agent: str = "") -> Tuple[Optional[str], Optional[Dict]]:
    """Validate application-specific persistent device identifier and non-invasive metadata."""
    dp = device_payload if isinstance(device_payload, dict) else {}
    raw_id = str(dp.get("device_id", "")).strip()
    if not raw_id or not DEVICE_ID_RE.match(raw_id):
        return "Valid application device identifier (16-64 chars) is required.", None

    dtype = str(dp.get("device_type", "OTHER")).strip().upper()
    if dtype not in VALID_DEVICE_TYPES:
        dtype = "OTHER"

    os_browser = str(dp.get("os_browser", "")).strip()[:150]
    if not os_browser:
        os_browser = (user_agent or "Browser Client")[:150]

    label = str(dp.get("device_label", "")).strip()[:100]
    if not label:
        label = f"{dtype.title()} ({os_browser[:40]})"

    return None, {
        "device_fingerprint_hash": hash_device_identifier(user_id, raw_id),
        "device_type": dtype,
        "os_browser": os_browser,
        "device_label": label,
    }


def validate_gps_payload(gps_payload: dict | None) -> Dict:
    """
    Validate browser GPS telemetry without ever fabricating coordinates or falling back
    to the user's registered home location.
    """
    if not isinstance(gps_payload, dict):
        return {
            "status": "UNAVAILABLE",
            "available": False,
            "lat": None,
            "lng": None,
            "accuracy_m": None,
            "poor_accuracy": False,
            "source_type": "UNAVAILABLE",
        }

    status = str(gps_payload.get("status", "UNAVAILABLE")).strip().upper()
    if status != "GRANTED":
        allowed_statuses = {"DENIED", "UNAVAILABLE", "TIMEOUT", "UNSUPPORTED"}
        norm_status = status if status in allowed_statuses else "UNAVAILABLE"
        return {
            "status": norm_status,
            "available": False,
            "lat": None,
            "lng": None,
            "accuracy_m": None,
            "poor_accuracy": False,
            "source_type": "UNAVAILABLE",
        }

    try:
        lat = float(gps_payload.get("latitude"))
        lng = float(gps_payload.get("longitude"))
        acc_raw = gps_payload.get("accuracy")
        acc = float(acc_raw) if acc_raw is not None else None
    except (TypeError, ValueError):
        return {
            "status": "INVALID_COORDS",
            "available": False,
            "lat": None,
            "lng": None,
            "accuracy_m": None,
            "poor_accuracy": False,
            "source_type": "UNAVAILABLE",
        }

    if not (math.isfinite(lat) and math.isfinite(lng) and -90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
        return {
            "status": "INVALID_COORDS",
            "available": False,
            "lat": None,
            "lng": None,
            "accuracy_m": None,
            "poor_accuracy": False,
            "source_type": "UNAVAILABLE",
        }

    if acc is not None and (not math.isfinite(acc) or acc < 0):
        acc = None

    poor_accuracy = acc is not None and acc > 5000.0
    return {
        "status": "POOR_ACCURACY" if poor_accuracy else "GPS_GRANTED",
        "available": True,
        "lat": round(lat, 6),
        "lng": round(lng, 6),
        "accuracy_m": round(acc, 1) if acc is not None else None,
        "poor_accuracy": poor_accuracy,
        "source_type": "GPS",
    }


def reverse_geocode_coords(lat: float, lng: float) -> Dict:
    """
    Privacy-conscious, cached, timeout-bounded reverse geocoding.
    Never invents home location if the external service is unavailable or disabled.
    """
    if not Config.REVERSE_GEOCODE_ENABLED:
        return {"city": None, "state": None, "country": None, "geocode_status": "DISABLED"}

    cache_key = (round(lat, 2), round(lng, 2))
    now_mono = time.monotonic()
    cached = _GEOCODE_CACHE.get(cache_key)
    if cached and cached[0] > now_mono:
        return dict(cached[1])

    params = urllib.parse.urlencode({
        "format": "jsonv2",
        "lat": f"{lat:.4f}",
        "lon": f"{lng:.4f}",
        "zoom": "10",
        "addressdetails": "1",
    })
    url = f"{Config.REVERSE_GEOCODE_URL}?{params}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": Config.REVERSE_GEOCODE_USER_AGENT,
            "Accept": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=Config.REVERSE_GEOCODE_TIMEOUT_SEC) as resp:
            raw = resp.read().decode("utf-8")
            payload = json.loads(raw)
        addr = payload.get("address") or {}
        city = addr.get("city") or addr.get("town") or addr.get("village") or addr.get("county") or addr.get("state_district")
        state = addr.get("state")
        country = addr.get("country")
        result = {
            "city": str(city)[:80] if city else None,
            "state": str(state)[:80] if state else None,
            "country": str(country)[:80] if country else None,
            "geocode_status": "OK" if (city or state or country) else "UNRESOLVED",
        }
        _GEOCODE_CACHE[cache_key] = (now_mono + Config.REVERSE_GEOCODE_CACHE_TTL_SEC, dict(result))
        return result
    except Exception:
        return {"city": None, "state": None, "country": None, "geocode_status": "REVERSE_GEOCODE_UNAVAILABLE"}


def _format_loc_label(city: Optional[str], state: Optional[str], country: Optional[str], status: str) -> str:
    parts = [p for p in (city, state, country) if p]
    if parts:
        return ", ".join(parts[:2])
    if status in ("GPS_GRANTED", "POOR_ACCURACY"):
        return "GPS Validated (City Unavailable)"
    return "Location Unavailable"


def analyze_location_and_device(
    db,
    user_id: int,
    device_info: Dict,
    gps_validated: Dict,
    now_utc: Optional[datetime] = None,
    reverse_geocode_fn=None,
    simulated_prev_location: Optional[Dict] = None,
    simulated_travel_hours: Optional[float] = None,
    is_vpn_simulated: bool = False,
    is_simulated_mode: bool = False,
) -> Dict:
    """
    Compare current GPS/device context against the authenticated user's MySQL history.
    """
    now = now_utc or utc_now_naive()
    dev_fp = device_info["device_fingerprint_hash"]

    all_devices = (
        db.query(DeviceHistory)
        .filter(DeviceHistory.user_id == user_id)
        .order_by(DeviceHistory.last_seen_at.desc())
        .all()
    )
    known_device = next((d for d in all_devices if d.device_fingerprint == dev_fp), None)
    is_new_device = known_device is None
    is_first_device_ever = len(all_devices) == 0
    is_trusted_device = bool(known_device.is_trusted) if known_device else False

    # Previous valid location observations from MySQL (never fabricated from home_city)
    recent_valid_locs = (
        db.query(LocationHistory)
        .filter(
            LocationHistory.user_id == user_id,
            LocationHistory.latitude.isnot(None),
            LocationHistory.longitude.isnot(None),
        )
        .order_by(LocationHistory.observed_at.desc())
        .limit(5)
        .all()
    )
    prev_loc: Optional[LocationHistory] = recent_valid_locs[0] if recent_valid_locs else None

    # Resolve current city/state/country if GPS granted (unless already resolved by dev sim)
    cur_city = gps_validated.get("city")
    cur_state = gps_validated.get("state")
    cur_country = gps_validated.get("country")
    geocode_status = "NOT_REQUESTED"

    if gps_validated["available"] and not is_simulated_mode:
        geo_fn = reverse_geocode_fn or reverse_geocode_coords
        geo = geo_fn(gps_validated["lat"], gps_validated["lng"])
        cur_city = geo.get("city")
        cur_state = geo.get("state")
        cur_country = geo.get("country")
        geocode_status = geo.get("geocode_status", "UNAVAILABLE")
    elif is_simulated_mode and gps_validated["available"]:
        geocode_status = "SIMULATED"

    cur_label = _format_loc_label(cur_city, cur_state, cur_country, gps_validated["status"])

    factors: List[str] = []
    score = 0.0
    distance_km = 0.0
    elapsed_hours: Optional[float] = None
    implied_speed_kmh = 0.0
    impossible_travel = False

    # Determine previous reference coordinates (live DB or explicit developer-testing override)
    prev_lat = float(prev_loc.latitude) if prev_loc is not None else None
    prev_lng = float(prev_loc.longitude) if prev_loc is not None else None
    prev_obs_at = prev_loc.observed_at if prev_loc is not None else None
    prev_city_label = (
        _format_loc_label(prev_loc.city, prev_loc.state, prev_loc.country, prev_loc.telemetry_status or "GPS_GRANTED")
        if prev_loc is not None
        else None
    )
    prev_country = prev_loc.country if prev_loc is not None else None
    prev_source = prev_loc.source_type if prev_loc is not None else None

    if is_simulated_mode and simulated_prev_location is not None:
        prev_lat = float(simulated_prev_location["lat"])
        prev_lng = float(simulated_prev_location["lng"])
        prev_city_label = f"{simulated_prev_location['city']}, {simulated_prev_location['state']}"
        prev_country = simulated_prev_location["country"]
        prev_source = "SIMULATED"

    if not gps_validated["available"]:
        travel_status = "CURRENT_LOCATION_UNAVAILABLE"
        location_confidence = "LOW_UNAVAILABLE"
        score += 2.0
        factors.append(
            f"Current GPS location unavailable ({gps_validated['status'].lower().replace('_', ' ')}); "
            "confidence in location checks reduced without blocking."
        )
    else:
        location_confidence = "LOW_POOR_ACCURACY" if gps_validated["poor_accuracy"] else "HIGH_GPS"
        if gps_validated["poor_accuracy"]:
            score += 1.5
            factors.append(
                f"Low-accuracy GPS signal ({gps_validated['accuracy_m']:.0f} m); travel thresholds relaxed."
            )

        if prev_lat is None or prev_lng is None:
            travel_status = "FIRST_LOCATION_OBSERVATION"
        else:
            distance_km = haversine_km(prev_lat, prev_lng, gps_validated["lat"], gps_validated["lng"])
            if is_simulated_mode and simulated_travel_hours is not None:
                elapsed_hours = max(0.05, float(simulated_travel_hours))
            elif prev_obs_at is not None:
                delta_sec = max(60.0, (now - prev_obs_at).total_seconds())
                elapsed_hours = delta_sec / 3600.0
            else:
                elapsed_hours = 6.0

            if distance_km <= 25.0:
                travel_status = "SAME_CITY_OR_NEARBY"
            else:
                implied_speed_kmh = distance_km / elapsed_hours
                # Account for poor GPS accuracy or approximate IP history before flagging impossible travel
                speed_limit = 900.0
                if gps_validated["poor_accuracy"] or prev_source == "IP_APPROX":
                    speed_limit = 1400.0

                if (implied_speed_kmh > speed_limit and distance_km > 300.0) or (
                    implied_speed_kmh > 250.0 and distance_km > 60.0 and elapsed_hours < 0.25 and not gps_validated["poor_accuracy"]
                ):
                    impossible_travel = True
                    travel_status = "IMPOSSIBLE_TRAVEL"
                    if is_vpn_simulated or prev_source == "IP_APPROX":
                        score += 8.0
                        factors.append(
                            f"Apparent {distance_km:,.0f} km jump ({prev_city_label or 'prior location'} → {cur_label}) "
                            f"in {elapsed_hours:.2f}h, attenuated due to approximate IP/VPN uncertainty."
                        )
                    else:
                        score += 13.0
                        factors.append(
                            f"Potentially impossible travel: {prev_city_label or 'prior location'} → {cur_label} "
                            f"({distance_km:,.0f} km in {elapsed_hours:.2f}h ≈ {implied_speed_kmh:,.0f} km/h)."
                        )
                elif prev_country and cur_country and cur_country != prev_country:
                    travel_status = "CROSS_COUNTRY_PLAUSIBLE"
                    score += 5.0
                    factors.append(
                        f"Country change ({prev_country} → {cur_country}) over {elapsed_hours:.1f}h appears travel-plausible."
                    )
                else:
                    travel_status = "PLAUSIBLE_REGIONAL_TRAVEL"
                    score += 2.0
                    factors.append(
                        f"Plausible regional travel ({prev_city_label or 'prior location'} → {cur_label}, "
                        f"{distance_km:,.0f} km in {elapsed_hours:.1f}h); travel alone is not treated as fraud."
                    )

    # Device evaluation
    if is_first_device_ever:
        score += 2.0
        factors.append(
            f"First device recorded for this account ({device_info['device_label']}); treated safely as cold-start."
        )
    elif is_new_device:
        score += 9.0
        factors.append(
            f"New/unrecognized device identifier ({device_info['device_label']}, {device_info['device_type']})."
        )
    elif not is_trusted_device:
        score += 3.5
        factors.append(
            f"Recognized device ({device_info['device_label']}) not yet explicitly verified as trusted."
        )

    if is_vpn_simulated and not impossible_travel:
        score += 3.0
        factors.append("Simulated VPN / approximate IP indicator active (not treated as exact GPS).")

    cap = 24.0 if (impossible_travel and is_new_device and not is_first_device_ever) else 20.0
    final_score = round(min(cap, score), 2)

    return {
        "score": final_score,
        "current_location": {
            "label": cur_label,
            "city": cur_city,
            "state": cur_state,
            "country": cur_country,
            "lat": gps_validated["lat"],
            "lng": gps_validated["lng"],
            "accuracy_m": gps_validated["accuracy_m"],
            "status": gps_validated["status"],
            "source_type": gps_validated["source_type"] if not is_simulated_mode else "SIMULATED",
            "geocode_status": geocode_status,
            "confidence": location_confidence,
        },
        "previous_location": {
            "label": prev_city_label,
            "observed_at": prev_obs_at.isoformat() if prev_obs_at else None,
            "source_type": prev_source,
            "accuracy_m": prev_loc.accuracy_meters if prev_loc else None,
            "recent_count": len(recent_valid_locs),
        },
        "distance_km": round(distance_km, 1),
        "elapsed_hours": round(elapsed_hours, 2) if elapsed_hours is not None else None,
        "implied_speed_kmh": round(implied_speed_kmh, 1),
        "travel_status": travel_status,
        "impossible_travel": impossible_travel,
        "is_new_device": is_new_device,
        "is_first_device_ever": is_first_device_ever,
        "is_trusted_device": is_trusted_device,
        "known_device_count": len(all_devices),
        "device_label": device_info["device_label"],
        "device_type": device_info["device_type"],
        "os_browser": device_info["os_browser"],
        "device_fingerprint_hash": dev_fp,
        "is_vpn_simulated": is_vpn_simulated,
        "is_simulated": is_simulated_mode,
        "factors": factors,
    }


def record_location_and_device(
    db,
    user_id: int,
    loc_snapshot: Dict,
    device_snapshot: Dict,
    observed_at_utc: datetime,
    ip_address: str = "127.0.0.1",
    trust_device_on_verified_success: bool = False,
    is_simulated: bool = False,
) -> None:
    """
    Persist location and device observation ONLY when a transaction succeeds.
    Never fabricates coordinates if GPS was unavailable.
    """
    db.add(
        LocationHistory(
            user_id=user_id,
            city=loc_snapshot.get("city"),
            state=loc_snapshot.get("state"),
            country=loc_snapshot.get("country"),
            latitude=loc_snapshot.get("lat"),
            longitude=loc_snapshot.get("lng"),
            accuracy_meters=loc_snapshot.get("accuracy_m"),
            telemetry_status=loc_snapshot.get("status"),
            ip_address=ip_address[:64],
            is_vpn_suspected=bool(loc_snapshot.get("is_vpn_simulated", False)),
            source_type=loc_snapshot.get("source_type", "UNAVAILABLE"),
            observed_at=observed_at_utc,
        )
    )

    dev_fp = device_snapshot["device_fingerprint_hash"]
    dev = (
        db.query(DeviceHistory)
        .filter(
            DeviceHistory.user_id == user_id,
            DeviceHistory.device_fingerprint == dev_fp,
        )
        .first()
    )
    if dev is None:
        db.add(
            DeviceHistory(
                user_id=user_id,
                device_fingerprint=dev_fp,
                device_label=device_snapshot["device_label"][:120],
                device_type=device_snapshot["device_type"] if device_snapshot["device_type"] in VALID_DEVICE_TYPES else "OTHER",
                os_browser=(device_snapshot.get("os_browser") or "Browser Client")[:160],
                is_trusted=bool(trust_device_on_verified_success),
                is_simulated=bool(is_simulated),
                first_seen_at=observed_at_utc,
                last_seen_at=observed_at_utc,
            )
        )
    else:
        dev.last_seen_at = observed_at_utc
        if trust_device_on_verified_success:
            dev.is_trusted = True
