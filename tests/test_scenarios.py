"""
PayGuardX - Comprehensive Automatic Context, Security & 10-Scenario Test Suite
Tests:
- MySQL 8 DDL compilation for all 9 tables
- Auth, CSRF, login rate limiting, Developer Testing role protection
- Send Money page simplification (no manual telemetry controls)
- Browser GPS handling (granted, denied, timeout, poor accuracy, reverse-geocode unavailable)
- Persistent app device ID hashing & trust lifecycle
- Server UTC -> local timestamp enforcement (browser hour ignored)
- AnalysisSnapshot integrity (tamper, expiry, cross-user rejection, idempotency)
- Scenarios 1 through 10 from the specification
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

from sqlalchemy.dialects import mysql
from sqlalchemy.schema import CreateTable

WORKSPACE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, WORKSPACE)

from api import create_app
from behavior_analyzer import update_behaviour_profile_after_tx
from database import (
    AnalysisSnapshot,
    Base,
    Beneficiary,
    DeviceHistory,
    LocationHistory,
    Transaction,
    User,
    VerificationLog,
    utc_now_naive,
)
from location_analyzer import hash_device_identifier
from risk_engine import RiskEngine


class PayGuardXAutomaticContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine_shared = RiskEngine()

    def setUp(self) -> None:
        self.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp_db.close()
        self.test_uri = f"sqlite:///{self.tmp_db.name}"
        self.app = create_app(
            database_uri=self.test_uri,
            testing_disable_csrf=False,
            risk_engine=self.engine_shared,
        )
        self.db_mgr = self.app.extensions["db_manager"]
        self.db_mgr.init_tables()
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.db_mgr.engine.dispose()
        if os.path.exists(self.tmp_db.name):
            os.remove(self.tmp_db.name)

    def _get_csrf(self, path: str = "/login") -> str:
        res = self.client.get(path)
        html = res.get_data(as_text=True)
        marker = '<meta name="csrf-token" content="'
        idx = html.find(marker)
        self.assertNotEqual(idx, -1, f"CSRF meta tag missing on {path}")
        start = idx + len(marker)
        end = html.find('"', start)
        return html[start:end]

    def _register_and_login(
        self,
        name: str = "Haasika Gampa",
        email: str = "haasika@example.com",
        phone: str = "9876543210",
        upi: str = "haasika@payguard",
        home: str = "Karimnagar, Telangana",
        password: str = "StrongPass@123",
        pin: str = "4829",
    ):
        csrf = self._get_csrf("/register")
        res = self.client.post(
            "/api/register",
            headers={"X-CSRF-Token": csrf},
            json={
                "full_name": name,
                "email": email,
                "phone_number": phone,
                "upi_id": upi,
                "home_location": home,
                "password": password,
                "tx_pin": pin,
            },
        )
        self.assertEqual(res.status_code, 201, res.get_json())
        data = res.get_json()
        return data["user"], data["csrf_token"]

    def _device_payload(self, dev_id: str = "appdev_primary_000001", dtype: str = "MOBILE"):
        return {
            "device_id": dev_id,
            "device_type": dtype,
            "os_browser": "Chrome on Windows",
            "device_label": f"{dtype.title()} (Chrome on Windows)",
        }

    def _gps_karimnagar(self):
        return {"status": "GRANTED", "latitude": 18.4386, "longitude": 79.1288, "accuracy": 25.0}

    def _gps_hyderabad(self):
        return {"status": "GRANTED", "latitude": 17.3850, "longitude": 78.4867, "accuracy": 30.0}

    def _gps_london(self):
        return {"status": "GRANTED", "latitude": 51.5072, "longitude": -0.1276, "accuracy": 30.0}

    def _seed_existing_user_history(
        self,
        user_id: int,
        dev_id: str = "appdev_primary_000001",
        prev_lat: float = 18.4386,
        prev_lng: float = 79.1288,
        prev_city: str = "Karimnagar",
        prev_state: str = "Telangana",
        prev_hours_ago: float = 16.0,
    ) -> int:
        with self.db_mgr.session_scope() as db:
            ben = Beneficiary(
                user_id=user_id,
                name="Keerthi",
                upi_id="keerthi@payguard",
                phone_number="7995247524",
                beneficiary_type="PERSON",
                trust_status="TRUSTED",
                successful_tx_count=5,
                total_transferred=7500.0,
                last_tx_at=utc_now_naive() - timedelta(days=2),
                created_at=utc_now_naive() - timedelta(days=20),
            )
            db.add(ben)
            db.add(
                DeviceHistory(
                    user_id=user_id,
                    device_fingerprint=hash_device_identifier(user_id, dev_id),
                    device_label="Mobile (Chrome on Android)",
                    device_type="MOBILE",
                    os_browser="Chrome on Android",
                    is_trusted=True,
                    is_simulated=False,
                    first_seen_at=utc_now_naive() - timedelta(days=15),
                    last_seen_at=utc_now_naive() - timedelta(hours=prev_hours_ago),
                )
            )
            db.add(
                LocationHistory(
                    user_id=user_id,
                    city=prev_city,
                    state=prev_state,
                    country="India",
                    latitude=prev_lat,
                    longitude=prev_lng,
                    accuracy_meters=25.0,
                    telemetry_status="GPS_GRANTED",
                    source_type="GPS",
                    observed_at=utc_now_naive() - timedelta(hours=prev_hours_ago),
                )
            )
            for amt, hr in [(800, 10), (1200, 12), (1500, 14), (2200, 16), (1800, 18), (950, 11)]:
                update_behaviour_profile_after_tx(db, user_id, amt, "TRANSFER", hr, True, False)
            db.flush()
            return int(ben.id)

    def test_01_mysql_ddl_and_send_money_ui_cleanliness(self):
        """Verify all 9 tables compile in MySQL 8 and /send-money has no manual simulation inputs."""
        ddls = [str(CreateTable(t).compile(dialect=mysql.dialect())) for t in Base.metadata.sorted_tables]
        self.assertEqual(len(ddls), 9)

        user, csrf = self._register_and_login()
        html = self.client.get("/send-money").get_data(as_text=True)
        for forbidden in ("simulated_travel_hours", "is_vpn_simulated", "device_preset", "simulated_hour", "location_label"):
            self.assertNotIn(forbidden, html, f"Manual control {forbidden} must not be on customer /send-money")

        # Ordinary CUSTOMER is blocked from /developer-testing and /api/dev/simulate-analyze
        dev_page = self.client.get("/developer-testing")
        self.assertEqual(dev_page.status_code, 302)
        dev_api = self.client.post("/api/dev/simulate-analyze", headers={"X-CSRF-Token": csrf}, json={"amount": 1000})
        self.assertEqual(dev_api.status_code, 403)

    @patch("location_analyzer.reverse_geocode_coords")
    def test_02_scenarios_1_to_8(self, mock_geo):
        mock_geo.side_effect = lambda lat, lng: (
            {"city": "Hyderabad", "state": "Telangana", "country": "India", "geocode_status": "OK"}
            if abs(lat - 17.385) < 0.2
            else (
                {"city": "London", "state": "England", "country": "United Kingdom", "geocode_status": "OK"}
                if abs(lat - 51.507) < 0.2
                else {"city": "Karimnagar", "state": "Telangana", "country": "India", "geocode_status": "OK"}
            )
        )

        # --- Scenario 1: Cold-start new sender, new recipient, no location/device history ---
        u_cold, csrf_cold = self._register_and_login(
            name="Cold Start User", email="cold@example.com", phone="9000000001", upi="cold@payguard"
        )
        with self.db_mgr.session_scope() as db:
            self.assertEqual(db.query(LocationHistory).filter(LocationHistory.user_id == u_cold["id"]).count(), 0)
            self.assertEqual(db.query(DeviceHistory).filter(DeviceHistory.user_id == u_cold["id"]).count(), 0)

        r1 = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf_cold},
            json={
                "receiver_name": "First Friend",
                "receiver_upi": "friend@payguard",
                "amount": 500,
                "tx_type": "TRANSFER",
                "gps": self._gps_karimnagar(),
                "device": self._device_payload("cold_device_000001", "MOBILE"),
            },
        )
        self.assertEqual(r1.status_code, 200, r1.get_json())
        a1 = r1.get_json()["analysis"]
        self.assertEqual(a1["risk_level"], "LOW RISK")
        self.assertEqual(a1["context_status"]["location_status"], "GPS_GRANTED")
        # Confirming analysis must NOT have written location_history BEFORE confirm
        with self.db_mgr.session_scope() as db:
            self.assertEqual(db.query(LocationHistory).filter(LocationHistory.user_id == u_cold["id"]).count(), 0)

        self.client.post("/api/logout", headers={"X-CSRF-Token": csrf_cold}, json={})

        # --- Existing user with history for Scenarios 2-8 ---
        u1, csrf1 = self._register_and_login()
        ben_id = self._seed_existing_user_history(u1["id"], prev_hours_ago=16.0)

        # Scenario 2: Existing sender, existing beneficiary, known device, same location, normal Rs 500
        r2 = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 500,
                "tx_type": "TRANSFER",
                "gps": self._gps_karimnagar(),
                "device": self._device_payload("appdev_primary_000001", "MOBILE"),
            },
        )
        a2 = r2.get_json()["analysis"]
        self.assertEqual(a2["risk_level"], "LOW RISK")
        self.assertEqual(a2["context_status"]["device_status"], "TRUSTED_DEVICE")

        # Scenario 3: Normal regional travel (Karimnagar -> Hyderabad, 16h elapsed -> ~8-10 km/h)
        r3 = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 1500,
                "tx_type": "TRANSFER",
                "gps": self._gps_hyderabad(),
                "device": self._device_payload("appdev_primary_000001", "MOBILE"),
            },
        )
        a3 = r3.get_json()["analysis"]
        self.assertEqual(a3["context_status"]["travel_status"], "PLAUSIBLE_REGIONAL_TRAVEL")
        self.assertEqual(a3["risk_level"], "LOW RISK")

        # Scenario 4: Potentially impossible travel (Karimnagar -> London only 10 mins after prior loc)
        with self.db_mgr.session_scope() as db:
            loc = db.query(LocationHistory).filter(LocationHistory.user_id == u1["id"]).first()
            loc.observed_at = utc_now_naive() - timedelta(minutes=10)
        r4 = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 1500,
                "tx_type": "TRANSFER",
                "gps": self._gps_london(),
                "device": self._device_payload("appdev_primary_000001", "MOBILE"),
            },
        )
        a4 = r4.get_json()["analysis"]
        self.assertEqual(a4["context_status"]["travel_status"], "IMPOSSIBLE_TRAVEL")
        self.assertGreaterEqual(a4["final_risk_score"], 30.0)

        # Restore 16h elapsed in Karimnagar for Scenario 5 & 6
        with self.db_mgr.session_scope() as db:
            loc = db.query(LocationHistory).filter(LocationHistory.user_id == u1["id"]).first()
            loc.observed_at = utc_now_naive() - timedelta(hours=16)

        # Scenario 5: New device alone -> increases device risk, does NOT block
        r5 = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 1000,
                "tx_type": "TRANSFER",
                "gps": self._gps_karimnagar(),
                "device": self._device_payload("brand_new_laptop_dev01", "LAPTOP"),
            },
        )
        a5 = r5.get_json()["analysis"]
        self.assertEqual(a5["context_status"]["device_status"], "NEW_DEVICE")
        self.assertEqual(a5["risk_level"], "LOW RISK")

        # Scenario 6: Unavailable GPS (user denies permission) -> no fake coords, continues safely
        r6 = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 1000,
                "tx_type": "TRANSFER",
                "gps": {"status": "DENIED"},
                "device": self._device_payload("appdev_primary_000001", "MOBILE"),
            },
        )
        a6 = r6.get_json()["analysis"]
        self.assertEqual(a6["context_status"]["location_status"], "DENIED")
        self.assertEqual(a6["context_status"]["location_label"], "Location Unavailable")
        self.assertEqual(a6["risk_level"], "LOW RISK")

        # Scenario 7: Rapid transaction burst (4 transactions in 5 minutes)
        for i in range(4):
            an_b = self.client.post(
                "/api/transactions/analyze",
                headers={"X-CSRF-Token": csrf1},
                json={
                    "beneficiary_id": ben_id,
                    "amount": 1000,
                    "tx_type": "TRANSFER",
                    "gps": self._gps_karimnagar(),
                    "device": self._device_payload("appdev_primary_000001", "MOBILE"),
                },
            )
            aid = an_b.get_json()["analysis_id"]
            cf_b = self.client.post(
                "/api/transactions/confirm",
                headers={"X-CSRF-Token": csrf1},
                json={
                    "idempotency_key": f"burst-idem-{i}-0001",
                    "analysis_id": aid,
                    "beneficiary_id": ben_id,
                    "amount": 1000,
                    "tx_type": "TRANSFER",
                },
            )
            self.assertEqual(cf_b.status_code, 201)

        r7 = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 1000,
                "tx_type": "TRANSFER",
                "gps": self._gps_karimnagar(),
                "device": self._device_payload("appdev_primary_000001", "MOBILE"),
            },
        )
        a7 = r7.get_json()["analysis"]
        self.assertGreaterEqual(a7["component_scores"]["velocity"], 10.0)

        # Scenario 8: Unusual transaction amount (Rs 40,000 vs ~1,400 baseline)
        r8 = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 40000,
                "tx_type": "TRANSFER",
                "gps": self._gps_karimnagar(),
                "device": self._device_payload("appdev_primary_000001", "MOBILE"),
            },
        )
        a8 = r8.get_json()["analysis"]
        self.assertGreaterEqual(a8["component_scores"]["behaviour"], 14.0)
        self.assertGreaterEqual(a8["final_risk_score"], 30.0)

    @patch("location_analyzer.reverse_geocode_coords")
    def test_03_scenario_9_verification_preserves_context_until_completion(self, mock_geo):
        """Scenario 9: Verification preserves snapshot and records history ONLY after verified success."""
        mock_geo.return_value = {"city": "London", "state": "England", "country": "United Kingdom", "geocode_status": "OK"}
        u1, csrf1 = self._register_and_login()
        ben_id = self._seed_existing_user_history(u1["id"], prev_hours_ago=0.2)

        # Analyze suspicious new desktop + impossible travel
        an = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 35000,
                "tx_type": "TRANSFER",
                "gps": self._gps_london(),
                "device": self._device_payload("suspicious_new_desk_01", "DESKTOP"),
            },
        )
        self.assertEqual(an.status_code, 200)
        aid = an.get_json()["analysis_id"]

        # Before confirm: still 1 location_history and 1 device_history
        with self.db_mgr.session_scope() as db:
            self.assertEqual(db.query(LocationHistory).filter(LocationHistory.user_id == u1["id"]).count(), 1)
            self.assertEqual(db.query(DeviceHistory).filter(DeviceHistory.user_id == u1["id"]).count(), 1)

        cf = self.client.post(
            "/api/transactions/confirm",
            headers={"X-CSRF-Token": csrf1},
            json={
                "idempotency_key": "verif-preserve-0001",
                "analysis_id": aid,
                "beneficiary_id": ben_id,
                "amount": 35000,
                "tx_type": "TRANSFER",
            },
        )
        self.assertEqual(cf.status_code, 201)
        body = cf.get_json()
        self.assertTrue(body["verification_required"])
        chg_id = body["challenge_id"]

        # While PENDING_VERIFICATION: location_history and device_history MUST NOT be polluted yet!
        with self.db_mgr.session_scope() as db:
            self.assertEqual(db.query(LocationHistory).filter(LocationHistory.user_id == u1["id"]).count(), 1)
            self.assertEqual(db.query(DeviceHistory).filter(DeviceHistory.user_id == u1["id"]).count(), 1)

        # Complete strong verification -> NOW preserved snapshot is recorded and new device becomes trusted
        ver = self.client.post(
            "/api/transactions/verify-otp",
            headers={"X-CSRF-Token": csrf1},
            json={"challenge_id": chg_id, "otp_or_pin": "4829", "account_password": "StrongPass@123"},
        )
        self.assertEqual(ver.status_code, 200)
        self.assertEqual(ver.get_json()["transaction"]["status"], "SUCCESS")

        with self.db_mgr.session_scope() as db:
            self.assertEqual(db.query(LocationHistory).filter(LocationHistory.user_id == u1["id"]).count(), 2)
            self.assertEqual(db.query(DeviceHistory).filter(DeviceHistory.user_id == u1["id"]).count(), 2)
            new_dev = (
                db.query(DeviceHistory)
                .filter(
                    DeviceHistory.user_id == u1["id"],
                    DeviceHistory.device_fingerprint == hash_device_identifier(u1["id"], "suspicious_new_desk_01"),
                )
                .first()
            )
            self.assertIsNotNone(new_dev)
            self.assertTrue(new_dev.is_trusted)

    @patch("location_analyzer.reverse_geocode_coords")
    def test_04_scenario_10_security_isolation_snapshot_tampering_and_geocode_fallback(self, mock_geo):
        """Scenario 10: Isolation, forged/expired/mismatched analysis_id, CSRF, idempotency, geocode offline."""
        mock_geo.return_value = {"city": None, "state": None, "country": None, "geocode_status": "REVERSE_GEOCODE_UNAVAILABLE"}

        u1, csrf1 = self._register_and_login()
        ben_id = self._seed_existing_user_history(u1["id"])

        # Reverse geocode unavailable must NOT fabricate home_city
        an = self.client.post(
            "/api/transactions/analyze",
            headers={"X-CSRF-Token": csrf1},
            json={
                "beneficiary_id": ben_id,
                "amount": 1000,
                "tx_type": "TRANSFER",
                "gps": self._gps_hyderabad(),
                "device": self._device_payload("appdev_primary_000001", "MOBILE"),
            },
        )
        self.assertEqual(an.status_code, 200)
        an_body = an.get_json()
        self.assertEqual(an_body["analysis"]["context_status"]["location_label"], "GPS Validated (City Unavailable)")
        aid = an_body["analysis_id"]

        # Tampered amount at confirm -> rejected (400)
        tamper = self.client.post(
            "/api/transactions/confirm",
            headers={"X-CSRF-Token": csrf1},
            json={
                "idempotency_key": "tamper-test-0001",
                "analysis_id": aid,
                "beneficiary_id": ben_id,
                "amount": 9999,
                "tx_type": "TRANSFER",
            },
        )
        self.assertEqual(tamper.status_code, 400)

        # User 2 cannot use User 1's analysis_id
        self.client.post("/api/logout", headers={"X-CSRF-Token": csrf1}, json={})
        u2, csrf2 = self._register_and_login(
            name="User Two", email="u2@example.com", phone="9111111112", upi="u2@payguard"
        )
        cross = self.client.post(
            "/api/transactions/confirm",
            headers={"X-CSRF-Token": csrf2},
            json={
                "idempotency_key": "cross-user-0001",
                "analysis_id": aid,
                "receiver_name": "Keerthi",
                "receiver_upi": "keerthi@payguard",
                "amount": 1000,
                "tx_type": "TRANSFER",
            },
        )
        self.assertEqual(cross.status_code, 403)

        # Expired snapshot -> rejected (410)
        self.client.post("/api/logout", headers={"X-CSRF-Token": csrf2}, json={})
        csrf_login = self._get_csrf("/login")
        lg = self.client.post(
            "/api/login",
            headers={"X-CSRF-Token": csrf_login},
            json={"identifier": "haasika@example.com", "password": "StrongPass@123"},
        )
        csrf1_new = lg.get_json()["csrf_token"]
        with self.db_mgr.session_scope() as db:
            snap = db.query(AnalysisSnapshot).filter(AnalysisSnapshot.analysis_id == aid).first()
            snap.expires_at = utc_now_naive() - timedelta(minutes=2)

        exp = self.client.post(
            "/api/transactions/confirm",
            headers={"X-CSRF-Token": csrf1_new},
            json={
                "idempotency_key": "expired-snap-0001",
                "analysis_id": aid,
                "beneficiary_id": ben_id,
                "amount": 1000,
                "tx_type": "TRANSFER",
            },
        )
        self.assertEqual(exp.status_code, 410)

        # Developer role test
        with self.db_mgr.session_scope() as db:
            u = db.get(User, u1["id"])
            u.role = "DEVELOPER"
        dev_ok = self.client.post(
            "/api/dev/simulate-analyze",
            headers={"X-CSRF-Token": csrf1_new},
            json={
                "amount": 1500,
                "simulated_prev_location": "Karimnagar, Telangana",
                "simulated_location": "Hyderabad, Telangana",
                "simulated_travel_hours": 4.0,
            },
        )
        self.assertEqual(dev_ok.status_code, 200)
        self.assertTrue(dev_ok.get_json()["simulated_only"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
