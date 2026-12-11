# PayGuardX — Intelligent Digital Payment Fraud Detection System

## 1. Project Introduction
**PayGuardX** is an academic final-year Computer Science & Engineering (CSE) full-stack digital payment fraud detection and risk-scoring application. It combines PaySim-trained Machine Learning models (**XGBoost Classifier** and **Isolation Forest**) with real-time, per-user contextual analyzers (**Behaviour**, **Location & Device**, **Beneficiary**, and **Transaction Velocity**) backed by a **MySQL** database and a **Flask + HTML5/CSS3/Vanilla JavaScript + Chart.js** web interface.

> **Academic Simulation Disclaimer:** PayGuardX is an educational payment simulation system. It does **not** connect to real banking rails, UPI gateways, or NPCI networks, and no real money transfers occur.

---

## 2. Problem Statement
Conventional rule-only fraud systems rely on static global thresholds (e.g., blocking every transaction above ₹10,000 or after midnight), generating high false positives on legitimate users while missing coordinated multi-signal attacks. Conversely, raw machine learning models trained on synthetic datasets like PaySim can overfit to dataset-specific patterns (such as 100% balance depletion) if used without contextual calibration.

---

## 3. Project Objectives
1. Train a leak-free machine learning pipeline on the **6.36 million-row PaySim dataset** using chronological splitting and causal feature engineering.
2. Distinguish **genuine unusual behaviour** (e.g., an established user travelling regionally or spending their small wallet balance) from **multi-signal fraudulent behaviour**.
3. Maintain individual per-user behavioural baselines, beneficiary trust histories, device/location histories, and short-window velocity tracking in **MySQL**.
4. Deliver an explainable `0–100` risk score with separate ML signals, clear human-readable reasons, and backend-enforced step-up verification.
5. Run cleanly from a single Flask server (`python api.py`) on Windows without React or Node.js dependencies.

---

## 4. System Architecture

```text
Browser (HTML5 + CSS3 + Vanilla JS + Fetch API + Chart.js)
   │  Same-origin Session Cookie + X-CSRF-Token
   ▼
Flask Server (api.py)
   ├── authentication.py       PBKDF2-SHA256 hashing, session auth, CSRF, rate limiting
   ├── database.py             SQLAlchemy 2.0 ORM (8 MySQL tables, parameterized queries)
   ├── risk_engine.py          Central fusion (XGBoost + IsoForest + 4 contextual analyzers)
   │     ├── behavior_analyzer.py
   │     ├── location_analyzer.py
   │     ├── beneficiary_analyzer.py
   │     └── velocity_analyzer.py
   └── models/                 PaySim XGBoost, Calibrator, Isolation Forest, Scaler
   │
   ▼
MySQL 8.0+ Database (payguardx_db)
```

---

## 5. Technology Stack
- **Frontend:** HTML5, CSS3, Vanilla JavaScript, Fetch API, Chart.js 4.x
- **Backend:** Python 3.12, Flask 2.0.1, Werkzeug, SQLAlchemy 2.0.48
- **Database:** MySQL 8.0+ (`PyMySQL` / `mysql-connector-python`)
- **Machine Learning:** XGBoost 3.2.0, Scikit-learn 1.8.0 (`IsolationForest`, `StandardScaler`, `CalibratedClassifierCV`), Pandas 2.3.3, NumPy 2.4.2, Joblib

---

## 6. Dataset Description (`dataset/paysimdataset.csv`)
Inspected using chunked Pandas streaming:
- **Total Records:** `6,362,620` rows across `11` columns (`step`, `type`, `amount`, `nameOrig`, `oldbalanceOrg`, `newbalanceOrig`, `nameDest`, `oldbalanceDest`, `newbalanceDest`, `isFraud`, `isFlaggedFraud`).
- **Missing Values / Negative Balances:** `0` missing values, `0` negative balances.
- **Class Imbalance:** `6,354,407` genuine (`99.8709%`) vs. `8,213` fraud (`0.1291%`, ~`773.7:1` imbalance).
- **Fraud by Type:** Fraud occurs only in `CASH_OUT` (`4,116 / 2,237,500`) and `TRANSFER` (`4,097 / 532,909`), with `0` frauds in `PAYMENT` (`2,151,495`), `CASH_IN` (`1,399,284`), and `DEBIT` (`41,432`).
- **Dataset Scope:** PaySim contains **no** GPS coordinates, IP addresses, device IDs, or real-world calendar timestamps. Location and device signals in PayGuardX use simulated/user-provided application telemetry stored in MySQL.

---

## 7. Machine Learning Methodology (`model_trainer.py`)
- **Anti-Leakage Design:** Excludes `isFraud`, `isFlaggedFraud`, post-transaction balances (`newbalanceOrig`, `newbalanceDest`), raw `step`, and arbitrary account ID encodings (`LabelEncoder` removed).
- **20 Pre-Transaction Features:** One-hot transaction `type` (5), `log_amount`, `log_oldbalance_orig`, `amount_to_orig_ratio`, `log_expected_newbalance_orig`, `is_full_balance_drain`, `is_zero_orig_balance`, `is_zero_amount`, `is_dest_merchant`, `log_oldbalance_dest`, `is_zero_dest_balance`, cyclic `sin_hour`/`cos_hour`/`is_night_hours`, and causal destination history (`log_dest_prev_tx_count`, `amount_vs_dest_avg_ratio`).
- **Chronological Split (`step`):**
  - Train (`step <= 450`): `6,014,717` rows (`5,057` fraud), downsampled genuine rows (`10%`) to `605,185` rows with `scale_pos_weight = 118.67`.
  - Validation (`451 <= step <= 580`): Full `187,180` rows (`1,370` fraud) for hyperparameter tuning & sigmoid probability calibration (`CalibratedClassifierCV` + `FrozenEstimator`).
  - Held-Out Test (`step >= 581`): Full `160,723` rows (`1,786` fraud, `158,937` genuine).
- **Isolation Forest:** Fitted on `250,000` genuine training samples (`y_train == 0`) with quantile boundaries (`p50`, `p95`, `p99`, `p99.9`) saved in `models/feature_config.json`.

---

## 8. Model Evaluation Metrics (Held-Out Test: `step >= 581`, 160,723 Rows)

| Model | Threshold | TN / FP / FN / TP | Precision | Recall | F1 | PR-AUC | ROC-AUC | FPR | FNR |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| **XGBoost (Calibrated)** | `0.9918` (Val-Opt) | `158,925 / 12 / 4 / 1,782` | `0.9933` | `0.9978` | `0.9955` | `0.9998` | `1.0000` | `0.000076` | `0.0022` |
| **XGBoost (Calibrated)** | `0.5000` | `158,922 / 15 / 2 / 1,784` | `0.9917` | `0.9989` | `0.9953` | `0.9998` | `1.0000` | `0.000094` | `0.0011` |
| **Isolation Forest** | `-0.0082` (`p99` Val) | `157,894 / 1,043 / 1,336 / 450` | `0.3014` | `0.2520` | `0.2745` | `0.2547` | `0.9111` | `0.006562` | `0.7480` |

> **Important Audit Finding:** PaySim synthetic frauds almost always drain `100%` of `oldbalanceOrg` (`is_full_balance_drain` importance `0.6348`). In live operation, `risk_engine.py` caps ML weight and applies full-drain attenuation when independent behavioural, location, device, velocity, and beneficiary signals are normal.

---

## 9. MySQL Database Structure (`schema.sql`, `database.py`, `migrate_db.py`)
1. `users` — Account details, PBKDF2 `password_hash`, `tx_pin_hash`, balance, home location, `role` (`CUSTOMER` / `DEVELOPER`).
2. `beneficiaries` — Saved recipients, `beneficiary_type`, `trust_status` (`NEW` → `ESTABLISHED` → `TRUSTED`), transfer counts/totals.
3. `transactions` — Full ledger with `UNIQUE idempotency_key`, `UNIQUE analysis_id`, server UTC timestamp + local hour/timezone, device fingerprint hash, location source/accuracy, separate ML & analyzer sub-scores, final `risk_score`, `risk_level`, `status`, and JSON explanation.
4. `device_history` — Per-user SHA-256 hashed persistent browser device IDs, device category, OS/browser, `is_trusted`, `first_seen_at`, `last_seen_at`.
5. `location_history` — Observed GPS coordinates (`NULL` when unavailable; never fabricated), `accuracy_meters`, `telemetry_status`, `source_type` (`GPS`, `IP_APPROX`, `USER_PROVIDED`, `SIMULATED`, `UNAVAILABLE`), `observed_at`.
6. `behaviour_profiles` — Per-user spending statistics (`avg_amount`, `std_amount`, `max_usual_amount`, `typical_hours_json`, `preferred_types_json`, `avg_daily_tx`, `suspicious_tx_count`).
7. `fraud_alerts` — Security alerts linked to flagged/verified transactions.
8. `verification_logs` — Hashed dynamic OTP challenges (`otp_hash`), expiry (`expires_at`), attempt counters, and status.
9. `analysis_snapshots` — Short-lived server snapshots binding analyzed GPS/device/server-time telemetry and payment fields (`analysis_id`) to confirmation so browsers cannot alter context between analysis and payment.

---

## 10. Backend Architecture
- `config.py` — Environment-driven settings, timezone (`APP_TIMEZONE`), reverse-geocoding options, and snapshot TTL.
- `database.py` — SQLAlchemy ORM models, engine pooling, `--init`, `--check`, and `--grant-dev <email>` CLI.
- `migrate_db.py` — Non-destructive MySQL migration script for upgrading existing `payguardx_db` tables safely.
- `authentication.py` — Registration validation, PBKDF2 password/PIN hashing, session cookies, CSRF validation, login rate limiting, and `DEVELOPER` role guards.
- `behavior_analyzer.py` — Personal baseline comparison against MySQL `transactions` & `behaviour_profiles` + incremental Welford updates on success.
- `location_analyzer.py` — Browser GPS validation, privacy-conscious cached Nominatim reverse geocoding, Haversine travel-speed plausibility, and hashed device familiarity checks.
- `beneficiary_analyzer.py` — Beneficiary novelty & historical trust progression.
- `velocity_analyzer.py` — Server-timestamped 5-minute, 1-hour, and 24-hour burst & repeat-transfer detection.
- `risk_engine.py` — Combines calibrated XGBoost (`0–26`), Isolation Forest (`0–18`, ML total capped at `35`), Behaviour (`0–20`), Location/Device (`0–20`, up to `24` on impossible travel + new device), Velocity (`0–15`), and Beneficiary (`0–10`).
- `api.py` — Flask app serving all customer pages, protected `/developer-testing` page, and JSON REST endpoints.

---

## 11. Frontend Architecture (`templates/` & `static/`)
Built with Jinja templates, CSS3, Vanilla JS, Fetch API, and Chart.js:
1. `/login` & `/register` — Secure authentication & cold-start profile initialization.
2. `/dashboard` — Live MySQL wallet & KPIs, Chart.js trend/distribution charts, PaySim reference separation banner, recent transactions.
3. `/send-money` — Streamlined customer payment form (recipient, amount, type only); automatically collects browser GPS (`navigator.geolocation.getCurrentPosition`) and persistent app device ID (`localStorage`), sends to `/api/transactions/analyze`, binds `analysis_id` to `/api/transactions/confirm`, and runs step-up verification when required.
4. `/transactions`, `/risk-analysis`, `/beneficiaries`, `/behavior-profile`, `/alerts`, `/settings` — Full account, history, explainability, beneficiary, behaviour, alert triage, and device-trust management.
5. `/developer-testing` — Restricted exclusively to `DEVELOPER` accounts for controlled `SIMULATED` scenario testing without polluting customer history.

---

## 12. Fraud Detection Workflow
1. Customer enters only recipient, amount, and transaction type on `/send-money` and clicks **Analyze Transaction**.
2. Browser requests `navigator.geolocation.getCurrentPosition()` and attaches the persistent `localStorage` device ID + category/OS summary.
3. `POST /api/transactions/analyze` generates an authoritative server UTC/local timestamp, validates GPS & device hash, retrieves full MySQL history, runs the 20-feature PaySim ML models + all contextual analyzers, stores an `AnalysisSnapshot` (`analysis_id`), and returns explainable risk results (without persisting location/device history prematurely).
4. `POST /api/transactions/confirm` verifies `idempotency_key` and `analysis_id` (ownership, expiry, matching amount/recipient/type), recomputes risk with preserved snapshot + fresh DB velocity, and completes `LOW RISK` (`0–29`) immediately or creates `PENDING_VERIFICATION` + `VerificationLog` + `FraudAlert`.
5. `POST /api/transactions/verify-otp` validates PIN/OTP (plus account password for `HIGH`/`VERY HIGH` risk), updates balances, behaviour profile, beneficiary stats, and persists the preserved location/device snapshot only upon verified completion.

---

## 13. Risk Scoring Explanation
- **`0–29` (`LOW RISK`):** `ALLOW` — Completes simulated payment immediately.
- **`30–59` (`MEDIUM RISK`):** `ADDITIONAL_VERIFICATION` — Requires Security PIN / OTP verification.
- **`60–79` (`HIGH RISK`):** `STRONG_VERIFICATION` — Requires Security PIN / OTP + Account Password.
- **`80–100` (`VERY HIGH RISK`):** `MANUAL_REVIEW_OR_STRONG_VERIFICATION` — Creates critical alert and requires strong verification or cancellation.

---

## 14. Installation Instructions (Windows)
```powershell
cd d:\fraud-transcation.dummy
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

## 15. Windows Setup & 16. MySQL Installation and Configuration
1. **Install MySQL Community Server 8.0+** on Windows using the official MySQL Installer (select *MySQL Server* and *MySQL Shell/Workbench*), start the `MySQL80` Windows service, and set a root password.
2. **Create the Database & User** in MySQL Command Line Client or MySQL Workbench:
   ```sql
   CREATE DATABASE IF NOT EXISTS payguardx_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
   CREATE USER 'payguardx_user'@'localhost' IDENTIFIED BY 'ChooseAStrongPassword!';
   GRANT ALL PRIVILEGES ON payguardx_db.* TO 'payguardx_user'@'localhost';
   FLUSH PRIVILEGES;
   ```
   Alternatively, import `schema.sql` directly:
   ```powershell
   mysql -u root -p < schema.sql
   ```
3. **Configure Environment Variables:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Edit `.env` and set `DB_HOST=127.0.0.1`, `DB_PORT=3306`, `DB_NAME=payguardx_db`, `DB_USER=payguardx_user`, `DB_PASSWORD=ChooseAStrongPassword!`, and a strong random `FLASK_SECRET_KEY`.
4. **Verify, Initialize & Migrate Tables:**
   ```powershell
   .\.venv\Scripts\python.exe database.py --check --init
   .\.venv\Scripts\python.exe migrate_db.py
   ```
   *(Optional, to grant Developer Testing access to your test account: `.\.venv\Scripts\python.exe database.py --grant-dev your@email.com`)*

---

## 17. Model Training Instructions
Trained PaySim models are already saved in `models/`. To retrain from `dataset/paysimdataset.csv`:
```powershell
.\.venv\Scripts\python.exe model_trainer.py
```

---

## 18. Application Execution Instructions
Once MySQL is running and `.env` is configured:
```powershell
.\.venv\Scripts\python.exe api.py
```
Then open `http://127.0.0.1:5000` in your browser and register an account on `/register`.

---

## 19. API Documentation
All state-changing routes (`POST`, `DELETE`) require a valid session (except `/api/register`, `/api/login`) and the `X-CSRF-Token` header:
- `POST /api/register` — Register user and initialize cold-start `behaviour_profiles` (no fake location/device seeded).
- `POST /api/login` — Authenticate via email/phone + password (rate-limited after 5 failures).
- `POST /api/logout` — Clear session.
- `GET /api/dashboard` — Return live user stats, Chart.js series, recent transactions, and PaySim reference summary.
- `POST /api/transactions/analyze` — Collect automatic GPS + persistent device hash + server UTC/local timestamp, run ML + analyzers, store short-lived `AnalysisSnapshot`, return `analysis_id`.
- `POST /api/transactions/confirm` — Validate `idempotency_key` + `analysis_id` snapshot, recompute risk, complete `ALLOW` or open `VerificationLog` + `FraudAlert`.
- `POST /api/transactions/verify-otp` — Complete or cancel pending challenge (`challenge_id`, `otp_or_pin`, `account_password`), persisting preserved location/device snapshot only on verified success.
- `POST /api/dev/simulate-analyze` — Developer-only (`role == 'DEVELOPER'`) simulation endpoint for testing cities/devices/hours/VPN without writing customer history.
- `GET /api/transactions` — List user's transactions (`?status=&risk_level=`).
- `GET /api/beneficiaries`, `POST /api/beneficiaries`, `DELETE /api/beneficiaries/<id>` — Beneficiary CRUD.
- `GET /api/behavior/profile` — Personal spending stats, hourly/type histograms, devices, and locations.
- `GET /api/alerts`, `POST /api/alerts/<id>/resolve` — List and triage alerts.
- `GET /api/model/metrics` — Return PaySim evaluation metrics (`models/model_metrics.json`).
- `GET /api/settings`, `POST /api/settings` — Update profile/home city, PIN, password, or device trust.
- `GET /api/health` — Database and ML readiness check.

---

## 20. Testing Results
- **Automated 10-Scenario & Security Suite (`.\.venv\Scripts\python.exe tests/test_scenarios.py`):** `Ran 4 tests in 5.620s — OK` covering MySQL 8 DDL compilation (9 tables), clean `/send-money` UI check, Scenarios 1–10 (cold start, existing history, Karimnagar→Hyderabad travel, impossible travel, new device, denied GPS, 5-minute burst, unusual amount, verification snapshot preservation, user isolation, tampered/expired snapshots, CSRF, idempotency, developer-role guard, and offline reverse-geocode resilience).
- **Live MySQL 8.0.46 Integration:** Verified live TCP connection, `migrate_db.py` schema migration across all 9 tables, `/api/health`, and full end-to-end `register → analyze → confirm → DB persistence → cleanup` against `payguardx_db`.

---

## 21. Project Limitations
- PaySim is a synthetic dataset lacking real-world merchant-payment fraud, GPS telemetry, and long-term multi-month sender histories.
- Browser `localStorage` device IDs are application-scoped (clearing browser storage generates a new ID; browsers do not expose hardware serials).
- Browser GPS accuracy depends on OS/Wi-Fi/GPS availability, and reverse geocoding relies on an external service (OpenStreetMap Nominatim) when online, falling back safely to `"GPS Validated (City Unavailable)"` if unreachable.
- Rate limiting uses an in-process sliding window (suitable for single-instance demo execution; multi-worker deployments would use Redis).

## 22. Future Enhancements
- Real-time IP ASN/VPN reputation intelligence and WebAuthn/FIDO2 passkey step-up authentication.
- Graph-based mule-ring detection across shared beneficiary networks.
- Automated model drift monitoring and feedback loop from `CONFIRMED_FRAUD` alerts.
