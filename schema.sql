-- PayGuardX MySQL Relational Database Schema (9 Tables)
-- Compatible with MySQL 8.0+ (utf8mb4, InnoDB)

CREATE DATABASE IF NOT EXISTS payguardx_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE payguardx_db;

-- 1. Users
CREATE TABLE IF NOT EXISTS users (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(160) NOT NULL UNIQUE,
    phone_number VARCHAR(20) NOT NULL UNIQUE,
    upi_id VARCHAR(120) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    tx_pin_hash VARCHAR(255) NOT NULL,
    balance DECIMAL(14, 2) NOT NULL DEFAULT 50000.00,
    home_city VARCHAR(80) NOT NULL DEFAULT 'Karimnagar',
    home_state VARCHAR(80) NOT NULL DEFAULT 'Telangana',
    home_country VARCHAR(80) NOT NULL DEFAULT 'India',
    role ENUM('CUSTOMER', 'DEVELOPER') NOT NULL DEFAULT 'CUSTOMER',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_users_phone (phone_number),
    INDEX idx_users_upi (upi_id)
) ENGINE=InnoDB;

-- 2. Beneficiaries
CREATE TABLE IF NOT EXISTS beneficiaries (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    name VARCHAR(120) NOT NULL,
    upi_id VARCHAR(120) NOT NULL,
    phone_number VARCHAR(20) NULL,
    bank_account VARCHAR(40) NULL,
    beneficiary_type ENUM('PERSON', 'MERCHANT') NOT NULL DEFAULT 'PERSON',
    trust_status ENUM('NEW', 'ESTABLISHED', 'TRUSTED', 'FLAGGED') NOT NULL DEFAULT 'NEW',
    successful_tx_count INT UNSIGNED NOT NULL DEFAULT 0,
    total_transferred DECIMAL(14, 2) NOT NULL DEFAULT 0.00,
    last_tx_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_beneficiaries_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY uq_user_beneficiary_upi (user_id, upi_id),
    INDEX idx_beneficiaries_user (user_id)
) ENGINE=InnoDB;

-- 3. Transactions (with Idempotency, Server UTC Timestamp, and Snapshot Integrity)
CREATE TABLE IF NOT EXISTS transactions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tx_reference VARCHAR(40) NOT NULL UNIQUE,
    idempotency_key VARCHAR(80) NOT NULL UNIQUE,
    analysis_id VARCHAR(64) NULL UNIQUE,
    user_id BIGINT UNSIGNED NOT NULL,
    beneficiary_id BIGINT UNSIGNED NULL,
    receiver_name VARCHAR(120) NOT NULL,
    receiver_upi VARCHAR(120) NOT NULL,
    tx_type ENUM('TRANSFER', 'PAYMENT', 'CASH_OUT', 'CASH_IN', 'DEBIT') NOT NULL DEFAULT 'TRANSFER',
    amount DECIMAL(14, 2) NOT NULL,
    old_balance_orig DECIMAL(14, 2) NOT NULL,
    new_balance_orig DECIMAL(14, 2) NOT NULL,
    device_label VARCHAR(120) NULL,
    device_fingerprint_hash VARCHAR(128) NULL,
    location_label VARCHAR(120) NULL,
    location_source VARCHAR(32) NULL,
    location_accuracy_m FLOAT NULL,
    is_simulated_context TINYINT(1) NOT NULL DEFAULT 0,
    simulated_hour TINYINT UNSIGNED NULL,
    tx_hour_local TINYINT UNSIGNED NULL,
    timezone_name VARCHAR(64) NULL,
    telemetry_metadata_json JSON NULL,
    xgb_fraud_prob DECIMAL(7, 6) NOT NULL DEFAULT 0.000000,
    iso_anomaly_score DECIMAL(6, 2) NOT NULL DEFAULT 0.00,
    behaviour_score DECIMAL(6, 2) NOT NULL DEFAULT 0.00,
    location_device_score DECIMAL(6, 2) NOT NULL DEFAULT 0.00,
    beneficiary_score DECIMAL(6, 2) NOT NULL DEFAULT 0.00,
    velocity_score DECIMAL(6, 2) NOT NULL DEFAULT 0.00,
    risk_score DECIMAL(6, 2) NOT NULL DEFAULT 0.00,
    risk_level ENUM('LOW RISK', 'MEDIUM RISK', 'HIGH RISK', 'VERY HIGH RISK') NOT NULL DEFAULT 'LOW RISK',
    recommended_action ENUM('ALLOW', 'ADDITIONAL_VERIFICATION', 'STRONG_VERIFICATION', 'MANUAL_REVIEW_OR_STRONG_VERIFICATION') NOT NULL DEFAULT 'ALLOW',
    status ENUM('SUCCESS', 'PENDING_VERIFICATION', 'UNDER_REVIEW', 'BLOCKED', 'FAILED') NOT NULL DEFAULT 'PENDING_VERIFICATION',
    explanation_json JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at DATETIME NULL,
    CONSTRAINT fk_transactions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_transactions_beneficiary FOREIGN KEY (beneficiary_id) REFERENCES beneficiaries(id) ON DELETE SET NULL,
    INDEX idx_tx_user_created (user_id, created_at),
    INDEX idx_tx_status (status),
    INDEX idx_tx_risk_level (risk_level)
) ENGINE=InnoDB;

-- 4. Device History
CREATE TABLE IF NOT EXISTS device_history (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    device_fingerprint VARCHAR(128) NOT NULL,
    device_label VARCHAR(120) NOT NULL,
    device_type ENUM('MOBILE', 'LAPTOP', 'DESKTOP', 'OTHER') NOT NULL DEFAULT 'MOBILE',
    os_browser VARCHAR(160) NULL,
    is_trusted TINYINT(1) NOT NULL DEFAULT 0,
    is_simulated TINYINT(1) NOT NULL DEFAULT 0,
    first_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_device_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY uq_user_device_fp (user_id, device_fingerprint),
    INDEX idx_device_user (user_id)
) ENGINE=InnoDB;

-- 5. Location History
CREATE TABLE IF NOT EXISTS location_history (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    city VARCHAR(80) NULL,
    state VARCHAR(80) NULL,
    country VARCHAR(80) NULL,
    latitude DECIMAL(9, 6) NULL,
    longitude DECIMAL(9, 6) NULL,
    accuracy_meters FLOAT NULL,
    telemetry_status VARCHAR(40) NULL,
    ip_address VARCHAR(64) NULL,
    is_vpn_suspected TINYINT(1) NOT NULL DEFAULT 0,
    source_type ENUM('GPS', 'IP_APPROX', 'USER_PROVIDED', 'SIMULATED', 'UNAVAILABLE') NOT NULL DEFAULT 'GPS',
    observed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_location_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_loc_user_time (user_id, observed_at)
) ENGINE=InnoDB;

-- 6. Behaviour Profiles (1-to-1 per user)
CREATE TABLE IF NOT EXISTS behaviour_profiles (
    user_id BIGINT UNSIGNED PRIMARY KEY,
    tx_count INT UNSIGNED NOT NULL DEFAULT 0,
    avg_amount DECIMAL(14, 2) NOT NULL DEFAULT 0.00,
    std_amount DECIMAL(14, 2) NOT NULL DEFAULT 0.00,
    max_usual_amount DECIMAL(14, 2) NOT NULL DEFAULT 0.00,
    avg_daily_tx DECIMAL(8, 2) NOT NULL DEFAULT 0.00,
    typical_hours_json JSON NULL,
    preferred_types_json JSON NULL,
    suspicious_tx_count INT UNSIGNED NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_profile_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 7. Fraud Alerts
CREATE TABLE IF NOT EXISTS fraud_alerts (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    transaction_id BIGINT UNSIGNED NOT NULL,
    severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL DEFAULT 'MEDIUM',
    alert_type VARCHAR(60) NOT NULL,
    title VARCHAR(160) NOT NULL,
    description TEXT NOT NULL,
    status ENUM('OPEN', 'VERIFIED_SAFE', 'DISMISSED', 'CONFIRMED_FRAUD') NOT NULL DEFAULT 'OPEN',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at DATETIME NULL,
    CONSTRAINT fk_alerts_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_alerts_tx FOREIGN KEY (transaction_id) REFERENCES transactions(id) ON DELETE CASCADE,
    INDEX idx_alerts_user_status (user_id, status),
    INDEX idx_alerts_created (created_at)
) ENGINE=InnoDB;

-- 8. Verification Logs
CREATE TABLE IF NOT EXISTS verification_logs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    challenge_id VARCHAR(64) NOT NULL UNIQUE,
    user_id BIGINT UNSIGNED NOT NULL,
    transaction_id BIGINT UNSIGNED NOT NULL,
    challenge_type ENUM('OTP_OR_PIN', 'STRONG_VERIFICATION', 'MANUAL_REVIEW') NOT NULL DEFAULT 'OTP_OR_PIN',
    otp_hash VARCHAR(255) NOT NULL,
    attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    max_attempts TINYINT UNSIGNED NOT NULL DEFAULT 3,
    expires_at DATETIME NOT NULL,
    status ENUM('PENDING', 'PASSED', 'FAILED', 'EXPIRED') NOT NULL DEFAULT 'PENDING',
    verified_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_verif_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_verif_tx FOREIGN KEY (transaction_id) REFERENCES transactions(id) ON DELETE CASCADE,
    INDEX idx_verif_tx (transaction_id),
    INDEX idx_verif_user_status (user_id, status)
) ENGINE=InnoDB;

-- 9. Analysis Snapshots (binds analyzed context securely to confirmation)
CREATE TABLE IF NOT EXISTS analysis_snapshots (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    analysis_id VARCHAR(64) NOT NULL UNIQUE,
    user_id BIGINT UNSIGNED NOT NULL,
    beneficiary_id BIGINT UNSIGNED NULL,
    receiver_name VARCHAR(120) NOT NULL,
    receiver_upi VARCHAR(120) NOT NULL,
    tx_type ENUM('TRANSFER', 'PAYMENT', 'CASH_OUT', 'CASH_IN', 'DEBIT') NOT NULL DEFAULT 'TRANSFER',
    amount DECIMAL(14, 2) NOT NULL,
    server_timestamp_utc DATETIME NOT NULL,
    local_hour TINYINT UNSIGNED NOT NULL,
    timezone_name VARCHAR(64) NOT NULL,
    device_fingerprint_hash VARCHAR(128) NOT NULL,
    device_type ENUM('MOBILE', 'LAPTOP', 'DESKTOP', 'OTHER') NOT NULL DEFAULT 'OTHER',
    device_label VARCHAR(120) NOT NULL,
    os_browser VARCHAR(160) NULL,
    gps_lat DECIMAL(9, 6) NULL,
    gps_lng DECIMAL(9, 6) NULL,
    gps_accuracy_m FLOAT NULL,
    gps_status VARCHAR(40) NOT NULL,
    resolved_city VARCHAR(80) NULL,
    resolved_state VARCHAR(80) NULL,
    resolved_country VARCHAR(80) NULL,
    location_source VARCHAR(32) NOT NULL,
    telemetry_json JSON NULL,
    analysis_result_json JSON NULL,
    is_consumed TINYINT(1) NOT NULL DEFAULT 0,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_snap_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_snap_user_exp (user_id, expires_at)
) ENGINE=InnoDB;
