"""
PayGuardX - Safe Non-Destructive MySQL Migration Script
Adds new columns and the `analysis_snapshots` table to existing MySQL 8.0+
installations without dropping tables or erasing existing user data.
"""

from __future__ import annotations

from sqlalchemy import inspect, text

from database import Base, DatabaseManager


def run_safe_migration() -> None:
    mgr = DatabaseManager()
    mgr.check_connection()

    # 1. Create any missing tables (e.g., analysis_snapshots)
    Base.metadata.create_all(bind=mgr.engine)

    insp = inspect(mgr.engine)

    def existing_cols(table_name: str) -> set[str]:
        if table_name not in insp.get_table_names():
            return set()
        return {c["name"] for c in insp.get_columns(table_name)}

    statements = []

    # 2. users.role
    u_cols = existing_cols("users")
    if "role" not in u_cols:
        statements.append(
            "ALTER TABLE users ADD COLUMN role ENUM('CUSTOMER', 'DEVELOPER') NOT NULL DEFAULT 'CUSTOMER' AFTER home_country"
        )

    # 3. transactions new telemetry/snapshot/timezone columns
    t_cols = existing_cols("transactions")
    if "analysis_id" not in t_cols:
        statements.append("ALTER TABLE transactions ADD COLUMN analysis_id VARCHAR(64) NULL UNIQUE AFTER idempotency_key")
    if "device_fingerprint_hash" not in t_cols:
        statements.append("ALTER TABLE transactions ADD COLUMN device_fingerprint_hash VARCHAR(128) NULL AFTER device_label")
    if "location_source" not in t_cols:
        statements.append("ALTER TABLE transactions ADD COLUMN location_source VARCHAR(32) NULL AFTER location_label")
    if "location_accuracy_m" not in t_cols:
        statements.append("ALTER TABLE transactions ADD COLUMN location_accuracy_m FLOAT NULL AFTER location_source")
    if "tx_hour_local" not in t_cols:
        statements.append("ALTER TABLE transactions ADD COLUMN tx_hour_local TINYINT UNSIGNED NULL AFTER simulated_hour")
    if "timezone_name" not in t_cols:
        statements.append("ALTER TABLE transactions ADD COLUMN timezone_name VARCHAR(64) NULL AFTER tx_hour_local")
    if "telemetry_metadata_json" not in t_cols:
        statements.append("ALTER TABLE transactions ADD COLUMN telemetry_metadata_json JSON NULL AFTER timezone_name")
    statements.append(
        "ALTER TABLE transactions MODIFY COLUMN is_simulated_context TINYINT(1) NOT NULL DEFAULT 0"
    )

    # 4. location_history nullable coords + accuracy + telemetry_status + GPS/UNAVAILABLE enum
    l_cols = existing_cols("location_history")
    if "accuracy_meters" not in l_cols:
        statements.append("ALTER TABLE location_history ADD COLUMN accuracy_meters FLOAT NULL AFTER longitude")
    if "telemetry_status" not in l_cols:
        statements.append("ALTER TABLE location_history ADD COLUMN telemetry_status VARCHAR(40) NULL AFTER accuracy_meters")
    statements.extend([
        "ALTER TABLE location_history MODIFY COLUMN city VARCHAR(80) NULL",
        "ALTER TABLE location_history MODIFY COLUMN state VARCHAR(80) NULL",
        "ALTER TABLE location_history MODIFY COLUMN country VARCHAR(80) NULL",
        "ALTER TABLE location_history MODIFY COLUMN latitude DECIMAL(9, 6) NULL",
        "ALTER TABLE location_history MODIFY COLUMN longitude DECIMAL(9, 6) NULL",
        "ALTER TABLE location_history MODIFY COLUMN source_type ENUM('GPS', 'IP_APPROX', 'USER_PROVIDED', 'SIMULATED', 'UNAVAILABLE') NOT NULL DEFAULT 'GPS'",
    ])

    # 5. device_history default is_simulated = 0
    statements.append(
        "ALTER TABLE device_history MODIFY COLUMN is_simulated TINYINT(1) NOT NULL DEFAULT 0"
    )

    with mgr.engine.begin() as conn:
        for sql in statements:
            conn.execute(text(sql))

    print(f"Safe MySQL migration completed ({len(statements)} schema statements applied).")


if __name__ == "__main__":
    run_safe_migration()
