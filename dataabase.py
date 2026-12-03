import sqlite3
import csv
import os

DB_FILE = "database/sentinelx.db"

NETWORK_FILE = "logs/network_data.csv"
THREAT_FILE = "logs/security_alerts.csv"
LOGIN_FILE = "logs/login_alerts.csv"


def connect_db():
    os.makedirs("database", exist_ok=True)
    return sqlite3.connect(DB_FILE)


def create_tables(conn):
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS network_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            protocol TEXT,
            local_ip TEXT,
            local_port TEXT,
            remote_ip TEXT,
            remote_port TEXT,
            status TEXT,
            pid TEXT,
            UNIQUE(timestamp, protocol, local_ip, local_port,
                   remote_ip, remote_port, status, pid)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            severity TEXT,
            alert_type TEXT,
            details TEXT,
            UNIQUE(severity, alert_type, details)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            severity TEXT,
            source_ip TEXT,
            failed_attempts INTEGER,
            message TEXT,
            UNIQUE(severity, source_ip, failed_attempts, message)
        )
    """)

    conn.commit()


def import_network_data(conn):
    if not os.path.exists(NETWORK_FILE):
        print("Network file not found.")
        return

    cursor = conn.cursor()

    with open(NETWORK_FILE, newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            cursor.execute("""
                INSERT OR IGNORE INTO network_records
                (timestamp, protocol, local_ip, local_port,
                 remote_ip, remote_port, status, pid)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                row.get("timestamp", ""),
                row.get("protocol", ""),
                row.get("local_ip", ""),
                row.get("local_port", ""),
                row.get("remote_ip", ""),
                row.get("remote_port", ""),
                row.get("status", ""),
                row.get("pid", "")
            ))

    conn.commit()


def import_threat_alerts(conn):
    if not os.path.exists(THREAT_FILE):
        print("Threat alert file not found.")
        return

    cursor = conn.cursor()

    with open(THREAT_FILE, newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            cursor.execute("""
                INSERT OR IGNORE INTO threat_alerts
                (severity, alert_type, details)
                VALUES (?, ?, ?)
            """, (
                row.get("severity", ""),
                row.get("type", ""),
                row.get("details", "")
            ))

    conn.commit()


def import_login_alerts(conn):
    if not os.path.exists(LOGIN_FILE):
        print("Login alert file not found.")
        return

    cursor = conn.cursor()

    with open(LOGIN_FILE, newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            cursor.execute("""
                INSERT OR IGNORE INTO login_alerts
                (severity, source_ip, failed_attempts, message)
                VALUES (?, ?, ?, ?)
            """, (
                row.get("severity", ""),
                row.get("source_ip", ""),
                int(row.get("failed_attempts", 0)),
                row.get("message", "")
            ))

    conn.commit()


def show_summary(conn):
    cursor = conn.cursor()

    tables = [
        "network_records",
        "threat_alerts",
        "login_alerts"
    ]

    print("\nDATABASE SUMMARY")
    print("-" * 40)

    for table in tables:
        cursor.execute(f"SELECT COUNT(*) FROM {table}")
        count = cursor.fetchone()[0]
        print(f"{table}: {count} records")


def main():
    print("=" * 60)
    print("       SENTINELX - DATABASE INTEGRATION")
    print("=" * 60)

    conn = connect_db()

    create_tables(conn)
    import_network_data(conn)
    import_threat_alerts(conn)
    import_login_alerts(conn)
    show_summary(conn)

    conn.close()

    print("\nDatabase created:", DB_FILE)
    print("Database integration completed!")


if __name__ == "__main__":
    main()
