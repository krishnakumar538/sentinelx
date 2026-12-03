import re
from collections import defaultdict

LOG_FILE = "logs/auth_sample.log"
ALERT_FILE = "logs/login_alerts.csv"

FAILED_THRESHOLD = 3


def read_logs():
    try:
        with open(LOG_FILE, "r") as file:
            return file.readlines()
    except FileNotFoundError:
        print("Sample log file not found:", LOG_FILE)
        return []


def analyze_logs(lines):
    failed_attempts = defaultdict(list)

    for line in lines:
        if "LOGIN_FAILED" in line:
            match = re.search(r"source=(\S+)", line)

            if match:
                source_ip = match.group(1)
                failed_attempts[source_ip].append(line.strip())

    alerts = []

    for source_ip, entries in failed_attempts.items():
        count = len(entries)

        if count >= FAILED_THRESHOLD:
            alerts.append({
                "severity": "HIGH",
                "source_ip": source_ip,
                "failed_attempts": count,
                "message": "Repeated failed login events detected"
            })

        elif count >= 2:
            alerts.append({
                "severity": "MEDIUM",
                "source_ip": source_ip,
                "failed_attempts": count,
                "message": "Multiple failed login events detected"
            })

    return alerts


def save_alerts(alerts):
    import csv

    fields = [
        "severity",
        "source_ip",
        "failed_attempts",
        "message"
    ]

    with open(ALERT_FILE, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)


def main():
    print("=" * 60)
    print("       SENTINELX - SECURITY LOG ANALYZER")
    print("=" * 60)

    lines = read_logs()

    if not lines:
        print("No log entries available.")
        return

    alerts = analyze_logs(lines)

    print(f"Log entries analyzed: {len(lines)}")
    print(f"Alerts generated: {len(alerts)}")
    print("-" * 60)

    for alert in alerts:
        print(f"[{alert['severity']}] {alert['source_ip']}")
        print(f"Failed attempts: {alert['failed_attempts']}")
        print(alert["message"])
        print("-" * 60)

    save_alerts(alerts)

    print("Report saved to:", ALERT_FILE)
    print("Analysis completed.")


if __name__ == "__main__":
    main()
