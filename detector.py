import csv
from collections import defaultdict

DATA_FILE = "logs/network_data.csv"
ALERT_FILE = "logs/security_alerts.csv"

PORT_SCAN_THRESHOLD = 10
REPEAT_THRESHOLD = 20

# Ports to flag for review, not automatically classify as malicious
REVIEW_PORTS = {21, 23, 445, 3389, 5900}


def load_data():
    try:
        with open(DATA_FILE, "r", newline="") as file:
            return list(csv.DictReader(file))                                                                                                                                                                                              
    except FileNotFoundError:                                                                                                                                                                                                              
        print("Network data file not found:", DATA_FILE)                                                                                                                                                                                   
        return []                                                                                                                                                                                                                          
                                                                                                                                                                                                                                           
                                                                                                                                                                                                                                           
def detect_port_patterns(records):                                                                                                                                                                                                         
    alerts = []                                                                                                                                                                                                                            
    ports_by_ip = defaultdict(set)                                                                                                                                                                                                         
                                                                                                                                                                                                                                           
    for record in records:                                                                                                                                                                                                                 
        remote_ip = record.get("remote_ip", "")                                                                                                                                                                                            
        remote_port = record.get("remote_port", "")                                                                                                                                                                                        
                                                                                                                                                                                                                                           
        if remote_ip and remote_ip != "-" and remote_port.isdigit():                                                                                                                                                                       
            ports_by_ip[remote_ip].add(int(remote_port))                                                                                                                                                                                   
                                                                                                                                                                                                                                           
    for ip, ports in ports_by_ip.items():                                                                                                                                                                                                  
        if len(ports) >= PORT_SCAN_THRESHOLD:                                                                                                                                                                                              
            alerts.append({                                                                                                                                                                                                                
                "severity": "HIGH",                                                                                                                                                                                                        
                "type": "Multiple Remote Ports",
                "details": f"{ip} appeared with {len(ports)} distinct remote ports"
            })

    return alerts


def detect_repeated_records(records):
    alerts = []
    count_by_ip = defaultdict(int)

    for record in records:
        remote_ip = record.get("remote_ip", "")

        if remote_ip and remote_ip != "-":
            count_by_ip[remote_ip] += 1

    for ip, count in count_by_ip.items():
        if count >= REPEAT_THRESHOLD:
            alerts.append({
                "severity": "MEDIUM",
                "type": "Repeated Connection Records",
                "details": f"{ip} appeared in {count} records"
            })

    return alerts


def detect_review_ports(records):
    alerts = []

    for record in records:
        remote_port = record.get("remote_port", "")

        if remote_port.isdigit() and int(remote_port) in REVIEW_PORTS:
            alerts.append({
                "severity": "LOW",
                "type": "Port Review",
                "details": (
                    f"Connection record includes remote port {remote_port} "
                    f"for {record.get('remote_ip', '-')}"
                )
            })

    return alerts


def save_alerts(alerts):
    fields = ["severity", "type", "details"]

    with open(ALERT_FILE, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)


def main():
    print("=" * 60)
    print("       SENTINELX - THREAT DETECTION ENGINE")
    print("=" * 60)

    records = load_data()

    if not records:
        print("No network records to analyze.")
        return

    alerts = []
    alerts.extend(detect_port_patterns(records))
    alerts.extend(detect_repeated_records(records))
    alerts.extend(detect_review_ports(records))

    print(f"Records analyzed: {len(records)}")
    print(f"Alerts generated: {len(alerts)}")
    print("-" * 60)

    for alert in alerts:
        print(f"[{alert['severity']}] {alert['type']}")
        print(alert["details"])
        print("-" * 60)

    save_alerts(alerts)

    print("Alert report saved to:", ALERT_FILE)
    print("Analysis completed.")


if __name__ == "__main__":
    main()
