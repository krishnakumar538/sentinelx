from flask import Flask, jsonify, render_template
import sqlite3

app = Flask(__name__)
DB_FILE = "database/sentinelx.db"

def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

@app.route("/")
def home():
    return render_template("dashboard.html")

@app.route("/api/stats")
def stats():
    conn = get_db()
    result = {}

    for table in ["network_records", "threat_alerts", "login_alerts"]:
        cursor = conn.execute(f"SELECT COUNT(*) FROM {table}")
        result[table] = cursor.fetchone()[0]

    conn.close()
    return jsonify(result)

@app.route("/api/network")
def network():
    conn = get_db()
    rows = conn.execute("""
        SELECT * FROM network_records
        ORDER BY id DESC
        LIMIT 100
    """).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])

@app.route("/api/alerts")
def alerts():
    conn = get_db()
    rows = conn.execute("""
        SELECT * FROM threat_alerts
        ORDER BY id DESC
        LIMIT 100
    """).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])

@app.route("/api/login-alerts")
def login_alerts():
    conn = get_db()
    rows = conn.execute("""
        SELECT * FROM login_alerts
        ORDER BY id DESC
        LIMIT 100
    """).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])

@app.route("/api/ai-detect", methods=["POST"])
def ai_detect():
    from flask import request
    from ml_model import detect_anomaly

    data = request.get_json(silent=True) or {}

    try:
        connections = int(data["connections"])
        sent = float(data["sent"])
        received = float(data["received"])

        if connections < 0 or sent < 0 or received < 0:
            return jsonify({"error": "Values must be non-negative"}), 400

        result = detect_anomaly(connections, sent, received)

        return jsonify({
            "connections": connections,
            "sent": sent,
            "received": received,
            "prediction": result
        })

    except (KeyError, TypeError, ValueError):
        return jsonify({
            "error": "Provide valid numeric values"
        }), 400

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
