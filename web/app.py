import socket
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import Flask, jsonify, render_template

from appinfo import APP_NAME
from core.alerts import Severity

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "nids.db"

app = Flask(__name__)


def get_connection():
    uri = f"file:{DB_PATH.as_posix()}?mode=ro"
    return sqlite3.connect(uri, uri=True, check_same_thread=False)


def fetch_summary() -> dict:
    if not DB_PATH.exists():
        return {"total": 0, "by_severity": {}, "by_type": {}, "recent": []}

    conn = get_connection()
    conn.row_factory = sqlite3.Row
    try:
        total = conn.execute("SELECT COUNT(*) AS total FROM alerts").fetchone()["total"]

        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) AS total FROM alerts GROUP BY severity"
        ).fetchall()
        by_severity = {Severity(row["severity"]).name: row["total"] for row in severity_rows}

        type_rows = conn.execute(
            "SELECT alert_type, COUNT(*) AS total FROM alerts GROUP BY alert_type ORDER BY total DESC"
        ).fetchall()
        by_type = {row["alert_type"]: row["total"] for row in type_rows}

        recent_rows = conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 25"
        ).fetchall()
        recent = []
        for row in recent_rows:
            record = dict(row)
            record["severity_name"] = Severity(record["severity"]).name
            recent.append(record)
    finally:
        conn.close()

    return {"total": total, "by_severity": by_severity, "by_type": by_type, "recent": recent}


@app.route("/")
def index():
    return render_template("dashboard.html", app_name=APP_NAME)


@app.route("/api/summary")
def api_summary():
    return jsonify(fetch_summary())


def local_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


if __name__ == "__main__":
    ip = local_ip()
    print(f"{APP_NAME} web dashboard running at http://{ip}:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)