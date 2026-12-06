import csv
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import List, Optional 

from core.alerts import Alert, Severity

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    ended_at REAL,
    packets INTEGER NOT NULL DEFAULT 0,
    alerts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    timestamp REAL NOT NULL,
    alert_type TEXT NOT NULL,
    severity INTEGER NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    description TEXT NOT NULL,
    metric REAL NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    origin_country TEXT NOT NULL DEFAULT 'Unknown',
    FOREIGN KEY (session_id) REFERENCES sessions(id)
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(alert_type);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
"""


class Database:
    def __init__(self, path: str = "data/nids.db"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.executescript(SCHEMA)
        self._migrate()
        self._conn.commit()
        self.session_id: Optional[int] = None

    def start_session(self) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO sessions (started_at) VALUES (?)", (time.time(),)
            )
            self._conn.commit()
            self.session_id = cur.lastrowid
            return self.session_id

    def _migrate(self) -> None:
        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(alerts)").fetchall()}
        if "metric" not in columns:
            self._conn.execute("ALTER TABLE alerts ADD COLUMN metric REAL NOT NULL DEFAULT 0")
        if "risk_score" not in columns:
            self._conn.execute("ALTER TABLE alerts ADD COLUMN risk_score INTEGER NOT NULL DEFAULT 0")
        self._conn.commit()
        if "origin_country" not in columns:
            self._conn.execute(
                "ALTER TABLE alerts ADD COLUMN origin_country TEXT NOT NULL DEFAULT 'Unknown'"
            )
        
    def end_session(self, packets: int, alerts: int) -> None:
        if self.session_id is None:
            return
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET ended_at = ?, packets = ?, alerts = ? WHERE id = ?",
                (time.time(), packets, alerts, self.session_id),
            )
            self._conn.commit()
        self.session_id = None

    def recent_sessions(self, limit: int = 20) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def insert_alert(self, alert: Alert) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO alerts "
                "(session_id, timestamp, alert_type, severity, src_ip, dst_ip, description, "
                "metric, risk_score, origin_country) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.session_id,
                    alert.timestamp,
                    alert.alert_type,
                    int(alert.severity),
                    alert.src_ip,
                    alert.dst_ip,
                    alert.description,
                    alert.metric,
                    alert.risk_score,
                    alert.origin_country,
                ),
            )
            self._conn.commit()
            alert.id = cur.lastrowid
            return cur.lastrowid
        
    def fetch_alerts(
        self,
        limit: Optional[int] = 500,
        min_severity: Optional[int] = None,
        alert_type: Optional[str] = None,
        search: Optional[str] = None,
        since: Optional[float] = None,
    ) -> List[Alert]:
        clauses = []
        params = []

        if min_severity is not None:
            clauses.append("severity >= ?")
            params.append(int(min_severity))
        if alert_type:
            clauses.append("alert_type = ?")
            params.append(alert_type)
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        if search:
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR description LIKE ?)")
            pattern = f"%{search}%"
            params.extend([pattern, pattern, pattern])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM alerts {where} ORDER BY timestamp DESC"
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)

        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [self._to_alert(row) for row in rows]
    
    def count_alerts_from_ip(self, src_ip: str, since: float = None) -> int:
        query = "SELECT COUNT(*) FROM alerts WHERE src_ip = ?"
        params = [src_ip]
        if since is not None:
            query += " AND timestamp >= ?"
            params.append(since)
        with self._lock:
            return self._conn.execute(query, params).fetchone()[0]
        
    def total_alerts(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    def count_by_type(self, since: Optional[float] = None) -> dict:
        query = "SELECT alert_type, COUNT(*) AS total FROM alerts"
        params = []
        if since is not None:
            query += " WHERE timestamp >= ?"
            params.append(since)
        query += " GROUP BY alert_type ORDER BY total DESC"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return {row["alert_type"]: row["total"] for row in rows}

    def count_by_severity(self, since: Optional[float] = None) -> dict:
        query = "SELECT severity, COUNT(*) AS total FROM alerts"
        params = []
        if since is not None:
            query += " WHERE timestamp >= ?"
            params.append(since)
        query += " GROUP BY severity ORDER BY severity DESC"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return {Severity(row["severity"]).name: row["total"] for row in rows}

    def alert_timeline(self, since: float, bucket_seconds: int = 60) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT CAST(timestamp / ? AS INTEGER) * ? AS bucket, COUNT(*) AS total "
                "FROM alerts WHERE timestamp >= ? GROUP BY bucket ORDER BY bucket",
                (bucket_seconds, bucket_seconds, since),
            ).fetchall()
        return [(row["bucket"], row["total"]) for row in rows]

    def export_csv(self, path: str, **filters) -> int:
        alerts = self.fetch_alerts(limit=None, **filters)
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                ["ID", "Time", "Type", "Severity", "Risk Score", "Origin",
                 "Source", "Destination", "Description"]
            )
            for a in alerts:
                writer.writerow([
                    a.id,
                    datetime.fromtimestamp(a.timestamp).strftime("%Y-%m-%d %H:%M:%S"),
                    a.alert_type,
                    a.severity.name,
                    a.risk_score,
                    a.origin_country,
                    a.src_ip,
                    a.dst_ip,
                    a.description,
                ])
        return len(alerts)
    
    def clear_alerts(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM alerts")
            self._conn.commit()

    def purge_older_than(self, days: int) -> int:
        cutoff = time.time() - days * 86400
        with self._lock:
            cur = self._conn.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))
            self._conn.commit()
            return cur.rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _to_alert(row: sqlite3.Row) -> Alert:
        return Alert(
            id=row["id"],
            alert_type=row["alert_type"],
            severity=Severity(row["severity"]),
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            description=row["description"],
            timestamp=row["timestamp"],
            metric=row["metric"],
            risk_score=row["risk_score"],
            origin_country=row["origin_country"],
        )