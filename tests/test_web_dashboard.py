import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from web import app as web_app


class WebDashboardTests(unittest.TestCase):
    def test_fetch_summary_without_database(self):
        with patch.object(web_app, "DB_PATH", web_app.Path("nonexistent.db")):
            summary = web_app.fetch_summary()
        self.assertEqual(summary["total"], 0)
        self.assertEqual(summary["recent"], [])

    def test_fetch_summary_with_data(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = os.path.join(folder, "test.db")
            conn = sqlite3.connect(db_path)
            conn.execute(
                "CREATE TABLE alerts (id INTEGER PRIMARY KEY, timestamp REAL, alert_type TEXT, "
                "severity INTEGER, src_ip TEXT, dst_ip TEXT, description TEXT, metric REAL, "
                "risk_score INTEGER, origin_country TEXT)"
            )
            conn.execute(
                "INSERT INTO alerts (timestamp, alert_type, severity, src_ip, dst_ip, description, "
                "metric, risk_score, origin_country) VALUES "
                "(1000, 'Port Scan', 3, '10.0.0.5', '10.0.0.9', 'test', 20, 45, 'Local Network')"
            )
            conn.commit()
            conn.close()

            with patch.object(web_app, "DB_PATH", web_app.Path(db_path)):
                summary = web_app.fetch_summary()

        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["by_severity"].get("HIGH"), 1)
        self.assertEqual(summary["recent"][0]["alert_type"], "Port Scan")


if __name__ == "__main__":
    unittest.main()