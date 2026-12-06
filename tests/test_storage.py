import csv
import os
import tempfile
import time
import unittest

from core.alerts import Alert, Severity
from db.storage import Database


def make_alert(alert_type="Port Scan", severity=Severity.HIGH, src="10.0.0.5", dst="10.0.0.9", ts=None):
    return Alert(
        alert_type=alert_type,
        severity=severity,
        src_ip=src,
        dst_ip=dst,
        description=f"{alert_type} test",
        timestamp=ts if ts is not None else time.time(),
    )


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        self.db.start_session()

    def tearDown(self):
        self.db.close()

    def test_insert_assigns_id(self):
        alert = make_alert()
        self.db.insert_alert(alert)
        self.assertIsNotNone(alert.id)

    def test_fetch_returns_newest_first(self):
        self.db.insert_alert(make_alert(ts=100))
        self.db.insert_alert(make_alert(ts=200))
        rows = self.db.fetch_alerts()
        self.assertEqual([r.timestamp for r in rows], [200, 100])

    def test_filter_by_min_severity(self):
        self.db.insert_alert(make_alert(severity=Severity.LOW))
        self.db.insert_alert(make_alert(severity=Severity.CRITICAL))
        rows = self.db.fetch_alerts(min_severity=Severity.HIGH)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].severity, Severity.CRITICAL)

    def test_filter_by_type(self):
        self.db.insert_alert(make_alert(alert_type="Port Scan"))
        self.db.insert_alert(make_alert(alert_type="ARP Spoof"))
        rows = self.db.fetch_alerts(alert_type="ARP Spoof")
        self.assertEqual(len(rows), 1)

    def test_search_by_ip(self):
        self.db.insert_alert(make_alert(src="192.168.1.50"))
        self.db.insert_alert(make_alert(src="10.0.0.5"))
        rows = self.db.fetch_alerts(search="192.168")
        self.assertEqual(len(rows), 1)

    def test_search_is_safe_against_sql_injection(self):
        self.db.insert_alert(make_alert())
        rows = self.db.fetch_alerts(search="'; DROP TABLE alerts; --")
        self.assertEqual(rows, [])
        self.assertEqual(self.db.total_alerts(), 1)

    def test_counts(self):
        self.db.insert_alert(make_alert(alert_type="Port Scan", severity=Severity.HIGH))
        self.db.insert_alert(make_alert(alert_type="Port Scan", severity=Severity.HIGH))
        self.db.insert_alert(make_alert(alert_type="ARP Spoof", severity=Severity.CRITICAL))
        self.assertEqual(self.db.count_by_type(), {"Port Scan": 2, "ARP Spoof": 1})
        self.assertEqual(self.db.count_by_severity(), {"CRITICAL": 1, "HIGH": 2})

    def test_session_summary(self):
        self.db.end_session(packets=500, alerts=3)
        sessions = self.db.recent_sessions()
        self.assertEqual(sessions[0]["packets"], 500)
        self.assertEqual(sessions[0]["alerts"], 3)

    def test_export_csv(self):
        self.db.insert_alert(make_alert())
        self.db.insert_alert(make_alert(alert_type="ARP Spoof"))
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "alerts.csv")
            count = self.db.export_csv(path)
            with open(path, newline="", encoding="utf-8") as f:
                rows = list(csv.reader(f))
        self.assertEqual(count, 2)
        self.assertEqual(len(rows), 3)

    def test_purge_older_than(self):
        self.db.insert_alert(make_alert(ts=time.time() - 40 * 86400))
        self.db.insert_alert(make_alert())
        removed = self.db.purge_older_than(30)
        self.assertEqual(removed, 1)
        self.assertEqual(self.db.total_alerts(), 1)


if __name__ == "__main__":
    unittest.main()