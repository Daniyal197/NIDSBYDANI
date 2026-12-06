import unittest

from core.alerts import Alert, Severity
from core.correlation import build_campaigns


def make_alert(alert_type, src_ip, ts, risk=50):
    return Alert(
        alert_type=alert_type,
        severity=Severity.HIGH,
        src_ip=src_ip,
        dst_ip="192.168.56.1",
        description=f"{alert_type} test",
        timestamp=ts,
        risk_score=risk,
        origin_country="Local Network",
    )


class CorrelationTests(unittest.TestCase):
    def test_groups_alerts_within_window(self):
        alerts = [
            make_alert("Port Scan", "10.0.0.5", 1000),
            make_alert("SYN Flood", "10.0.0.5", 1100, risk=80),
        ]
        campaigns = build_campaigns(alerts, gap_seconds=300)
        self.assertEqual(len(campaigns), 1)
        self.assertEqual(len(campaigns[0].alerts), 2)
        self.assertEqual(campaigns[0].max_risk, 80)

    def test_splits_alerts_outside_window(self):
        alerts = [
            make_alert("Port Scan", "10.0.0.5", 1000),
            make_alert("Port Scan", "10.0.0.5", 5000),
        ]
        campaigns = build_campaigns(alerts, gap_seconds=300)
        self.assertEqual(len(campaigns), 2)

    def test_separates_different_source_ips(self):
        alerts = [
            make_alert("Port Scan", "10.0.0.5", 1000),
            make_alert("Port Scan", "10.0.0.9", 1000),
        ]
        campaigns = build_campaigns(alerts, gap_seconds=300)
        self.assertEqual(len(campaigns), 2)
        src_ips = {c.src_ip for c in campaigns}
        self.assertEqual(src_ips, {"10.0.0.5", "10.0.0.9"})

    def test_stage_sequence_collapses_consecutive_duplicates(self):
        alerts = [
            make_alert("Port Scan", "10.0.0.5", 1000),
            make_alert("Ping Sweep", "10.0.0.5", 1010),
            make_alert("SYN Flood", "10.0.0.5", 1020),
        ]
        campaigns = build_campaigns(alerts, gap_seconds=300)
        self.assertEqual(campaigns[0].stage_sequence, ["Reconnaissance", "Denial of Service"])


if __name__ == "__main__":
    unittest.main()