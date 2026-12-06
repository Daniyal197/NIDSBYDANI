import os
import tempfile
import unittest

from core.alerts import Alert, Severity
from core.pdf_report import generate_pdf_report


def make_alert(alert_type="Port Scan", severity=Severity.HIGH):
    return Alert(
        alert_type=alert_type,
        severity=severity,
        src_ip="192.168.56.101",
        dst_ip="192.168.56.1",
        description=f"{alert_type} test alert",
        metric=20.0,
        risk_score=55,
        origin_country="Local Network",
    )


class PdfReportTests(unittest.TestCase):
    def test_generates_file_with_alerts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "report.pdf")
            generate_pdf_report(path, [make_alert(), make_alert("ARP Spoof", Severity.CRITICAL)])
            self.assertTrue(os.path.exists(path))
            self.assertGreater(os.path.getsize(path), 0)

    def test_generates_file_with_no_alerts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "empty.pdf")
            generate_pdf_report(path, [])
            self.assertTrue(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()