import unittest

from core.risk import compute_risk_score, risk_band


class RiskScoreTests(unittest.TestCase):
    def test_score_never_exceeds_100(self):
        score = compute_risk_score("ARP Spoof", metric=1.0, repeat_count=50)
        self.assertLessEqual(score, 100)

    def test_higher_metric_increases_score(self):
        low = compute_risk_score("Port Scan", metric=15, repeat_count=0)
        high = compute_risk_score("Port Scan", metric=40, repeat_count=0)
        self.assertGreater(high, low)

    def test_repeat_offender_increases_score(self):
        first_time = compute_risk_score("SYN Flood", metric=150, repeat_count=0)
        repeat = compute_risk_score("SYN Flood", metric=150, repeat_count=5)
        self.assertGreater(repeat, first_time)

    def test_arp_spoof_has_highest_base(self):
        arp = compute_risk_score("ARP Spoof", metric=1.0, repeat_count=0)
        scan = compute_risk_score("Port Scan", metric=15, repeat_count=0)
        self.assertGreater(arp, scan)

    def test_risk_band_labels(self):
        self.assertEqual(risk_band(90), "Critical")
        self.assertEqual(risk_band(60), "High")
        self.assertEqual(risk_band(35), "Medium")
        self.assertEqual(risk_band(10), "Low")


if __name__ == "__main__":
    unittest.main()