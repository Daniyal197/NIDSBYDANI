import unittest

from core.geoip import is_private_ip, lookup_country


class GeoIpTests(unittest.TestCase):
    def test_private_ranges_detected(self):
        for ip in ["192.168.1.5", "10.0.0.1", "172.16.0.1", "127.0.0.1"]:
            self.assertTrue(is_private_ip(ip))

    def test_public_ip_not_private(self):
        self.assertFalse(is_private_ip("8.8.8.8"))

    def test_invalid_ip_treated_as_private(self):
        self.assertTrue(is_private_ip("not-an-ip"))

    def test_private_ip_returns_local_network_label(self):
        self.assertEqual(lookup_country("192.168.56.101"), "Local Network")

    def test_lookup_does_not_crash_without_database(self):
        result = lookup_country("8.8.8.8")
        self.assertIsInstance(result, str)


if __name__ == "__main__":
    unittest.main()