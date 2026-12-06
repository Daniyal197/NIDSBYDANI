import unittest

from core.detectors.arpspoof import ArpSpoofDetector
from core.detectors.icmp import IcmpDetector
from core.detectors.portscan import PortScanDetector
from core.detectors.synflood import SynFloodDetector
from core.parser import PacketInfo


def tcp_syn(ts, src, dst, dport):
    return PacketInfo(
        timestamp=ts, protocol="TCP", src_ip=src, dst_ip=dst,
        src_port=40000, dst_port=dport, flags="S", length=60,
    )


def icmp_echo(ts, src, dst):
    return PacketInfo(
        timestamp=ts, protocol="ICMP", src_ip=src, dst_ip=dst,
        flags="type=8", length=74,
    )


def arp_reply(ts, ip, mac):
    return PacketInfo(
        timestamp=ts, protocol="ARP", src_ip=ip, dst_ip="10.0.0.2",
        flags="reply", length=42, src_mac=mac,
    )


class PortScanTests(unittest.TestCase):
    def setUp(self):
        self.detector = PortScanDetector(
            {"window_seconds": 10, "port_threshold": 15, "cooldown": 30}
        )

    def test_detects_scan(self):
        results = [
            self.detector.process(tcp_syn(1000 + i * 0.1, "10.0.0.5", "10.0.0.9", 20 + i))
            for i in range(20)
        ]
        self.assertTrue(any(r is not None for r in results))

    def test_ignores_repeated_single_port(self):
        results = [
            self.detector.process(tcp_syn(1000 + i, "10.0.0.5", "10.0.0.9", 443))
            for i in range(20)
        ]
        self.assertTrue(all(r is None for r in results))

    def test_ignores_slow_scan(self):
        results = [
            self.detector.process(tcp_syn(1000 + i * 5, "10.0.0.5", "10.0.0.9", 20 + i))
            for i in range(20)
        ]
        self.assertTrue(all(r is None for r in results))


class SynFloodTests(unittest.TestCase):
    def setUp(self):
        self.detector = SynFloodDetector(
            {"window_seconds": 5, "syn_threshold": 100, "cooldown": 30}
        )

    def test_detects_flood(self):
        results = [
            self.detector.process(tcp_syn(1000 + i * 0.01, f"10.0.1.{i % 250}", "10.0.0.9", 80))
            for i in range(150)
        ]
        self.assertTrue(any(r is not None for r in results))

    def test_ignores_normal_rate(self):
        results = [
            self.detector.process(tcp_syn(1000 + i, "10.0.0.5", "10.0.0.9", 80))
            for i in range(50)
        ]
        self.assertTrue(all(r is None for r in results))


class IcmpTests(unittest.TestCase):
    def setUp(self):
        self.detector = IcmpDetector({
            "flood_window_seconds": 5, "flood_threshold": 50,
            "sweep_window_seconds": 10, "sweep_threshold": 10, "cooldown": 30,
        })

    def test_detects_flood(self):
        results = [
            self.detector.process(icmp_echo(1000 + i * 0.01, "10.0.0.5", "10.0.0.9"))
            for i in range(60)
        ]
        flood = [r for r in results if r is not None]
        self.assertTrue(flood)
        self.assertEqual(flood[0].alert_type, "ICMP Flood")

    def test_detects_sweep(self):
        results = [
            self.detector.process(icmp_echo(1000 + i * 0.5, "10.0.0.5", f"10.0.0.{10 + i}"))
            for i in range(12)
        ]
        sweep = [r for r in results if r is not None]
        self.assertTrue(sweep)
        self.assertEqual(sweep[0].alert_type, "Ping Sweep")


class ArpSpoofTests(unittest.TestCase):
    def setUp(self):
        self.detector = ArpSpoofDetector({"cooldown": 60})

    def test_detects_mac_change(self):
        self.assertIsNone(self.detector.process(arp_reply(1, "10.0.0.1", "aa:aa:aa:aa:aa:aa")))
        alert = self.detector.process(arp_reply(2, "10.0.0.1", "bb:bb:bb:bb:bb:bb"))
        self.assertIsNotNone(alert)

    def test_ignores_same_mac(self):
        self.detector.process(arp_reply(1, "10.0.0.1", "aa:aa:aa:aa:aa:aa"))
        self.assertIsNone(self.detector.process(arp_reply(2, "10.0.0.1", "aa:aa:aa:aa:aa:aa")))


if __name__ == "__main__":
    unittest.main()