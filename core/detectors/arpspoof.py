from typing import Optional

from core.alerts import Alert, Severity
from core.detectors.base import BaseDetector
from core.parser import PacketInfo


class ArpSpoofDetector(BaseDetector):
    name = "ARP Spoof"
    config_key = "arp_spoof"

    def __init__(self, config: dict):
        super().__init__(config)
        self._table = {}

    def inspect(self, packet: PacketInfo) -> Optional[Alert]:
        if packet.protocol != "ARP" or packet.flags != "reply":
            return None
        if packet.src_ip in ("", "0.0.0.0"):
            return None

        known_mac = self._table.get(packet.src_ip)
        if known_mac is None:
            self._table[packet.src_ip] = packet.src_mac
            return None

        if known_mac != packet.src_mac:
            return Alert(
                alert_type=self.name,
                severity=Severity.CRITICAL,
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                description=f"{packet.src_ip} changed MAC from {known_mac} to {packet.src_mac}",
                metric=1.0,
            )
        return None