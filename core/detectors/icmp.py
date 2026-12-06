from collections import defaultdict
from typing import Optional

from core.alerts import Alert, Severity
from core.detectors.base import BaseDetector, SlidingWindow
from core.parser import PacketInfo


class IcmpDetector(BaseDetector):
    name = "ICMP"
    config_key = "icmp"

    def __init__(self, config: dict):
        super().__init__(config)
        self.flood_window = config.get("flood_window_seconds", 5)
        self.flood_threshold = config.get("flood_threshold", 50)
        self.sweep_window = config.get("sweep_window_seconds", 10)
        self.sweep_threshold = config.get("sweep_threshold", 10)
        self._flood = defaultdict(lambda: SlidingWindow(self.flood_window))
        self._sweep = defaultdict(lambda: SlidingWindow(self.sweep_window))

    def inspect(self, packet: PacketInfo) -> Optional[Alert]:
        if packet.protocol != "ICMP" or packet.flags != "type=8":
            return None

        flood = self._flood[packet.src_ip]
        sweep = self._sweep[packet.src_ip]
        flood.add(packet.timestamp)
        sweep.add(packet.timestamp, packet.dst_ip)

        if flood.count() >= self.flood_threshold:
            return Alert(
                alert_type="ICMP Flood",
                severity=Severity.HIGH,
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                description=f"{flood.count()} echo requests in {self.flood_window}s",
                metric=float(flood.count()),
            )

        hosts = sweep.unique_values()
        if len(hosts) >= self.sweep_threshold:
            return Alert(
                alert_type="Ping Sweep",
                severity=Severity.MEDIUM,
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                description=f"{len(hosts)} different hosts pinged in {self.sweep_window}s",
                metric=float(len(hosts)),
            )
        return None