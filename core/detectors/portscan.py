from collections import defaultdict
from typing import Optional

from core.alerts import Alert, Severity
from core.detectors.base import BaseDetector, SlidingWindow
from core.parser import PacketInfo


class PortScanDetector(BaseDetector):
    name = "Port Scan"
    config_key = "port_scan"

    def __init__(self, config: dict):
        super().__init__(config)
        self.window_seconds = config.get("window_seconds", 10)
        self.port_threshold = config.get("port_threshold", 15)
        self._windows = defaultdict(lambda: SlidingWindow(self.window_seconds))

    def inspect(self, packet: PacketInfo) -> Optional[Alert]:
        if packet.protocol != "TCP" or packet.dst_port is None:
            return None
        if packet.flags != "S":
            return None

        window = self._windows[(packet.src_ip, packet.dst_ip)]
        window.add(packet.timestamp, packet.dst_port)
        ports = window.unique_values()

        if len(ports) >= self.port_threshold:
            return Alert(
                alert_type=self.name,
                severity=Severity.HIGH,
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                description=f"{len(ports)} unique ports probed in {self.window_seconds}s",
                metric=float(len(ports)),
            )
        return None