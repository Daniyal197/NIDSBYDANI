from collections import defaultdict
from typing import Optional

from core.alerts import Alert, Severity
from core.detectors.base import BaseDetector, SlidingWindow
from core.parser import PacketInfo


class SynFloodDetector(BaseDetector):
    name = "SYN Flood"
    config_key = "syn_flood"

    def __init__(self, config: dict):
        super().__init__(config)
        self.window_seconds = config.get("window_seconds", 5)
        self.syn_threshold = config.get("syn_threshold", 100)
        self._windows = defaultdict(lambda: SlidingWindow(self.window_seconds))

    def inspect(self, packet: PacketInfo) -> Optional[Alert]:
        if packet.protocol != "TCP" or packet.dst_port is None:
            return None
        if packet.flags != "S":
            return None

        window = self._windows[(packet.dst_ip, packet.dst_port)]
        window.add(packet.timestamp, packet.src_ip)

        if window.count() >= self.syn_threshold:
            sources = window.unique_values()
            source = next(iter(sources)) if len(sources) == 1 else "multiple"
            return Alert(
                alert_type=self.name,
                severity=Severity.CRITICAL,
                src_ip=source,
                dst_ip=packet.dst_ip,
                description=(
                    f"{window.count()} SYN packets to port {packet.dst_port} "
                    f"in {self.window_seconds}s from {len(sources)} source(s)"
                ),
                metric=float(window.count()),
            )
        return None