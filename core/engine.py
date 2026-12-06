import logging
from typing import Callable

import yaml

from core.alerts import Alert
from core.detectors import ALL_DETECTORS
from core.parser import PacketInfo

log = logging.getLogger(__name__)


class DetectionEngine:
    def __init__(self, config_path: str, on_alert: Callable[[Alert], None]):
        self.on_alert = on_alert
        self.detectors = []
        self.packet_count = 0
        self.alert_count = 0
        self.load_config(config_path)

    def load_config(self, config_path: str) -> None:
        with open(config_path, "r", encoding="utf-8") as f:
            config = yaml.safe_load(f) or {}
        self.detectors = [cls(config.get(cls.config_key, {})) for cls in ALL_DETECTORS]
        log.info("Loaded %d detectors", len(self.detectors))

    def process(self, packet: PacketInfo) -> None:
        self.packet_count += 1
        for detector in self.detectors:
            try:
                alert = detector.process(packet)
            except Exception:
                log.exception("Detector %s failed", detector.name)
                continue
            if alert is not None:
                self.alert_count += 1
                self.on_alert(alert)