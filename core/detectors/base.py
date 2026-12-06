from abc import ABC, abstractmethod
from collections import deque
from typing import Optional

from core.alerts import Alert
from core.parser import PacketInfo


class SlidingWindow:
    def __init__(self, seconds: float):
        self.seconds = seconds
        self._events = deque()

    def add(self, timestamp: float, value=None) -> None:
        self._events.append((timestamp, value))
        self._trim(timestamp)

    def _trim(self, now: float) -> None:
        while self._events and now - self._events[0][0] > self.seconds:
            self._events.popleft()

    def count(self) -> int:
        return len(self._events)

    def unique_values(self) -> set:
        return {value for _, value in self._events}


class BaseDetector(ABC):
    name = "base"
    config_key = "base"

    def __init__(self, config: dict):
        self.config = config
        self.enabled = config.get("enabled", True)
        self.cooldown = config.get("cooldown", 30)
        self._last_alert = {}

    @abstractmethod
    def inspect(self, packet: PacketInfo) -> Optional[Alert]:
        ...

    def process(self, packet: PacketInfo) -> Optional[Alert]:
        if not self.enabled:
            return None
        alert = self.inspect(packet)
        if alert is None:
            return None
        key = (alert.alert_type, alert.src_ip, alert.dst_ip)
        last = self._last_alert.get(key)
        if last is not None and packet.timestamp - last < self.cooldown:
            return None
        self._last_alert[key] = packet.timestamp
        return alert