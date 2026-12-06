import threading
from collections import Counter, deque

from PyQt6.QtCore import QObject, QTimer, pyqtSignal

from core.alerts import Alert
from core.engine import DetectionEngine
from core.geoip import lookup_country
from core.notifications import NotificationService
from core.notify_config import load_notify_config
from core.parser import PacketInfo
from core.risk import compute_risk_score
from core.sniffer import PacketSniffer
from db.storage import Database


class CaptureController(QObject):
    alert_raised = pyqtSignal(object)
    packets_ready = pyqtSignal(list)
    stats_updated = pyqtSignal(int, int, float)
    summary_updated = pyqtSignal(dict)
    state_changed = pyqtSignal(bool)

    def __init__(self, database: Database, config_path: str = "config/rules.yaml", parent=None):
        super().__init__(parent)
        self.database = database
        self.config_path = config_path
        self.notify_config_path = "config/notifications.yaml"
        self.notifier = NotificationService(load_notify_config(self.notify_config_path))
        self.iface = None
        self.engine = None
        self.sniffer = None
        self._buffer = deque(maxlen=5000)
        self._lock = threading.Lock()
        self._protocols = Counter()
        self._talkers = Counter()
        self._last_count = 0

        self._flush_timer = QTimer(self)
        self._flush_timer.setInterval(250)
        self._flush_timer.timeout.connect(self._flush_packets)

        self._stats_timer = QTimer(self)
        self._stats_timer.setInterval(1000)
        self._stats_timer.timeout.connect(self._emit_stats)

    @property
    def running(self) -> bool:
        return self.sniffer is not None and self.sniffer.is_running

    def start(self, iface=None) -> None:
        if self.running:
            return
        self.database.start_session()
        self.engine = DetectionEngine(self.config_path, on_alert=self._handle_alert)
        self.sniffer = PacketSniffer(on_packet=self._handle_packet, iface=iface or self.iface)
        self._buffer.clear()
        with self._lock:
            self._protocols = Counter()
            self._talkers = Counter()
        self._last_count = 0
        self.sniffer.start()
        self._flush_timer.start()
        self._stats_timer.start()
        self.state_changed.emit(True)

    def stop(self) -> None:
        if not self.running:
            return
        self.sniffer.stop()
        self._flush_timer.stop()
        self._stats_timer.stop()
        self._flush_packets()
        self._emit_stats()
        self.database.end_session(self.engine.packet_count, self.engine.alert_count)
        self.state_changed.emit(False)

    def shutdown(self) -> None:
        self.stop()

    def reload_rules(self) -> None:
        if self.engine is not None:
            self.engine.load_config(self.config_path)

    def reload_notifications(self) -> None:
        self.notifier.reload(load_notify_config(self.notify_config_path))

    def _handle_packet(self, packet: PacketInfo) -> None:
        self.engine.process(packet)
        self._buffer.append(packet)
        with self._lock:
            self._protocols[packet.protocol] += 1
            self._talkers[packet.src_ip] += 1

    def _handle_alert(self, alert: Alert) -> None:
        repeat_count = self.database.count_alerts_from_ip(alert.src_ip, since=alert.timestamp - 86400)
        alert.risk_score = compute_risk_score(alert.alert_type, alert.metric, repeat_count)
        alert.origin_country = lookup_country(alert.src_ip)
        self.database.insert_alert(alert)
        self.notifier.notify_async(alert)
        self.alert_raised.emit(alert)

    def _flush_packets(self) -> None:
        batch = []
        while self._buffer:
            try:
                batch.append(self._buffer.popleft())
            except IndexError:
                break
        if batch:
            self.packets_ready.emit(batch)

    def _emit_stats(self) -> None:
        if self.engine is None:
            return
        packets = self.engine.packet_count
        rate = float(packets - self._last_count)
        self._last_count = packets
        self.stats_updated.emit(packets, self.engine.alert_count, rate)

        with self._lock:
            if len(self._talkers) > 2000:
                self._talkers = Counter(dict(self._talkers.most_common(500)))
            summary = {
                "protocols": dict(self._protocols),
                "talkers": self._talkers.most_common(5),
                "rate": rate,
            }
        self.summary_updated.emit(summary)