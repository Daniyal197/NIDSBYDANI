from PyQt6.QtWidgets import QHBoxLayout, QHeaderView, QVBoxLayout, QWidget

from db.storage import Database
from gui.charts import DonutChart, TrafficChart
from gui.controller import CaptureController
from gui.theme import SEVERITY_COLORS
from gui.widgets import Panel, StatCard, make_item, make_table


class DashboardPage(QWidget):
    def __init__(self, controller: CaptureController, database: Database, parent=None):
        super().__init__(parent)
        self.database = database

        self.packets_card = StatCard("Packets Analysed", "0")
        self.rate_card = StatCard("Packets / Second", "0")
        self.alerts_card = StatCard("Alerts This Session", "0")
        self.state_card = StatCard("Engine Status", "Stopped")

        self.traffic_chart = TrafficChart()
        self.protocol_chart = DonutChart()

        self.alerts_table = make_table(["Time", "Severity", "Type", "Origin", "Source"])
        self.alerts_table.setColumnWidth(0, 90)
        self.alerts_table.setColumnWidth(1, 100)
        self.alerts_table.setColumnWidth(2, 130)
        self.alerts_table.setColumnWidth(3, 110)

        self.talkers_table = make_table(["Source IP", "Packets"])
        self.talkers_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.talkers_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)

        cards = QHBoxLayout()
        cards.setSpacing(16)
        for card in (self.packets_card, self.rate_card, self.alerts_card, self.state_card):
            cards.addWidget(card)

        middle = QHBoxLayout()
        middle.setSpacing(16)
        middle.addWidget(Panel("Traffic (packets per second)", self.traffic_chart), 2)
        middle.addWidget(Panel("Protocol Distribution", self.protocol_chart), 1)

        bottom = QHBoxLayout()
        bottom.setSpacing(16)
        bottom.addWidget(Panel("Recent Alerts", self.alerts_table), 2)
        bottom.addWidget(Panel("Top Talkers", self.talkers_table), 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 28, 32, 28)
        layout.setSpacing(16)
        layout.addLayout(cards)
        layout.addLayout(middle, 1)
        layout.addLayout(bottom, 1)

        controller.stats_updated.connect(self._on_stats)
        controller.summary_updated.connect(self._on_summary)
        controller.state_changed.connect(self._on_state)
        controller.alert_raised.connect(self._on_alert)

        self.refresh_alerts()

    def refresh_alerts(self) -> None:
        alerts = self.database.fetch_alerts(limit=8)
        self.alerts_table.setRowCount(len(alerts))
        for row, alert in enumerate(alerts):
            color = SEVERITY_COLORS[alert.severity.name]
            self.alerts_table.setItem(row, 0, make_item(alert.time_str))
            self.alerts_table.setItem(row, 1, make_item(alert.severity.name.title(), color, bold=True))
            self.alerts_table.setItem(row, 2, make_item(alert.alert_type))
            self.alerts_table.setItem(row, 3, make_item(alert.origin_country))
            self.alerts_table.setItem(row, 4, make_item(alert.src_ip))

    def _on_alert(self, alert) -> None:
        self.refresh_alerts()

    def _on_stats(self, packets: int, alerts: int, rate: float) -> None:
        self.packets_card.set_value(f"{packets:,}")
        self.rate_card.set_value(f"{rate:,.0f}")
        self.alerts_card.set_value(f"{alerts:,}")
        self.traffic_chart.push(rate)

    def _on_summary(self, summary: dict) -> None:
        self.protocol_chart.set_data(summary["protocols"])
        talkers = summary["talkers"]
        self.talkers_table.setRowCount(len(talkers))
        for row, (ip, count) in enumerate(talkers):
            self.talkers_table.setItem(row, 0, make_item(ip))
            self.talkers_table.setItem(row, 1, make_item(f"{count:,}", align_right=True))

    def _on_state(self, running: bool) -> None:
        self.state_card.set_value("Monitoring" if running else "Stopped")