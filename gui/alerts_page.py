import time
from datetime import datetime
from core.risk import risk_band
from core.pdf_report import generate_pdf_report

from PyQt6.QtCore import QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.alerts import Severity
from db.storage import Database
from gui.controller import CaptureController
from gui.theme import SEVERITY_COLORS
from gui.widgets import make_item, make_table

ALERT_TYPES = ["Port Scan", "SYN Flood", "ICMP Flood", "Ping Sweep", "ARP Spoof"]

SEVERITY_FILTERS = [
    ("All severities", None),
    ("Medium and above", Severity.MEDIUM),
    ("High and above", Severity.HIGH),
    ("Critical only", Severity.CRITICAL),
]

RANGE_FILTERS = [
    ("All time", None),
    ("Last hour", 3600),
    ("Last 24 hours", 86400),
    ("Last 7 days", 604800),
]


class AlertsPage(QWidget):
    alerts_changed = pyqtSignal()

    def __init__(self, controller: CaptureController, database: Database, parent=None):
        super().__init__(parent)
        self.database = database

        self.severity_box = QComboBox()
        for label, _ in SEVERITY_FILTERS:
            self.severity_box.addItem(label)

        self.type_box = QComboBox()
        self.type_box.addItem("All types")
        self.type_box.addItems(ALERT_TYPES)

        self.range_box = QComboBox()
        for label, _ in RANGE_FILTERS:
            self.range_box.addItem(label)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search IP address or description")
        self.search_box.setClearButtonEnabled(True)

        self.export_button = QPushButton("Export CSV")
        self.pdf_button = QPushButton("Generate PDF Report")
        self.pdf_button.setObjectName("SecondaryButton")
        self.export_button.setObjectName("SecondaryButton")
        self.clear_button = QPushButton("Clear All")
        self.clear_button.setObjectName("DangerOutlineButton")

        self.summary_label = QLabel()
        self.summary_label.setObjectName("FieldLabel")

        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        toolbar.addWidget(self.severity_box)
        toolbar.addWidget(self.type_box)
        toolbar.addWidget(self.range_box)
        toolbar.addWidget(self.search_box, 1)
        toolbar.addWidget(self.export_button)
        toolbar.addWidget(self.pdf_button)
        toolbar.addWidget(self.clear_button)

        self.table = make_table(
            ["ID", "Time", "Severity", "Risk", "Type", "Origin", "Source", "Destination", "Description"]
        )
        for column, width in enumerate([60, 160, 100, 90, 120, 120, 140, 140]):
            self.table.setColumnWidth(column, width)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 28, 32, 20)
        layout.setSpacing(14)
        layout.addLayout(toolbar)
        layout.addWidget(self.table, 1)
        layout.addWidget(self.summary_label)

        self._reload_timer = QTimer(self)
        self._reload_timer.setSingleShot(True)
        self._reload_timer.setInterval(250)
        self._reload_timer.timeout.connect(self.reload)

        self.severity_box.currentIndexChanged.connect(self._schedule_reload)
        self.type_box.currentIndexChanged.connect(self._schedule_reload)
        self.range_box.currentIndexChanged.connect(self._schedule_reload)
        self.search_box.textChanged.connect(self._schedule_reload)
        self.export_button.clicked.connect(self._export)
        self.pdf_button.clicked.connect(self._export_pdf)
        self.clear_button.clicked.connect(self._clear)
        controller.alert_raised.connect(self._schedule_reload)

        self.reload()

    def _schedule_reload(self, *_args) -> None:
        self._reload_timer.start()

    def _filters(self) -> dict:
        severity = SEVERITY_FILTERS[self.severity_box.currentIndex()][1]
        seconds = RANGE_FILTERS[self.range_box.currentIndex()][1]
        return {
            "min_severity": severity,
            "alert_type": None if self.type_box.currentIndex() == 0 else self.type_box.currentText(),
            "search": self.search_box.text().strip() or None,
            "since": None if seconds is None else time.time() - seconds,
        }

    def reload(self) -> None:
        alerts = self.database.fetch_alerts(limit=1000, **self._filters())
        self.table.setRowCount(len(alerts))
        for row, alert in enumerate(alerts):
            color = SEVERITY_COLORS[alert.severity.name]
            stamp = datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M:%S")
            risk_color = (
                "#ef4444" if alert.risk_score >= 80 else
                "#f97316" if alert.risk_score >= 55 else
                "#f59e0b" if alert.risk_score >= 30 else
                "#22c55e"
            )
            items = [
                make_item(alert.id),
                make_item(stamp),
                make_item(alert.severity.name.title(), color, bold=True),
                make_item(f"{alert.risk_score}", risk_color, bold=True),
                make_item(alert.alert_type),
                make_item(alert.origin_country),
                make_item(alert.src_ip),
                make_item(alert.dst_ip),
                make_item(alert.description),
            ]

            for column, item in enumerate(items):
                self.table.setItem(row, column, item)
        total = self.database.total_alerts()
        self.summary_label.setText(f"Showing {len(alerts):,} of {total:,} alerts")

    def _export(self) -> None:
        default_name = f"nids_alerts_{datetime.now():%Y%m%d_%H%M%S}.csv"
        path, _ = QFileDialog.getSaveFileName(self, "Export Alerts", default_name, "CSV files (*.csv)")
        if not path:
            return
        try:
            count = self.database.export_csv(path, **self._filters())
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        QMessageBox.information(self, "Export complete", f"{count:,} alerts exported to:\n{path}")

    def _filters_description(self) -> str:
        parts = []
        if self.severity_box.currentIndex() != 0:
            parts.append(self.severity_box.currentText())
        if self.type_box.currentIndex() != 0:
            parts.append(self.type_box.currentText())
        if self.range_box.currentIndex() != 0:
            parts.append(self.range_box.currentText())
        search = self.search_box.text().strip()
        if search:
            parts.append(f'search: "{search}"')
        return ", ".join(parts)

    def _export_pdf(self) -> None:
        default_name = f"nids_report_{datetime.now():%Y%m%d_%H%M%S}.pdf"
        path, _ = QFileDialog.getSaveFileName(self, "Generate PDF Report", default_name, "PDF files (*.pdf)")
        if not path:
            return
        alerts = self.database.fetch_alerts(limit=None, **self._filters())
        try:
            generate_pdf_report(path, alerts, self._filters_description())
        except OSError as exc:
            QMessageBox.critical(self, "PDF generation failed", str(exc))
            return
        QMessageBox.information(self, "Report generated", f"PDF report saved to:\n{path}")

    def _clear(self) -> None:
        answer = QMessageBox.question(
            self,
            "Clear alerts",
            "Permanently delete all stored alerts?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.database.clear_alerts()
            self.reload()
            self.alerts_changed.emit()