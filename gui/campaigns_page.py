from datetime import datetime

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.correlation import build_campaigns
from db.storage import Database
from gui.controller import CaptureController
from gui.theme import SEVERITY_COLORS

WINDOW_OPTIONS = [
    ("5 minutes", 300),
    ("15 minutes", 900),
    ("1 hour", 3600),
    ("24 hours", 86400),
]


def _risk_color(score: int) -> str:
    if score >= 80:
        return "#ef4444"
    if score >= 55:
        return "#f97316"
    if score >= 30:
        return "#f59e0b"
    return "#22c55e"


class CampaignsPage(QWidget):
    def __init__(self, controller: CaptureController, database: Database, parent=None):
        super().__init__(parent)
        self.database = database

        self.window_box = QComboBox()
        for label, _ in WINDOW_OPTIONS:
            self.window_box.addItem(label)
        self.window_box.setCurrentIndex(1)

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.setObjectName("SecondaryButton")

        self.summary_label = QLabel()
        self.summary_label.setObjectName("FieldLabel")

        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        toolbar.addWidget(QLabel("Correlation window:"))
        toolbar.addWidget(self.window_box)
        toolbar.addStretch()
        toolbar.addWidget(self.refresh_button)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(
            ["Source / Time", "Origin", "Type", "Stage", "Risk", "Description"]
        )
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        header = self.tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 28, 32, 20)
        layout.setSpacing(14)
        layout.addLayout(toolbar)
        layout.addWidget(self.tree, 1)
        layout.addWidget(self.summary_label)

        self.window_box.currentIndexChanged.connect(self.reload)
        self.refresh_button.clicked.connect(self.reload)
        controller.alert_raised.connect(self.reload)

        self.reload()

    def reload(self) -> None:
        gap_seconds = WINDOW_OPTIONS[self.window_box.currentIndex()][1]
        alerts = self.database.fetch_alerts(limit=2000)
        campaigns = build_campaigns(alerts, gap_seconds=gap_seconds)

        self.tree.clear()
        shown = 0

        for campaign in campaigns:
            if len(campaign.alerts) < 2:
                continue
            shown += 1

            stage_text = " \u2192 ".join(campaign.stage_sequence)
            start_text = datetime.fromtimestamp(campaign.start).strftime("%Y-%m-%d %H:%M")

            top = QTreeWidgetItem([
                f"{campaign.src_ip}  ({start_text})",
                campaign.origin_country,
                f"{len(campaign.alerts)} alerts",
                stage_text,
                str(campaign.max_risk),
                f"Campaign duration: {campaign.duration_seconds:.0f}s",
            ])
            bold_font = top.font(0)
            bold_font.setBold(True)
            for column in range(6):
                top.setFont(column, bold_font)
            top.setForeground(4, QColor(_risk_color(campaign.max_risk)))

            self.tree.addTopLevelItem(top)

            for alert in campaign.alerts:
                stamp = datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
                child = QTreeWidgetItem([
                    stamp,
                    "",
                    alert.alert_type,
                    alert.severity.name.title(),
                    str(alert.risk_score),
                    alert.description,
                ])
                child.setForeground(3, QColor(SEVERITY_COLORS[alert.severity.name]))
                top.addChild(child)

            top.setExpanded(True)

        self.summary_label.setText(f"{shown:,} correlated attack campaign(s) detected")