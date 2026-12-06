from PyQt6.QtCore import QSize
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from appinfo import APP_NAME
from db.storage import Database
from gui.controller import CaptureController
from gui.alerts_page import AlertsPage
from gui.campaigns_page import CampaignsPage
from gui.dashboard_page import DashboardPage
from gui.settings_page import SettingsPage
from gui.traffic_page import LiveTrafficPage
from gui.sidebar import Sidebar
from gui.theme import PALETTE, make_icon

NAV_ITEMS = [
    ("Dashboard", "fa5s.tachometer-alt"),
    ("Live Traffic", "fa5s.network-wired"),
    ("Alerts", "fa5s.bell"),
    ("Campaigns", "fa5s.project-diagram"),
    ("Settings", "fa5s.cog"),
]


class MainWindow(QMainWindow):
    def __init__(self, controller: CaptureController, database: Database):
        super().__init__()
        self.controller = controller
        self.database = database

        self.setWindowTitle(f"{APP_NAME} | Network Intrusion Detection System")
        self.resize(1280, 780)
        self.setMinimumSize(1024, 640)

        self._play_icon = make_icon("fa5s.play", "#ffffff")
        self._stop_icon = make_icon("fa5s.stop", "#ffffff")

        self.sidebar = Sidebar(NAV_ITEMS)
        self.stack = QStackedWidget()
        self.dashboard_page = DashboardPage(controller, database)
        self.traffic_page = LiveTrafficPage(controller)
        self.alerts_page = AlertsPage(controller, database)
        self.campaigns_page = CampaignsPage(controller, database)
        self.settings_page = SettingsPage(controller, database)
        self.alerts_page.alerts_changed.connect(self.dashboard_page.refresh_alerts)
        self.alerts_page.alerts_changed.connect(self.campaigns_page.reload)
        for page in (
            self.dashboard_page, self.traffic_page, self.alerts_page,
            self.campaigns_page, self.settings_page,
        ):
            self.stack.addWidget(page)
           
        self.title_label = QLabel(NAV_ITEMS[0][0])
        self.title_label.setObjectName("TopTitle")

        self.capture_button = QPushButton()
        self.capture_button.setObjectName("CaptureButton")
        self.capture_button.setIconSize(QSize(14, 14))
        self.capture_button.setShortcut("F5")
        self.capture_button.setToolTip("Start or stop monitoring (F5)")
        self.capture_button.clicked.connect(self._toggle_capture)

        top_bar = QFrame()
        top_bar.setObjectName("TopBar")
        top_bar.setFixedHeight(64)
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(32, 0, 32, 0)
        top_layout.addWidget(self.title_label)
        top_layout.addStretch()
        top_layout.addWidget(self.capture_button)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)
        content_layout.addWidget(top_bar)
        content_layout.addWidget(self.stack, 1)

        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self.sidebar)
        root.addWidget(content, 1)
        self.setCentralWidget(central)

        self._build_status_bar()

        self.sidebar.page_selected.connect(self._switch_page)
        controller.state_changed.connect(self._on_state)
        controller.stats_updated.connect(self._on_stats)
        controller.alert_raised.connect(self._on_alert)

        self._on_state(False)

    def _build_status_bar(self) -> None:
        self.state_label = QLabel()
        self.rate_label = QLabel("0 pkt/s")
        self.packets_label = QLabel("Packets: 0")
        self.alerts_label = QLabel("Alerts: 0")
        for label in (self.state_label, self.rate_label, self.packets_label, self.alerts_label):
            self.statusBar().addPermanentWidget(label)
        self.statusBar().setSizeGripEnabled(False)

    def _switch_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        self.title_label.setText(NAV_ITEMS[index][0])

    def _toggle_capture(self) -> None:
        if self.controller.running:
            self.controller.stop()
            return
        try:
            self.controller.start()
        except Exception as exc:
            QMessageBox.critical(
                self,
                APP_NAME,
                f"Could not start monitoring.\n\n{exc}\n\n"
                "Run the application as Administrator and make sure Npcap is installed.",
            )

    def _on_state(self, running: bool) -> None:
        if running:
            self.capture_button.setText("  Stop Monitoring")
            self.capture_button.setIcon(self._stop_icon)
            self.state_label.setText("●  Monitoring")
            self.state_label.setStyleSheet(f"color: {PALETTE['success']};")
        else:
            self.capture_button.setText("  Start Monitoring")
            self.capture_button.setIcon(self._play_icon)
            self.state_label.setText("●  Idle")
            self.state_label.setStyleSheet(f"color: {PALETTE['muted']};")
        self.capture_button.setProperty("running", running)
        self.capture_button.style().unpolish(self.capture_button)
        self.capture_button.style().polish(self.capture_button)

    def _on_stats(self, packets: int, alerts: int, rate: float) -> None:
        self.rate_label.setText(f"{rate:,.0f} pkt/s")
        self.packets_label.setText(f"Packets: {packets:,}")
        self.alerts_label.setText(f"Alerts: {alerts:,}")

    def _on_alert(self, alert) -> None:
        self.statusBar().showMessage(
            f"{alert.severity.name}: {alert.alert_type} from {alert.src_ip}", 6000
        )

    def closeEvent(self, event) -> None:
        self.controller.shutdown()
        self.database.close()
        event.accept()