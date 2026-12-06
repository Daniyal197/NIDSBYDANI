import subprocess
import sys
from pathlib import Path

from PyQt6.QtCore import QSettings, QTimer
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core.config import DEFAULT_CONFIG, load_config, save_config
from core.interfaces import list_interfaces
from core.notify_config import DEFAULT_NOTIFY_CONFIG, load_notify_config, save_notify_config
from db.storage import Database
from gui.controller import CaptureController

RULE_SECTIONS = [
    ("port_scan", "Port Scan Detection", [
        ("port_threshold", "Unique ports to trigger", 2, 1000),
        ("window_seconds", "Time window (seconds)", 1, 600),
        ("cooldown", "Alert cooldown (seconds)", 1, 3600),
    ]),
    ("syn_flood", "SYN Flood Detection", [
        ("syn_threshold", "SYN packets to trigger", 10, 1000000),
        ("window_seconds", "Time window (seconds)", 1, 600),
        ("cooldown", "Alert cooldown (seconds)", 1, 3600),
    ]),
    ("icmp", "ICMP Flood and Ping Sweep Detection", [
        ("flood_threshold", "Echo requests for flood", 5, 1000000),
        ("flood_window_seconds", "Flood window (seconds)", 1, 600),
        ("sweep_threshold", "Hosts pinged for sweep", 2, 1000),
        ("sweep_window_seconds", "Sweep window (seconds)", 1, 600),
        ("cooldown", "Alert cooldown (seconds)", 1, 3600),
    ]),
    ("arp_spoof", "ARP Spoofing Detection", [
        ("cooldown", "Alert cooldown (seconds)", 1, 3600),
    ]),
]

NOTIFY_SEVERITY_OPTIONS = [
    ("All severities", 1),
    ("Medium and above", 2),
    ("High and above", 3),
    ("Critical only", 4),
]


class SettingsPage(QWidget):
    def __init__(self, controller: CaptureController, database: Database, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.database = database
        self.settings = QSettings()
        self._enabled = {}
        self._inputs = {}
        self.notify_inputs = {}

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(32, 28, 32, 28)
        content_layout.setSpacing(16)
        content_layout.addWidget(self._build_capture_card())
        content_layout.addWidget(self._build_notifications_card())
        content_layout.addWidget(self._build_remote_access_card())
        for section, title, fields in RULE_SECTIONS:
            content_layout.addWidget(self._build_rule_card(section, title, fields))
        content_layout.addStretch()

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(content)

        self.status_label = QLabel("")
        self.status_label.setObjectName("FieldLabel")

        reset_button = QPushButton("Restore Defaults")
        reset_button.setObjectName("SecondaryButton")
        reset_button.clicked.connect(self._restore_defaults)

        apply_button = QPushButton("Save and Apply")
        apply_button.setObjectName("PrimaryButton")
        apply_button.clicked.connect(self._apply)

        footer = QFrame()
        footer.setObjectName("FooterBar")
        footer.setFixedHeight(64)
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(32, 0, 32, 0)
        footer_layout.setSpacing(10)
        footer_layout.addWidget(self.status_label)
        footer_layout.addStretch()
        footer_layout.addWidget(reset_button)
        footer_layout.addWidget(apply_button)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(scroll, 1)
        root.addWidget(footer)

        self._load_values(load_config(controller.config_path))
        self._load_notify_values(load_notify_config(controller.notify_config_path))
        self._restore_interface()

    def _build_capture_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 18)
        layout.setSpacing(10)

        title = QLabel("Capture")
        title.setObjectName("PanelTitle")
        hint = QLabel("Network interface used for monitoring. A change applies the next time monitoring starts.")
        hint.setObjectName("FieldHint")
        hint.setWordWrap(True)

        self.interface_box = QComboBox()
        self.interface_box.addItem("Automatic (system default)", None)
        for iface in list_interfaces():
            self.interface_box.addItem(f"{iface['description']}  ({iface['ip']})", iface["name"])

        layout.addWidget(title)
        layout.addWidget(hint)
        layout.addWidget(self.interface_box)
        return card

    def _build_notifications_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 18)
        layout.setSpacing(12)

        title = QLabel("Critical Alert Notifications")
        title.setObjectName("PanelTitle")
        hint = QLabel(
            "Send an email and/or Telegram message automatically when an alert "
            "reaches the selected severity. Credentials are stored locally and "
            "are not committed to the project repository."
        )
        hint.setObjectName("FieldHint")
        hint.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(hint)

        threshold_row = QHBoxLayout()
        threshold_label = QLabel("Notify on:")
        threshold_label.setObjectName("FieldLabel")
        self.notify_severity_box = QComboBox()
        for label, _ in NOTIFY_SEVERITY_OPTIONS:
            self.notify_severity_box.addItem(label)
        threshold_row.addWidget(threshold_label)
        threshold_row.addWidget(self.notify_severity_box)
        threshold_row.addStretch()
        layout.addLayout(threshold_row)

        email_enabled = QCheckBox("Enable email notifications")
        self.notify_inputs["email_enabled"] = email_enabled
        layout.addWidget(email_enabled)

        email_grid = QGridLayout()
        email_grid.setHorizontalSpacing(16)
        email_grid.setVerticalSpacing(8)
        email_fields = [
            ("sender", "Sender Gmail address", False),
            ("app_password", "Gmail app password", True),
            ("recipient", "Recipient email address", False),
        ]
        for row, (key, label, is_password) in enumerate(email_fields):
            caption = QLabel(label)
            caption.setObjectName("FieldLabel")
            field = QLineEdit()
            if is_password:
                field.setEchoMode(QLineEdit.EchoMode.Password)
            self.notify_inputs[f"email_{key}"] = field
            email_grid.addWidget(caption, row, 0)
            email_grid.addWidget(field, row, 1)
        layout.addLayout(email_grid)

        telegram_enabled = QCheckBox("Enable Telegram notifications")
        self.notify_inputs["telegram_enabled"] = telegram_enabled
        layout.addWidget(telegram_enabled)

        telegram_grid = QGridLayout()
        telegram_grid.setHorizontalSpacing(16)
        telegram_grid.setVerticalSpacing(8)
        telegram_fields = [
            ("bot_token", "Bot token", True),
            ("chat_id", "Chat ID", False),
        ]
        for row, (key, label, is_password) in enumerate(telegram_fields):
            caption = QLabel(label)
            caption.setObjectName("FieldLabel")
            field = QLineEdit()
            if is_password:
                field.setEchoMode(QLineEdit.EchoMode.Password)
            self.notify_inputs[f"telegram_{key}"] = field
            telegram_grid.addWidget(caption, row, 0)
            telegram_grid.addWidget(field, row, 1)
        layout.addLayout(telegram_grid)

        return card

    def _build_remote_access_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 18)
        layout.setSpacing(10)

        title = QLabel("Remote Web Dashboard")
        title.setObjectName("PanelTitle")
        hint = QLabel(
            "Launches a read-only dashboard you can open from a phone or browser "
            "on the same network. The address is printed in the terminal window "
            "that opens."
        )
        hint.setObjectName("FieldHint")
        hint.setWordWrap(True)

        launch_button = QPushButton("Launch Web Dashboard")
        launch_button.setObjectName("SecondaryButton")
        launch_button.clicked.connect(self._launch_web_dashboard)

        layout.addWidget(title)
        layout.addWidget(hint)
        layout.addWidget(launch_button)
        return card

    def _launch_web_dashboard(self) -> None:
        project_root = Path(__file__).resolve().parent.parent
        script = project_root / "web" / "app.py"
        try:
            subprocess.Popen(
                [sys.executable, str(script)],
                cwd=str(project_root),
                creationflags=subprocess.CREATE_NEW_CONSOLE,
            )
        except OSError as exc:
            QMessageBox.critical(self, "Web Dashboard", f"Could not launch the web dashboard:\n{exc}")
            return
        self._flash("Web dashboard starting — check the new terminal window for the address")

    def _build_rule_card(self, section: str, title: str, fields: list) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 18)
        layout.setSpacing(12)

        heading = QLabel(title)
        heading.setObjectName("PanelTitle")
        enabled = QCheckBox("Enabled")
        self._enabled[section] = enabled

        header = QHBoxLayout()
        header.addWidget(heading)
        header.addStretch()
        header.addWidget(enabled)
        layout.addLayout(header)

        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(10)
        for index, (key, label, minimum, maximum) in enumerate(fields):
            caption = QLabel(label)
            caption.setObjectName("FieldLabel")
            spin = QSpinBox()
            spin.setRange(minimum, maximum)
            spin.setFixedWidth(140)
            self._inputs[(section, key)] = spin
            grid.addWidget(caption, index, 0)
            grid.addWidget(spin, index, 1)
        grid.setColumnStretch(2, 1)
        layout.addLayout(grid)

        enabled.toggled.connect(lambda state, name=section: self._set_section_enabled(name, state))
        return card

    def _set_section_enabled(self, section: str, state: bool) -> None:
        for (name, _key), spin in self._inputs.items():
            if name == section:
                spin.setEnabled(state)

    def _load_values(self, config: dict) -> None:
        for section, _title, fields in RULE_SECTIONS:
            values = config.get(section, {})
            enabled = bool(values.get("enabled", True))
            self._enabled[section].setChecked(enabled)
            self._set_section_enabled(section, enabled)
            for key, _label, _minimum, _maximum in fields:
                value = values.get(key, DEFAULT_CONFIG[section][key])
                self._inputs[(section, key)].setValue(int(value))

    def _collect(self) -> dict:
        config = {}
        for section, _title, fields in RULE_SECTIONS:
            config[section] = {"enabled": self._enabled[section].isChecked()}
            for key, _label, _minimum, _maximum in fields:
                config[section][key] = self._inputs[(section, key)].value()
        return config

    def _load_notify_values(self, config: dict) -> None:
        severities = [value for _, value in NOTIFY_SEVERITY_OPTIONS]
        current = config.get("min_severity", 4)
        index = severities.index(current) if current in severities else len(severities) - 1
        self.notify_severity_box.setCurrentIndex(index)

        email = config.get("email", {})
        self.notify_inputs["email_enabled"].setChecked(bool(email.get("enabled", False)))
        self.notify_inputs["email_sender"].setText(email.get("sender", ""))
        self.notify_inputs["email_app_password"].setText(email.get("app_password", ""))
        self.notify_inputs["email_recipient"].setText(email.get("recipient", ""))

        telegram = config.get("telegram", {})
        self.notify_inputs["telegram_enabled"].setChecked(bool(telegram.get("enabled", False)))
        self.notify_inputs["telegram_bot_token"].setText(telegram.get("bot_token", ""))
        self.notify_inputs["telegram_chat_id"].setText(telegram.get("chat_id", ""))

    def _collect_notify(self) -> dict:
        return {
            "min_severity": NOTIFY_SEVERITY_OPTIONS[self.notify_severity_box.currentIndex()][1],
            "email": {
                "enabled": self.notify_inputs["email_enabled"].isChecked(),
                "smtp_server": "smtp.gmail.com",
                "smtp_port": 587,
                "sender": self.notify_inputs["email_sender"].text().strip(),
                "app_password": self.notify_inputs["email_app_password"].text().strip(),
                "recipient": self.notify_inputs["email_recipient"].text().strip(),
            },
            "telegram": {
                "enabled": self.notify_inputs["telegram_enabled"].isChecked(),
                "bot_token": self.notify_inputs["telegram_bot_token"].text().strip(),
                "chat_id": self.notify_inputs["telegram_chat_id"].text().strip(),
            },
        }

    def _restore_interface(self) -> None:
        saved = self.settings.value("interface", "")
        index = self.interface_box.findData(saved) if saved else 0
        self.interface_box.setCurrentIndex(max(index, 0))
        self.controller.iface = self.interface_box.currentData()

    def _flash(self, text: str) -> None:
        self.status_label.setText(text)
        QTimer.singleShot(4000, lambda: self.status_label.setText(""))

    def _apply(self) -> None:
        try:
            save_config(self.controller.config_path, self._collect())
            save_notify_config(self.controller.notify_config_path, self._collect_notify())
        except OSError as exc:
            QMessageBox.critical(self, "Settings", f"Could not save settings:\n{exc}")
            return
        self.controller.reload_rules()
        self.controller.reload_notifications()
        iface = self.interface_box.currentData()
        self.controller.iface = iface
        self.settings.setValue("interface", iface or "")
        self._flash("Settings saved and applied")

    def _restore_defaults(self) -> None:
        self._load_values(DEFAULT_CONFIG)
        self._flash("Defaults loaded. Click Save and Apply to keep them")