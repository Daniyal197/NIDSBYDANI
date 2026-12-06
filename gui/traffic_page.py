from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from gui.controller import CaptureController
from gui.models import PacketFilterProxy, PacketTableModel


class LiveTrafficPage(QWidget):
    def __init__(self, controller: CaptureController, parent=None):
        super().__init__(parent)
        self.model = PacketTableModel()
        self.proxy = PacketFilterProxy()
        self.proxy.setSourceModel(self.model)

        self.protocol_box = QComboBox()
        self.protocol_box.addItems(["All", "TCP", "UDP", "ICMP", "ARP"])
        self.protocol_box.setFixedWidth(120)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Filter by IP address, port or flags")
        self.search_box.setClearButtonEnabled(True)

        self.pause_button = QPushButton("Pause")
        self.pause_button.setObjectName("SecondaryButton")
        self.pause_button.setCheckable(True)

        self.scroll_button = QPushButton("Auto-scroll")
        self.scroll_button.setObjectName("SecondaryButton")
        self.scroll_button.setCheckable(True)
        self.scroll_button.setChecked(True)

        self.clear_button = QPushButton("Clear")
        self.clear_button.setObjectName("SecondaryButton")

        self.count_label = QLabel("0 of 0 packets")
        self.count_label.setObjectName("FieldLabel")

        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        toolbar.addWidget(self.protocol_box)
        toolbar.addWidget(self.search_box, 1)
        toolbar.addWidget(self.pause_button)
        toolbar.addWidget(self.scroll_button)
        toolbar.addWidget(self.clear_button)

        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(30)

        header = self.table.horizontalHeader()
        header.setHighlightSections(False)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 90)
        self.table.setColumnWidth(1, 90)
        self.table.setColumnWidth(4, 130)
        self.table.setColumnWidth(5, 90)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 28, 32, 20)
        layout.setSpacing(14)
        layout.addLayout(toolbar)
        layout.addWidget(self.table, 1)
        layout.addWidget(self.count_label)

        self.protocol_box.currentTextChanged.connect(self._on_protocol)
        self.search_box.textChanged.connect(self._on_search)
        self.pause_button.toggled.connect(self._on_pause)
        self.clear_button.clicked.connect(self._on_clear)
        controller.packets_ready.connect(self._on_packets)

    def _update_count(self) -> None:
        self.count_label.setText(
            f"{self.proxy.rowCount():,} of {self.model.rowCount():,} packets"
        )

    def _on_packets(self, batch: list) -> None:
        if self.pause_button.isChecked():
            return
        self.model.append_packets(batch)
        self._update_count()
        if self.scroll_button.isChecked():
            self.table.scrollToBottom()

    def _on_protocol(self, protocol: str) -> None:
        self.proxy.set_protocol(protocol)
        self._update_count()

    def _on_search(self, text: str) -> None:
        self.proxy.set_text(text)
        self._update_count()

    def _on_pause(self, paused: bool) -> None:
        self.pause_button.setText("Resume" if paused else "Pause")

    def _on_clear(self) -> None:
        self.model.clear()
        self._update_count()