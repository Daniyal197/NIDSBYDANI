from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtWidgets import QButtonGroup, QFrame, QLabel, QPushButton, QVBoxLayout

from appinfo import APP_NAME, APP_VERSION
from gui.theme import PALETTE, make_icon


class Sidebar(QFrame):
    page_selected = pyqtSignal(int)

    def __init__(self, items, parent=None):
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.setFixedWidth(230)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 24, 16, 16)
        layout.setSpacing(4)

        brand = QLabel(APP_NAME)
        brand.setObjectName("Brand")
        tagline = QLabel("Network Intrusion Detection")
        tagline.setObjectName("BrandTagline")
        layout.addWidget(brand)
        layout.addWidget(tagline)
        layout.addSpacing(28)

        self._group = QButtonGroup(self)
        self._group.setExclusive(True)

        for index, (label, icon_name) in enumerate(items):
            button = QPushButton(f"   {label}")
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setIcon(make_icon(icon_name, PALETTE["muted"], PALETTE["accent"]))
            button.setIconSize(QSize(18, 18))
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self._group.addButton(button, index)
            layout.addWidget(button)

        self._group.idClicked.connect(self.page_selected.emit)
        self._group.button(0).setChecked(True)

        layout.addStretch()
        version = QLabel(f"Version {APP_VERSION}")
        version.setObjectName("Version")
        layout.addWidget(version)