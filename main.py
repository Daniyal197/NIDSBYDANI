import ctypes
import os
import sys

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication, QMessageBox

from appinfo import APP_NAME, APP_ORGANIZATION, APP_VERSION
from db.storage import Database
from gui.controller import CaptureController
from gui.main_window import MainWindow
from gui.theme import apply_dark_palette, build_stylesheet, enable_dark_title_bar


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:
        return os.geteuid() == 0


def main() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setOrganizationName(APP_ORGANIZATION)
    app.setFont(QFont("Segoe UI", 10))
    apply_dark_palette(app)
    app.setStyleSheet(build_stylesheet())

    database = Database("data/nids.db")
    controller = CaptureController(database)
    window = MainWindow(controller, database)
    window.show()
    enable_dark_title_bar(window)

    if not is_admin():
        QMessageBox.warning(
            window,
            APP_NAME,
            "The application is not running with administrator privileges.\n"
            "Packet capture will not work until you restart it as Administrator.",
        )

    sys.exit(app.exec())


if __name__ == "__main__":
    main()