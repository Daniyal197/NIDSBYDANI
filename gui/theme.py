import ctypes
import sys
from string import Template

import qtawesome as qta
from PyQt6.QtGui import QColor, QIcon, QPalette

PALETTE = {
    "bg": "#0f1419",
    "surface": "#161c24",
    "surface_alt": "#1e2733",
    "border": "#263040",
    "text": "#e6edf3",
    "muted": "#8b98a9",
    "accent": "#3b82f6",
    "accent_hover": "#2563eb",
    "accent_soft": "rgba(59, 130, 246, 0.16)",
    "success": "#22c55e",
    "warning": "#f59e0b",
    "danger": "#ef4444",
    "danger_hover": "#dc2626",
}

SEVERITY_COLORS = {
    "LOW": "#3b82f6",
    "MEDIUM": "#f59e0b",
    "HIGH": "#f97316",
    "CRITICAL": "#ef4444",
}

PROTOCOL_COLORS = {
    "TCP": "#60a5fa",
    "UDP": "#34d399",
    "ICMP": "#fbbf24",
    "ARP": "#c084fc",
    "Other": "#64748b",
}
STYLESHEET_TEMPLATE = """
QMainWindow {
    background-color: $bg;
}

QLabel {
    background: transparent;
}

QFrame#Sidebar {
    background-color: $surface;
    border: none;
    border-right: 1px solid $border;
}

QLabel#Brand {
    font-size: 20px;
    font-weight: 700;
    color: $text;
}

QLabel#BrandTagline, QLabel#Version {
    font-size: 11px;
    color: $muted;
}

QPushButton#NavButton {
    text-align: left;
    padding: 11px 14px;
    border: none;
    border-radius: 8px;
    background: transparent;
    color: $muted;
    font-size: 14px;
}

QPushButton#NavButton:hover {
    background-color: $surface_alt;
    color: $text;
}

QPushButton#NavButton:checked {
    background-color: $accent_soft;
    color: $accent;
    font-weight: 600;
}

QFrame#TopBar {
    background-color: $bg;
    border: none;
    border-bottom: 1px solid $border;
}

QLabel#TopTitle {
    font-size: 18px;
    font-weight: 600;
    color: $text;
}

QPushButton#CaptureButton {
    background-color: $accent;
    color: #ffffff;
    border: none;
    border-radius: 8px;
    padding: 10px 22px;
    font-size: 13px;
    font-weight: 600;
}

QPushButton#CaptureButton:hover {
    background-color: $accent_hover;
}

QPushButton#CaptureButton[running="true"] {
    background-color: $danger;
}

QPushButton#CaptureButton[running="true"]:hover {
    background-color: $danger_hover;
}

QFrame#Card {
    background-color: $surface;
    border: 1px solid $border;
    border-radius: 12px;
}

QLabel#CardTitle {
    font-size: 12px;
    color: $muted;
}

QLabel#CardValue {
    font-size: 28px;
    font-weight: 700;
    color: $text;
}

QLabel#PageTitle {
    font-size: 22px;
    font-weight: 700;
    color: $text;
}

QLabel#PageSubtitle {
    font-size: 13px;
    color: $muted;
}

QStatusBar {
    background-color: $surface;
    border-top: 1px solid $border;
    color: $muted;
}

QStatusBar::item {
    border: none;
}

QStatusBar QLabel {
    color: $muted;
    padding: 0 10px;
}

QToolTip {
    background-color: $surface_alt;
    color: $text;
    border: 1px solid $border;
    padding: 6px;
}

QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 0;
}

QScrollBar::handle:vertical {
    background: $border;
    border-radius: 5px;
    min-height: 30px;
}

QScrollBar::handle:vertical:hover {
    background: $muted;
}

QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 0;
}

QScrollBar::handle:horizontal {
    background: $border;
    border-radius: 5px;
    min-width: 30px;
}

QScrollBar::handle:horizontal:hover {
    background: $muted;
}

QScrollBar::add-line, QScrollBar::sub-line {
    width: 0;
    height: 0;
}
QTableView, QTableWidget {
    background-color: $surface;
    alternate-background-color: $surface_alt;
    border: 1px solid $border;
    border-radius: 10px;
    gridline-color: transparent;
    selection-background-color: $accent_soft;
    selection-color: $text;
    outline: none;
}

QTableView::item, QTableWidget::item {
    padding: 4px 10px;
    border: none;
}

QHeaderView::section {
    background-color: $surface;
    color: $muted;
    border: none;
    border-bottom: 1px solid $border;
    padding: 10px;
    font-size: 12px;
    font-weight: 600;
    text-align: left;
}

QTableCornerButton::section {
    background-color: $surface;
    border: none;
}

QFrame#Card QTableWidget {
    background-color: transparent;
    alternate-background-color: transparent;
    border: none;
}

QLineEdit {
    background-color: $surface;
    border: 1px solid $border;
    border-radius: 8px;
    padding: 9px 12px;
    color: $text;
}

QLineEdit:focus {
    border: 1px solid $accent;
}

QPushButton#PrimaryButton {
    background-color: $accent;
    color: #ffffff;
    border: none;
    border-radius: 8px;
    padding: 10px 22px;
    font-weight: 600;
}

QPushButton#PrimaryButton:hover {
    background-color: $accent_hover;
}

QPushButton#SecondaryButton {
    background-color: $surface;
    color: $text;
    border: 1px solid $border;
    border-radius: 8px;
    padding: 9px 16px;
}

QPushButton#SecondaryButton:hover {
    background-color: $surface_alt;
    border-color: $muted;
}

QPushButton#SecondaryButton:checked {
    background-color: $accent_soft;
    border-color: $accent;
    color: $accent;
}

QPushButton#DangerOutlineButton {
    background-color: transparent;
    color: $danger;
    border: 1px solid $danger;
    border-radius: 8px;
    padding: 9px 16px;
}

QPushButton#DangerOutlineButton:hover {
    background-color: $danger;
    color: #ffffff;
}

QLabel#PanelTitle {
    font-size: 14px;
    font-weight: 600;
    color: $text;
}

QLabel#FieldLabel {
    font-size: 12px;
    color: $muted;
}

QLabel#FieldHint {
    font-size: 11px;
    color: $muted;
}

QFrame#FooterBar {
    background-color: $surface;
    border: none;
    border-top: 1px solid $border;
}

QScrollArea {
    background: transparent;
    border: none;
}

QScrollArea > QWidget > QWidget {
    background: transparent;
}
"""


def build_stylesheet() -> str:
    return Template(STYLESHEET_TEMPLATE).substitute(PALETTE)


def apply_dark_palette(app) -> None:
    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(PALETTE["bg"]))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(PALETTE["text"]))
    palette.setColor(QPalette.ColorRole.Base, QColor(PALETTE["surface"]))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(PALETTE["surface_alt"]))
    palette.setColor(QPalette.ColorRole.Text, QColor(PALETTE["text"]))
    palette.setColor(QPalette.ColorRole.Button, QColor(PALETTE["surface_alt"]))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(PALETTE["text"]))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(PALETTE["accent"]))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(PALETTE["surface_alt"]))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(PALETTE["text"]))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor(PALETTE["muted"]))
    app.setPalette(palette)


def make_icon(name: str, color: str, color_on: str = None) -> QIcon:
    try:
        if color_on:
            return qta.icon(name, color=color, color_on=color_on)
        return qta.icon(name, color=color)
    except Exception:
        return QIcon()


def enable_dark_title_bar(window) -> None:
    if sys.platform != "win32":
        return
    try:
        hwnd = int(window.winId())
        value = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd), 20, ctypes.byref(value), ctypes.sizeof(value)
        )
    except Exception:
        pass