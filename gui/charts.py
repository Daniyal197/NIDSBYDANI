from collections import deque

import pyqtgraph as pg
from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QColor, QFont, QPainter, QPen
from PyQt6.QtWidgets import QFrame, QWidget

from gui.theme import PALETTE, PROTOCOL_COLORS

pg.setConfigOptions(antialias=True)

ALIGN_LEFT = (Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter).value
ALIGN_RIGHT = (Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter).value
ALIGN_CENTER = Qt.AlignmentFlag.AlignCenter.value


def compact(number: int) -> str:
    if number >= 1_000_000:
        return f"{number / 1_000_000:.1f}M"
    if number >= 1_000:
        return f"{number / 1_000:.1f}K"
    return str(number)


class TrafficChart(pg.PlotWidget):
    def __init__(self, history: int = 60, parent=None):
        super().__init__(parent)
        self._values = deque([0] * history, maxlen=history)

        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setBackground(PALETTE["surface"])
        self.setMenuEnabled(False)
        self.setMouseEnabled(x=False, y=False)
        self.hideButtons()
        self.showGrid(x=False, y=True, alpha=0.15)
        self.setXRange(0, history - 1, padding=0)
        self.setLimits(yMin=0)

        bottom = self.getAxis("bottom")
        bottom.setStyle(showValues=False)
        bottom.setPen(pg.mkPen(PALETTE["border"]))
        left = self.getAxis("left")
        left.setPen(pg.mkPen(PALETTE["border"]))
        left.setTextPen(pg.mkPen(PALETTE["muted"]))

        self._curve = self.plot(
            list(self._values),
            pen=pg.mkPen(PALETTE["accent"], width=2),
            fillLevel=0,
            brush=pg.mkBrush(59, 130, 246, 55),
        )

    def push(self, value: float) -> None:
        self._values.append(value)
        self._curve.setData(list(self._values))


class DonutChart(QWidget):
    CATEGORIES = ["TCP", "UDP", "ICMP", "ARP", "Other"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self._data = {name: 0 for name in self.CATEGORIES}
        self.setMinimumSize(300, 150)

    def set_data(self, data: dict) -> None:
        grouped = {name: 0 for name in self.CATEGORIES}
        for protocol, count in data.items():
            key = protocol if protocol in grouped else "Other"
            grouped[key] += count
        self._data = grouped
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        total = sum(self._data.values())
        side = max(60, min(self.height() - 16, self.width() // 2))
        ring = max(10, side // 6)
        left = 12
        top = (self.height() - side) / 2
        arc_rect = QRectF(left + ring / 2, top + ring / 2, side - ring, side - ring)

        track = QPen(QColor(PALETTE["border"]), ring)
        track.setCapStyle(Qt.PenCapStyle.FlatCap)
        painter.setPen(track)
        painter.drawEllipse(arc_rect)

        if total:
            start = 90 * 16
            for name in self.CATEGORIES:
                value = self._data[name]
                if not value:
                    continue
                span = -round(360 * 16 * value / total)
                pen = QPen(QColor(PROTOCOL_COLORS[name]), ring)
                pen.setCapStyle(Qt.PenCapStyle.FlatCap)
                painter.setPen(pen)
                painter.drawArc(arc_rect, start, span)
                start += span

        total_font = QFont(self.font())
        total_font.setPointSize(13)
        total_font.setBold(True)
        painter.setFont(total_font)
        painter.setPen(QColor(PALETTE["text"]))
        painter.drawText(QRectF(left, top, side, side), ALIGN_CENTER, compact(total))

        legend_font = QFont(self.font())
        legend_font.setPointSize(10)
        painter.setFont(legend_font)

        legend_x = left + side + 28
        row_height = 26
        legend_top = (self.height() - row_height * len(self.CATEGORIES)) / 2

        for index, name in enumerate(self.CATEGORIES):
            y = legend_top + index * row_height
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(PROTOCOL_COLORS[name]))
            painter.drawEllipse(QRectF(legend_x, y + 8, 10, 10))

            painter.setPen(QColor(PALETTE["text"]))
            painter.drawText(QRectF(legend_x + 18, y, 60, row_height), ALIGN_LEFT, name)

            share = f"{self._data[name] / total * 100:.0f}%" if total else "0%"
            painter.setPen(QColor(PALETTE["muted"]))
            painter.drawText(QRectF(legend_x + 80, y, 50, row_height), ALIGN_RIGHT, share)