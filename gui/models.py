from PyQt6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PyQt6.QtGui import QColor

from core.parser import PacketInfo
from gui.theme import PALETTE, PROTOCOL_COLORS


def format_endpoint(ip: str, port) -> str:
    return f"{ip}:{port}" if port is not None else ip


class PacketTableModel(QAbstractTableModel):
    HEADERS = ["Time", "Protocol", "Source", "Destination", "Info", "Length"]

    def __init__(self, max_rows: int = 2000, parent=None):
        super().__init__(parent)
        self.max_rows = max_rows
        self._rows = []

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        packet = self._rows[index.row()]
        column = index.column()

        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return packet.time_str
            if column == 1:
                return packet.protocol
            if column == 2:
                return format_endpoint(packet.src_ip, packet.src_port)
            if column == 3:
                return format_endpoint(packet.dst_ip, packet.dst_port)
            if column == 4:
                return packet.flags
            if column == 5:
                return packet.length

        if role == Qt.ItemDataRole.ForegroundRole and column == 1:
            return QColor(PROTOCOL_COLORS.get(packet.protocol, PALETTE["muted"]))

        if role == Qt.ItemDataRole.TextAlignmentRole and column == 5:
            return (Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter).value

        return None

    def packet_at(self, row: int) -> PacketInfo:
        return self._rows[row]

    def append_packets(self, packets: list) -> None:
        if not packets:
            return
        packets = packets[-self.max_rows:]
        overflow = len(self._rows) + len(packets) - self.max_rows
        if overflow > 0:
            self.beginRemoveRows(QModelIndex(), 0, overflow - 1)
            del self._rows[:overflow]
            self.endRemoveRows()
        start = len(self._rows)
        self.beginInsertRows(QModelIndex(), start, start + len(packets) - 1)
        self._rows.extend(packets)
        self.endInsertRows()

    def clear(self) -> None:
        self.beginResetModel()
        self._rows.clear()
        self.endResetModel()


class PacketFilterProxy(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._protocol = "All"
        self._text = ""

    def set_protocol(self, protocol: str) -> None:
        self._protocol = protocol
        self.invalidateFilter()

    def set_text(self, text: str) -> None:
        self._text = text.strip().lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent) -> bool:
        packet = self.sourceModel().packet_at(source_row)
        if self._protocol != "All" and packet.protocol != self._protocol:
            return False
        if not self._text:
            return True
        haystack = " ".join([
            packet.src_ip,
            packet.dst_ip,
            str(packet.src_port or ""),
            str(packet.dst_port or ""),
            packet.flags,
        ]).lower()
        return self._text in haystack