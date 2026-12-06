"""Background packet sniffer built on Scapy's AsyncSniffer."""

import logging
from typing import Callable, Optional

from scapy.all import AsyncSniffer

from core.parser import PacketInfo, parse_packet

log = logging.getLogger(__name__)


class PacketSniffer:
    def __init__(
        self,
        on_packet: Callable[[PacketInfo], None],
        iface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
    ):
        self.on_packet = on_packet
        self.iface = iface
        self.bpf_filter = bpf_filter
        self._sniffer: Optional[AsyncSniffer] = None

    @property
    def is_running(self) -> bool:
        return self._sniffer is not None and self._sniffer.running

    def start(self) -> None:
        if self.is_running:
            return
        self._sniffer = AsyncSniffer(
            iface=self.iface,
            filter=self.bpf_filter,
            prn=self._handle,
            store=False,
        )
        self._sniffer.start()
        log.info("Sniffer started on %s", self.iface or "default interface")

    def stop(self) -> None:
        if self.is_running:
            self._sniffer.stop()
            log.info("Sniffer stopped")

    def _handle(self, pkt) -> None:
        try:
            info = parse_packet(pkt)
            if info is not None:
                self.on_packet(info)
        except Exception:
            log.exception("Failed to process packet")