"""Packet parser: converts raw Scapy packets into simple PacketInfo objects."""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP


@dataclass
class PacketInfo:
    timestamp: float
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    flags: str = ""
    length: int = 0
    src_mac: str = ""
    dst_mac: str = ""

    @property
    def time_str(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S")


def parse_packet(pkt) -> Optional[PacketInfo]:
    """Return a PacketInfo for ARP/IP packets, or None for anything else."""
    src_mac = dst_mac = ""
    if Ether in pkt:
        src_mac = pkt[Ether].src
        dst_mac = pkt[Ether].dst

    base = {
        "timestamp": float(pkt.time),
        "length": len(pkt),
        "src_mac": src_mac,
        "dst_mac": dst_mac,
    }

    # ARP packets (needed later for ARP spoofing detection)
    if ARP in pkt:
        arp = pkt[ARP]
        base["src_mac"] = arp.hwsrc
        return PacketInfo(
            protocol="ARP",
            src_ip=arp.psrc,
            dst_ip=arp.pdst,
            flags="request" if arp.op == 1 else "reply",
            **base,
        )

    # IP based packets
    if IP in pkt:
        ip = pkt[IP]

        if TCP in pkt:
            tcp = pkt[TCP]
            return PacketInfo(
                protocol="TCP",
                src_ip=ip.src, dst_ip=ip.dst,
                src_port=tcp.sport, dst_port=tcp.dport,
                flags=str(tcp.flags),
                **base,
            )

        if UDP in pkt:
            udp = pkt[UDP]
            return PacketInfo(
                protocol="UDP",
                src_ip=ip.src, dst_ip=ip.dst,
                src_port=udp.sport, dst_port=udp.dport,
                **base,
            )

        if ICMP in pkt:
            return PacketInfo(
                protocol="ICMP",
                src_ip=ip.src, dst_ip=ip.dst,
                flags=f"type={pkt[ICMP].type}",
                **base,
            )

        return PacketInfo(protocol=f"IP/{ip.proto}", src_ip=ip.src, dst_ip=ip.dst, **base)

    return None