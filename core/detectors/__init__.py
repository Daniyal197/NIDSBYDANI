from core.detectors.arpspoof import ArpSpoofDetector
from core.detectors.icmp import IcmpDetector
from core.detectors.portscan import PortScanDetector
from core.detectors.synflood import SynFloodDetector

ALL_DETECTORS = [
    PortScanDetector,
    SynFloodDetector,
    IcmpDetector,
    ArpSpoofDetector,
]