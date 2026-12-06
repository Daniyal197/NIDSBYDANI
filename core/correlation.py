from dataclasses import dataclass, field
from typing import List

from core.alerts import Alert

ATTACK_STAGE = {
    "Port Scan": "Reconnaissance",
    "Ping Sweep": "Reconnaissance",
    "SYN Flood": "Denial of Service",
    "ICMP Flood": "Denial of Service",
    "ARP Spoof": "Spoofing / Man-in-the-Middle",
}

DEFAULT_GAP_SECONDS = 900


@dataclass
class Campaign:
    src_ip: str
    origin_country: str
    alerts: List[Alert] = field(default_factory=list)

    @property
    def start(self) -> float:
        return self.alerts[0].timestamp

    @property
    def end(self) -> float:
        return self.alerts[-1].timestamp

    @property
    def duration_seconds(self) -> float:
        return self.end - self.start

    @property
    def max_risk(self) -> int:
        return max(alert.risk_score for alert in self.alerts)

    @property
    def stage_sequence(self) -> list:
        sequence = []
        for alert in self.alerts:
            stage = ATTACK_STAGE.get(alert.alert_type, "Other")
            if not sequence or sequence[-1] != stage:
                sequence.append(stage)
        return sequence


def build_campaigns(alerts: List[Alert], gap_seconds: float = DEFAULT_GAP_SECONDS) -> List[Campaign]:
    by_ip = {}
    for alert in alerts:
        by_ip.setdefault(alert.src_ip, []).append(alert)

    campaigns = []
    for src_ip, ip_alerts in by_ip.items():
        ip_alerts.sort(key=lambda a: a.timestamp)
        current = []
        for alert in ip_alerts:
            if current and alert.timestamp - current[-1].timestamp > gap_seconds:
                campaigns.append(
                    Campaign(src_ip=src_ip, origin_country=current[-1].origin_country, alerts=current)
                )
                current = []
            current.append(alert)
        if current:
            campaigns.append(
                Campaign(src_ip=src_ip, origin_country=current[-1].origin_country, alerts=current)
            )

    campaigns.sort(key=lambda c: c.start, reverse=True)
    return campaigns