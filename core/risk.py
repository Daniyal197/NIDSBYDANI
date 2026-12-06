TYPE_BASE_WEIGHT = {
    "Port Scan": 35,
    "SYN Flood": 65,
    "ICMP Flood": 50,
    "Ping Sweep": 25,
    "ARP Spoof": 75,
}

TYPE_SCALE_REFERENCE = {
    "Port Scan": 40,
    "SYN Flood": 300,
    "ICMP Flood": 150,
    "Ping Sweep": 20,
    "ARP Spoof": 1,
}

METRIC_COMPONENT_CAP = 30
REPEAT_OFFENDER_WEIGHT = 4
REPEAT_OFFENDER_CAP = 20


def compute_risk_score(alert_type: str, metric: float, repeat_count: int) -> int:
    base = TYPE_BASE_WEIGHT.get(alert_type, 40)
    reference = TYPE_SCALE_REFERENCE.get(alert_type, 1) or 1
    metric_component = min(METRIC_COMPONENT_CAP, (metric / reference) * METRIC_COMPONENT_CAP)
    repeat_component = min(REPEAT_OFFENDER_CAP, repeat_count * REPEAT_OFFENDER_WEIGHT)
    score = base + metric_component + repeat_component
    return int(min(100, round(score)))


def risk_band(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 55:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"