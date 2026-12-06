import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Optional


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Alert:
    alert_type: str
    severity: Severity
    src_ip: str
    dst_ip: str
    description: str
    timestamp: float = field(default_factory=time.time)
    metric: float = 0.0
    origin_country: str = "Unknown"
    risk_score: int = 0
    id: Optional[int] = None

    @property
    def time_str(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S")