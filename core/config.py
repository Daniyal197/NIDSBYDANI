import copy
from pathlib import Path

import yaml

DEFAULT_CONFIG = {
    "port_scan": {
        "enabled": True,
        "window_seconds": 10,
        "port_threshold": 15,
        "cooldown": 30,
    },
    "syn_flood": {
        "enabled": True,
        "window_seconds": 5,
        "syn_threshold": 100,
        "cooldown": 30,
    },
    "icmp": {
        "enabled": True,
        "flood_window_seconds": 5,
        "flood_threshold": 50,
        "sweep_window_seconds": 10,
        "sweep_threshold": 10,
        "cooldown": 30,
    },
    "arp_spoof": {
        "enabled": True,
        "cooldown": 60,
    },
}


def load_config(path: str) -> dict:
    config = copy.deepcopy(DEFAULT_CONFIG)
    file = Path(path)
    if file.exists():
        with open(file, "r", encoding="utf-8") as f:
            stored = yaml.safe_load(f) or {}
        for section, values in stored.items():
            if isinstance(values, dict):
                config.setdefault(section, {}).update(values)
    return config


def save_config(path: str, config: dict) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, sort_keys=False)