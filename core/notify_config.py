import copy
from pathlib import Path

import yaml

DEFAULT_NOTIFY_CONFIG = {
    "min_severity": 4,
    "email": {
        "enabled": False,
        "smtp_server": "smtp.gmail.com",
        "smtp_port": 587,
        "sender": "",
        "app_password": "",
        "recipient": "",
    },
    "telegram": {
        "enabled": False,
        "bot_token": "",
        "chat_id": "",
    },
}


def load_notify_config(path: str) -> dict:
    config = copy.deepcopy(DEFAULT_NOTIFY_CONFIG)
    file = Path(path)
    if file.exists():
        with open(file, "r", encoding="utf-8") as f:
            stored = yaml.safe_load(f) or {}
        for key, value in stored.items():
            if isinstance(value, dict) and key in config:
                config[key].update(value)
            else:
                config[key] = value
    return config


def save_notify_config(path: str, config: dict) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, sort_keys=False)