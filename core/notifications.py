import smtplib
import threading
from email.mime.text import MIMEText

import requests

from appinfo import APP_NAME
from core.alerts import Severity


class NotificationService:
    def __init__(self, config: dict):
        self.config = config or {}

    def reload(self, config: dict) -> None:
        self.config = config or {}

    def notify_async(self, alert) -> None:
        threading.Thread(target=self._notify, args=(alert,), daemon=True).start()

    def _notify(self, alert) -> None:
        threshold = self.config.get("min_severity", Severity.CRITICAL.value)
        if int(alert.severity) < int(threshold):
            return

        email_config = self.config.get("email", {})
        if email_config.get("enabled"):
            try:
                self._send_email(alert, email_config)
            except Exception:
                pass

        telegram_config = self.config.get("telegram", {})
        if telegram_config.get("enabled"):
            try:
                self._send_telegram(alert, telegram_config)
            except Exception:
                pass

    def _send_email(self, alert, config: dict) -> None:
        subject = f"[{APP_NAME}] {alert.severity.name} alert: {alert.alert_type}"
        body = (
            f"Type: {alert.alert_type}\n"
            f"Severity: {alert.severity.name}\n"
            f"Risk score: {alert.risk_score}\n"
            f"Source: {alert.src_ip} ({alert.origin_country})\n"
            f"Destination: {alert.dst_ip}\n"
            f"Time: {alert.time_str}\n\n"
            f"{alert.description}"
        )
        message = MIMEText(body)
        message["Subject"] = subject
        message["From"] = config["sender"]
        message["To"] = config["recipient"]

        with smtplib.SMTP(config.get("smtp_server", "smtp.gmail.com"), config.get("smtp_port", 587)) as server:
            server.starttls()
            server.login(config["sender"], config["app_password"])
            server.sendmail(config["sender"], config["recipient"], message.as_string())

    def _send_telegram(self, alert, config: dict) -> None:
        text = (
            f"ALERT ({APP_NAME}): {alert.severity.name} - {alert.alert_type}\n"
            f"Risk: {alert.risk_score}\n"
            f"Source: {alert.src_ip} ({alert.origin_country})\n"
            f"{alert.description}"
        )
        url = f"https://api.telegram.org/bot{config['bot_token']}/sendMessage"
        requests.post(url, data={"chat_id": config["chat_id"], "text": text}, timeout=10)