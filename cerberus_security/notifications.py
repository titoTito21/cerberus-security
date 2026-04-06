"""
Cerberus Security - Notification System

Sends alerts via webhook (Slack/Discord/generic) and email.
"""

import json
import logging
import smtplib
import threading
from email.mime.text import MIMEText
from typing import Dict, Optional
from urllib.request import Request, urlopen
from urllib.error import URLError

logger = logging.getLogger('CerberusNotify')

LEVEL_NAMES = {1: "ALERT", 2: "LOCKDOWN", 3: "CERBERUS"}


class NotificationManager:
    """Sends Cerberus alerts to external channels"""

    def __init__(self, config: Optional[Dict] = None):
        config = config or {}
        self.webhook_url = config.get('webhook_url', '')
        self.email_to = config.get('email_to', '')
        self.email_from = config.get('email_from', 'cerberus@localhost')
        self.smtp_host = config.get('smtp_host', 'localhost')
        self.smtp_port = int(config.get('smtp_port', 25))

        # Which levels trigger notifications
        notify_levels = config.get('notify_levels', ['lockdown', 'cerberus'])
        self.min_level = 1
        if 'cerberus' in notify_levels and 'lockdown' not in notify_levels:
            self.min_level = 3
        elif 'lockdown' in notify_levels:
            self.min_level = 2

    def send(self, title: str, message: str, level: int):
        """
        Send notification (called by CerberusProtocol.on_admin_notify).
        Runs in background thread to avoid blocking the main loop.
        """
        if level < self.min_level:
            return

        # Send asynchronously
        t = threading.Thread(
            target=self._send_all,
            args=(title, message, level),
            daemon=True
        )
        t.start()

    def _send_all(self, title: str, message: str, level: int):
        level_name = LEVEL_NAMES.get(level, "UNKNOWN")

        if self.webhook_url:
            try:
                self._send_webhook(title, message, level_name)
            except Exception as e:
                logger.error(f"Webhook notification failed: {e}")

        if self.email_to:
            try:
                self._send_email(title, message, level_name)
            except Exception as e:
                logger.error(f"Email notification failed: {e}")

    def _send_webhook(self, title: str, message: str, level_name: str):
        """Send to webhook (supports Slack, Discord, generic JSON)"""
        # Detect platform from URL
        if 'slack.com' in self.webhook_url:
            payload = {
                "text": f"*[Cerberus {level_name}]* {title}\n{message}"
            }
        elif 'discord.com' in self.webhook_url:
            payload = {
                "content": f"**[Cerberus {level_name}]** {title}\n{message}"
            }
        else:
            # Generic webhook
            payload = {
                "title": f"[Cerberus {level_name}] {title}",
                "message": message,
                "level": level_name,
            }

        data = json.dumps(payload).encode('utf-8')
        req = Request(
            self.webhook_url,
            data=data,
            headers={'Content-Type': 'application/json'},
            method='POST',
        )
        try:
            with urlopen(req, timeout=10) as response:
                if response.status < 300:
                    logger.info(f"Webhook notification sent: {title}")
        except URLError as e:
            logger.error(f"Webhook failed: {e}")

    def _send_email(self, title: str, message: str, level_name: str):
        """Send email notification"""
        msg = MIMEText(
            f"Cerberus Security Alert\n"
            f"Level: {level_name}\n\n"
            f"{message}\n\n"
            f"-- Cerberus Security Daemon"
        )
        msg['Subject'] = f"[Cerberus {level_name}] {title}"
        msg['From'] = self.email_from
        msg['To'] = self.email_to

        try:
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as smtp:
                smtp.send_message(msg)
            logger.info(f"Email notification sent to {self.email_to}: {title}")
        except Exception as e:
            logger.error(f"Email failed: {e}")
