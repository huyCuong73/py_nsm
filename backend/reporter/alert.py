"""
Alert - Gửi cảnh báo qua nhiều kênh (Telegram, Email, Webhook)
"""

import json
from typing import Optional

import requests

from detector.base import Alert


class TelegramAlert:
    """Gửi cảnh báo qua Telegram Bot."""

    def __init__(self, bot_token: str, chat_id: str):
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.enabled = bool(bot_token and chat_id)
        self.api_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    def send(self, alert: Alert) -> bool:
        """
        Gửi cảnh báo qua Telegram.

        Returns:
            True nếu gửi thành công
        """
        if not self.enabled:
            return False

        severity_emoji = {
            "low": "ℹ️",
            "medium": "⚠️",
            "high": "🔶",
            "critical": "🚨",
        }
        emoji = severity_emoji.get(alert.severity.value, "❓")

        message = (
            f"{emoji} *{alert.severity.value.upper()}* - {alert.detector_name}\n\n"
            f"📝 {alert.message}\n"
            f"📍 Source: `{alert.src_ip}`\n"
            f"🎯 Destination: `{alert.dst_ip}`\n"
        )

        try:
            response = requests.post(
                self.api_url,
                json={
                    "chat_id": self.chat_id,
                    "text": message,
                    "parse_mode": "Markdown",
                },
                timeout=5,
            )
            return response.status_code == 200
        except Exception as e:
            print(f"[!] Telegram alert error: {e}")
            return False


class AlertDispatcher:
    """Điều phối gửi cảnh báo qua nhiều kênh."""

    def __init__(
        self,
        telegram_token: str = "",
        telegram_chat_id: str = "",
    ):
        self.channels = []

        # Telegram
        if telegram_token and telegram_chat_id:
            self.channels.append(
                TelegramAlert(telegram_token, telegram_chat_id)
            )

    def dispatch(self, alert: Alert) -> None:
        """Gửi cảnh báo đến tất cả các kênh đã cấu hình."""
        for channel in self.channels:
            try:
                channel.send(alert)
            except Exception as e:
                print(f"[!] Alert dispatch error: {e}")
