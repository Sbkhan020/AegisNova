"""Outgoing mail via stdlib smtplib. No mail is sent unless SMTP is
configured; failures are logged (without credentials or body) and reported
as False so auth flows can stay generic and never leak account existence."""

import logging
import smtplib
import ssl
from email.message import EmailMessage

from .config import settings

log = logging.getLogger("aegisnova.mailer")


def send_email(to_address: str, subject: str, body: str) -> bool:
    if not settings.smtp_configured:
        return False
    message = EmailMessage()
    message["From"] = settings.smtp_from.strip() or settings.smtp_user.strip()
    message["To"] = to_address
    message["Subject"] = subject
    message.set_content(body)
    try:
        if settings.smtp_port == 465:
            server = smtplib.SMTP_SSL(
                settings.smtp_host, settings.smtp_port,
                timeout=10, context=ssl.create_default_context(),
            )
        else:
            server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10)
        with server:
            if settings.smtp_port != 465:
                server.starttls(context=ssl.create_default_context())
            if settings.smtp_user.strip():
                server.login(settings.smtp_user.strip(), settings.smtp_password)
            server.send_message(message)
        return True
    except Exception as exc:  # never surface SMTP detail to the caller
        log.warning("SMTP send failed (%s)", type(exc).__name__)
        return False
