"""
OTP service for password reset.

Generates 6-digit codes, stores them in memory with TTL,
and delivers via SMTP (or logs to console when SMTP is not configured).
"""

from __future__ import annotations

import logging
import os
import random
import smtplib
import string
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

logger = logging.getLogger(__name__)

OTP_LENGTH = 6
OTP_TTL_MINUTES = int(os.getenv("NIDS_OTP_TTL_MINUTES", "10"))
MAX_ATTEMPTS = 5

_otp_store: dict[str, _OTPRecord] = {}


class _OTPRecord:
    __slots__ = ("code", "username", "expires_at", "attempts")

    def __init__(self, code: str, username: str, expires_at: datetime) -> None:
        self.code = code
        self.username = username
        self.expires_at = expires_at
        self.attempts = 0


def _generate_code() -> str:
    return "".join(random.choices(string.digits, k=OTP_LENGTH))


def create_otp(username: str, email: str) -> str:
    """Create a new OTP for the user, send it, and return a masked email hint."""
    code = _generate_code()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=OTP_TTL_MINUTES)

    key = email.lower().strip()
    _otp_store[key] = _OTPRecord(code=code, username=username, expires_at=expires_at)

    _deliver_otp(email, code, username)

    parts = email.split("@")
    if len(parts) == 2 and len(parts[0]) > 2:
        masked = parts[0][0] + "*" * (len(parts[0]) - 2) + parts[0][-1] + "@" + parts[1]
    else:
        masked = email
    return masked


def verify_otp(email: str, code: str) -> Optional[str]:
    """
    Verify OTP code for an email.
    Returns the username on success, None on failure.
    """
    key = email.lower().strip()
    record = _otp_store.get(key)
    if record is None:
        return None

    if datetime.now(timezone.utc) > record.expires_at:
        _otp_store.pop(key, None)
        return None

    record.attempts += 1
    if record.attempts > MAX_ATTEMPTS:
        _otp_store.pop(key, None)
        return None

    if record.code != code.strip():
        return None

    username = record.username
    _otp_store.pop(key, None)
    return username


def _deliver_otp(email: str, code: str, username: str) -> None:
    """Send OTP via SMTP. Falls back to console logging when SMTP is not configured."""
    smtp_host = os.getenv("NIDS_SMTP_HOST", "")
    smtp_port = int(os.getenv("NIDS_SMTP_PORT", "587"))
    smtp_user = os.getenv("NIDS_SMTP_USER", "")
    smtp_pass = os.getenv("NIDS_SMTP_PASS", "")
    smtp_from = os.getenv("NIDS_SMTP_FROM", smtp_user or "nids@mmu.ac.ke")

    subject = f"MMU NIDS — Password Reset Code: {code}"
    body_text = (
        f"Hello {username},\n\n"
        f"Your password reset code is:\n\n"
        f"    {code}\n\n"
        f"This code expires in {OTP_TTL_MINUTES} minutes.\n"
        f"If you did not request this, ignore this message.\n\n"
        f"— MMU NIDS Security Console"
    )
    body_html = (
        f"<div style='font-family:sans-serif;max-width:480px;margin:auto;padding:24px'>"
        f"<h2 style='color:#4f8cff'>MMU NIDS</h2>"
        f"<p>Hello <strong>{username}</strong>,</p>"
        f"<p>Your password reset code is:</p>"
        f"<div style='font-size:32px;letter-spacing:8px;font-weight:700;"
        f"text-align:center;padding:16px;background:#0a1525;color:#4f8cff;"
        f"border-radius:10px;margin:16px 0'>{code}</div>"
        f"<p>This code expires in <strong>{OTP_TTL_MINUTES} minutes</strong>.</p>"
        f"<p style='color:#888;font-size:13px'>If you did not request this reset, "
        f"you can safely ignore this email.</p>"
        f"<hr style='border:none;border-top:1px solid #222;margin:24px 0'>"
        f"<p style='color:#666;font-size:12px'>MMU Faculty of Science, Technology and Innovation</p>"
        f"</div>"
    )

    if not smtp_host:
        logger.warning(
            "SMTP not configured — OTP will only appear in server logs. "
            "Set NIDS_SMTP_HOST, NIDS_SMTP_USER, NIDS_SMTP_PASS env vars for email delivery."
        )
        logger.info("===== OTP for %s (%s): %s =====", username, email, code)
        return

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = smtp_from
    msg["To"] = email
    msg.attach(MIMEText(body_text, "plain"))
    msg.attach(MIMEText(body_html, "html"))

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
            server.ehlo()
            if smtp_port != 25:
                server.starttls()
                server.ehlo()
            if smtp_user:
                server.login(smtp_user, smtp_pass)
            server.sendmail(smtp_from, [email], msg.as_string())
        logger.info("OTP email sent to %s for user %s", email, username)
    except Exception as exc:
        logger.error("Failed to send OTP email to %s: %s", email, exc)
        logger.info("===== FALLBACK — OTP for %s (%s): %s =====", username, email, code)
