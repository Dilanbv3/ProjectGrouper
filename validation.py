"""Server-side allowlist validation. Each check returns the clean value or aborts with 400."""
import re

from flask import abort

# SECURITY: allowlists say exactly what is allowed; anything else is rejected (STRIDE: T)
USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")
NAME_RE = re.compile(r"[A-Za-z0-9 _-]{1,40}")  # group and section names
INVITE_RE = re.compile(r"[A-Z0-9]{8}")

PASSWORD_MIN, PASSWORD_MAX = 8, 128
MESSAGE_MIN, MESSAGE_MAX = 1, 1000


def _match(pattern, value):
    # SECURITY: fullmatch checks the WHOLE string. (A pattern ending in $ would
    # still accept a trailing newline, for example "alice\n".) (STRIDE: T)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        abort(400)
    return value


def check_username(value):
    return _match(USERNAME_RE, value)


def check_name(value):
    return _match(NAME_RE, value)


def check_invite_code(value):
    return _match(INVITE_RE, value)


def check_password(value):
    # Passwords may contain any character (they are hashed, never shown), so only the length is checked
    if not isinstance(value, str) or not PASSWORD_MIN <= len(value) <= PASSWORD_MAX:
        abort(400)
    return value


def check_message(value):
    # SECURITY: length limit stops huge messages; HTML is made safe by Jinja autoescaping when shown (STRIDE: D, T)
    if not isinstance(value, str):
        abort(400)
    value = value.strip()
    if not MESSAGE_MIN <= len(value) <= MESSAGE_MAX:
        abort(400)
    return value
