"""Time-based one-time passwords (RFC 6238), the 6-digit codes from an
authenticator app. Written with the standard library so there's nothing
extra to install and nothing hidden.
"""

import base64
import hashlib
import hmac
import secrets
import struct
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
ALLOWED_DRIFT = 1  # accept the code from one step before/after, for clock skew


def new_secret():
    """A random 160-bit secret, in the base32 format authenticator apps expect."""
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret, step):
    key = base64.b32decode(secret)
    message = struct.pack(">Q", step)
    digest = hmac.new(key, message, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**DIGITS).zfill(DIGITS)


def current_step(unix_time):
    return int(unix_time) // STEP_SECONDS


def check(secret, code, unix_time, last_used_step):
    """Check a code. Returns the step it matched, or None.

    The caller must save the returned step as last_used_step, which stops
    the same code being used twice (a replay).
    """
    code = (code or "").strip()
    # isascii() matters: "١٢٣٤٥٦" (Arabic-Indic digits) passes isdigit() alone.
    if len(code) != DIGITS or not code.isascii() or not code.isdigit():
        return None
    now_step = current_step(unix_time)
    for step in range(now_step - ALLOWED_DRIFT, now_step + ALLOWED_DRIFT + 1):
        if step <= last_used_step:
            continue
        if hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def provisioning_uri(secret, username, issuer="OtterPocket"):
    """The otpauth:// link that authenticator apps understand."""
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits={DIGITS}&period={STEP_SECONDS}"
