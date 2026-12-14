"""Accounts, sign-in, MFA and sessions. No web code lives here; the web
layer (web/auth_views.py) calls these functions.

Sign-in happens in two steps:
  1. Username + password  -> a "pending" session that can ONLY do MFA.
  2. Authenticator code   -> the pending session is thrown away and a brand
                             new, fully signed-in session is issued.
Issuing a new session at step 2 prevents "session fixation" attacks.

To swap in SSO later, replace steps 1-2 with your identity provider's
callback and keep using start_session() / load_session().
"""

import hashlib
import logging
import re
import secrets
from datetime import timedelta

from . import audit_log, passwords, totp
from .errors import ValidationError
from .db import clock, new_uuid, parse_utc, transaction, utc_now_text

ROLES = ("viewer", "owner", "admin", "auditor")

MAX_FAILED_LOGINS = 5
LOCKOUT = timedelta(minutes=15)
IDLE_TIMEOUT = timedelta(minutes=30)
ABSOLUTE_TIMEOUT = timedelta(hours=8)
PENDING_MFA_TIMEOUT = timedelta(minutes=5)

log = logging.getLogger("otterpocket")

GENERIC_LOGIN_ERROR = ("Sign-in failed. Check your details, or wait 15 minutes "
                       "if you've tried several times.")


class LoginError(Exception):
    """Raised for every sign-in failure, always with the same message, so an
    attacker can't tell 'no such user' from 'wrong password' from 'locked'."""

    def __init__(self):
        super().__init__(GENERIC_LOGIN_ERROR)


# ------------------------------------------------------------------ users

def create_user(conn, keyring, actor_id, username, display_name, role, password):
    username = (username or "").strip().lower()
    display_name = (display_name or "").strip()
    # ASCII only, so nobody can register a look-alike such as "аlice" with a Cyrillic "а".
    if not re.fullmatch(r"[a-z0-9._-]{1,40}", username):
        raise ValidationError("Username must be 1-40 plain letters (a-z), digits, dots, dashes or underscores.")
    from .controls import check_text
    display_name = check_text(display_name, "Display name", 80)
    if role not in ROLES:
        raise ValidationError("Unknown role.")
    problems = passwords.password_problems(password)
    if problems:
        raise ValidationError(" ".join(problems))

    user_id = new_uuid()
    with transaction(conn):
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise ValidationError("That username is taken.")
        conn.execute(
            "INSERT INTO users (id, username, display_name, role, password_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, username, display_name, role, passwords.hash_password(password), utc_now_text()),
        )
        audit_log.record(conn, keyring, actor_id, "user.created", "user", user_id,
                         {"username": username, "role": role})
    return user_id


def get_user(conn, user_id):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def list_users(conn, active_only=False):
    sql = "SELECT * FROM users "
    if active_only:
        sql += "WHERE active = 1 "
    return conn.execute(sql + "ORDER BY display_name").fetchall()


def update_user(conn, keyring, actor_id, user_id, role, can_download_evidence, active):
    if role not in ROLES:
        raise ValidationError("Unknown role.")
    if user_id == actor_id and (role != "admin" or not active):
        raise ValidationError("You can't remove your own admin access or deactivate yourself.")
    with transaction(conn):
        before = conn.execute("SELECT role, can_download_evidence, active FROM users WHERE id = ?",
                              (user_id,)).fetchone()
        if before is None:
            raise ValidationError("No such user.")
        conn.execute("UPDATE users SET role = ?, can_download_evidence = ?, active = ? WHERE id = ?",
                     (role, int(bool(can_download_evidence)), int(bool(active)), user_id))
        # Checked inside the transaction (which holds the write lock), so two
        # admins demoting each other at the same moment can't both succeed.
        was_active_admin = before["role"] == "admin" and before["active"]
        still_admin = role == "admin" and active
        remaining = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1").fetchone()[0]
        if was_active_admin and not still_admin and remaining == 0:
            raise ValidationError("There must always be at least one active admin.")
        if not active or role != before["role"]:
            # A role change or deactivation takes effect immediately.
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        audit_log.record(conn, keyring, actor_id, "user.updated", "user", user_id, {
            "before": dict(before),
            "after": {"role": role, "can_download_evidence": int(bool(can_download_evidence)),
                      "active": int(bool(active))},
        })


def unlock_user(conn, keyring, actor_id, user_id):
    with transaction(conn):
        conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user_id,))
        audit_log.record(conn, keyring, actor_id, "user.unlocked", "user", user_id)


def reset_mfa(conn, keyring, actor_id, user_id):
    """Admin action for a user who lost their phone. They re-enroll at next sign-in."""
    with transaction(conn):
        conn.execute("UPDATE users SET totp_secret_encrypted = NULL, totp_enrolled = 0 WHERE id = ?",
                     (user_id,))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        audit_log.record(conn, keyring, actor_id, "user.mfa_reset", "user", user_id)


def change_password(conn, keyring, user_id, current_password, new_password):
    user = get_user(conn, user_id)
    if not passwords.verify_password(current_password, user["password_hash"]):
        # Counts toward the lockout, so a stolen session can't be used to guess
        # the password forever. Locking also ends every session.
        _record_failure(conn, keyring, user_id, "bad current password on password change")
        raise ValidationError("Current password is wrong.")
    problems = passwords.password_problems(new_password)
    if problems:
        raise ValidationError(" ".join(problems))
    with transaction(conn):
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                     (passwords.hash_password(new_password), user_id))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))  # sign out everywhere
        audit_log.record(conn, keyring, user_id, "user.password_changed", "user", user_id)


# ------------------------------------------------------------------ step 1: password

def _is_locked(user):
    return user["locked_until"] is not None and parse_utc(user["locked_until"]) > clock.now()


def _record_failure(conn, keyring, user_id, reason):
    """Count one failed attempt and lock the account when it hits the limit.

    The count goes up in ONE database statement ("failed_logins + 1"), never by
    reading the old value into Python and writing it back. That matters: if an
    attacker sends 50 guesses at the same instant, a read-then-write would let
    them all see "0 failures" and all write "1", so the lockout would never trigger.
    """
    with transaction(conn):
        failures = conn.execute(
            "UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ? RETURNING failed_logins",
            (user_id,)).fetchone()["failed_logins"]
        audit_log.record(conn, keyring, None, "auth.login_failed", "user", user_id, {"reason": reason})
        if failures >= MAX_FAILED_LOGINS:
            locked_until = (clock.now() + LOCKOUT).strftime("%Y-%m-%dT%H:%M:%SZ")
            conn.execute("UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?",
                         (locked_until, user_id))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            audit_log.record(conn, keyring, None, "auth.account_locked", "user", user_id,
                             {"locked_until": locked_until})


def check_password(conn, keyring, username, password):
    """Step 1. Returns the user row, or raises LoginError.

    Every path runs one scrypt hash, so response time doesn't reveal whether
    a username exists or is locked.
    """
    username = (username or "").strip().lower()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if user is None:
        passwords.verify_password(password or "", passwords.DUMMY_HASH)
        # Unknown usernames go to the server log, not the audit log, so nobody
        # can flood the audit log without an account. (Ship server logs to your SIEM.)
        log.warning("Sign-in failed for unknown username %r", username[:40])
        raise LoginError()
    if not user["active"] or _is_locked(user):
        passwords.verify_password(password or "", passwords.DUMMY_HASH)
        audit_log.record_now(conn, keyring, None, "auth.login_failed", "user", user["id"],
                             {"reason": "inactive" if not user["active"] else "locked"})
        raise LoginError()
    if not passwords.verify_password(password or "", user["password_hash"]):
        _record_failure(conn, keyring, user["id"], "bad password")
        raise LoginError()
    # Look again after the slow hash: parallel wrong guesses may have locked
    # the account while this request was busy hashing.
    user = get_user(conn, user["id"])
    if _is_locked(user):
        raise LoginError()
    return user


# ------------------------------------------------------------------ step 2: MFA

def start_mfa_enrollment(conn, keyring, user_id):
    """Create (or re-show) the secret for a user who hasn't enrolled yet."""
    user = get_user(conn, user_id)
    if user["totp_enrolled"]:
        raise ValidationError("MFA is already set up.")
    if user["totp_secret_encrypted"]:
        return keyring.unwrap(user["totp_secret_encrypted"]).decode()
    secret = totp.new_secret()
    with transaction(conn):
        conn.execute("UPDATE users SET totp_secret_encrypted = ? WHERE id = ?",
                     (keyring.wrap(secret.encode()), user_id))
    return secret


def check_mfa_code(conn, keyring, user_id, code):
    """Check an authenticator code. Works for both enrollment and normal sign-in.
    Returns True or False. Failures count toward the lockout."""
    user = get_user(conn, user_id)
    if user is None or not user["active"] or _is_locked(user) or not user["totp_secret_encrypted"]:
        return False
    secret = keyring.unwrap(user["totp_secret_encrypted"]).decode()
    matched_step = totp.check(secret, code, clock.now().timestamp(), user["last_totp_step"])
    if matched_step is None:
        _record_failure(conn, keyring, user_id, "bad MFA code")
        return False
    with transaction(conn):
        # "AND last_totp_step < ?" makes using a code a one-time, all-or-nothing
        # claim. If two requests send the same code at once, only one wins.
        cursor = conn.execute(
            "UPDATE users SET last_totp_step = ?, totp_enrolled = 1, failed_logins = 0 "
            "WHERE id = ? AND last_totp_step < ? AND (locked_until IS NULL OR locked_until <= ?)",
            (matched_step, user_id, matched_step, utc_now_text()))
        if cursor.rowcount != 1:
            audit_log.record(conn, keyring, None, "auth.login_failed", "user", user_id,
                             {"reason": "MFA code already used or account locked"})
            return False
        action = "auth.login_succeeded" if user["totp_enrolled"] else "auth.mfa_enrolled"
        audit_log.record(conn, keyring, user_id, action, "user", user_id)
    return True


# ------------------------------------------------------------------ sessions

def _hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(conn, user_id, mfa_passed):
    """Create a session and return the secret token for the cookie."""
    token = secrets.token_urlsafe(32)
    now = utc_now_text()
    with transaction(conn):
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, mfa_passed, created_at, last_seen_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (_hash_token(token), user_id, int(mfa_passed), now, now),
        )
    return token


def load_session(conn, token):
    """Return (session_row, user_row) for a valid token, or (None, None).
    Expired sessions are removed. A valid session's idle timer is reset."""
    if not token:
        return None, None
    token_hash = _hash_token(token)
    session = conn.execute("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)).fetchone()
    if session is None:
        return None, None

    now = clock.now()
    created = parse_utc(session["created_at"])
    last_seen = parse_utc(session["last_seen_at"])
    expired = (
        now - last_seen > IDLE_TIMEOUT
        or now - created > ABSOLUTE_TIMEOUT
        or (not session["mfa_passed"] and now - created > PENDING_MFA_TIMEOUT)
    )
    user = get_user(conn, session["user_id"])
    if expired or user is None or not user["active"]:
        end_session(conn, token)
        return None, None

    conn.execute("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", (utc_now_text(), token_hash))
    return session, user


def end_session(conn, token):
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(token),))


def revoke_all_sessions(conn, keyring, actor_id, user_id):
    with transaction(conn):
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        audit_log.record(conn, keyring, actor_id, "user.sessions_revoked", "user", user_id)
