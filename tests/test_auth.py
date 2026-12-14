"""Accounts, sign-in, lockout, MFA and sessions."""

from datetime import timedelta

import pytest

from otterpocket import auth, totp
from otterpocket.errors import ValidationError

from .conftest import PASSWORD


def _enroll(conn, keyring, user, frozen_clock):
    secret = auth.start_mfa_enrollment(conn, keyring, user["id"])
    code = totp.code_at(secret, totp.current_step(frozen_clock.now.timestamp()))
    assert auth.check_mfa_code(conn, keyring, user["id"], code)
    return secret


def test_create_user_validates_input(conn, keyring):
    with pytest.raises(ValidationError):
        auth.create_user(conn, keyring, None, "bad name!", "X", "owner", PASSWORD)
    with pytest.raises(ValidationError):
        auth.create_user(conn, keyring, None, "ok", "X", "superuser", PASSWORD)
    with pytest.raises(ValidationError):
        auth.create_user(conn, keyring, None, "ok", "X", "owner", "short")


def test_usernames_are_unique_and_lowercased(conn, keyring):
    auth.create_user(conn, keyring, None, "Sam", "Sam", "owner", PASSWORD)
    with pytest.raises(ValidationError):
        auth.create_user(conn, keyring, None, "sam", "Other Sam", "owner", PASSWORD)


def test_password_step_succeeds_with_right_password(conn, keyring, owner):
    assert auth.check_password(conn, keyring, "OLIVE", PASSWORD)["id"] == owner["id"]


def test_every_failure_gives_the_same_message(conn, keyring, owner):
    messages = set()
    for username, password in [("olive", "wrong password!!"), ("nobody", PASSWORD)]:
        with pytest.raises(auth.LoginError) as raised:
            auth.check_password(conn, keyring, username, password)
        messages.add(str(raised.value))
    assert messages == {auth.GENERIC_LOGIN_ERROR}


def test_account_locks_after_five_failures(conn, keyring, owner, frozen_clock):
    for _ in range(auth.MAX_FAILED_LOGINS):
        with pytest.raises(auth.LoginError):
            auth.check_password(conn, keyring, "olive", "wrong password!!")
    # Now even the RIGHT password is refused...
    with pytest.raises(auth.LoginError):
        auth.check_password(conn, keyring, "olive", PASSWORD)
    # ...until the lockout ends.
    frozen_clock.advance(minutes=16)
    assert auth.check_password(conn, keyring, "olive", PASSWORD)


def test_bad_mfa_codes_count_toward_lockout(conn, keyring, owner, frozen_clock):
    _enroll(conn, keyring, owner, frozen_clock)
    frozen_clock.advance(seconds=60)
    for _ in range(auth.MAX_FAILED_LOGINS):
        assert not auth.check_mfa_code(conn, keyring, owner["id"], "000000")
    with pytest.raises(auth.LoginError):
        auth.check_password(conn, keyring, "olive", PASSWORD)


def test_admin_can_unlock(conn, keyring, owner, admin):
    for _ in range(auth.MAX_FAILED_LOGINS):
        with pytest.raises(auth.LoginError):
            auth.check_password(conn, keyring, "olive", "wrong password!!")
    auth.unlock_user(conn, keyring, admin["id"], owner["id"])
    assert auth.check_password(conn, keyring, "olive", PASSWORD)


def test_inactive_users_cannot_sign_in(conn, keyring, owner, admin):
    auth.update_user(conn, keyring, admin["id"], owner["id"], "owner", False, False)
    with pytest.raises(auth.LoginError):
        auth.check_password(conn, keyring, "olive", PASSWORD)


def test_mfa_enrollment_then_sign_in(conn, keyring, owner, frozen_clock):
    secret = _enroll(conn, keyring, owner, frozen_clock)
    assert auth.get_user(conn, owner["id"])["totp_enrolled"] == 1
    frozen_clock.advance(seconds=30)
    code = totp.code_at(secret, totp.current_step(frozen_clock.now.timestamp()))
    assert auth.check_mfa_code(conn, keyring, owner["id"], code)
    # The very same code can't be used twice.
    assert not auth.check_mfa_code(conn, keyring, owner["id"], code)


def test_mfa_secret_is_stored_encrypted(conn, keyring, owner):
    secret = auth.start_mfa_enrollment(conn, keyring, owner["id"])
    stored = auth.get_user(conn, owner["id"])["totp_secret_encrypted"]
    assert secret.encode() not in stored


def test_admin_mfa_reset_forces_re_enrollment(conn, keyring, owner, admin, frozen_clock):
    _enroll(conn, keyring, owner, frozen_clock)
    auth.reset_mfa(conn, keyring, admin["id"], owner["id"])
    user = auth.get_user(conn, owner["id"])
    assert user["totp_enrolled"] == 0 and user["totp_secret_encrypted"] is None


def test_session_round_trip_and_logout(conn, owner):
    token = auth.start_session(conn, owner["id"], mfa_passed=True)
    session, user = auth.load_session(conn, token)
    assert user["id"] == owner["id"] and session["mfa_passed"] == 1
    auth.end_session(conn, token)
    assert auth.load_session(conn, token) == (None, None)


def test_session_token_is_stored_hashed(conn, owner):
    token = auth.start_session(conn, owner["id"], mfa_passed=True)
    assert conn.execute("SELECT 1 FROM sessions WHERE token_hash = ?", (token,)).fetchone() is None


def test_idle_session_expires(conn, owner, frozen_clock):
    token = auth.start_session(conn, owner["id"], mfa_passed=True)
    frozen_clock.advance(minutes=31)
    assert auth.load_session(conn, token) == (None, None)


def test_active_session_still_ends_after_eight_hours(conn, owner, frozen_clock):
    token = auth.start_session(conn, owner["id"], mfa_passed=True)
    for _ in range(17):  # keep it busy every 29 minutes
        frozen_clock.advance(minutes=29)
        auth.load_session(conn, token)
    frozen_clock.advance(minutes=29)
    assert auth.load_session(conn, token) == (None, None)


def test_half_signed_in_session_expires_quickly(conn, owner, frozen_clock):
    token = auth.start_session(conn, owner["id"], mfa_passed=False)
    frozen_clock.advance(minutes=6)
    assert auth.load_session(conn, token) == (None, None)


def test_role_change_signs_the_user_out(conn, keyring, owner, admin):
    token = auth.start_session(conn, owner["id"], mfa_passed=True)
    auth.update_user(conn, keyring, admin["id"], owner["id"], "viewer", False, True)
    assert auth.load_session(conn, token) == (None, None)


def test_password_change_signs_out_everywhere(conn, keyring, owner):
    token = auth.start_session(conn, owner["id"], mfa_passed=True)
    auth.change_password(conn, keyring, owner["id"], PASSWORD, "a brand new long passphrase")
    assert auth.load_session(conn, token) == (None, None)
    assert auth.check_password(conn, keyring, "olive", "a brand new long passphrase")


def test_admin_cannot_demote_or_deactivate_themselves(conn, keyring, admin):
    with pytest.raises(ValidationError):
        auth.update_user(conn, keyring, admin["id"], admin["id"], "viewer", False, True)
    with pytest.raises(ValidationError):
        auth.update_user(conn, keyring, admin["id"], admin["id"], "admin", False, False)


def test_sign_in_events_are_audited(conn, keyring, owner):
    with pytest.raises(auth.LoginError):
        auth.check_password(conn, keyring, "olive", "wrong password!!")
    actions = [r["action"] for r in conn.execute("SELECT action FROM audit_log")]
    assert "auth.login_failed" in actions
