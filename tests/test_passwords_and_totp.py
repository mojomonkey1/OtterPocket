"""Password hashing and authenticator codes."""

import base64

from otterpocket import passwords, totp


def test_password_hash_round_trip():
    stored = passwords.hash_password("a perfectly fine passphrase")
    assert stored.startswith("scrypt$")
    assert passwords.verify_password("a perfectly fine passphrase", stored)
    assert not passwords.verify_password("a perfectly fine passphrasE", stored)


def test_same_password_gets_different_hashes():
    assert passwords.hash_password("same password here") != passwords.hash_password("same password here")


def test_garbage_stored_hash_never_matches():
    assert not passwords.verify_password("x", "not-a-hash")
    assert not passwords.verify_password("x", "md5$abc")


def test_password_rules():
    assert passwords.password_problems("short")
    assert passwords.password_problems("password1234")       # too common
    assert passwords.password_problems("x" * 300)            # too long
    assert passwords.password_problems("otters hold hands while sleeping") == []


# RFC 6238 Appendix B test vector (SHA-1). The secret is the ASCII string
# "12345678901234567890"; at T=59 the 8-digit code is 94287082, so the
# 6-digit code is its last six digits.
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


def test_totp_matches_rfc_6238_test_vector():
    assert totp.code_at(RFC_SECRET, totp.current_step(59)) == "287082"
    assert totp.code_at(RFC_SECRET, totp.current_step(1111111109)) == "081804"


def test_totp_accepts_current_code_and_reports_its_step():
    step = totp.current_step(1_000_000)
    code = totp.code_at(RFC_SECRET, step)
    assert totp.check(RFC_SECRET, code, 1_000_000, last_used_step=0) == step


def test_totp_allows_one_step_of_clock_drift():
    step = totp.current_step(1_000_000)
    previous_code = totp.code_at(RFC_SECRET, step - 1)
    assert totp.check(RFC_SECRET, previous_code, 1_000_000, 0) == step - 1
    too_old = totp.code_at(RFC_SECRET, step - 2)
    assert totp.check(RFC_SECRET, too_old, 1_000_000, 0) is None


def test_totp_code_cannot_be_replayed():
    step = totp.current_step(1_000_000)
    code = totp.code_at(RFC_SECRET, step)
    assert totp.check(RFC_SECRET, code, 1_000_000, last_used_step=step) is None


def test_totp_rejects_malformed_codes():
    for bad in ["", "12345", "1234567", "abcdef", None]:
        assert totp.check(RFC_SECRET, bad, 1_000_000, 0) is None


def test_new_secrets_are_random_base32():
    a, b = totp.new_secret(), totp.new_secret()
    assert a != b and len(base64.b32decode(a)) == 20


def test_provisioning_uri():
    uri = totp.provisioning_uri("ABC", "sam")
    assert uri.startswith("otpauth://totp/OtterPocket%3Asam?secret=ABC")
