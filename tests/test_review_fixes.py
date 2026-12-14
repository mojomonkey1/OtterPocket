"""Regression tests for the independent security review (see SECURITY.md,
"Independent review"). Each test reproduces the original attack and checks
that it now fails. The race tests fire many requests at the same moment
using real threads and separate database connections, like a real attacker would."""

import threading
import time
from datetime import timedelta

import pytest

from otterpocket import audit_log, auth, control_exceptions, passwords, plans, risks, totp
from otterpocket.errors import ValidationError

from .conftest import PASSWORD, csrf_from, sign_in


def run_at_once(app, count, work):
    """Run work(conn) in `count` threads that all start together. Returns results."""
    barrier = threading.Barrier(count)
    results = [None] * count

    def runner(i):
        conn = app.connect_db()
        try:
            barrier.wait()
            results[i] = work(conn)
        except Exception as error:  # keep going; the test inspects results
            results[i] = error
        finally:
            conn.close()

    threads = [threading.Thread(target=runner, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


# ------------------------------------------------------------------ finding 1

def test_parallel_wrong_passwords_still_lock_the_account(app, conn, keyring, owner):
    def guess(c):
        try:
            auth.check_password(c, keyring, "olive", "wrong password!!")
        except auth.LoginError:
            return "refused"
    results = run_at_once(app, 20, guess)
    assert results.count("refused") == 20
    user = auth.get_user(conn, owner["id"])
    assert user["locked_until"] is not None, "20 parallel failures must lock the account"
    with pytest.raises(auth.LoginError):
        auth.check_password(conn, keyring, "olive", PASSWORD)


def test_every_parallel_failure_is_counted(app, conn, keyring, owner):
    results = run_at_once(app, 4, lambda c: auth._record_failure(c, keyring, owner["id"], "test"))
    assert not any(isinstance(r, Exception) for r in results)
    assert auth.get_user(conn, owner["id"])["failed_logins"] == 4


def test_parallel_wrong_mfa_codes_still_lock_the_account(app, conn, keyring, owner):
    auth.start_mfa_enrollment(conn, keyring, owner["id"])
    run_at_once(app, 20, lambda c: auth.check_mfa_code(c, keyring, owner["id"], "000000"))
    assert auth.get_user(conn, owner["id"])["locked_until"] is not None


# ------------------------------------------------------------------ finding 2

def test_one_mfa_code_works_once_even_in_parallel(app, conn, keyring, owner):
    secret = auth.start_mfa_enrollment(conn, keyring, owner["id"])
    code = totp.code_at(secret, totp.current_step(time.time()))
    results = run_at_once(app, 8, lambda c: auth.check_mfa_code(c, keyring, owner["id"], code))
    assert results.count(True) == 1, results


# ------------------------------------------------------------------ finding 3

def test_simultaneous_exception_decisions_leave_one_consistent_record(
        app, conn, keyring, owner, make_user, control_id, frozen_clock):
    first_admin, second_admin = make_user("admin"), make_user("admin")
    expiry = (frozen_clock.now.date() + timedelta(days=30)).isoformat()
    exc = control_exceptions.request_exception(conn, keyring, owner, control_id, "s", "j", "", expiry)

    def decide(c):
        # Thread 0 approves, the others reject, all at the same instant.
        actor, approve = (first_admin, True) if threading.current_thread().name.endswith("-0") else (second_admin, False)
        try:
            control_exceptions.decide(c, keyring, actor, exc, approve, "decision")
            return "decided"
        except ValidationError:
            return "too late"

    results = run_at_once(app, 6, decide)
    assert results.count("decided") == 1, results
    decisions = conn.execute("SELECT action FROM audit_log WHERE action IN "
                             "('exception.approved', 'exception.rejected')").fetchall()
    assert len(decisions) == 1
    final = control_exceptions.get_exception(conn, exc)["status"]
    assert decisions[0]["action"] == f"exception.{final}"


# ------------------------------------------------------------------ finding 4

def test_locked_and_unknown_accounts_both_spend_a_full_hash(conn, keyring, owner, monkeypatch):
    for _ in range(auth.MAX_FAILED_LOGINS):
        with pytest.raises(auth.LoginError):
            auth.check_password(conn, keyring, "olive", "wrong password!!")
    calls = []
    real = passwords.verify_password
    monkeypatch.setattr(passwords, "verify_password", lambda *a: calls.append(1) or real(*a))
    for username in ("olive", "nobody-here"):  # locked, then unknown
        with pytest.raises(auth.LoginError):
            auth.check_password(conn, keyring, username, PASSWORD)
    assert len(calls) == 2


# ------------------------------------------------------------------ finding 5

def test_guessing_the_current_password_locks_the_account_and_ends_sessions(conn, keyring, owner):
    token = auth.start_session(conn, owner["id"], mfa_passed=True)
    for _ in range(auth.MAX_FAILED_LOGINS):
        with pytest.raises(ValidationError):
            auth.change_password(conn, keyring, owner["id"], "a wrong guess!!", "new long passphrase here")
    assert auth.get_user(conn, owner["id"])["locked_until"] is not None
    assert auth.load_session(conn, token) == (None, None)


# ------------------------------------------------------------------ finding 6

def test_signed_out_visitors_cannot_flood_the_audit_log(app, conn):
    client = app.test_client()
    before = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    for i in range(30):
        client.post(f"/controls/junk-{i}/edit", data={"csrf_token": "forged"})
        client.post("/login", data={"username": f"spray{i}", "password": "x" * 12,
                                    "csrf_token": csrf_from(client.get("/login"))})
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == before


def test_audit_log_page_filters_security_events_and_pages(app, conn, keyring, admin):
    for i in range(250):
        audit_log.record_now(conn, keyring, None, "test.noise", "thing", str(i))
    audit_log.record_now(conn, keyring, None, "auth.account_locked", "user", "someone")
    client = app.test_client()
    sign_in(client, conn, keyring, "alice")
    page = client.get("/audit-log?security=1").get_data(as_text=True)
    assert "auth.account_locked" in page and "test.noise" not in page
    assert "Older entries" in client.get("/audit-log").get_data(as_text=True)


# ------------------------------------------------------------------ finding 7

def _checkpoint(app, conn, keyring):
    return audit_log.verify_checkpoint(conn, keyring, app.config["AUDIT_CHECKPOINT"])


def test_checkpoint_matches_after_normal_use(app, conn, keyring, control_id):
    assert _checkpoint(app, conn, keyring)[0]


@pytest.mark.parametrize("deleted", ["the newest 3 entries", "every entry"])
def test_deleting_the_newest_entries_is_detected(app, conn, keyring, control_id, deleted):
    conn.execute("DROP TRIGGER audit_log_no_delete")
    if deleted == "every entry":
        conn.execute("DELETE FROM audit_log")
    else:
        conn.execute("DELETE FROM audit_log WHERE seq > (SELECT MAX(seq) - 3 FROM audit_log)")
    assert audit_log.verify_chain(conn, keyring)[0]  # the chain alone can't see it...
    ok, message = _checkpoint(app, conn, keyring)    # ...the checkpoint can
    assert not ok and "deleted" in message


def test_forged_or_missing_checkpoint_is_detected(app, conn, keyring, control_id):
    from pathlib import Path
    path = Path(app.config["AUDIT_CHECKPOINT"])
    path.write_text(path.read_text().replace('"seq": ', '"seq": 1').replace('"mac": "', '"mac": "0'))
    assert not _checkpoint(app, conn, keyring)[0]
    path.unlink()
    assert not _checkpoint(app, conn, keyring)[0]


def test_verify_page_reports_truncation(app, conn, keyring, admin):
    client = app.test_client()
    sign_in(client, conn, keyring, "alice")
    conn.execute("DROP TRIGGER audit_log_no_delete")
    conn.execute("DELETE FROM audit_log WHERE seq = (SELECT MAX(seq) FROM audit_log)")
    page = client.post("/program/verify", data={"csrf_token": csrf_from(client.get("/program"))})
    assert b"Integrity check failed" in page.data and b"entries were deleted" in page.data


# ------------------------------------------------------------------ business-logic suggestions

def test_owner_cannot_park_a_plan_years_out(conn, keyring, admin, owner, frozen_clock):
    risk = risks.create_risk(conn, keyring, admin, "R", "D", owner["id"], 2, 2)
    far = (frozen_clock.now.date() + timedelta(days=plans.OWNER_MAX_DAYS + 1)).isoformat()
    with pytest.raises(ValidationError):
        plans.create_plan(conn, keyring, owner, "P", "D", far, owner["id"], risk_readable_id=risk)
    plans.create_plan(conn, keyring, admin, "P", "D", far, owner["id"], risk_readable_id=risk)  # admins may


def test_production_cookies_use_the_host_prefix(app, owner):
    client = app.test_client()
    response = client.post("/login", data={"username": "olive", "password": PASSWORD,
                                           "csrf_token": csrf_from(client.get("/login"))})
    names = [h.split("=")[0] for h in response.headers.getlist("Set-Cookie")]
    assert "__Host-op_session" in names
    assert all(not n.startswith("op_") for n in names)
