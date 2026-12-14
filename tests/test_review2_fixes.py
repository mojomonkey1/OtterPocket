"""Regression tests for the second independent security review (see
SECURITY.md). Each test replays the reviewer's reproduction."""

import json
import time
from datetime import timedelta
from pathlib import Path

import pytest

from otterpocket import audit_log, auth, control_exceptions, controls, evidence, export, reports
from otterpocket.db import new_uuid, transaction
from otterpocket.errors import ValidationError

from .conftest import PASSWORD, TINY_PNG, csrf_from, post_form, sign_in


# ------------------------------------------------------------------ 1. checkpoint couldn't be fooled

def _drop_audit_guards(conn):
    conn.execute("DROP TRIGGER audit_log_no_delete")


def _checkpoint(app, conn, keyring):
    return audit_log.verify_checkpoint(conn, keyring, app.config["AUDIT_CHECKPOINT"])


def test_truncation_stays_detected_after_new_activity(app, conn, keyring):
    for i in range(10):
        audit_log.record_now(conn, keyring, None, "test.event", "thing", str(i))
    _drop_audit_guards(conn)
    conn.execute("DELETE FROM audit_log WHERE seq > 7")
    # The reviewer's attack: the next ordinary event used to "bless" the shortened log.
    audit_log.record_now(conn, keyring, None, "auth.login_failed", "user", "someone")
    assert not _checkpoint(app, conn, keyring)[0]
    assert not audit_log.verify_chain(conn, keyring)[0]  # the gap in entry numbers is caught too


def test_truncation_with_renumbering_is_still_caught_by_the_checkpoint(app, conn, keyring):
    for i in range(10):
        audit_log.record_now(conn, keyring, None, "test.event", "thing", str(i))
    _drop_audit_guards(conn)
    conn.execute("DELETE FROM audit_log WHERE seq > 7")
    conn.execute("UPDATE sqlite_sequence SET seq = 7 WHERE name = 'audit_log'")  # hide the gap
    audit_log.record_now(conn, keyring, None, "test.event", "thing", "after")
    assert audit_log.verify_chain(conn, keyring)[0]          # chain looks fine...
    assert not _checkpoint(app, conn, keyring)[0]             # ...but the checkpoint still refuses


def test_planted_checkpoint_file_cannot_freeze_or_fool_verification(app, conn, keyring):
    audit_log.record_now(conn, keyring, None, "test.event", "thing", "1")
    path = Path(app.config["AUDIT_CHECKPOINT"])
    path.write_text(json.dumps({"seq": 10**9, "entry_hash": "0" * 64, "mac": "0" * 64}))
    audit_log.record_now(conn, keyring, None, "test.event", "thing", "2")
    ok, message = _checkpoint(app, conn, keyring)
    assert not ok and "signature" in message


def test_deleted_checkpoint_file_is_not_silently_recreated(app, conn, keyring):
    audit_log.record_now(conn, keyring, None, "test.event", "thing", "1")
    Path(app.config["AUDIT_CHECKPOINT"]).unlink()
    audit_log.record_now(conn, keyring, None, "test.event", "thing", "2")
    assert not _checkpoint(app, conn, keyring)[0]


def test_checkpoint_keeps_up_with_normal_activity(app, conn, keyring, control_id):
    for i in range(5):
        audit_log.record_now(conn, keyring, None, "test.event", "thing", str(i))
    ok, message = _checkpoint(app, conn, keyring)
    last = conn.execute("SELECT MAX(seq) FROM audit_log").fetchone()[0]
    assert ok and f"#{last}" in message


# ------------------------------------------------------------------ 2. big libraries stay fast

def test_batched_status_matches_one_at_a_time(seeded):
    batched = controls.all_statuses(seeded)
    for control in controls.list_controls(seeded, include_retired=True):
        assert batched[control["id"]] == controls.status(seeded, control), control["readable_id"]


def test_framework_pages_stay_fast_with_a_large_library(app, conn, keyring, admin, owner):
    with transaction(conn):
        for i in range(600):
            cid = new_uuid()
            conn.execute("INSERT INTO controls (id, readable_id, scope, current_version, created_at) "
                         "VALUES (?, ?, 'org', 1, '2026-01-01T00:00:00Z')", (cid, f"CTL-ORG-{i + 1:04d}"))
            conn.execute("INSERT INTO control_versions VALUES (?, 1, ?, 'd', ?, 90, '[]', 'x', ?, "
                         "'2026-01-01T00:00:00Z')", (cid, f"C{i}", owner["id"], owner["id"]))
            conn.execute("INSERT INTO control_mappings VALUES (?, 'NIST-800-53:AC-2')", (cid,))
            for j in range(10):
                conn.execute(
                    "INSERT INTO evidence (id, readable_id, control_id, control_version, title, description, "
                    "source_system, collected_at, uploaded_at, collected_by, original_filename, file_type, "
                    "size_bytes, sha256, storage_name, wrapped_key, nonce, pii_attested) "
                    "VALUES (?, ?, ?, 1, 't', '', 's', '2026-01-01', '2026-01-01T00:00:00Z', ?, 'a.png', 'png', "
                    "1, 'x', 'x', x'00', x'00', 1)", (new_uuid(), f"EVD-{i:04d}{j:02d}", cid, owner["id"]))
    client = app.test_client()
    sign_in(client, conn, keyring, "alice")
    for path in ["/frameworks", "/frameworks/FEDRAMP-MOD", "/program", "/controls"]:
        started = time.perf_counter()
        assert client.get(path).status_code == 200
        assert time.perf_counter() - started < 3, f"{path} is too slow"  # was 10+ s before the fix


# ------------------------------------------------------------------ 3. Unicode digits and tokens

def test_unicode_digits_in_mfa_code_are_a_normal_failure(app, conn, keyring, owner):
    client = app.test_client()
    client.post("/login", data={"username": "olive", "password": PASSWORD,
                                "csrf_token": csrf_from(client.get("/login"))})
    page = client.get("/login/mfa/setup")
    response = client.post("/login/mfa/setup", data={"code": "١٢٣٤٥٦", "csrf_token": csrf_from(page)})
    assert response.status_code == 200 and b"didn&#39;t match" in response.data
    assert auth.get_user(conn, owner["id"])["failed_logins"] == 1  # counted toward lockout


def test_non_ascii_csrf_token_is_rejected_not_a_crash(app, conn, keyring, owner):
    client = app.test_client()
    sign_in(client, conn, keyring, "olive")
    assert client.post("/logout", data={"csrf_token": "é"}).status_code == 400
    assert conn.execute("SELECT 1 FROM audit_log WHERE action = 'security.csrf_rejected'").fetchone()


# ------------------------------------------------------------------ 4. retired controls and risks

def test_exception_on_a_retired_control_can_only_be_rejected(conn, keyring, admin, make_user, owner, control_id,
                                                              frozen_clock):
    expiry = (frozen_clock.now.date() + timedelta(days=30)).isoformat()
    exc = control_exceptions.request_exception(conn, keyring, owner, control_id, "s", "j", "", expiry)
    controls.retire_control(conn, keyring, admin, control_id, "replaced")
    second_admin = make_user("admin")
    with pytest.raises(ValidationError):
        control_exceptions.decide(conn, keyring, second_admin, exc, True, "ok")
    control_exceptions.decide(conn, keyring, second_admin, exc, False, "control retired")
    assert control_exceptions.get_exception(conn, exc)["status"] == "rejected"


def test_controls_and_risks_can_only_be_retired_once(conn, keyring, admin, owner, control_id):
    from otterpocket import risks
    controls.retire_control(conn, keyring, admin, control_id, "first")
    with pytest.raises(ValidationError):
        controls.retire_control(conn, keyring, admin, control_id, "second")
    risk = risks.create_risk(conn, keyring, admin, "R", "D", owner["id"], 1, 1)
    risks.retire_risk(conn, keyring, admin, risk, "first")
    with pytest.raises(ValidationError):
        risks.retire_risk(conn, keyring, admin, risk, "second")
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action LIKE '%.retired'").fetchone()[0] == 2


# ------------------------------------------------------------------ 7. export with a damaged file

def test_export_stops_cleanly_and_logs_a_damaged_file(app, conn, keyring, evidence_dir, admin, owner, control_id,
                                                      frozen_clock):
    readable = evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "x", "", "s", "",
                                     frozen_clock.now.date().isoformat(), "a.png", TINY_PNG, True)
    (Path(evidence_dir) / evidence.get_evidence(conn, readable)["storage_name"]).unlink()
    with pytest.raises(evidence.IntegrityError):
        export.build_export(conn, keyring, evidence_dir, admin, "FEDRAMP-MOD")
    client = app.test_client()
    sign_in(client, conn, keyring, "alice")
    response = post_form(client, "/export", {"framework": "FEDRAMP-MOD"})
    assert response.status_code == 409 and b"Export stopped" in response.data
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'evidence.integrity_failed'").fetchone()[0] == 2


# ------------------------------------------------------------------ unverified: last admin

def test_there_is_always_an_active_admin(conn, keyring, admin, make_user):
    other = make_user("admin")
    auth.update_user(conn, keyring, admin["id"], other["id"], "viewer", False, True)   # fine: alice remains
    with pytest.raises(ValidationError):
        auth.update_user(conn, keyring, other["id"], admin["id"], "viewer", False, True)  # would leave none
    assert auth.get_user(conn, admin["id"])["role"] == "admin"


def test_inactive_owner_report_uses_the_batched_path(seeded):
    assert reports.items_owned_by_inactive_users(seeded) == []
