"""OWASP Top 10 (2021): at least one named, end-to-end test per category.

These tests drive the app over HTTP like a browser (or an attacker) would.
SECURITY.md maps each category to the code that defends against it and
to the tests below.
"""

import io
import re
import socket
from importlib.metadata import version
from pathlib import Path

import pytest

from otterpocket import audit_log, controls, evidence
from otterpocket.db import connect

from .conftest import PASSWORD, TINY_PNG, csrf_from, post_form, sign_in

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def evidence_id(conn, keyring, evidence_dir, owner, control_id, frozen_clock):
    return evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "Shot", "", "IdP", "",
                                 frozen_clock.now.date().isoformat(), "s.png", TINY_PNG, True)


def _audit_actions(conn):
    return [r["action"] for r in conn.execute("SELECT action FROM audit_log")]


# ====================================================================== A01
# Broken Access Control

def test_A01_viewer_cannot_edit_a_control(client, conn, keyring, make_user, control_id):
    make_user("viewer", "vic")
    sign_in(client, conn, keyring, "vic")
    response = post_form(client, f"/controls/{control_id}/edit", {
        "title": "pwned", "description": "pwned", "frequency_days": "90", "change_note": "x"})
    assert response.status_code == 403
    assert controls.get_control(conn, control_id)["title"] == "Access reviews"


def test_A01_owner_cannot_touch_someone_elses_control(client, conn, keyring, make_user, control_id):
    make_user("owner", "mallory")
    sign_in(client, conn, keyring, "mallory")
    assert client.get(f"/controls/{control_id}/edit").status_code == 403
    upload = post_form(client, f"/controls/{control_id}/evidence/new", {
        "title": "fake", "source_system": "x", "collected_on": "2026-01-01", "pii_attested": "yes"},
        files={"file": (io.BytesIO(TINY_PNG), "fake.png")})
    assert upload.status_code == 403


def test_A01_guessing_an_evidence_id_does_not_give_the_file(client, conn, keyring, make_user, evidence_id):
    make_user("viewer", "vic")
    sign_in(client, conn, keyring, "vic")
    assert client.get(f"/evidence/{evidence_id}/download").status_code == 403
    assert client.get(f"/evidence/{evidence_id}/preview").status_code == 403


def test_A01_owner_cannot_escalate_through_admin_pages(client, conn, keyring, owner):
    sign_in(client, conn, keyring, "olive")
    response = post_form(client, "/admin/users", {"action": "update", "user_id": owner["id"],
                                                  "role": "admin", "active": "yes"})
    assert response.status_code == 403
    assert conn.execute("SELECT role FROM users WHERE id = ?", (owner["id"],)).fetchone()["role"] == "owner"


def test_A01_auditor_is_read_only(client, conn, keyring, make_user, control_id):
    make_user("auditor", "aud", can_download=True)
    sign_in(client, conn, keyring, "aud")
    assert client.get("/audit-log").status_code == 200
    assert post_form(client, f"/controls/{control_id}/retire", {"reason": "x"}).status_code == 403


# ====================================================================== A02
# Cryptographic Failures

def test_A02_evidence_is_encrypted_at_rest(conn, keyring, evidence_dir, owner, control_id, frozen_clock):
    marker = b"SECRET-MARKER-1234567890"
    readable = evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "Log", "", "s", "",
                                     frozen_clock.now.date().isoformat(), "a.log", marker + b"\n", True)
    stored = (Path(evidence_dir) / evidence.get_evidence(conn, readable)["storage_name"]).read_bytes()
    assert marker not in stored


def test_A02_no_secrets_stored_in_plain_text(app, conn, keyring, client, owner):
    sign_in(client, conn, keyring, "olive")
    raw = Path(app.config["DATABASE"]).read_bytes()
    assert PASSWORD.encode() not in raw
    token = client.get_cookie("__Host-op_session").value
    assert token.encode() not in raw
    secret = keyring.unwrap(conn.execute("SELECT totp_secret_encrypted FROM users WHERE username = 'olive'")
                            .fetchone()[0])
    assert secret not in raw


def test_A02_cookies_are_secure_and_https_is_enforced(client, owner):
    response = client.post("/login", data={"username": "olive", "password": PASSWORD,
                                           "csrf_token": csrf_from(client.get("/login"))})
    cookie = next(h for h in response.headers.getlist("Set-Cookie") if h.startswith("__Host-op_session="))
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert "max-age=31536000" in response.headers["Strict-Transport-Security"]


# ====================================================================== A03
# Injection

@pytest.mark.parametrize("username", ["' OR '1'='1", "olive'--", "olive\" OR \"\"=\"", "olive; DROP TABLE users;--"])
def test_A03_sql_injection_in_sign_in_does_nothing(client, conn, owner, username):
    response = client.post("/login", data={"username": username, "password": "x' OR '1'='1",
                                           "csrf_token": csrf_from(client.get("/login"))})
    assert response.status_code == 401
    assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


def test_A03_sql_injection_in_filters_does_nothing(client, conn, keyring, owner, control_id):
    sign_in(client, conn, keyring, "olive")
    response = client.get("/controls?framework=x' UNION SELECT * FROM users--&scope=org'--")
    assert response.status_code == 200 and b"password_hash" not in response.data and b"scrypt$" not in response.data


def test_A03_stored_xss_is_escaped(client, conn, keyring, admin, owner):
    payload = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    readable = controls.create_control(conn, keyring, admin, "org", None, payload, payload, owner["id"], 90, [])
    sign_in(client, conn, keyring, "olive")
    for path in [f"/controls/{readable}", "/controls", "/"]:
        html = client.get(path).get_data(as_text=True)
        assert "<script>alert" not in html and "<img src=x" not in html
    assert "&lt;script&gt;" in client.get(f"/controls/{readable}").get_data(as_text=True)


def test_A03_javascript_links_are_not_clickable(client, conn, keyring, owner, control_id, evidence_dir,
                                                 frozen_clock):
    readable = evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "x", "", "s",
                                     "javascript:alert(document.cookie)", frozen_clock.now.date().isoformat(),
                                     "a.png", TINY_PNG, True)
    sign_in(client, conn, keyring, "olive")
    html = client.get(f"/evidence/{readable}").get_data(as_text=True)
    assert 'href="javascript:' not in html


def test_A03_active_content_uploads_are_rejected(client, conn, keyring, owner, control_id):
    sign_in(client, conn, keyring, "olive")
    for name, data in [("x.svg", b"<svg onload=alert(1)>"), ("x.html", b"<html>"),
                       ("x.txt", b"<!doctype html><script>alert(1)</script>")]:
        response = post_form(client, f"/controls/{control_id}/evidence/new", {
            "title": "x", "source_system": "s", "collected_on": "2026-01-01", "pii_attested": "yes"},
            files={"file": (io.BytesIO(data), name)})
        assert response.status_code == 400


# ====================================================================== A04
# Insecure Design (business rules that can't be bypassed)

def test_A04_requester_cannot_approve_own_exception_over_http(client, conn, keyring, admin, control_id):
    from otterpocket import control_exceptions
    from datetime import date, timedelta
    own = control_exceptions.request_exception(conn, keyring, admin, control_id, "s", "j", "",
                                               (date.today() + timedelta(days=30)).isoformat())
    sign_in(client, conn, keyring, "alice")
    response = post_form(client, f"/exceptions/{own}", {"decision": "approve", "note": "lgtm"})
    assert response.status_code == 403
    assert control_exceptions.get_exception(conn, own)["status"] == "requested"


def test_A04_evidence_history_cannot_be_rewritten(conn, evidence_id):
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE evidence SET sha256 = 'forged'")


def test_A04_owner_cannot_quietly_move_a_deadline(client, conn, keyring, owner, admin, frozen_clock):
    from datetime import timedelta
    from otterpocket import plans, risks
    risk = risks.create_risk(conn, keyring, admin, "R", "D", owner["id"], 2, 2)
    due = (frozen_clock.now.date() + timedelta(days=5)).isoformat()
    plan = plans.create_plan(conn, keyring, owner, "P", "D", due, owner["id"], risk_readable_id=risk)
    sign_in(client, conn, keyring, "olive")
    response = post_form(client, f"/plans/{plan}", {"action": "due_date", "due_date": "2099-01-01", "note": "x"})
    assert response.status_code == 403
    assert plans.get_plan(conn, plan)["due_date"] == due


# ====================================================================== A05
# Security Misconfiguration

def test_A05_security_headers_on_every_page(client):
    headers = client.get("/login").headers
    csp = headers["Content-Security-Policy"]
    assert "script-src 'none'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"


def test_A05_forms_without_csrf_token_are_rejected(client, conn, keyring, owner, control_id):
    assert client.post("/login", data={"username": "olive", "password": PASSWORD}).status_code == 400
    sign_in(client, conn, keyring, "olive")
    forged = client.post(f"/controls/{control_id}/edit", data={
        "title": "x", "description": "y", "frequency_days": "90", "change_note": "z", "csrf_token": "forged"})
    assert forged.status_code == 400
    assert "security.csrf_rejected" in _audit_actions(conn)


def test_A05_errors_do_not_leak_internals(app):
    app.config["PROPAGATE_EXCEPTIONS"] = False

    @app.route("/boom")
    def boom():
        raise RuntimeError("secret internal detail /srv/db password=hunter2")

    response = app.test_client().get("/boom")
    assert response.status_code == 500
    assert b"secret internal detail" not in response.data and b"Traceback" not in response.data


def test_A05_debug_mode_is_off(app):
    assert app.debug is False


def test_A05_state_changes_need_post(client, conn, keyring, admin, control_id):
    sign_in(client, conn, keyring, "alice")
    assert client.get(f"/controls/{control_id}/retire").status_code == 405


# ====================================================================== A06
# Vulnerable and Outdated Components

def test_A06_dependencies_are_pinned_and_installed_versions_match():
    pins = {}
    for line in (ROOT / "requirements.txt").read_text().splitlines():
        line = line.split("#")[0].strip()
        if line:
            assert "==" in line, f"unpinned dependency: {line}"
            name, pinned = line.split("==")
            pins[name] = pinned
    assert {"flask", "cryptography"} <= set(pins)
    for name, pinned in pins.items():
        assert version(name) == pinned, f"{name} installed {version(name)}, pinned {pinned}"


def test_A06_only_two_runtime_dependencies():
    """Fewer components means less to keep patched. (Scanning with pip-audit
    runs in CI; see SECURITY.md.)"""
    runtime = (ROOT / "requirements.txt").read_text().split("# Tests")[0]
    assert re.findall(r"^([a-z0-9_-]+)==", runtime, re.M) == ["flask", "cryptography"]


# ====================================================================== A07
# Identification and Authentication Failures

def test_A07_lockout_over_http(client, conn, keyring, owner):
    for _ in range(5):
        client.post("/login", data={"username": "olive", "password": "wrong password!!",
                                    "csrf_token": csrf_from(client.get("/login"))})
    response = client.post("/login", data={"username": "olive", "password": PASSWORD,
                                           "csrf_token": csrf_from(client.get("/login"))})
    assert response.status_code == 401
    assert "auth.account_locked" in _audit_actions(conn)


def test_A07_password_alone_is_not_enough(client, owner):
    client.post("/login", data={"username": "olive", "password": PASSWORD,
                                "csrf_token": csrf_from(client.get("/login"))})
    assert client.get("/controls").status_code == 302  # still needs MFA


def test_A07_no_user_enumeration(client, owner):
    def attempt(username):
        r = client.post("/login", data={"username": username, "password": "wrong password!!",
                                        "csrf_token": csrf_from(client.get("/login"))})
        return r.status_code, re.sub(r'value="[^"]+"', "", r.get_data(as_text=True))
    assert attempt("olive") == attempt("no-such-user")


def test_A07_session_cookie_changes_after_mfa(client, conn, keyring, owner):
    client.post("/login", data={"username": "olive", "password": PASSWORD,
                                "csrf_token": csrf_from(client.get("/login"))})
    before = client.get_cookie("__Host-op_session").value
    from .conftest import current_code
    page = client.get("/login/mfa/setup")
    client.post("/login/mfa/setup", data={"code": current_code(conn, keyring, "olive"), "csrf_token": csrf_from(page)})
    after = client.get_cookie("__Host-op_session").value
    assert before != after
    assert connect(client.application.config["DATABASE"]).execute(
        "SELECT COUNT(*) FROM sessions").fetchone()[0] == 1  # the old one is gone


def test_A07_signed_out_session_cannot_be_reused(client, conn, keyring, owner):
    sign_in(client, conn, keyring, "olive")
    token = client.get_cookie("__Host-op_session").value
    post_form(client, "/logout", {})
    client.set_cookie("__Host-op_session", token)
    assert client.get("/").status_code == 302


# ====================================================================== A08
# Software and Data Integrity Failures

def test_A08_tampered_evidence_is_refused(client, conn, keyring, evidence_dir, owner, evidence_id):
    path = Path(evidence_dir) / evidence.get_evidence(conn, evidence_id)["storage_name"]
    data = bytearray(path.read_bytes())
    data[5] ^= 0x01
    path.write_bytes(bytes(data))
    sign_in(client, conn, keyring, "olive")
    response = client.get(f"/evidence/{evidence_id}/download")
    assert response.status_code == 409 and TINY_PNG not in response.data


def test_A08_verify_integrity_page_reports_a_broken_chain(client, conn, keyring, admin, control_id):
    sign_in(client, conn, keyring, "alice")
    ok_page = post_form(client, "/program/verify", {})
    assert b"Integrity verified" in ok_page.data
    conn.execute("DROP TRIGGER audit_log_no_update")
    conn.execute("UPDATE audit_log SET details = '{}' WHERE seq = 2")
    bad_page = post_form(client, "/program/verify", {})
    assert b"Integrity check failed" in bad_page.data and b"entry #2" in bad_page.data


def test_A08_export_lets_auditors_verify_files_independently(client, conn, keyring, make_user, evidence_id):
    import csv, hashlib, zipfile
    make_user("auditor", "aud", can_download=True)
    sign_in(client, conn, keyring, "aud")
    response = post_form(client, "/export", {"framework": "NIST-800-53"})
    archive = zipfile.ZipFile(io.BytesIO(response.data))
    for row in csv.DictReader(io.StringIO(archive.read("manifest.csv").decode())):
        assert hashlib.sha256(archive.read(row["file"])).hexdigest() == row["sha256"]


# ====================================================================== A09
# Security Logging and Monitoring Failures

def test_A09_security_events_are_logged(client, conn, keyring, make_user, owner, evidence_id):
    client.post("/login", data={"username": "olive", "password": "wrong password!!",
                                "csrf_token": csrf_from(client.get("/login"))})
    make_user("viewer", "vic")
    sign_in(client, conn, keyring, "vic")
    client.get(f"/evidence/{evidence_id}/download")
    actions = _audit_actions(conn)
    assert "auth.login_failed" in actions
    assert "security.access_denied" in actions
    assert "auth.login_succeeded" in actions or "auth.mfa_enrolled" in actions


def test_A09_logs_never_contain_passwords(client, conn, owner):
    client.post("/login", data={"username": "olive", "password": "my-wrong-password-123",
                                "csrf_token": csrf_from(client.get("/login"))})
    everything = " ".join(str(tuple(r)) for r in conn.execute("SELECT * FROM audit_log"))
    assert "my-wrong-password-123" not in everything


def test_A09_audit_log_itself_is_tamper_evident(conn, keyring, control_id):
    assert audit_log.verify_chain(conn, keyring)[0]


# ====================================================================== A10
# Server-Side Request Forgery

def test_A10_source_links_are_stored_never_fetched(client, conn, keyring, owner, control_id, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("OtterPocket tried to open a network connection")
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    sign_in(client, conn, keyring, "olive")
    response = post_form(client, f"/controls/{control_id}/evidence/new", {
        "title": "x", "source_system": "s", "collected_on": "2026-01-01", "pii_attested": "yes",
        "source_reference": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
        files={"file": (io.BytesIO(TINY_PNG), "a.png")})
    assert response.status_code == 302


def test_A10_no_code_makes_outbound_requests():
    package = ROOT / "otterpocket"
    for path in package.rglob("*.py"):
        source = path.read_text()
        for module in ("urllib.request", "http.client", "requests", "httpx", "urlopen", "socket"):
            assert f"import {module}" not in source and f"from {module}" not in source, \
                f"{path.name} imports {module}"
