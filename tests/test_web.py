"""The web layer: pages, sign-in flow, uploads and downloads through HTTP."""

import io

import pytest

from otterpocket import controls

from .conftest import TINY_PNG, csrf_from, post_form, sign_in


@pytest.fixture
def client(app):
    return app.test_client()


def test_signed_out_users_are_sent_to_sign_in(client):
    for path in ["/", "/controls", "/program", "/evidence/EVD-000001/download"]:
        response = client.get(path)
        assert response.status_code == 302 and response.headers["Location"].endswith("/login")


def test_full_sign_in_flow_issues_a_new_session(client, conn, keyring, owner):
    client.post("/login", data={"username": "olive", "password": "correct-horse-battery-staple",
                                "csrf_token": csrf_from(client.get("/login"))})
    pending = client.get_cookie("__Host-op_session").value
    assert client.get("/").status_code == 302  # half signed-in can't see pages yet
    sign_in_page = client.get("/login/mfa/setup")
    assert b"Set up multi-factor" in sign_in_page.data
    from .conftest import current_code
    client.post("/login/mfa/setup", data={"code": current_code(conn, keyring, "olive"),
                                          "csrf_token": csrf_from(sign_in_page)})
    assert client.get_cookie("__Host-op_session").value != pending  # session fixation defence
    assert client.get("/").status_code == 200


def test_wrong_password_page(client, owner):
    response = client.post("/login", data={"username": "olive", "password": "nope nope nope",
                                           "csrf_token": csrf_from(client.get("/login"))})
    assert response.status_code == 401 and b"Sign-in failed" in response.data


def test_sign_out(client, conn, keyring, owner):
    sign_in(client, conn, keyring, "olive")
    post_form(client, "/logout", {})
    assert client.get("/").status_code == 302


@pytest.mark.parametrize("path", ["/", "/controls", "/controls?framework=FEDRAMP-HIGH", "/risks", "/plans",
                                  "/exceptions", "/frameworks", "/frameworks/FEDRAMP-MOD", "/assets",
                                  "/controls/CTL-ORG-0009", "/controls/CTL-ORG-0009/versions/2",
                                  "/evidence/EVD-000001", "/risks/RSK-0001", "/plans/PLN-0001",
                                  "/exceptions/EXC-0001", "/program", "/audit-log", "/export", "/admin/users"])
def test_every_page_renders_for_an_admin(app, seeded, keyring, path):
    client = app.test_client()
    sign_in(client, seeded, keyring, "rosa", "otters-hold-hands-2026")
    assert client.get(path).status_code == 200


def test_upload_and_download_through_the_browser(client, conn, keyring, owner, control_id):
    sign_in(client, conn, keyring, "olive")
    response = post_form(client, f"/controls/{control_id}/evidence/new", {
        "title": "Review export", "source_system": "IdP", "collected_on": "2026-01-02",
        "pii_attested": "yes"}, files={"file": (io.BytesIO(TINY_PNG), "export.png")})
    assert response.status_code == 302, response.data
    download = client.get("/evidence/EVD-000001/download")
    assert download.data == TINY_PNG
    assert download.headers["Content-Disposition"].startswith("attachment;")
    assert download.mimetype == "application/octet-stream"
    preview = client.get("/evidence/EVD-000001/preview")
    assert preview.mimetype == "image/png"
    assert "sandbox" in preview.headers["Content-Security-Policy"]


def test_upload_errors_are_shown_on_the_form(client, conn, keyring, owner, control_id):
    sign_in(client, conn, keyring, "olive")
    response = post_form(client, f"/controls/{control_id}/evidence/new", {
        "title": "x", "source_system": "s", "collected_on": "2026-01-02", "pii_attested": "yes"},
        files={"file": (io.BytesIO(b"<svg onload=alert(1)>"), "x.png")})
    assert response.status_code == 400 and b"don&#39;t match" in response.data


def test_owner_edit_creates_version_via_form(client, conn, keyring, owner, control_id):
    sign_in(client, conn, keyring, "olive")
    response = post_form(client, f"/controls/{control_id}/edit", {
        "title": "Access reviews", "description": "Monthly.", "frequency_days": "30", "change_note": "faster"})
    assert response.status_code == 302
    assert controls.get_control(conn, control_id)["current_version"] == 2


def test_admin_user_management(client, conn, keyring, admin):
    sign_in(client, conn, keyring, "alice")
    response = post_form(client, "/admin/users", {"action": "create", "username": "newbie",
                                                  "display_name": "New Bie", "role": "viewer",
                                                  "password": "a long enough password"})
    assert response.status_code == 302
    assert conn.execute("SELECT role FROM users WHERE username = 'newbie'").fetchone()["role"] == "viewer"


def test_unknown_record_is_404(client, conn, keyring, owner):
    sign_in(client, conn, keyring, "olive")
    assert client.get("/controls/CTL-ORG-9999").status_code == 404
    assert client.get("/evidence/nope").status_code == 404
