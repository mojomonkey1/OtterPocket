"""Shared test setup. Every test gets a brand-new, empty OtterPocket in a
temporary folder, so tests never affect each other or your real data."""

import re
import time
from datetime import timedelta

import pytest

from otterpocket import auth, controls, frameworks, totp
from otterpocket.db import clock, connect, transaction
from otterpocket.seed_frameworks import CATALOG
from otterpocket.web import create_app

PASSWORD = "correct-horse-battery-staple"

# A 1x1 PNG, the smallest real image we can upload.
TINY_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c63000100000500010d0a2db40000000049454e44ae426082")


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("OTTERPOCKET_MASTER_KEY", raising=False)
    application = create_app(tmp_path / "data", secure_cookies=True, testing=True)
    conn = connect(application.config["DATABASE"])
    with transaction(conn):
        frameworks.load_catalog(conn, CATALOG)
    conn.close()
    return application


@pytest.fixture
def conn(app):
    connection = app.connect_db()
    yield connection
    connection.close()


@pytest.fixture
def keyring(app):
    return app.keyring


@pytest.fixture
def evidence_dir(app):
    return app.config["EVIDENCE_DIR"]


@pytest.fixture
def make_user(conn, keyring):
    """make_user("owner") -> user row. Usernames are made unique automatically."""
    counter = {"n": 0}

    def _make(role, username=None, can_download=False):
        counter["n"] += 1
        username = username or f"{role}{counter['n']}"
        user_id = auth.create_user(conn, keyring, None, username, username.title(), role, PASSWORD)
        if can_download:
            auth.update_user(conn, keyring, None, user_id, role, True, True)
        return auth.get_user(conn, user_id)
    return _make


@pytest.fixture
def admin(make_user):
    return make_user("admin", "alice")


@pytest.fixture
def owner(make_user):
    return make_user("owner", "olive")


@pytest.fixture
def control_id(conn, keyring, admin, owner):
    """An org-wide control owned by `owner`, mapped to NIST AC-2 and ISO A.5.15."""
    return controls.create_control(conn, keyring, admin, "org", None, "Access reviews", "Quarterly reviews.",
                                   owner["id"], 90, ["NIST-800-53:AC-2", "ISO-27001:A.5.15"])


@pytest.fixture
def frozen_clock():
    """Lets a test move time forward: frozen_clock.advance(days=40)."""
    real_now = clock.now
    state = {"now": real_now()}

    class Frozen:
        def advance(self, **kwargs):
            state["now"] = state["now"] + timedelta(**kwargs)

        @property
        def now(self):
            return state["now"]

    clock.now = lambda: state["now"]
    yield Frozen()
    clock.now = real_now


# ---------------------------------------------------------------- browser-style helpers

def csrf_from(response):
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))
    assert match, "page has no CSRF token"
    return match.group(1)


def current_code(conn, keyring, username):
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    secret = keyring.unwrap(user["totp_secret_encrypted"]).decode()
    return totp.code_at(secret, totp.current_step(time.time()))


def sign_in(client, conn, keyring, username, password=PASSWORD):
    """Do the full real sign-in: password, MFA setup (or code), landing page."""
    response = client.post("/login", data={"username": username, "password": password,
                                           "csrf_token": csrf_from(client.get("/login"))})
    assert response.status_code == 302, response.get_data(as_text=True)
    target = response.headers["Location"]
    page = client.get(target)
    response = client.post(target, data={"code": current_code(conn, keyring, username),
                                         "csrf_token": csrf_from(page)})
    assert response.status_code == 302, response.get_data(as_text=True)
    return client


def post_form(client, path, data, files=None):
    """POST like a browser would: fetch a token from any signed-in page first."""
    token = csrf_from(client.get("/account/password"))
    data = dict(data, csrf_token=token)
    if files:
        data.update(files)
        return client.post(path, data=data, content_type="multipart/form-data")
    return client.post(path, data=data)


@pytest.fixture
def seeded(conn, keyring, evidence_dir):
    """The full Otterly Secure demo data set."""
    from otterpocket.seed import seed
    seed(conn, keyring, evidence_dir)
    return conn
