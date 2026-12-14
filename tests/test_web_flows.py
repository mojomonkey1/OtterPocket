"""Every form in the app, submitted the way a browser would.

These tests read each page's real HTML form (hidden fields, default
selections, the action URL) and submit it with a few fields filled in. If a
template and its view ever disagree about a field name, these fail. This is
the gap that unit tests of the domain code can't see.
"""

import io
from datetime import timedelta
from html.parser import HTMLParser
from urllib.parse import urljoin

import pytest

from otterpocket import auth, control_exceptions, controls, evidence, plans, risks, totp
from otterpocket.db import clock

from .conftest import PASSWORD, TINY_PNG, sign_in


class _Forms(HTMLParser):
    """Collect every <form> with its action, method and current field values."""

    def __init__(self):
        super().__init__()
        self.forms, self._form, self._select, self._textarea = [], None, None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(),
                          "fields": {}, "lists": {}, "buttons": [], "multipart": "multipart" in a.get("enctype", "")}
            self.forms.append(self._form)
        elif self._form is None:
            return
        elif tag == "input":
            name, kind = a.get("name"), a.get("type", "text")
            if not name:
                return
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    self._form["lists"].setdefault(name, []).append(a.get("value", "on"))
            elif kind != "file":
                self._form["fields"][name] = a.get("value", "")
        elif tag == "select":
            self._select = a.get("name")
            self._form["fields"].setdefault(self._select, None)
        elif tag == "option" and self._select:
            if "selected" in a or self._form["fields"][self._select] is None:
                self._form["fields"][self._select] = a.get("value", "")
        elif tag == "textarea":
            self._textarea = a.get("name")
            self._form["fields"][self._textarea] = ""
        elif tag == "button" and a.get("name"):
            self._form["buttons"].append((a["name"], a.get("value", "")))

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = None
        elif tag == "textarea":
            self._textarea = None
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._textarea and self._form is not None:
            self._form["fields"][self._textarea] += data


def submit(client, page_path, fill=None, form_index=0, contains=None, button=None, files=None):
    """Load page_path, pick a POST form, fill it in like a person would, submit it."""
    page = client.get(page_path)
    assert page.status_code == 200, (page_path, page.status_code)
    parser = _Forms()
    parser.feed(page.get_data(as_text=True))
    # Skip the "Sign out" button that every page has in its header.
    forms = [f for f in parser.forms if f["method"] == "post" and not f["action"].endswith("/logout")]
    if contains:
        forms = [f for f in forms if contains in f["fields"] or contains in f["lists"]]
    form = forms[form_index]
    data = {k: v for k, v in form["fields"].items() if v is not None}
    data.update({k: v for k, v in form["lists"].items()})
    for key, value in (fill or {}).items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    if button:
        data[button[0]] = button[1]
    target = urljoin(page_path, form["action"]) if form["action"] else page_path
    if files:
        data.update(files)
        return client.post(target, data=data, content_type="multipart/form-data")
    return client.post(target, data=data)


def _post_forms(parser):
    return [f for f in parser.forms if f["method"] == "post" and not f["action"].endswith("/logout")]


def ok(response):
    assert response.status_code in (200, 302), response.get_data(as_text=True)[:600]
    return response


@pytest.fixture
def as_admin(app, conn, keyring, admin):
    return sign_in(app.test_client(), conn, keyring, "alice")


@pytest.fixture
def as_owner(app, conn, keyring, owner):
    return sign_in(app.test_client(), conn, keyring, "olive")


def _soon(days=10):
    return (clock.now().date() + timedelta(days=days)).isoformat()


# ------------------------------------------------------------------ sign-in paths

def test_returning_user_signs_in_with_existing_authenticator(app, conn, keyring, owner, frozen_clock):
    client = app.test_client()
    secret = auth.start_mfa_enrollment(conn, keyring, owner["id"])
    assert auth.check_mfa_code(conn, keyring, owner["id"], totp.code_at(secret, totp.current_step(clock.now().timestamp())))
    frozen_clock.advance(seconds=31)  # a fresh code, as a real person signing in later would have
    response = submit(client, "/login", {"username": "olive", "password": PASSWORD})
    assert response.headers["Location"].endswith("/login/mfa")
    code = totp.code_at(secret, totp.current_step(clock.now().timestamp()))
    response = submit(client, "/login/mfa", {"code": code})
    assert response.headers["Location"].endswith("/")
    assert client.get("/").status_code == 200


def test_wrong_code_on_returning_sign_in(app, conn, keyring, owner, frozen_clock):
    client = app.test_client()
    secret = auth.start_mfa_enrollment(conn, keyring, owner["id"])
    auth.check_mfa_code(conn, keyring, owner["id"], totp.code_at(secret, totp.current_step(clock.now().timestamp())))
    frozen_clock.advance(seconds=31)
    submit(client, "/login", {"username": "olive", "password": PASSWORD})
    response = submit(client, "/login/mfa", {"code": "000000"})
    assert response.status_code == 401 and client.get("/").status_code == 302


def test_change_password_through_the_form(as_owner, conn, keyring):
    ok(submit(as_owner, "/account/password", {"current_password": PASSWORD, "new_password": "a new long passphrase",
                                               "confirm_password": "a new long passphrase"}))
    assert as_owner.get("/").status_code == 302  # signed out everywhere
    assert auth.check_password(conn, keyring, "olive", "a new long passphrase")


def test_change_password_mismatch_is_explained(as_owner):
    response = submit(as_owner, "/account/password", {"current_password": PASSWORD,
                                                      "new_password": "a new long passphrase",
                                                      "confirm_password": "something else entirely"})
    assert b"don&#39;t match" in response.data


# ------------------------------------------------------------------ library (admin)

def test_admin_creates_asset_and_asset_control_through_forms(as_admin, conn, owner):
    ok(submit(as_admin, "/assets", {"code": "OKTA", "name": "Okta", "description": "IdP"}))
    asset_id = conn.execute("SELECT id FROM assets WHERE code = 'OKTA'").fetchone()["id"]
    response = ok(submit(as_admin, "/controls/new", {
        "scope": ["asset"], "asset_id": asset_id, "title": "Admin roles limited", "description": "Few admins.",
        "owner_id": owner["id"], "frequency_days": "90",
        "requirements": ["NIST-800-53:AC-6(9)", "ISO-27001:A.8.2"]}))
    assert response.headers["Location"].endswith("/controls/CTL-APP-OKTA-0001")
    assert controls.current_requirement_ids(conn, controls.get_control(conn, "CTL-APP-OKTA-0001")["id"]) == \
        ["ISO-27001:A.8.2", "NIST-800-53:AC-6(9)"]


def test_admin_edit_keeps_existing_mappings_unless_changed(as_admin, conn, control_id, make_user):
    new_owner = make_user("owner")
    ok(submit(as_admin, f"/controls/{control_id}/edit", {"change_note": "Reassigned", "owner_id": new_owner["id"]}))
    control = controls.get_control(conn, control_id)
    assert control["owner_id"] == new_owner["id"] and control["current_version"] == 2
    assert controls.current_requirement_ids(conn, control["id"]) == ["ISO-27001:A.5.15", "NIST-800-53:AC-2"]


def test_admin_retires_control_through_form(as_admin, conn, control_id):
    ok(submit(as_admin, f"/controls/{control_id}", {"reason": "Superseded"}, contains="reason"))
    assert controls.get_control(conn, control_id)["retired"] == 1


# ------------------------------------------------------------------ evidence (owner)

def test_owner_uploads_replaces_and_retires_evidence_through_forms(as_owner, conn, control_id, frozen_clock):
    fields = {"title": "Review export", "source_system": "IdP", "collected_on": frozen_clock.now.date().isoformat(),
              "pii_attested": ["yes"]}
    ok(submit(as_owner, f"/controls/{control_id}/evidence/new", fields,
              files={"file": (io.BytesIO(TINY_PNG), "q3.png")}))
    ok(submit(as_owner, f"/controls/{control_id}/evidence/new", dict(fields, supersedes="EVD-000001"),
              files={"file": (io.BytesIO(TINY_PNG), "q4.png")}))
    assert evidence.get_evidence(conn, "EVD-000001")["superseded_by"] == "EVD-000002"
    ok(submit(as_owner, "/evidence/EVD-000002", {"reason": "Wrong account"}, contains="reason"))
    assert evidence.get_evidence(conn, "EVD-000002")["retired"]


def test_owner_edits_wording_only_through_form(as_owner, conn, control_id):
    ok(submit(as_owner, f"/controls/{control_id}/edit", {"description": "Managers review.", "change_note": "Clarify"}))
    control = controls.get_control(conn, control_id)
    assert control["description"] == "Managers review." and control["collection_frequency_days"] == 90


# ------------------------------------------------------------------ risks and plans

def test_risk_lifecycle_through_forms(as_admin, conn, owner, control_id):
    ok(submit(as_admin, "/risks/new", {"title": "Phishing", "description": "Creds phished.", "owner_id": owner["id"],
                                       "likelihood": "4", "impact": "5"}))
    ok(submit(as_admin, "/risks/RSK-0001/edit", {"impact": "3"}))
    assert risks.get_risk(conn, "RSK-0001")["impact"] == 3
    ok(submit(as_admin, "/risks/RSK-0001", {"control": control_id}, contains="control"))
    assert risks.controls_for_risk(conn, risks.get_risk(conn, "RSK-0001")["id"]) == [control_id]
    ok(submit(as_admin, "/risks/RSK-0001", {}, contains="action"))  # the Unlink button
    assert risks.controls_for_risk(conn, risks.get_risk(conn, "RSK-0001")["id"]) == []
    ok(submit(as_admin, "/risks/RSK-0001", {"reason": "Accepted"}, contains="reason"))
    assert risks.get_risk(conn, "RSK-0001")["retired"]


def test_owner_edits_own_risk_through_form(as_owner, conn, keyring, admin, owner):
    risks.create_risk(conn, keyring, admin, "R", "D", owner["id"], 2, 2)
    ok(submit(as_owner, "/risks/RSK-0001/edit", {"likelihood": "5"}))
    assert risks.get_risk(conn, "RSK-0001")["likelihood"] == 5


def test_plan_lifecycle_through_forms(as_admin, conn, keyring, admin, owner):
    risks.create_risk(conn, keyring, admin, "R", "D", owner["id"], 2, 2)
    ok(submit(as_admin, "/plans/new?risk=RSK-0001", {"title": "Fix it", "description": "Do the thing.",
                                                     "due_date": _soon()}))
    plan = plans.get_plan(conn, "PLN-0001")
    assert plan["owner_id"] == owner["id"]  # defaults to the risk owner
    ok(submit(as_admin, "/plans/PLN-0001", {"status": "in_progress", "note": "Started"}, contains="status"))
    ok(submit(as_admin, "/plans/PLN-0001", {"due_date": _soon(30), "note": "Vendor delay"}, contains="action"))
    plan = plans.get_plan(conn, "PLN-0001")
    assert plan["status"] == "in_progress" and plan["due_date"] == _soon(30)


def test_owner_plan_on_own_control_through_form(as_owner, conn, control_id):
    ok(submit(as_owner, f"/plans/new?control={control_id}", {"title": "Automate", "description": "Script it.",
                                                            "due_date": _soon()}))
    ok(submit(as_owner, "/plans/PLN-0001", {"status": "done", "note": "Shipped"}, contains="status"))
    assert plans.get_plan(conn, "PLN-0001")["status"] == "done"


# ------------------------------------------------------------------ exceptions

def test_exception_request_and_decision_through_forms(app, conn, keyring, as_owner, admin, control_id):
    ok(submit(as_owner, f"/controls/{control_id}/exceptions/new", {
        "scope_note": "Legacy app", "justification": "No SSO support.", "expires_on": _soon(60)}))
    admin_client = sign_in(app.test_client(), conn, keyring, "alice")
    ok(submit(admin_client, "/exceptions/EXC-0001", {"note": "OK for 60 days"}, button=("decision", "approve")))
    assert control_exceptions.get_exception(conn, "EXC-0001")["status"] == "approved"


def test_exception_rejection_through_form(app, conn, keyring, owner, admin, control_id):
    control_exceptions.request_exception(conn, keyring, owner, control_id, "s", "j", "", _soon(30))
    admin_client = sign_in(app.test_client(), conn, keyring, "alice")
    ok(submit(admin_client, "/exceptions/EXC-0001", {"note": "Fix it instead"}, button=("decision", "reject")))
    assert control_exceptions.get_exception(conn, "EXC-0001")["status"] == "rejected"


# ------------------------------------------------------------------ user admin

@pytest.mark.parametrize("action", ["unlock", "reset_mfa", "revoke"])
def test_user_admin_buttons(as_admin, conn, keyring, owner, action):
    token = auth.start_session(conn, owner["id"], mfa_passed=True)
    auth.start_mfa_enrollment(conn, keyring, owner["id"])
    page_forms = _Forms()
    page_forms.feed(as_admin.get("/admin/users").get_data(as_text=True))
    index = next(i for i, f in enumerate(_post_forms(page_forms))
                 if f["fields"].get("action") == action and f["fields"].get("user_id") == owner["id"])
    ok(submit(as_admin, "/admin/users", form_index=index))
    if action in ("reset_mfa", "revoke"):
        assert auth.load_session(conn, token) == (None, None)
    if action == "reset_mfa":
        assert auth.get_user(conn, owner["id"])["totp_secret_encrypted"] is None


def test_grant_auditor_downloads_through_form(as_admin, conn, make_user):
    auditor = make_user("auditor")
    page_forms = _Forms()
    page_forms.feed(as_admin.get("/admin/users").get_data(as_text=True))
    index = next(i for i, f in enumerate(_post_forms(page_forms))
                 if f["fields"].get("action") == "update" and f["fields"].get("user_id") == auditor["id"])
    ok(submit(as_admin, "/admin/users", {"can_download_evidence": ["yes"], "active": ["yes"]}, form_index=index))
    assert auth.get_user(conn, auditor["id"])["can_download_evidence"] == 1


def test_export_form_downloads_a_zip(as_admin, control_id):
    response = ok(submit(as_admin, "/export", {"framework": "ISO-27001"}))
    assert response.mimetype == "application/zip" and response.data[:2] == b"PK"


def test_audit_log_filter_and_verify_buttons(as_admin):
    assert as_admin.get("/audit-log?security=1").status_code == 200
    assert b"Integrity verified" in ok(submit(as_admin, "/program")).data
