"""The access model, checked as a table: role x action -> allowed?"""

import pytest

from otterpocket import permissions as p


def user(role, user_id="me", download=0):
    return {"id": user_id, "role": role, "can_download_evidence": download}


MINE, THEIRS = "me", "someone-else"


@pytest.mark.parametrize("role, expected", [("admin", True), ("owner", False), ("auditor", False), ("viewer", False)])
def test_only_admins_manage_the_library(role, expected):
    assert p.can_manage_library(user(role)) is expected


@pytest.mark.parametrize("role, owner_id, expected", [
    ("admin", THEIRS, True),
    ("owner", MINE, True),
    ("owner", THEIRS, False),
    ("auditor", MINE, False),   # even if somehow listed as owner, auditors are read-only
    ("viewer", MINE, False),
])
def test_editing_a_control(role, owner_id, expected):
    assert p.can_edit_control(user(role), owner_id) is expected
    assert p.can_upload_evidence(user(role), owner_id) is expected
    assert p.can_request_exception(user(role), owner_id) is expected


@pytest.mark.parametrize("role, download, owner_id, expected", [
    ("admin", 0, THEIRS, True),
    ("owner", 0, MINE, True),
    ("owner", 0, THEIRS, False),
    ("auditor", 0, THEIRS, False),
    ("auditor", 1, THEIRS, True),
    ("viewer", 0, THEIRS, False),
])
def test_downloading_raw_evidence(role, download, owner_id, expected):
    assert p.can_download_evidence(user(role, download=download), owner_id) is expected


def test_nobody_approves_their_own_exception():
    assert p.can_decide_exception(user("admin", "a1"), "a2") is True
    assert p.can_decide_exception(user("admin", "a1"), "a1") is False
    assert p.can_decide_exception(user("owner", "o1"), "a2") is False


def test_only_admins_move_due_dates():
    assert p.can_change_plan_due_date(user("admin"))
    assert not p.can_change_plan_due_date(user("owner"))


@pytest.mark.parametrize("role, expected", [("admin", True), ("auditor", True), ("owner", False), ("viewer", False)])
def test_oversight_pages(role, expected):
    assert p.can_view_program(user(role)) is expected
    assert p.can_view_audit_log(user(role)) is expected
    assert p.can_verify_integrity(user(role)) is expected


def test_export_needs_the_download_grant_for_auditors():
    assert p.can_export(user("admin"))
    assert not p.can_export(user("auditor"))
    assert p.can_export(user("auditor", download=1))
    assert not p.can_export(user("owner", download=1))


def test_signed_out_means_no_access():
    for check in (p.can_manage_library, p.can_view_program, p.can_view_audit_log, p.can_export):
        assert not check(None)
    assert not p.can_download_evidence(None, MINE)
