"""Edge cases found in the second hardening pass: Unicode spoofing, strict
dates, time zones, odd filenames and deactivated owners."""

from datetime import datetime, timedelta, timezone

import pytest

from otterpocket import auth, controls, db, evidence, plans, reports, risks
from otterpocket.errors import ValidationError

from .conftest import PASSWORD, TINY_PNG, csrf_from, sign_in


# ---------------------------------------------------------------- Unicode spoofing

@pytest.mark.parametrize("username", ["аlice", "olív", "admin​", "sam‮", "a b", "UPPERİ"])
def test_usernames_must_be_plain_ascii(conn, keyring, username):
    with pytest.raises(ValidationError):
        auth.create_user(conn, keyring, None, username, "Name", "viewer", PASSWORD)


@pytest.mark.parametrize("bad", ["‮", "⁦", "​", "﻿", "\x00", "\x1b[31m", "\x85"])
def test_titles_reject_hidden_and_direction_characters(conn, keyring, admin, owner, bad):
    with pytest.raises(ValidationError):
        controls.create_control(conn, keyring, admin, "org", None, f"Safe {bad}EXE.gnp", "d", owner["id"], 90, [])


def test_display_names_get_the_same_check(conn, keyring):
    with pytest.raises(ValidationError):
        auth.create_user(conn, keyring, None, "eve", "Admin‮", "viewer", PASSWORD)


@pytest.mark.parametrize("fine", ["Café ☕", "日本語のコントロール", "Line one\nLine two\tTabbed", "Dev 👩‍💻"])
def test_normal_unicode_still_works(conn, keyring, admin, owner, fine):
    readable = controls.create_control(conn, keyring, admin, "org", None, fine, fine, owner["id"], 90, [])
    assert controls.get_control(conn, readable)["title"] == fine.strip()


# ---------------------------------------------------------------- dates

@pytest.mark.parametrize("text", ["20261201", "2026-W49-1", "2026-12-1", "2026-02-30", "26-12-01", "", None])
def test_dates_must_be_exactly_yyyy_mm_dd(text):
    with pytest.raises(ValueError):
        db.parse_day(text)


def test_leap_day_is_a_valid_date():
    assert str(db.parse_day("2028-02-29")) == "2028-02-29"


def _at_utc(frozen_clock, year, month, day, hour):
    target = datetime(year, month, day, hour, tzinfo=timezone.utc)
    frozen_clock.advance(seconds=(target - frozen_clock.now).total_seconds())


def test_alaska_afternoon_can_pick_today_as_due_date(conn, keyring, admin, owner, frozen_clock):
    # 4 pm on Dec 14 in Anchorage is already Dec 15 in UTC.
    _at_utc(frozen_clock, 2026, 12, 15, 1)
    risk = risks.create_risk(conn, keyring, admin, "R", "D", owner["id"], 2, 2)
    assert plans.create_plan(conn, keyring, owner, "P", "D", "2026-12-14", owner["id"], risk_readable_id=risk)
    with pytest.raises(ValidationError):  # two days back is still "in the past"
        plans.create_plan(conn, keyring, owner, "P", "D", "2026-12-13", owner["id"], risk_readable_id=risk)


def test_new_zealand_evening_can_pick_today_as_collection_date(conn, keyring, evidence_dir, owner, control_id,
                                                               frozen_clock):
    # 11 pm on Dec 15 in Auckland is still Dec 14 in UTC.
    _at_utc(frozen_clock, 2026, 12, 14, 11)
    assert evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "x", "", "s", "",
                                 "2026-12-15", "a.png", TINY_PNG, True)
    with pytest.raises(ValidationError):
        evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "x", "", "s", "",
                              "2026-12-16", "a.png", TINY_PNG, True)


def test_exception_expiring_today_still_covers_today(conn, keyring, admin, owner, control_id, frozen_clock):
    from otterpocket import control_exceptions
    expiry = (frozen_clock.now.date() + timedelta(days=3)).isoformat()
    exc = control_exceptions.request_exception(conn, keyring, owner, control_id, "s", "j", "", expiry)
    control_exceptions.decide(conn, keyring, admin, exc, True, "ok")
    frozen_clock.advance(days=3)
    assert controls.status(conn, controls.get_control(conn, control_id)) == "Exception"
    frozen_clock.advance(days=1)
    assert controls.status(conn, controls.get_control(conn, control_id)) == "Exception expired"


# ---------------------------------------------------------------- filenames

def test_windows_paths_keep_only_the_file_name(conn, keyring, evidence_dir, owner, control_id, frozen_clock):
    readable = evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "x", "", "s", "",
                                     frozen_clock.now.date().isoformat(), "..\\..\\Users\\me\\shot.png",
                                     TINY_PNG, True)
    assert evidence.get_evidence(conn, readable)["original_filename"] == "shot.png"


@pytest.mark.parametrize("name", [".png", "a.png.exe", "a.png ", "a.", "a"])
def test_odd_file_names_are_rejected(name):
    with pytest.raises(ValidationError):
        evidence.detect_type(name, TINY_PNG)


# ---------------------------------------------------------------- deactivated owners

def test_items_of_deactivated_owners_are_flagged_for_reassignment(conn, keyring, admin, owner, control_id,
                                                                  frozen_clock):
    risk = risks.create_risk(conn, keyring, admin, "R", "D", owner["id"], 2, 2)
    plans.create_plan(conn, keyring, owner, "P", "D", (frozen_clock.now.date() + timedelta(days=9)).isoformat(),
                      owner["id"], risk_readable_id=risk)
    assert reports.items_owned_by_inactive_users(conn) == []
    auth.update_user(conn, keyring, admin["id"], owner["id"], "owner", False, False)
    kinds = sorted(i["kind"] for i in reports.items_owned_by_inactive_users(conn))
    assert kinds == ["Control", "Plan", "Risk"]


def test_deactivating_an_owner_warns_the_admin(app, conn, keyring, admin, owner, control_id):
    client = app.test_client()
    sign_in(client, conn, keyring, "alice")
    page = client.get("/admin/users")
    response = client.post("/admin/users", data={"action": "update", "user_id": owner["id"], "role": "owner",
                                                  "csrf_token": csrf_from(page)}, follow_redirects=True)
    assert b"still own" in response.data
    assert b"reassign these" in client.get("/program").data
