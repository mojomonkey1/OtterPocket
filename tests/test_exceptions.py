"""Exceptions: separation of duties, 12-month limit, expiry."""

import sqlite3
from datetime import timedelta

import pytest

from otterpocket import control_exceptions as exc
from otterpocket import controls
from otterpocket.errors import PermissionDenied, ValidationError


def _day(frozen_clock, days):
    return (frozen_clock.now.date() + timedelta(days=days)).isoformat()


@pytest.fixture
def request_id(conn, keyring, owner, control_id, frozen_clock):
    return exc.request_exception(conn, keyring, owner, control_id, "Legacy app", "Can't support SSO yet.",
                                 "IP allow-list", _day(frozen_clock, 60))


def test_request_and_approve(conn, keyring, admin, request_id, control_id):
    assert request_id == "EXC-0001"
    exc.decide(conn, keyring, admin, request_id, True, "OK for 60 days")
    record = exc.get_exception(conn, request_id)
    assert record["status"] == "approved" and record["decided_by"] == admin["id"]
    assert controls.status(conn, controls.get_control(conn, control_id)) == "Exception"


def test_admin_cannot_approve_own_request(conn, keyring, admin, control_id, frozen_clock):
    own = exc.request_exception(conn, keyring, admin, control_id, "s", "j", "", _day(frozen_clock, 30))
    with pytest.raises(PermissionDenied):
        exc.decide(conn, keyring, admin, own, True, "self-approval")


def test_database_also_blocks_self_approval(conn, keyring, admin, control_id, frozen_clock):
    own = exc.request_exception(conn, keyring, admin, control_id, "s", "j", "", _day(frozen_clock, 30))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE exceptions SET decided_by = requested_by WHERE readable_id = ?", (own,))


def test_owners_cannot_decide(conn, keyring, make_user, request_id):
    with pytest.raises(PermissionDenied):
        exc.decide(conn, keyring, make_user("owner"), request_id, True, "x")


def test_decisions_are_final(conn, keyring, admin, request_id):
    exc.decide(conn, keyring, admin, request_id, False, "Not enough compensating controls")
    with pytest.raises(ValidationError):
        exc.decide(conn, keyring, admin, request_id, True, "changed my mind")


@pytest.mark.parametrize("days", [-1, -5, 367])
def test_expiry_must_be_within_12_months(conn, keyring, owner, control_id, frozen_clock, days):
    with pytest.raises(ValidationError):
        exc.request_exception(conn, keyring, owner, control_id, "s", "j", "", _day(frozen_clock, days))


def test_expired_exception_flags_the_control(conn, keyring, admin, request_id, control_id, frozen_clock):
    exc.decide(conn, keyring, admin, request_id, True, "ok")
    frozen_clock.advance(days=61)
    control = controls.get_control(conn, control_id)
    assert controls.status(conn, control) == "Exception expired"
    assert exc.get_exception(conn, request_id)["expired"]
    assert [x["readable_id"] for x in exc.expired(conn)] == [request_id]


def test_expiring_soon_list(conn, keyring, admin, request_id, frozen_clock):
    exc.decide(conn, keyring, admin, request_id, True, "ok")
    assert exc.expiring_within(conn, 30) == []
    frozen_clock.advance(days=40)
    assert [x["readable_id"] for x in exc.expiring_within(conn, 30)] == [request_id]


def test_strangers_cannot_request(conn, keyring, make_user, control_id, frozen_clock):
    with pytest.raises(PermissionDenied):
        exc.request_exception(conn, keyring, make_user("owner"), control_id, "s", "j", "", _day(frozen_clock, 30))
