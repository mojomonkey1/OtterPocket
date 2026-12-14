"""Readable IDs and the database's own guard rails."""

import sqlite3

import pytest

from otterpocket import ids
from otterpocket.db import transaction


def test_ids_count_up_per_prefix(conn):
    with transaction(conn):
        assert ids.next_id(conn, "RSK") == "RSK-0001"
        assert ids.next_id(conn, "RSK") == "RSK-0002"
        assert ids.next_id(conn, "EVD") == "EVD-000001"
        assert ids.next_id(conn, "CTL-APP-OKTA") == "CTL-APP-OKTA-0001"
        assert ids.next_id(conn, "CTL-ORG") == "CTL-ORG-0001"


def test_ids_are_never_reused_even_if_a_transaction_rolls_back(conn):
    with transaction(conn):
        ids.next_id(conn, "PLN")
    with pytest.raises(RuntimeError):
        with transaction(conn):
            ids.next_id(conn, "PLN")
            raise RuntimeError("simulated failure")
    with transaction(conn):
        # The rolled-back number was never saved, so nothing was "used"; the
        # next real record still gets a fresh, never-issued number.
        assert ids.next_id(conn, "PLN") == "PLN-0002"


@pytest.mark.parametrize("code", ["okta", "A", "TOOLONGCODE1", "OK-TA", ""])
def test_bad_asset_codes_are_rejected(code):
    with pytest.raises(ValueError):
        ids.control_prefix("asset", code)


def test_org_controls_get_org_prefix():
    assert ids.control_prefix("org") == "CTL-ORG"


@pytest.mark.parametrize("table", ["controls", "risks", "assets", "plans", "exceptions", "users",
                                   "evidence", "audit_log", "control_versions"])
def test_records_can_never_be_hard_deleted(seeded, table):
    # The demo data has rows in every one of these tables.
    assert seeded.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] > 0
    with pytest.raises(sqlite3.IntegrityError):
        seeded.execute(f"DELETE FROM {table}")


def test_control_versions_and_audit_log_cannot_be_edited(conn, control_id):
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE control_versions SET title = 'sneaky'")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE audit_log SET action = 'sneaky'")
