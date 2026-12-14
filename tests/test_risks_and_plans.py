"""Risks, risk-control links, and mitigation plans."""

from datetime import timedelta

import pytest

from otterpocket import controls, plans, risks
from otterpocket.errors import PermissionDenied, ValidationError


@pytest.fixture
def risk_id(conn, keyring, admin, owner):
    return risks.create_risk(conn, keyring, admin, "Phishing", "Creds get phished.", owner["id"], 4, 5)


def test_risk_ids_and_score(conn, risk_id):
    risk = risks.get_risk(conn, risk_id)
    assert risk_id == "RSK-0001" and risk["score"] == 20


@pytest.mark.parametrize("likelihood, impact", [(0, 3), (6, 3), ("high", 3)])
def test_scores_must_be_1_to_5(conn, keyring, admin, owner, likelihood, impact):
    with pytest.raises(ValidationError):
        risks.create_risk(conn, keyring, admin, "R", "D", owner["id"], likelihood, impact)


def test_links_work_both_ways(conn, keyring, admin, risk_id, control_id):
    risks.link_control(conn, keyring, admin, risk_id, control_id)
    risk = risks.get_risk(conn, risk_id)
    control = controls.get_control(conn, control_id)
    assert risks.controls_for_risk(conn, risk["id"]) == [control_id]
    assert [r["readable_id"] for r in risks.risks_for_control(conn, control["id"])] == [risk_id]
    with pytest.raises(ValidationError):
        risks.link_control(conn, keyring, admin, risk_id, control_id)
    risks.unlink_control(conn, keyring, admin, risk_id, control_id)
    assert risks.controls_for_risk(conn, risk["id"]) == []


def test_owner_edits_own_risk_but_cannot_reassign(conn, keyring, owner, admin, risk_id):
    risks.update_risk(conn, keyring, owner, risk_id, "Phishing", "Updated.", 3, 5)
    assert risks.get_risk(conn, risk_id)["likelihood"] == 3
    with pytest.raises(PermissionDenied):
        risks.update_risk(conn, keyring, owner, risk_id, "Phishing", "Updated.", 3, 5, owner_id=admin["id"])
    entry = conn.execute("SELECT details FROM audit_log WHERE action = 'risk.updated'").fetchone()
    assert '"likelihood":4' in entry["details"]  # the old value is kept in the history


def test_owners_cannot_create_or_retire_risks(conn, keyring, owner, risk_id):
    with pytest.raises(PermissionDenied):
        risks.create_risk(conn, keyring, owner, "R", "D", owner["id"], 1, 1)
    with pytest.raises(PermissionDenied):
        risks.retire_risk(conn, keyring, owner, risk_id, "done")


def _due(frozen_clock, days):
    return (frozen_clock.now.date() + timedelta(days=days)).isoformat()


def test_plan_belongs_to_exactly_one_parent(conn, keyring, admin, risk_id, control_id, frozen_clock):
    with pytest.raises(ValidationError):
        plans.create_plan(conn, keyring, admin, "P", "D", _due(frozen_clock, 5), admin["id"],
                          risk_readable_id=risk_id, control_readable_id=control_id)
    with pytest.raises(ValidationError):
        plans.create_plan(conn, keyring, admin, "P", "D", _due(frozen_clock, 5), admin["id"])


def test_plan_becomes_overdue(conn, keyring, owner, risk_id, frozen_clock):
    plan_id = plans.create_plan(conn, keyring, owner, "Roll out keys", "FIDO2 for all.",
                                _due(frozen_clock, 5), owner["id"], risk_readable_id=risk_id)
    assert not plans.get_plan(conn, plan_id)["overdue"]
    frozen_clock.advance(days=6)
    assert plans.get_plan(conn, plan_id)["overdue"]
    plans.update_status(conn, keyring, owner, plan_id, "done", "Finished")
    assert not plans.get_plan(conn, plan_id)["overdue"]


def test_due_date_cannot_start_in_the_past(conn, keyring, owner, risk_id, frozen_clock):
    with pytest.raises(ValidationError):
        plans.create_plan(conn, keyring, owner, "P", "D", _due(frozen_clock, -1), owner["id"],
                          risk_readable_id=risk_id)


def test_owners_always_own_the_plans_they_create(conn, keyring, owner, admin, risk_id, frozen_clock):
    plan_id = plans.create_plan(conn, keyring, owner, "P", "D", _due(frozen_clock, 5), admin["id"],
                                risk_readable_id=risk_id)
    assert plans.get_plan(conn, plan_id)["owner_id"] == owner["id"]


def test_only_admins_move_due_dates_and_must_say_why(conn, keyring, owner, admin, risk_id, frozen_clock):
    plan_id = plans.create_plan(conn, keyring, owner, "P", "D", _due(frozen_clock, 5), owner["id"],
                                risk_readable_id=risk_id)
    with pytest.raises(PermissionDenied):
        plans.change_due_date(conn, keyring, owner, plan_id, _due(frozen_clock, 50), "need more time")
    with pytest.raises(ValidationError):
        plans.change_due_date(conn, keyring, admin, plan_id, _due(frozen_clock, 50), "")
    plans.change_due_date(conn, keyring, admin, plan_id, _due(frozen_clock, 50), "Vendor delay")
    assert plans.get_plan(conn, plan_id)["due_date"] == _due(frozen_clock, 50)


def test_strangers_cannot_plan_on_or_update_others_items(conn, keyring, make_user, owner, risk_id, frozen_clock):
    stranger = make_user("owner")
    with pytest.raises(PermissionDenied):
        plans.create_plan(conn, keyring, stranger, "P", "D", _due(frozen_clock, 5), stranger["id"],
                          risk_readable_id=risk_id)
    plan_id = plans.create_plan(conn, keyring, owner, "P", "D", _due(frozen_clock, 5), owner["id"],
                                risk_readable_id=risk_id)
    with pytest.raises(PermissionDenied):
        plans.update_status(conn, keyring, stranger, plan_id, "done", "sneaky")


def test_unknown_status_rejected(conn, keyring, owner, risk_id, frozen_clock):
    plan_id = plans.create_plan(conn, keyring, owner, "P", "D", _due(frozen_clock, 5), owner["id"],
                                risk_readable_id=risk_id)
    with pytest.raises(ValidationError):
        plans.update_status(conn, keyring, owner, plan_id, "abandoned", "x")
