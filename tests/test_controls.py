"""Controls: IDs, scope, versions and status."""

import pytest

from otterpocket import assets, controls, evidence, frameworks
from otterpocket.errors import PermissionDenied, ValidationError

from .conftest import TINY_PNG


def test_org_control_gets_org_id(control_id):
    assert control_id == "CTL-ORG-0001"


def test_asset_control_gets_asset_id(conn, keyring, admin, owner):
    assets.create_asset(conn, keyring, admin, "OKTA", "Okta", "")
    asset_id = assets.list_assets(conn)[0]["id"]
    readable = controls.create_control(conn, keyring, admin, "asset", asset_id, "Admin roles", "Limited.",
                                       owner["id"], 90, [])
    assert readable == "CTL-APP-OKTA-0001"
    assert controls.get_control(conn, readable)["asset_code"] == "OKTA"


def test_asset_scope_needs_an_asset(conn, keyring, admin, owner):
    with pytest.raises(ValidationError):
        controls.create_control(conn, keyring, admin, "asset", None, "T", "D", owner["id"], 90, [])


def test_only_admins_create_controls(conn, keyring, owner):
    with pytest.raises(PermissionDenied):
        controls.create_control(conn, keyring, owner, "org", None, "T", "D", owner["id"], 90, [])


def test_owner_must_be_owner_or_admin_role(conn, keyring, admin, make_user):
    viewer = make_user("viewer")
    with pytest.raises(ValidationError):
        controls.create_control(conn, keyring, admin, "org", None, "T", "D", viewer["id"], 90, [])


def test_unknown_frequency_rejected(conn, keyring, admin, owner):
    with pytest.raises(ValidationError):
        controls.create_control(conn, keyring, admin, "org", None, "T", "D", owner["id"], 12, [])


def test_edit_creates_a_new_version_and_keeps_the_old(conn, keyring, owner, control_id):
    controls.update_control(conn, keyring, owner, control_id, "Access reviews", "Reviews by managers.", 90,
                            "Clarified who reviews")
    control = controls.get_control(conn, control_id)
    assert control["current_version"] == 2
    history = controls.versions(conn, control["id"])
    assert [v["version"] for v in history] == [2, 1]
    assert controls.get_version(conn, control["id"], 1)["description"] == "Quarterly reviews."


def test_owner_cannot_change_mappings_or_owner(conn, keyring, owner, admin, control_id):
    with pytest.raises(PermissionDenied):
        controls.update_control(conn, keyring, owner, control_id, "Access reviews", "Quarterly reviews.", 90,
                                "remap", requirement_ids=["NIST-800-53:AC-3"])
    with pytest.raises(PermissionDenied):
        controls.update_control(conn, keyring, owner, control_id, "Access reviews", "Quarterly reviews.", 90,
                                "reassign", owner_id=admin["id"])


def test_admin_remaps_and_mapping_history_is_kept(conn, keyring, admin, control_id):
    controls.update_control(conn, keyring, admin, control_id, "Access reviews", "Quarterly reviews.", 90,
                            "Add AC-6", requirement_ids=["NIST-800-53:AC-2", "NIST-800-53:AC-6"])
    control = controls.get_control(conn, control_id)
    assert controls.current_requirement_ids(conn, control["id"]) == ["NIST-800-53:AC-2", "NIST-800-53:AC-6"]
    assert "ISO-27001:A.5.15" in controls.get_version(conn, control["id"], 1)["requirement_ids_json"]


def test_only_admins_change_the_evidence_frequency(conn, keyring, owner, admin, control_id):
    # Otherwise an owner could make stale evidence look current by stretching the period.
    with pytest.raises(PermissionDenied):
        controls.update_control(conn, keyring, owner, control_id, "Access reviews", "Quarterly reviews.", 365,
                                "Annual is fine")
    controls.update_control(conn, keyring, admin, control_id, "Access reviews", "Quarterly reviews.", 365,
                            "Approved by risk committee")
    assert controls.get_control(conn, control_id)["collection_frequency_days"] == 365


def test_other_owners_cannot_edit(conn, keyring, make_user, control_id):
    stranger = make_user("owner")
    with pytest.raises(PermissionDenied):
        controls.update_control(conn, keyring, stranger, control_id, "x", "y", 90, "z")


def test_no_op_edit_is_rejected(conn, keyring, owner, control_id):
    with pytest.raises(ValidationError):
        controls.update_control(conn, keyring, owner, control_id, "Access reviews", "Quarterly reviews.", 90, "n")


def test_change_note_is_required(conn, keyring, owner, control_id):
    with pytest.raises(ValidationError):
        controls.update_control(conn, keyring, owner, control_id, "Access reviews", "Changed.", 90, "  ")


def test_retired_controls_stay_but_hide(conn, keyring, admin, control_id):
    controls.retire_control(conn, keyring, admin, control_id, "Replaced by automation")
    assert controls.list_controls(conn) == []
    assert len(controls.list_controls(conn, include_retired=True)) == 1
    assert controls.status(conn, controls.get_control(conn, control_id)) == "Retired"
    with pytest.raises(ValidationError):
        controls.update_control(conn, keyring, admin, control_id, "x", "y", 90, "z")


def test_status_moves_from_missing_to_current_to_stale(conn, keyring, owner, control_id, evidence_dir, frozen_clock):
    control = controls.get_control(conn, control_id)
    assert controls.status(conn, control) == "No evidence"
    evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "Shot", "", "Console", "",
                          frozen_clock.now.date().isoformat(), "shot.png", TINY_PNG, True)
    assert controls.status(conn, control) == "Evidence current"
    frozen_clock.advance(days=91)
    assert controls.status(conn, control) == "Evidence stale"


def test_filter_controls_by_inherited_framework(conn, control_id):
    # Mapped to NIST AC-2, so it appears under FedRAMP Moderate by inheritance.
    assert [c["readable_id"] for c in controls.list_controls(conn, framework_id="FEDRAMP-MOD")] == [control_id]
    assert controls.list_controls(conn, framework_id="HIPAA") == []


def test_framework_mappings_show_direct_and_inherited(conn, control_id):
    control = controls.get_control(conn, control_id)
    mappings = frameworks.mappings_for_control(conn, control["id"])
    names = {(m["framework"], m["how"]) for m in mappings}
    assert ("NIST SP 800-53 Rev. 5", "direct") in names
    assert ("FedRAMP Moderate", "inherited via NIST-800-53") in names
    assert ("DoD Impact Level 5", "inherited via NIST-800-53") in names
