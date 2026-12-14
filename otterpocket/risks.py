"""Risks, and which controls mitigate them (many-to-many)."""

from . import audit_log, ids, permissions
from .controls import MAX_DESCRIPTION, MAX_NOTE, MAX_TITLE, check_assignable_owner, check_text, get_control
from .db import new_uuid, transaction, utc_now_text
from .errors import NotFound, PermissionDenied, ValidationError


def _check_score(value, label):
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"{label} must be 1-5.")
    if not 1 <= value <= 5:
        raise ValidationError(f"{label} must be 1-5.")
    return value


def create_risk(conn, keyring, actor, title, description, owner_id, likelihood, impact):
    if not permissions.can_manage_library(actor):
        raise PermissionDenied()
    title = check_text(title, "Title", MAX_TITLE)
    description = check_text(description, "Description", MAX_DESCRIPTION)
    likelihood = _check_score(likelihood, "Likelihood")
    impact = _check_score(impact, "Impact")
    check_assignable_owner(conn, owner_id)
    risk_id = new_uuid()
    with transaction(conn):
        readable_id = ids.next_id(conn, "RSK")
        conn.execute(
            "INSERT INTO risks (id, readable_id, title, description, owner_id, likelihood, impact, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (risk_id, readable_id, title, description, owner_id, likelihood, impact, utc_now_text()))
        audit_log.record(conn, keyring, actor["id"], "risk.created", "risk", risk_id,
                         {"readable_id": readable_id, "title": title, "owner_id": owner_id})
    return readable_id


_RISK_SELECT = ("SELECT r.*, u.display_name AS owner_name, (r.likelihood * r.impact) AS score "
                "FROM risks r JOIN users u ON u.id = r.owner_id ")


def get_risk(conn, readable_id):
    row = conn.execute(_RISK_SELECT + "WHERE r.readable_id = ?", (readable_id,)).fetchone()
    if row is None:
        raise NotFound()
    return row


def list_risks(conn, include_retired=False, owner_id=None):
    sql = _RISK_SELECT + "WHERE 1 = 1 "
    params = []
    if not include_retired:
        sql += "AND r.retired = 0 "
    if owner_id:
        sql += "AND r.owner_id = ? "
        params.append(owner_id)
    return conn.execute(sql + "ORDER BY score DESC, r.readable_id", params).fetchall()


def update_risk(conn, keyring, actor, readable_id, title, description, likelihood, impact, owner_id=None):
    risk = get_risk(conn, readable_id)
    if risk["retired"]:
        raise ValidationError("Retired risks can't be edited.")
    if not permissions.can_edit_risk(actor, risk["owner_id"]):
        raise PermissionDenied()
    title = check_text(title, "Title", MAX_TITLE)
    description = check_text(description, "Description", MAX_DESCRIPTION)
    likelihood = _check_score(likelihood, "Likelihood")
    impact = _check_score(impact, "Impact")
    new_owner = risk["owner_id"]
    if owner_id and owner_id != risk["owner_id"]:
        if not permissions.can_manage_library(actor):
            raise PermissionDenied()
        check_assignable_owner(conn, owner_id)
        new_owner = owner_id
    with transaction(conn):
        conn.execute("UPDATE risks SET title = ?, description = ?, likelihood = ?, impact = ?, owner_id = ? "
                     "WHERE id = ?", (title, description, likelihood, impact, new_owner, risk["id"]))
        # Risks keep their history in the audit log: before and after values.
        audit_log.record(conn, keyring, actor["id"], "risk.updated", "risk", risk["id"], {
            "readable_id": readable_id,
            "before": {k: risk[k] for k in ("title", "description", "likelihood", "impact", "owner_id")},
            "after": {"title": title, "description": description, "likelihood": likelihood,
                      "impact": impact, "owner_id": new_owner},
        })


def retire_risk(conn, keyring, actor, readable_id, reason):
    if not permissions.can_manage_library(actor):
        raise PermissionDenied()
    risk = get_risk(conn, readable_id)
    reason = check_text(reason, "Reason", MAX_NOTE)
    with transaction(conn):
        if conn.execute("UPDATE risks SET retired = 1 WHERE id = ? AND retired = 0", (risk["id"],)).rowcount != 1:
            raise ValidationError("That risk is already retired.")
        audit_log.record(conn, keyring, actor["id"], "risk.retired", "risk", risk["id"],
                         {"readable_id": readable_id, "reason": reason})


# ---------------------------------------------------------------- links to controls

def link_control(conn, keyring, actor, risk_readable_id, control_readable_id):
    if not permissions.can_manage_library(actor):
        raise PermissionDenied()
    risk = get_risk(conn, risk_readable_id)
    control = get_control(conn, control_readable_id)
    if risk["retired"] or control["retired"]:
        raise ValidationError("Retired risks and controls can't be linked.")
    with transaction(conn):
        if conn.execute("SELECT 1 FROM risk_controls WHERE risk_id = ? AND control_id = ?",
                        (risk["id"], control["id"])).fetchone():
            raise ValidationError("That control is already linked.")
        conn.execute("INSERT INTO risk_controls (risk_id, control_id) VALUES (?, ?)", (risk["id"], control["id"]))
        audit_log.record(conn, keyring, actor["id"], "risk.control_linked", "risk", risk["id"],
                         {"risk": risk_readable_id, "control": control_readable_id})


def unlink_control(conn, keyring, actor, risk_readable_id, control_readable_id):
    if not permissions.can_manage_library(actor):
        raise PermissionDenied()
    risk = get_risk(conn, risk_readable_id)
    control = get_control(conn, control_readable_id)
    with transaction(conn):
        conn.execute("DELETE FROM risk_controls WHERE risk_id = ? AND control_id = ?", (risk["id"], control["id"]))
        audit_log.record(conn, keyring, actor["id"], "risk.control_unlinked", "risk", risk["id"],
                         {"risk": risk_readable_id, "control": control_readable_id})


def controls_for_risk(conn, risk_id):
    return [r["readable_id"] for r in conn.execute(
        "SELECT c.readable_id FROM risk_controls rc JOIN controls c ON c.id = rc.control_id "
        "WHERE rc.risk_id = ? ORDER BY c.readable_id", (risk_id,))]


def risks_for_control(conn, control_id):
    return conn.execute(
        "SELECT r.readable_id, r.title FROM risk_controls rc JOIN risks r ON r.id = rc.risk_id "
        "WHERE rc.control_id = ? ORDER BY r.readable_id", (control_id,)).fetchall()
