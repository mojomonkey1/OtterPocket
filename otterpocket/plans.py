"""Mitigation plans: who will fix what, by when.

A plan belongs to a risk, or to a control that isn't working yet.
Owners update the status of their own plans. Only GRC admins move due
dates, and every move needs a reason, so deadlines can't quietly slide.
"""

from datetime import timedelta

from . import audit_log, ids, permissions
from .controls import MAX_DESCRIPTION, MAX_NOTE, MAX_TITLE, check_assignable_owner, check_text, get_control
from .db import TIMEZONE_GRACE, new_uuid, parse_day, today, transaction, utc_now_text
from .errors import NotFound, PermissionDenied, ValidationError
from .risks import get_risk

STATUSES = {"open": "Open", "in_progress": "In progress", "done": "Done"}
OWNER_MAX_DAYS = 180  # owners can't park a plan years out; admins can set longer dates


def _check_due_date(value):
    try:
        due = parse_day((value or "").strip())
    except ValueError:
        raise ValidationError("Enter a due date (YYYY-MM-DD).")
    if due < today() - TIMEZONE_GRACE:
        raise ValidationError("The due date can't be in the past.")
    return due.isoformat()


def create_plan(conn, keyring, actor, title, description, due_date, owner_id,
                risk_readable_id=None, control_readable_id=None):
    if bool(risk_readable_id) == bool(control_readable_id):
        raise ValidationError("A plan belongs to exactly one risk or one control.")
    if risk_readable_id:
        parent = get_risk(conn, risk_readable_id)
        risk_id, control_id = parent["id"], None
    else:
        parent = get_control(conn, control_readable_id)
        risk_id, control_id = None, parent["id"]
    if not permissions.can_create_plan(actor, parent["owner_id"]):
        raise PermissionDenied()
    if parent["retired"]:
        raise ValidationError("You can't add a plan to a retired risk or control.")
    if not permissions.is_admin(actor):
        owner_id = actor["id"]  # owners can only create plans for themselves
    check_assignable_owner(conn, owner_id)
    title = check_text(title, "Title", MAX_TITLE)
    description = check_text(description, "Description", MAX_DESCRIPTION)
    due_date = _check_due_date(due_date)
    if not permissions.is_admin(actor) and parse_day(due_date) > today() + timedelta(days=OWNER_MAX_DAYS):
        raise ValidationError(f"Plans can be due at most {OWNER_MAX_DAYS} days out. Ask a GRC admin for longer.")

    plan_id = new_uuid()
    with transaction(conn):
        readable_id = ids.next_id(conn, "PLN")
        conn.execute(
            "INSERT INTO plans (id, readable_id, title, description, owner_id, due_date, status, risk_id, "
            "control_id, created_at) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)",
            (plan_id, readable_id, title, description, owner_id, due_date, risk_id, control_id, utc_now_text()))
        audit_log.record(conn, keyring, actor["id"], "plan.created", "plan", plan_id, {
            "readable_id": readable_id, "due_date": due_date, "owner_id": owner_id,
            "risk": risk_readable_id, "control": control_readable_id})
    return readable_id


_PLAN_SELECT = (
    "SELECT p.*, u.display_name AS owner_name, r.readable_id AS risk_readable_id, "
    "c.readable_id AS control_readable_id, "
    "(p.status <> 'done' AND p.due_date < ?) AS overdue "
    "FROM plans p JOIN users u ON u.id = p.owner_id "
    "LEFT JOIN risks r ON r.id = p.risk_id LEFT JOIN controls c ON c.id = p.control_id ")


def get_plan(conn, readable_id):
    row = conn.execute(_PLAN_SELECT + "WHERE p.readable_id = ?", (today().isoformat(), readable_id)).fetchone()
    if row is None:
        raise NotFound()
    return row


def list_plans(conn, owner_id=None, open_only=False, risk_id=None, control_id=None):
    sql = _PLAN_SELECT + "WHERE 1 = 1 "
    params = [today().isoformat()]
    for column, value in (("p.owner_id", owner_id), ("p.risk_id", risk_id), ("p.control_id", control_id)):
        if value:
            sql += f"AND {column} = ? "  # column names are fixed above, never user input
            params.append(value)
    if open_only:
        sql += "AND p.status <> 'done' "
    return conn.execute(sql + "ORDER BY p.due_date, p.readable_id", params).fetchall()


def update_status(conn, keyring, actor, readable_id, new_status, note):
    plan = get_plan(conn, readable_id)
    if not permissions.can_update_plan_status(actor, plan["owner_id"]):
        raise PermissionDenied()
    if new_status not in STATUSES:
        raise ValidationError("Unknown status.")
    note = check_text(note, "Note", MAX_NOTE)
    completed_at = utc_now_text() if new_status == "done" else None
    with transaction(conn):
        conn.execute("UPDATE plans SET status = ?, completed_at = ? WHERE id = ?",
                     (new_status, completed_at, plan["id"]))
        audit_log.record(conn, keyring, actor["id"], "plan.status_changed", "plan", plan["id"], {
            "readable_id": readable_id, "from": plan["status"], "to": new_status, "note": note})


def change_due_date(conn, keyring, actor, readable_id, new_due_date, reason):
    if not permissions.can_change_plan_due_date(actor):
        raise PermissionDenied()
    plan = get_plan(conn, readable_id)
    new_due_date = _check_due_date(new_due_date)
    reason = check_text(reason, "Reason", MAX_NOTE)
    with transaction(conn):
        conn.execute("UPDATE plans SET due_date = ? WHERE id = ?", (new_due_date, plan["id"]))
        audit_log.record(conn, keyring, actor["id"], "plan.due_date_changed", "plan", plan["id"], {
            "readable_id": readable_id, "from": plan["due_date"], "to": new_due_date, "reason": reason})
