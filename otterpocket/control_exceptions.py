"""Exceptions: approved, time-limited permission for a control not to be met.

Rules:
  * Owners request exceptions on their own controls (admins on any).
  * Only a GRC admin decides, and never on their own request. The database
    enforces this too (see the CHECK in schema.sql).
  * Every exception expires, at most 12 months out. When it expires, the
    control shows up as flagged again.
"""

from datetime import timedelta

from . import audit_log, ids, permissions
from .controls import MAX_DESCRIPTION, MAX_NOTE, check_text, get_control
from .db import TIMEZONE_GRACE, new_uuid, parse_day, today, transaction, utc_now_text
from .errors import NotFound, PermissionDenied, ValidationError

MAX_LENGTH = timedelta(days=365)


def request_exception(conn, keyring, actor, control_readable_id, scope_note, justification,
                      compensating_controls, expires_on):
    control = get_control(conn, control_readable_id)
    if control["retired"]:
        raise ValidationError("Retired controls don't need exceptions.")
    if not permissions.can_request_exception(actor, control["owner_id"]):
        raise PermissionDenied()
    scope_note = check_text(scope_note, "Scope", MAX_NOTE)
    justification = check_text(justification, "Justification", MAX_DESCRIPTION)
    compensating_controls = check_text(compensating_controls, "Compensating controls", MAX_DESCRIPTION,
                                       required=False)
    try:
        expiry = parse_day((expires_on or "").strip())
    except ValueError:
        raise ValidationError("Enter an expiry date (YYYY-MM-DD).")
    if expiry < today():
        raise ValidationError("The expiry date must be in the future.")
    if expiry > today() + MAX_LENGTH + TIMEZONE_GRACE:
        raise ValidationError("Exceptions can last at most 12 months.")

    exception_id = new_uuid()
    with transaction(conn):
        readable_id = ids.next_id(conn, "EXC")
        conn.execute(
            "INSERT INTO exceptions (id, readable_id, control_id, scope_note, justification, "
            "compensating_controls, expires_on, status, requested_by, requested_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'requested', ?, ?)",
            (exception_id, readable_id, control["id"], scope_note, justification, compensating_controls,
             expiry.isoformat(), actor["id"], utc_now_text()))
        audit_log.record(conn, keyring, actor["id"], "exception.requested", "exception", exception_id, {
            "readable_id": readable_id, "control": control_readable_id, "expires_on": expiry.isoformat()})
    return readable_id


_EXC_SELECT = (
    "SELECT x.*, c.readable_id AS control_readable_id, req.display_name AS requested_by_name, "
    "dec.display_name AS decided_by_name, "
    "(x.status = 'approved' AND x.expires_on < ?) AS expired "
    "FROM exceptions x JOIN controls c ON c.id = x.control_id "
    "JOIN users req ON req.id = x.requested_by LEFT JOIN users dec ON dec.id = x.decided_by ")


def get_exception(conn, readable_id):
    row = conn.execute(_EXC_SELECT + "WHERE x.readable_id = ?", (today().isoformat(), readable_id)).fetchone()
    if row is None:
        raise NotFound()
    return row


def list_exceptions(conn, control_id=None, status=None):
    sql = _EXC_SELECT + "WHERE 1 = 1 "
    params = [today().isoformat()]
    if control_id:
        sql += "AND x.control_id = ? "
        params.append(control_id)
    if status:
        sql += "AND x.status = ? "
        params.append(status)
    return conn.execute(sql + "ORDER BY x.requested_at DESC", params).fetchall()


def decide(conn, keyring, actor, readable_id, approve, note):
    exception = get_exception(conn, readable_id)
    if not permissions.can_decide_exception(actor, exception["requested_by"]):
        raise PermissionDenied()
    if exception["status"] != "requested":
        raise ValidationError("This exception has already been decided.")
    if approve and get_control(conn, exception["control_readable_id"])["retired"]:
        raise ValidationError("The control has been retired, so this request can only be rejected.")
    note = check_text(note, "Decision note", MAX_NOTE)
    new_status = "approved" if approve else "rejected"
    with transaction(conn):
        cursor = conn.execute("UPDATE exceptions SET status = ?, decided_by = ?, decided_at = ?, decision_note = ? "
                              "WHERE id = ? AND status = 'requested'",
                              (new_status, actor["id"], utc_now_text(), note, exception["id"]))
        if cursor.rowcount != 1:
            # Another admin decided at the same moment. Raising here undoes this
            # transaction, so no audit entry is written for a decision that didn't happen.
            raise ValidationError("This exception has already been decided.")
        audit_log.record(conn, keyring, actor["id"], f"exception.{new_status}", "exception", exception["id"],
                         {"readable_id": readable_id, "note": note})


def expiring_within(conn, days):
    """Approved exceptions that run out in the next `days` days."""
    start, end = today().isoformat(), (today() + timedelta(days=days)).isoformat()
    return conn.execute(_EXC_SELECT + "WHERE x.status = 'approved' AND x.expires_on BETWEEN ? AND ? "
                        "ORDER BY x.expires_on", (start, start, end)).fetchall()


def expired(conn):
    """Approved exceptions that have run out (most recent per control only
    matters for status, but every expired one is listed here)."""
    now = today().isoformat()
    return conn.execute(_EXC_SELECT + "WHERE x.status = 'approved' AND x.expires_on < ? "
                        "ORDER BY x.expires_on DESC", (now, now)).fetchall()
