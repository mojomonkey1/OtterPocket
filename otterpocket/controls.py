"""Controls: create, edit (with version history), retire, and work out status.

Every function that changes something takes the signed-in `actor` (a user
row) and checks permission itself, so the web layer can't forget to.
"""

import json
from datetime import timedelta

from . import audit_log, frameworks, ids, permissions
from .db import new_uuid, parse_day, today, transaction, utc_now_text
from .errors import NotFound, PermissionDenied, ValidationError

# How often fresh evidence is needed. Evidence older than this is "stale".
FREQUENCIES = {
    7: "Continuous (checked weekly)",
    30: "Monthly",
    90: "Quarterly",
    182: "Semi-annual",
    365: "Annual",
}

MAX_TITLE = 200
MAX_DESCRIPTION = 5000
MAX_NOTE = 1000


# Characters that are invisible or flip text direction. They can make text
# display differently from what's stored, e.g. "Safe <U+202E>EXE.gnp" shows as
# "Safe png.EXE". Ordinary emoji (including ones joined with U+200D) are fine.
INVISIBLE_OR_DIRECTIONAL = set("\u200b\u200e\u200f\u061c\u2060\ufeff"
                               "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def check_text(value, label, max_length, required=True):
    value = (value or "").strip()
    if required and not value:
        raise ValidationError(f"{label} is required.")
    if len(value) > max_length:
        raise ValidationError(f"{label} must be at most {max_length} characters.")
    for ch in value:
        control = ord(ch) < 32 and ch not in "\t\n\r" or 0x7f <= ord(ch) <= 0x9f
        if control or ch in INVISIBLE_OR_DIRECTIONAL:
            raise ValidationError(f"{label} contains a hidden or control character (U+{ord(ch):04X}).")
    return value


def check_assignable_owner(conn, owner_id):
    user = conn.execute("SELECT role, active FROM users WHERE id = ?", (owner_id,)).fetchone()
    if user is None or not user["active"] or user["role"] not in permissions.ASSIGNABLE_ROLES:
        raise ValidationError("The owner must be an active user with the Owner or Admin role.")


def _check_frequency(frequency_days):
    try:
        frequency_days = int(frequency_days)
    except (TypeError, ValueError):
        raise ValidationError("Choose a collection frequency.")
    if frequency_days not in FREQUENCIES:
        raise ValidationError("Choose a collection frequency.")
    return frequency_days


# ---------------------------------------------------------------- create

def create_control(conn, keyring, actor, scope, asset_id, title, description,
                   owner_id, frequency_days, requirement_ids):
    if not permissions.can_manage_library(actor):
        raise PermissionDenied()
    title = check_text(title, "Title", MAX_TITLE)
    description = check_text(description, "Description", MAX_DESCRIPTION)
    frequency_days = _check_frequency(frequency_days)
    check_assignable_owner(conn, owner_id)
    requirement_ids = frameworks.check_requirement_ids(conn, requirement_ids)

    if scope == "org":
        asset_id, asset_code = None, None
    elif scope == "asset":
        asset = conn.execute("SELECT * FROM assets WHERE id = ? AND retired = 0", (asset_id,)).fetchone()
        if asset is None:
            raise ValidationError("Choose the tool, app or product this control is specific to.")
        asset_code = asset["code"]
    else:
        raise ValidationError("Choose whether this control is organization-wide or specific to an asset.")

    control_id = new_uuid()
    now = utc_now_text()
    with transaction(conn):
        readable_id = ids.next_id(conn, ids.control_prefix(scope, asset_code))
        conn.execute(
            "INSERT INTO controls (id, readable_id, scope, asset_id, current_version, created_at) "
            "VALUES (?, ?, ?, ?, 1, ?)", (control_id, readable_id, scope, asset_id, now))
        _insert_version(conn, control_id, 1, title, description, owner_id, frequency_days,
                        requirement_ids, "Created", actor["id"], now)
        _replace_mappings(conn, control_id, requirement_ids)
        audit_log.record(conn, keyring, actor["id"], "control.created", "control", control_id,
                         {"readable_id": readable_id, "title": title, "owner_id": owner_id,
                          "requirements": requirement_ids})
    return readable_id


def _insert_version(conn, control_id, version, title, description, owner_id, frequency_days,
                    requirement_ids, change_note, changed_by, changed_at):
    conn.execute(
        "INSERT INTO control_versions (control_id, version, title, description, owner_id, "
        "collection_frequency_days, requirement_ids_json, change_note, changed_by, changed_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (control_id, version, title, description, owner_id, frequency_days,
         json.dumps(requirement_ids), change_note, changed_by, changed_at))


def _replace_mappings(conn, control_id, requirement_ids):
    conn.execute("DELETE FROM control_mappings WHERE control_id = ?", (control_id,))
    for requirement_id in requirement_ids:
        conn.execute("INSERT INTO control_mappings (control_id, requirement_id) VALUES (?, ?)",
                     (control_id, requirement_id))


# ---------------------------------------------------------------- read

_CONTROL_SELECT = (
    "SELECT c.*, v.title, v.description, v.owner_id, v.collection_frequency_days, "
    "v.changed_at AS updated_at, u.display_name AS owner_name, a.code AS asset_code, a.name AS asset_name "
    "FROM controls c "
    "JOIN control_versions v ON v.control_id = c.id AND v.version = c.current_version "
    "JOIN users u ON u.id = v.owner_id "
    "LEFT JOIN assets a ON a.id = c.asset_id ")


def get_control(conn, readable_id):
    row = conn.execute(_CONTROL_SELECT + "WHERE c.readable_id = ?", (readable_id,)).fetchone()
    if row is None:
        raise NotFound()
    return row


def get_control_by_id(conn, control_id):
    row = conn.execute(_CONTROL_SELECT + "WHERE c.id = ?", (control_id,)).fetchone()
    if row is None:
        raise NotFound()
    return row


def list_controls(conn, include_retired=False, owner_id=None, framework_id=None, scope=None):
    sql = _CONTROL_SELECT + "WHERE 1 = 1 "
    params = []
    if not include_retired:
        sql += "AND c.retired = 0 "
    if owner_id:
        sql += "AND v.owner_id = ? "
        params.append(owner_id)
    if scope in ("org", "asset"):
        sql += "AND c.scope = ? "
        params.append(scope)
    if framework_id:
        # Direct mapping to this framework, or inherited through a baseline.
        sql += ("AND c.id IN (SELECT m.control_id FROM control_mappings m "
                "JOIN requirements r ON r.id = m.requirement_id WHERE r.framework_id = ? "
                "UNION SELECT m.control_id FROM control_mappings m "
                "JOIN baseline_members b ON b.requirement_id = m.requirement_id WHERE b.baseline_id = ?) ")
        params += [framework_id, framework_id]
    return conn.execute(sql + "ORDER BY c.readable_id", params).fetchall()


def versions(conn, control_id):
    return conn.execute(
        "SELECT v.*, o.display_name AS owner_name, c.display_name AS changed_by_name "
        "FROM control_versions v JOIN users o ON o.id = v.owner_id JOIN users c ON c.id = v.changed_by "
        "WHERE v.control_id = ? ORDER BY v.version DESC", (control_id,)).fetchall()


def get_version(conn, control_id, version):
    row = conn.execute(
        "SELECT v.*, o.display_name AS owner_name, c.display_name AS changed_by_name "
        "FROM control_versions v JOIN users o ON o.id = v.owner_id JOIN users c ON c.id = v.changed_by "
        "WHERE v.control_id = ? AND v.version = ?", (control_id, version)).fetchone()
    if row is None:
        raise NotFound()
    return row


def current_requirement_ids(conn, control_id):
    return [r["requirement_id"] for r in conn.execute(
        "SELECT requirement_id FROM control_mappings WHERE control_id = ? ORDER BY requirement_id",
        (control_id,))]


# ---------------------------------------------------------------- update

def update_control(conn, keyring, actor, readable_id, title, description, frequency_days, change_note,
                   owner_id=None, requirement_ids=None):
    """Save an edit as a new version.

    Owners may change the wording. Only admins may change the collection
    frequency, the owner or the framework mappings. (Otherwise an owner could
    make stale evidence look current by stretching the frequency.)
    """
    control = get_control(conn, readable_id)
    if control["retired"]:
        raise ValidationError("Retired controls can't be edited.")
    if not permissions.can_edit_control(actor, control["owner_id"]):
        raise PermissionDenied()

    title = check_text(title, "Title", MAX_TITLE)
    description = check_text(description, "Description", MAX_DESCRIPTION)
    frequency_days = _check_frequency(frequency_days)
    change_note = check_text(change_note, "Change note", MAX_NOTE)

    if frequency_days != control["collection_frequency_days"] and not permissions.can_manage_library(actor):
        raise PermissionDenied()
    current_reqs = current_requirement_ids(conn, control["id"])
    new_owner = control["owner_id"]
    new_reqs = current_reqs
    if owner_id is not None and owner_id != control["owner_id"]:
        if not permissions.can_manage_library(actor):
            raise PermissionDenied()
        check_assignable_owner(conn, owner_id)
        new_owner = owner_id
    if requirement_ids is not None:
        cleaned = frameworks.check_requirement_ids(conn, requirement_ids)
        if cleaned != current_reqs:
            if not permissions.can_manage_library(actor):
                raise PermissionDenied()
            new_reqs = cleaned

    unchanged = (title == control["title"] and description == control["description"]
                 and frequency_days == control["collection_frequency_days"]
                 and new_owner == control["owner_id"] and new_reqs == current_reqs)
    if unchanged:
        raise ValidationError("Nothing changed, so no new version was saved.")

    new_version = control["current_version"] + 1
    with transaction(conn):
        # Guard against two people saving at once: only bump if nobody else did.
        cursor = conn.execute("UPDATE controls SET current_version = ? WHERE id = ? AND current_version = ?",
                              (new_version, control["id"], control["current_version"]))
        if cursor.rowcount != 1:
            raise ValidationError("Someone else edited this control just now. Reload and try again.")
        _insert_version(conn, control["id"], new_version, title, description, new_owner, frequency_days,
                        new_reqs, change_note, actor["id"], utc_now_text())
        if new_reqs != current_reqs:
            _replace_mappings(conn, control["id"], new_reqs)
        audit_log.record(conn, keyring, actor["id"], "control.updated", "control", control["id"], {
            "readable_id": readable_id, "version": new_version, "change_note": change_note,
            "owner_changed": new_owner != control["owner_id"],
            "mappings_changed": new_reqs != current_reqs,
        })
    return new_version


def retire_control(conn, keyring, actor, readable_id, reason):
    if not permissions.can_manage_library(actor):
        raise PermissionDenied()
    control = get_control(conn, readable_id)
    reason = check_text(reason, "Reason", MAX_NOTE)
    with transaction(conn):
        if conn.execute("UPDATE controls SET retired = 1 WHERE id = ? AND retired = 0",
                        (control["id"],)).rowcount != 1:
            raise ValidationError("That control is already retired.")
        audit_log.record(conn, keyring, actor["id"], "control.retired", "control", control["id"],
                         {"readable_id": readable_id, "reason": reason})


# ---------------------------------------------------------------- status

def evidence_state(conn, control):
    """'current', 'stale' or 'missing', plus the newest current evidence row."""
    newest = conn.execute(
        "SELECT e.* FROM evidence e WHERE e.control_id = ? "
        "AND e.id NOT IN (SELECT evidence_id FROM evidence_retirements) "
        "AND e.id NOT IN (SELECT supersedes_id FROM evidence WHERE supersedes_id IS NOT NULL) "
        "ORDER BY e.collected_at DESC LIMIT 1", (control["id"],)).fetchone()
    if newest is None:
        return "missing", None
    if is_stale(newest["collected_at"], control["collection_frequency_days"]):
        return "stale", newest
    return "current", newest


def is_stale(collected_at, frequency_days):
    return parse_day(collected_at[:10]) + timedelta(days=frequency_days) < today()


def exception_state(conn, control_id):
    """'active' if an approved exception covers today, 'expired' if the latest
    approved one has run out, otherwise None."""
    latest = conn.execute(
        "SELECT * FROM exceptions WHERE control_id = ? AND status = 'approved' "
        "ORDER BY expires_on DESC LIMIT 1", (control_id,)).fetchone()
    if latest is None:
        return None, None
    if parse_day(latest["expires_on"]) >= today():
        return "active", latest
    return "expired", latest


def status(conn, control):
    """A single label for one control (used on detail pages)."""
    exc, _ = exception_state(conn, control["id"])
    state, _ = evidence_state(conn, control)
    return _label(control["retired"], exc, state)


def _label(retired, exception, evidence):
    """The one place that turns the facts into a status label."""
    if retired:
        return "Retired"
    if exception == "active":
        return "Exception"
    if exception == "expired" and evidence != "current":
        return "Exception expired"
    return {"current": "Evidence current", "stale": "Evidence stale", "missing": "No evidence"}[evidence]


def all_statuses(conn):
    """Status labels for EVERY control, worked out in three queries.

    Pages that list many controls use this instead of calling status() once
    per control, which used to make big libraries painfully slow.
    Returns {control_id: label}.
    """
    newest = {row["control_id"]: row["newest"] for row in conn.execute(
        "SELECT control_id, MAX(collected_at) AS newest FROM evidence "
        "WHERE id NOT IN (SELECT evidence_id FROM evidence_retirements) "
        "AND id NOT IN (SELECT supersedes_id FROM evidence WHERE supersedes_id IS NOT NULL) "
        "GROUP BY control_id")}
    latest_exception = {row["control_id"]: row["expires_on"] for row in conn.execute(
        "SELECT control_id, MAX(expires_on) AS expires_on FROM exceptions "
        "WHERE status = 'approved' GROUP BY control_id")}
    labels = {}
    for control in list_controls(conn, include_retired=True):
        collected = newest.get(control["id"])
        if collected is None:
            evidence = "missing"
        elif is_stale(collected, control["collection_frequency_days"]):
            evidence = "stale"
        else:
            evidence = "current"
        expires = latest_exception.get(control["id"])
        exception = None if expires is None else ("active" if parse_day(expires) >= today() else "expired")
        labels[control["id"]] = _label(control["retired"], exception, evidence)
    return labels
