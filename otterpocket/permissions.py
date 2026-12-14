"""Who can do what. Every permission decision in the app is one of these
small functions, so the whole access model can be read on one screen.

Roles:
  viewer   Reads the library. Can't change anything or download raw evidence.
  owner    Reads the library. Edits ONLY the controls, risks and plans
           assigned to them, uploads evidence to their controls, and asks
           for exceptions on their controls.
  admin    GRC admin. Manages everything, but can never approve their own
           exception request (separation of duties).
  auditor  Reads everything, including the audit log and version history.
           Downloads raw evidence and exports only if an admin grants it.

Anything not explicitly allowed here is denied (deny by default).
"""

ASSIGNABLE_ROLES = ("owner", "admin")  # only these can own a control, risk or plan


def is_admin(user):
    return user is not None and user["role"] == "admin"


def _owns(user, owner_id):
    return user is not None and user["role"] == "owner" and user["id"] == owner_id


# ---------------------------------------------------------------- library structure (admin only)

def can_manage_library(user):
    """Create/retire controls, risks and assets; change framework mappings,
    owners and due dates; manage users."""
    return is_admin(user)


# ---------------------------------------------------------------- controls & evidence

def can_edit_control(user, control_owner_id):
    """Edit a control's wording or collection frequency."""
    return is_admin(user) or _owns(user, control_owner_id)


def can_upload_evidence(user, control_owner_id):
    return can_edit_control(user, control_owner_id)


def can_retire_evidence(user, control_owner_id):
    return can_edit_control(user, control_owner_id)


def can_download_evidence(user, control_owner_id):
    """Raw evidence files can contain sensitive data, so viewing metadata is
    open to everyone but opening the file itself is restricted."""
    if user is None:
        return False
    return (is_admin(user) or _owns(user, control_owner_id)
            or bool(user["can_download_evidence"]))


# ---------------------------------------------------------------- risks & plans

def can_edit_risk(user, risk_owner_id):
    return is_admin(user) or _owns(user, risk_owner_id)


def can_create_plan(user, parent_owner_id):
    """Create a plan on a risk or control you own."""
    return is_admin(user) or _owns(user, parent_owner_id)


def can_update_plan_status(user, plan_owner_id):
    return is_admin(user) or _owns(user, plan_owner_id)


def can_change_plan_due_date(user):
    """Only GRC admins move due dates, so deadlines can't quietly slide."""
    return is_admin(user)


# ---------------------------------------------------------------- exceptions

def can_request_exception(user, control_owner_id):
    return can_edit_control(user, control_owner_id)


def can_decide_exception(user, requested_by_id):
    """Approve or reject. Never your own request."""
    return is_admin(user) and user["id"] != requested_by_id


# ---------------------------------------------------------------- oversight

def can_view_program(user):
    return user is not None and user["role"] in ("admin", "auditor")


def can_view_audit_log(user):
    return user is not None and user["role"] in ("admin", "auditor")


def can_verify_integrity(user):
    return user is not None and user["role"] in ("admin", "auditor")


def can_export(user):
    """Exports contain raw evidence files, so they need the download grant."""
    if user is None:
        return False
    return is_admin(user) or (user["role"] == "auditor" and bool(user["can_download_evidence"]))
