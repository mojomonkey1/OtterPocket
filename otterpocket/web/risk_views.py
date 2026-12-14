"""Risks, mitigation plans and exceptions."""

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .. import auth, control_exceptions, controls, permissions, plans, risks
from ..errors import ValidationError
from . import login_required, require

bp = Blueprint("risk", __name__)


def _form(name):
    return request.form.get(name, "")


def _assignable_users():
    return [u for u in auth.list_users(g.db, active_only=True) if u["role"] in permissions.ASSIGNABLE_ROLES]


# ------------------------------------------------------------------ risks

@bp.route("/risks")
@login_required
def risk_list():
    include_retired = request.args.get("retired") == "1"
    return render_template("risks_list.html", risks=risks.list_risks(g.db, include_retired=include_retired),
                           include_retired=include_retired)


@bp.route("/risks/new", methods=["GET", "POST"])
@login_required
def risk_new():
    require(permissions.can_manage_library)
    if request.method == "POST":
        try:
            readable_id = risks.create_risk(g.db, g.keyring, g.user, _form("title"), _form("description"),
                                            _form("owner_id"), _form("likelihood"), _form("impact"))
        except ValidationError as e:
            return render_template("risk_form.html", risk=None, owners=_assignable_users(),
                                   error=str(e), form=request.form), 400
        flash(f"Created {readable_id}.")
        return redirect(url_for("risk.risk_detail", readable_id=readable_id))
    return render_template("risk_form.html", risk=None, owners=_assignable_users(), error=None, form={})


@bp.route("/risks/<readable_id>")
@login_required
def risk_detail(readable_id):
    risk = risks.get_risk(g.db, readable_id)
    linked = []
    for control_readable_id in risks.controls_for_risk(g.db, risk["id"]):
        control = controls.get_control(g.db, control_readable_id)
        linked.append({"control": control, "status": controls.status(g.db, control)})
    linked_ids = {item["control"]["id"] for item in linked}
    return render_template("risk_detail.html", risk=risk, linked=linked,
                           linkable=[c for c in controls.list_controls(g.db) if c["id"] not in linked_ids],
                           plans=plans.list_plans(g.db, risk_id=risk["id"]))


@bp.route("/risks/<readable_id>/edit", methods=["GET", "POST"])
@login_required
def risk_edit(readable_id):
    risk = risks.get_risk(g.db, readable_id)
    require(lambda user: permissions.can_edit_risk(user, risk["owner_id"]))
    if request.method == "POST":
        try:
            risks.update_risk(g.db, g.keyring, g.user, readable_id, _form("title"), _form("description"),
                              _form("likelihood"), _form("impact"), owner_id=_form("owner_id") or None)
        except ValidationError as e:
            return render_template("risk_form.html", risk=risk, owners=_assignable_users(),
                                   error=str(e), form=request.form), 400
        flash(f"Saved {readable_id}.")
        return redirect(url_for("risk.risk_detail", readable_id=readable_id))
    return render_template("risk_form.html", risk=risk, owners=_assignable_users(), error=None, form=dict(risk))


@bp.route("/risks/<readable_id>/controls", methods=["POST"])
@login_required
def risk_link(readable_id):
    try:
        if _form("action") == "unlink":
            risks.unlink_control(g.db, g.keyring, g.user, readable_id, _form("control"))
        else:
            risks.link_control(g.db, g.keyring, g.user, readable_id, _form("control"))
    except ValidationError as e:
        flash(str(e), "error")
    return redirect(url_for("risk.risk_detail", readable_id=readable_id))


@bp.route("/risks/<readable_id>/retire", methods=["POST"])
@login_required
def risk_retire(readable_id):
    try:
        risks.retire_risk(g.db, g.keyring, g.user, readable_id, _form("reason"))
        flash(f"Retired {readable_id}.")
    except ValidationError as e:
        flash(str(e), "error")
    return redirect(url_for("risk.risk_detail", readable_id=readable_id))


# ------------------------------------------------------------------ plans

@bp.route("/plans/new", methods=["GET", "POST"])
@login_required
def plan_new():
    risk_id = request.values.get("risk") or None
    control_id = request.values.get("control") or None
    parent = risks.get_risk(g.db, risk_id) if risk_id else controls.get_control(g.db, control_id or "")
    require(lambda user: permissions.can_create_plan(user, parent["owner_id"]))
    context = dict(parent=parent, risk_id=risk_id, control_id=control_id, owners=_assignable_users())
    if request.method == "POST":
        try:
            readable_id = plans.create_plan(g.db, g.keyring, g.user, _form("title"), _form("description"),
                                            _form("due_date"), _form("owner_id") or g.user["id"],
                                            risk_readable_id=risk_id, control_readable_id=control_id)
        except ValidationError as e:
            return render_template("plan_form.html", error=str(e), form=request.form, **context), 400
        flash(f"Created {readable_id}.")
        return redirect(url_for("risk.plan_detail", readable_id=readable_id))
    return render_template("plan_form.html", error=None, form={}, **context)


@bp.route("/plans")
@login_required
def plan_list():
    return render_template("plans_list.html", plans=plans.list_plans(g.db))


@bp.route("/plans/<readable_id>", methods=["GET", "POST"])
@login_required
def plan_detail(readable_id):
    plan = plans.get_plan(g.db, readable_id)
    error = None
    if request.method == "POST":
        try:
            if _form("action") == "due_date":
                plans.change_due_date(g.db, g.keyring, g.user, readable_id, _form("due_date"), _form("note"))
            else:
                plans.update_status(g.db, g.keyring, g.user, readable_id, _form("status"), _form("note"))
            flash(f"Updated {readable_id}.")
            return redirect(url_for("risk.plan_detail", readable_id=readable_id))
        except ValidationError as e:
            error = str(e)
    from .. import audit_log
    history = audit_log.entries(g.db, entity_id=plan["id"]) if permissions.can_view_audit_log(g.user) else []
    return render_template("plan_detail.html", plan=plan, statuses=plans.STATUSES, error=error,
                           history=history), (400 if error else 200)


# ------------------------------------------------------------------ exceptions

@bp.route("/exceptions")
@login_required
def exception_list():
    return render_template("exceptions_list.html", exceptions=control_exceptions.list_exceptions(g.db))


@bp.route("/controls/<readable_id>/exceptions/new", methods=["GET", "POST"])
@login_required
def exception_new(readable_id):
    control = controls.get_control(g.db, readable_id)
    require(lambda user: permissions.can_request_exception(user, control["owner_id"]))
    if request.method == "POST":
        try:
            exception_id = control_exceptions.request_exception(
                g.db, g.keyring, g.user, readable_id, _form("scope_note"), _form("justification"),
                _form("compensating_controls"), _form("expires_on"))
        except ValidationError as e:
            return render_template("exception_form.html", control=control, error=str(e), form=request.form), 400
        flash(f"Requested {exception_id}. A GRC admin other than you must approve it.")
        return redirect(url_for("risk.exception_detail", readable_id=exception_id))
    return render_template("exception_form.html", control=control, error=None, form={})


@bp.route("/exceptions/<readable_id>", methods=["GET", "POST"])
@login_required
def exception_detail(readable_id):
    exception = control_exceptions.get_exception(g.db, readable_id)
    error = None
    if request.method == "POST":
        try:
            control_exceptions.decide(g.db, g.keyring, g.user, readable_id,
                                      _form("decision") == "approve", _form("note"))
            flash(f"Recorded the decision on {readable_id}.")
            return redirect(url_for("risk.exception_detail", readable_id=readable_id))
        except ValidationError as e:
            error = str(e)
    return render_template("exception_detail.html", exception=exception, error=error), (400 if error else 200)
