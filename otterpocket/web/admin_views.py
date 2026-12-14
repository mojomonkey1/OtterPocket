"""Program view, integrity check, audit log, export and user management."""

from flask import Blueprint, Response, current_app, flash, g, redirect, render_template, request, url_for

from .. import audit_log, auth, evidence, export, frameworks, permissions, reports
from ..errors import ValidationError
from . import login_required, require

bp = Blueprint("admin", __name__)


@bp.route("/program")
@login_required
def program():
    require(permissions.can_view_program)
    return render_template("program.html", summary=reports.program_summary(g.db), integrity=None)


@bp.route("/program/verify", methods=["POST"])
@login_required
def verify():
    require(permissions.can_verify_integrity)
    chain_ok, entries_checked, first_bad = audit_log.verify_chain(g.db, g.keyring)
    checkpoint_ok, checkpoint_message = audit_log.verify_checkpoint(g.db, g.keyring,
                                                                    current_app.config["AUDIT_CHECKPOINT"])
    files_checked, problems = evidence.verify_all(g.db, g.keyring, current_app.config["EVIDENCE_DIR"])
    if not checkpoint_ok:
        problems = [checkpoint_message] + problems
    result = {"chain_ok": chain_ok, "entries_checked": entries_checked, "first_bad": first_bad,
              "files_checked": files_checked, "problems": problems,
              "ok": chain_ok and not problems}
    # Logged after checking, so the check itself becomes part of the record.
    audit_log.record_now(g.db, g.keyring, g.user["id"], "integrity.verified", "system", "integrity",
                         {"ok": result["ok"], "entries_checked": entries_checked,
                          "files_checked": files_checked, "problems": len(problems)})
    return render_template("program.html", summary=reports.program_summary(g.db), integrity=result)


@bp.route("/audit-log")
@login_required
def audit_log_page():
    require(permissions.can_view_audit_log)
    security_only = request.args.get("security") == "1"
    before = request.args.get("before", type=int)
    entries = audit_log.entries(g.db, limit=200, security_only=security_only, before_seq=before)
    return render_template("audit_log.html", entries=entries, security_only=security_only,
                           next_before=entries[-1]["seq"] if len(entries) == 200 else None)


@bp.route("/export", methods=["GET", "POST"])
@login_required
def export_page():
    require(permissions.can_export)
    if request.method == "POST":
        try:
            filename, data = export.build_export(g.db, g.keyring, current_app.config["EVIDENCE_DIR"], g.user,
                                                 request.form.get("framework", ""))
        except evidence.IntegrityError as error:
            return render_template("error.html", code=409, message=(
                f"Export stopped: {error} The failure has been written to the audit log. "
                "Run Verify integrity from the Program view for the full picture.")), 409
        response = Response(data, mimetype="application/zip")
        response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response
    return render_template("export.html", frameworks=frameworks.list_frameworks(g.db))


@bp.route("/admin/users", methods=["GET", "POST"])
@login_required
def users():
    require(permissions.can_manage_library)
    error = None
    if request.method == "POST":
        form = request.form
        try:
            action = form.get("action")
            if action == "create":
                auth.create_user(g.db, g.keyring, g.user["id"], form.get("username"), form.get("display_name"),
                                 form.get("role"), form.get("password"))
                flash("User created. They'll set up MFA when they first sign in.")
            elif action == "update":
                auth.update_user(g.db, g.keyring, g.user["id"], form.get("user_id"), form.get("role"),
                                 form.get("can_download_evidence") == "yes", form.get("active") == "yes")
                owned = reports.owned_item_count(g.db, form.get("user_id"))
                if form.get("active") != "yes" and owned:
                    flash(f"User deactivated. They still own {owned} controls, risks or open plans: "
                          "reassign them from the Program view.", "error")
                else:
                    flash("User updated.")
            elif action == "unlock":
                auth.unlock_user(g.db, g.keyring, g.user["id"], form.get("user_id"))
                flash("Account unlocked.")
            elif action == "reset_mfa":
                auth.reset_mfa(g.db, g.keyring, g.user["id"], form.get("user_id"))
                flash("MFA reset. The user will set it up again at next sign-in.")
            elif action == "revoke":
                auth.revoke_all_sessions(g.db, g.keyring, g.user["id"], form.get("user_id"))
                flash("Signed that user out everywhere.")
            else:
                raise ValidationError("Unknown action.")
            return redirect(url_for("admin.users"))
        except ValidationError as e:
            error = str(e)
    return render_template("users.html", users=auth.list_users(g.db), roles=auth.ROLES, error=error), \
        (400 if error else 200)
