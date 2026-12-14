"""My Work, controls, evidence, frameworks and assets."""

from flask import Blueprint, Response, current_app, flash, g, redirect, render_template, request, url_for

from .. import assets, auth, control_exceptions, controls, evidence, frameworks, permissions, plans, reports, risks
from ..errors import ValidationError
from . import login_required, require

bp = Blueprint("library", __name__)


def _form(name):
    return request.form.get(name, "")


def _assignable_users():
    return [u for u in auth.list_users(g.db, active_only=True) if u["role"] in permissions.ASSIGNABLE_ROLES]


# ------------------------------------------------------------------ home

@bp.route("/")
@login_required
def my_work():
    return render_template("my_work.html", work=reports.my_work(g.db, g.user))


# ------------------------------------------------------------------ controls

@bp.route("/controls")
@login_required
def control_list():
    include_retired = request.args.get("retired") == "1"
    framework_id = request.args.get("framework") or None
    scope = request.args.get("scope") or None
    rows = controls.list_controls(g.db, include_retired=include_retired, framework_id=framework_id, scope=scope)
    statuses = controls.all_statuses(g.db)
    items = [{"control": c, "status": statuses[c["id"]]} for c in rows]
    return render_template("controls_list.html", items=items, frameworks=frameworks.list_frameworks(g.db),
                           framework_id=framework_id, scope=scope, include_retired=include_retired)


def _control_form_context(control=None, selected=None, error=None, form=None):
    return dict(control=control, error=error, form=form or {},
                owners=_assignable_users(), assets=assets.list_assets(g.db),
                requirements=frameworks.mappable_requirements(g.db),
                selected=set(selected or []))


@bp.route("/controls/new", methods=["GET", "POST"])
@login_required
def control_new():
    require(permissions.can_manage_library)
    if request.method == "POST":
        try:
            readable_id = controls.create_control(
                g.db, g.keyring, g.user, _form("scope"), _form("asset_id") or None, _form("title"),
                _form("description"), _form("owner_id"), _form("frequency_days"),
                request.form.getlist("requirements"))
        except ValidationError as e:
            return render_template("control_form.html", **_control_form_context(
                selected=request.form.getlist("requirements"), error=str(e), form=request.form)), 400
        flash(f"Created {readable_id}.")
        return redirect(url_for("library.control_detail", readable_id=readable_id))
    return render_template("control_form.html", **_control_form_context())


@bp.route("/controls/<readable_id>")
@login_required
def control_detail(readable_id):
    control = controls.get_control(g.db, readable_id)
    evidence_rows = evidence.list_for_control(g.db, control["id"])
    exception_state, exception_row = controls.exception_state(g.db, control["id"])
    return render_template(
        "control_detail.html", control=control, status=controls.status(g.db, control),
        evidence_state=controls.evidence_state(g.db, control)[0],
        evidence_rows=evidence_rows,
        stale_ids={e["id"] for e in evidence_rows if evidence.is_stale(e, control)},
        mappings=frameworks.mappings_for_control(g.db, control["id"]),
        risks=risks.risks_for_control(g.db, control["id"]),
        plans=plans.list_plans(g.db, control_id=control["id"]),
        exceptions=control_exceptions.list_exceptions(g.db, control_id=control["id"]),
        exception_state=exception_state, exception_row=exception_row,
        versions=controls.versions(g.db, control["id"]))


@bp.route("/controls/<readable_id>/edit", methods=["GET", "POST"])
@login_required
def control_edit(readable_id):
    control = controls.get_control(g.db, readable_id)
    require(lambda user: permissions.can_edit_control(user, control["owner_id"]))
    is_admin = permissions.can_manage_library(g.user)
    current = controls.current_requirement_ids(g.db, control["id"])
    if request.method == "POST":
        try:
            controls.update_control(
                g.db, g.keyring, g.user, readable_id, _form("title"), _form("description"),
                _form("frequency_days") if is_admin else control["collection_frequency_days"],
                _form("change_note"),
                owner_id=_form("owner_id") if is_admin else None,
                requirement_ids=request.form.getlist("requirements") if is_admin else None)
        except ValidationError as e:
            return render_template("control_form.html", **_control_form_context(
                control, request.form.getlist("requirements") if is_admin else current,
                error=str(e), form=request.form)), 400
        flash(f"Saved a new version of {readable_id}.")
        return redirect(url_for("library.control_detail", readable_id=readable_id))
    return render_template("control_form.html", **_control_form_context(control, current))


@bp.route("/controls/<readable_id>/versions/<int:version>")
@login_required
def control_version(readable_id, version):
    control = controls.get_control(g.db, readable_id)
    this = controls.get_version(g.db, control["id"], version)
    previous = controls.get_version(g.db, control["id"], version - 1) if version > 1 else None
    return render_template("control_version.html", control=control, this=this, previous=previous)


@bp.route("/controls/<readable_id>/retire", methods=["POST"])
@login_required
def control_retire(readable_id):
    try:
        controls.retire_control(g.db, g.keyring, g.user, readable_id, _form("reason"))
        flash(f"Retired {readable_id}. It stays in the history.")
    except ValidationError as e:
        flash(str(e), "error")
    return redirect(url_for("library.control_detail", readable_id=readable_id))


# ------------------------------------------------------------------ evidence

@bp.route("/controls/<readable_id>/evidence/new", methods=["GET", "POST"])
@login_required
def evidence_new(readable_id):
    control = controls.get_control(g.db, readable_id)
    require(lambda user: permissions.can_upload_evidence(user, control["owner_id"]))
    replaceable = evidence.current_for_control(g.db, control["id"])
    if request.method == "POST":
        upload = request.files.get("file")
        try:
            if upload is None or not upload.filename:
                raise ValidationError("Choose a file to upload.")
            data = upload.read(evidence.MAX_FILE_BYTES + 1)
            evidence_id = evidence.add_evidence(
                g.db, g.keyring, current_app.config["EVIDENCE_DIR"], g.user, readable_id,
                _form("title"), _form("description"), _form("source_system"), _form("source_reference"),
                _form("collected_on"), upload.filename, data, _form("pii_attested") == "yes",
                supersedes_readable_id=_form("supersedes") or None)
        except ValidationError as e:
            return render_template("evidence_form.html", control=control, replaceable=replaceable,
                                   error=str(e), form=request.form), 400
        flash(f"Uploaded {evidence_id}. It's encrypted and its hash is recorded.")
        return redirect(url_for("library.evidence_detail", readable_id=evidence_id))
    return render_template("evidence_form.html", control=control, replaceable=replaceable, form={},
                           error=None)


@bp.route("/evidence/<readable_id>")
@login_required
def evidence_detail(readable_id):
    item = evidence.get_evidence(g.db, readable_id)
    control = controls.get_control_by_id(g.db, item["control_id"])
    return render_template("evidence_detail.html", item=item, control=control,
                           stale=evidence.is_stale(item, control),
                           can_download=permissions.can_download_evidence(g.user, control["owner_id"]),
                           is_link=evidence.is_web_link(item["source_reference"]),
                           previewable=item["file_type"] in evidence.PREVIEWABLE)


def _serve(readable_id, inline):
    try:
        item, data = evidence.read_file(g.db, g.keyring, current_app.config["EVIDENCE_DIR"], g.user, readable_id)
    except evidence.IntegrityError:
        return render_template("error.html", code=409, message=(
            "This file failed its integrity check, so it won't be served. "
            "The failure has been written to the audit log.")), 409
    if inline:
        if item["file_type"] not in evidence.PREVIEWABLE:
            return render_template("error.html", code=404, message="No preview for this file type."), 404
        response = Response(data, mimetype=evidence.CONTENT_TYPES[item["file_type"]])
        response.headers["Content-Disposition"] = "inline"
    else:
        # Always a download, never rendered in the browser, so an uploaded file
        # can never run as a web page.
        response = Response(data, mimetype="application/octet-stream")
        name = evidence.safe_download_name(item["readable_id"], item["original_filename"], item["file_type"])
        response.headers["Content-Disposition"] = f'attachment; filename="{name}"'
    response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return response


@bp.route("/evidence/<readable_id>/download")
@login_required
def evidence_download(readable_id):
    return _serve(readable_id, inline=False)


@bp.route("/evidence/<readable_id>/preview")
@login_required
def evidence_preview(readable_id):
    return _serve(readable_id, inline=True)


@bp.route("/evidence/<readable_id>/retire", methods=["POST"])
@login_required
def evidence_retire(readable_id):
    try:
        evidence.retire_evidence(g.db, g.keyring, g.user, readable_id, _form("reason"))
        flash(f"Retired {readable_id}. It stays in the history.")
    except ValidationError as e:
        flash(str(e), "error")
    return redirect(url_for("library.evidence_detail", readable_id=readable_id))


# ------------------------------------------------------------------ frameworks

@bp.route("/frameworks")
@login_required
def framework_list():
    rows = []
    statuses = controls.all_statuses(g.db)  # once for the whole page
    for framework in frameworks.list_frameworks(g.db):
        coverage = reports.framework_coverage(g.db, framework["id"], statuses)
        rows.append({"framework": framework, "coverage": coverage})
    return render_template("frameworks_list.html", rows=rows)


@bp.route("/frameworks/<framework_id>")
@login_required
def framework_detail(framework_id):
    framework = frameworks.get_framework(g.db, framework_id)
    if framework is None:
        return render_template("error.html", code=404, message="No such framework."), 404
    return render_template("framework_detail.html", framework=framework,
                           coverage=reports.framework_coverage(g.db, framework_id))


# ------------------------------------------------------------------ assets

@bp.route("/assets", methods=["GET", "POST"])
@login_required
def asset_list():
    error = None
    if request.method == "POST":
        try:
            code = assets.create_asset(g.db, g.keyring, g.user, _form("code"), _form("name"), _form("description"))
            flash(f"Added asset {code}.")
            return redirect(url_for("library.asset_list"))
        except ValidationError as e:
            error = str(e)
    return render_template("assets.html", assets=assets.list_assets(g.db), error=error), (400 if error else 200)
