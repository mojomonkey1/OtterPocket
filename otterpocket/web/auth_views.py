"""Sign in, MFA, sign out, change password."""

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .. import auth, totp
from ..errors import ValidationError
from . import SESSION_COOKIE, clear_cookie, cookie_name, login_required, set_cookie

bp = Blueprint("auth", __name__)


def _switch_session(response, new_token):
    """Throw away the old session (if any) and set the new cookie."""
    auth.end_session(g.db, g.session_token)
    g.session_token = new_token
    set_cookie(response, cookie_name(SESSION_COOKIE), new_token)
    return response


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("library.my_work"))
    error = None
    if request.method == "POST":
        try:
            user = auth.check_password(g.db, g.keyring, request.form.get("username", ""),
                                       request.form.get("password", ""))
        except auth.LoginError as e:
            error = str(e)
        else:
            token = auth.start_session(g.db, user["id"], mfa_passed=False)
            target = "auth.mfa" if user["totp_enrolled"] else "auth.mfa_enroll"
            return _switch_session(redirect(url_for(target)), token)
    return render_template("login.html", error=error), (401 if error else 200)


@bp.route("/login/mfa", methods=["GET", "POST"])
def mfa():
    user = g.pending_user
    if user is None:
        return redirect(url_for("auth.login"))
    if not user["totp_enrolled"]:
        return redirect(url_for("auth.mfa_enroll"))
    error = None
    if request.method == "POST":
        if auth.check_mfa_code(g.db, g.keyring, user["id"], request.form.get("code", "")):
            # Brand-new session after MFA: stops session fixation.
            token = auth.start_session(g.db, user["id"], mfa_passed=True)
            return _switch_session(redirect(url_for("library.my_work")), token)
        error = auth.GENERIC_LOGIN_ERROR
    return render_template("mfa.html", error=error), (401 if error else 200)


@bp.route("/login/mfa/setup", methods=["GET", "POST"])
def mfa_enroll():
    user = g.pending_user
    if user is None:
        return redirect(url_for("auth.login"))
    if user["totp_enrolled"]:
        return redirect(url_for("auth.mfa"))
    secret = auth.start_mfa_enrollment(g.db, g.keyring, user["id"])
    error = None
    if request.method == "POST":
        if auth.check_mfa_code(g.db, g.keyring, user["id"], request.form.get("code", "")):
            token = auth.start_session(g.db, user["id"], mfa_passed=True)
            flash("Multi-factor authentication is set up.")
            return _switch_session(redirect(url_for("library.my_work")), token)
        error = "That code didn't match. Check your authenticator app's clock and try the newest code."
    # The secret is shown as text (we don't ship a QR code library). Authenticator
    # apps accept it under "enter a setup key".
    grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    return render_template("mfa_enroll.html", secret=grouped, error=error,
                           uri=totp.provisioning_uri(secret, user["username"]))


@bp.route("/logout", methods=["POST"])
def logout():
    response = redirect(url_for("auth.login"))
    auth.end_session(g.db, g.session_token)
    clear_cookie(response, cookie_name(SESSION_COOKIE))
    return response


@bp.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    error = None
    if request.method == "POST":
        try:
            if request.form.get("new_password") != request.form.get("confirm_password"):
                raise ValidationError("The new passwords don't match.")
            auth.change_password(g.db, g.keyring, g.user["id"], request.form.get("current_password", ""),
                                 request.form.get("new_password", ""))
        except ValidationError as e:
            error = str(e)
        else:
            flash("Password changed. Please sign in again.")
            response = redirect(url_for("auth.login"))
            clear_cookie(response, cookie_name(SESSION_COOKIE))
            return response
    return render_template("password.html", error=error)
