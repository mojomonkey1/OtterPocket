"""The web application: wiring, security headers, sessions and CSRF.

Every request goes through the same steps, in this order:

  1. Open the database.
  2. Look up the session cookie -> who is signed in (if anyone).
  3. For any POST, check the CSRF token. No valid token, no action.
  4. Run the page's code. Permission checks happen inside the domain
     modules, so a page can't forget them.
  5. Add security headers to the response.
"""

import hashlib
import hmac
import logging
import secrets
from functools import wraps
from pathlib import Path

from flask import Flask, abort, g, redirect, render_template, request, url_for

from .. import audit_log, controls, keys, permissions
from ..db import connect, create_schema, schema_exists, upgrade_schema
from ..errors import NotFound, PermissionDenied
from ..evidence import MAX_FILE_BYTES

# Over HTTPS the cookie names start with "__Host-". Browsers then refuse any
# such cookie unless it's Secure, for this exact host, and for path "/", so a
# sibling subdomain can't plant one (a known weakness of CSRF cookies).
SESSION_COOKIE = "op_session"
PRE_AUTH_COOKIE = "op_pre"  # random value used to protect the sign-in form from CSRF


def cookie_name(base):
    from flask import current_app
    return ("__Host-" if current_app.config["SECURE_COOKIES"] else "") + base

log = logging.getLogger("otterpocket")


def create_app(data_dir, secure_cookies=True, testing=False):
    """Build the app. `data_dir` holds the database, encrypted evidence and (in
    development) the master key file."""
    data_dir = Path(data_dir)
    (data_dir / "evidence").mkdir(parents=True, exist_ok=True)

    app = Flask(__name__)
    app.config.update(
        DATABASE=str(data_dir / "otterpocket.db"),
        EVIDENCE_DIR=str(data_dir / "evidence"),
        MAX_CONTENT_LENGTH=MAX_FILE_BYTES + 1024 * 1024,  # file plus form fields
        SECURE_COOKIES=secure_cookies,
        TESTING=testing,
        # Flask's own signed cookie is only used for one-time "saved!" messages.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=secure_cookies,
    )
    app.keyring = keys.KeyRing(keys.load_master_key(data_dir / "master.key"))
    app.config["AUDIT_CHECKPOINT"] = str(data_dir / "audit_checkpoint.json")

    def save_checkpoint(conn):
        audit_log.write_checkpoint(conn, app.keyring, app.config["AUDIT_CHECKPOINT"])

    def connect_db():
        """Open the database with the audit checkpoint hook attached. Always use this."""
        return connect(app.config["DATABASE"], after_commit=save_checkpoint)
    app.connect_db = connect_db
    app.secret_key = hmac.new(app.keyring.csrf_key, b"flask-flash", hashlib.sha256).digest()

    conn = connect(app.config["DATABASE"])
    if not schema_exists(conn):
        create_schema(conn)
    upgrade_schema(conn)
    conn.close()

    _register_request_hooks(app)
    _register_error_pages(app)
    _register_template_helpers(app)

    from . import admin_views, auth_views, library_views, risk_views
    for module in (auth_views, library_views, risk_views, admin_views):
        app.register_blueprint(module.bp)
    return app


# ------------------------------------------------------------------ request lifecycle

def _register_request_hooks(app):
    @app.before_request
    def open_db_and_load_user():
        from .. import auth
        g.db = app.connect_db()
        g.keyring = app.keyring
        g.user = None          # fully signed in (password + MFA)
        g.pending_user = None  # passed the password step, still needs MFA
        g.session_token = request.cookies.get(cookie_name(SESSION_COOKIE))
        session, user = auth.load_session(g.db, g.session_token)
        if session is None:
            g.session_token = None
        elif session["mfa_passed"]:
            g.user = user
        else:
            g.pending_user = user

    @app.before_request
    def check_csrf():
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return
        sent = request.form.get("csrf_token", "")
        # Compare bytes: compare_digest raises an error on non-ASCII text.
        if not sent or not hmac.compare_digest(sent.encode(), csrf_token().encode()):
            if g.user:
                audit_log.record_now(g.db, g.keyring, g.user["id"], "security.csrf_rejected", "request",
                                     request.path[:200])
            else:
                # Signed-out visitors can't write to the audit log (no flooding);
                # their attempts go to the server log for your SIEM instead.
                log.warning("CSRF check failed for signed-out request to %s", request.path[:200])
            abort(400, "This form expired or didn't come from OtterPocket. Go back, reload the page and try again.")

    @app.after_request
    def security_headers(response):
        # A strict Content Security Policy. The app uses no JavaScript at all,
        # so scripts are blocked outright: even if some text slipped past
        # escaping, it could not run.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'self'; img-src 'self'; style-src 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if app.config["SECURE_COOKIES"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"  # don't leave pages in shared caches
        if not request.cookies.get(cookie_name(PRE_AUTH_COOKIE)) and not g.get("pre_auth_value"):
            g.pre_auth_value = secrets.token_urlsafe(32)
        if g.get("pre_auth_value"):
            set_cookie(response, cookie_name(PRE_AUTH_COOKIE), g.pre_auth_value)
        return response

    @app.teardown_request
    def close_db(_error):
        db = g.pop("db", None)
        if db is not None:
            db.close()


def set_cookie(response, name, value):
    response.set_cookie(name, value, httponly=True, samesite="Strict",
                        secure=_app_config("SECURE_COOKIES"), path="/")


def clear_cookie(response, name):
    response.delete_cookie(name, path="/", secure=_app_config("SECURE_COOKIES"), httponly=True, samesite="Strict")


def _app_config(key):
    from flask import current_app
    return current_app.config[key]


def csrf_token():
    """The token every form must send back. It's an HMAC of the session cookie
    (or, before sign-in, of a random pre-auth cookie), so it's tied to this
    browser and can't be guessed by another site."""
    from flask import current_app
    if g.get("session_token"):
        basis = "session|" + g.session_token
    else:
        pre = g.get("pre_auth_value") or request.cookies.get(cookie_name(PRE_AUTH_COOKIE))
        if not pre:
            pre = g.pre_auth_value = secrets.token_urlsafe(32)
        basis = "pre|" + pre
    return hmac.new(current_app.keyring.csrf_key, basis.encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ access decorators

def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            if g.pending_user is not None:
                return redirect(url_for("auth.mfa"))
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapper


def require(check):
    """Abort with 403 unless check(g.user) is true. Use inside a view."""
    if not check(g.user):
        raise PermissionDenied()


# ------------------------------------------------------------------ errors

def _register_error_pages(app):
    @app.errorhandler(PermissionDenied)
    def permission_denied(_error):
        # Denials are security events, so they go in the audit log (OWASP A09).
        audit_log.record_now(g.db, g.keyring, g.user["id"] if g.user else None,
                             "security.access_denied", "request", request.path[:200],
                             {"method": request.method})
        return render_template("error.html", code=403,
                               message="You don't have permission to do that."), 403

    @app.errorhandler(NotFound)
    @app.errorhandler(404)
    def not_found(_error):
        return render_template("error.html", code=404, message="That page or record doesn't exist."), 404

    @app.errorhandler(400)
    def bad_request(error):
        return render_template("error.html", code=400, message=error.description), 400

    @app.errorhandler(405)
    def method_not_allowed(_error):
        return render_template("error.html", code=405, message="That action isn't allowed here."), 405

    @app.errorhandler(413)
    def too_large(_error):
        return render_template("error.html", code=413, message="That upload is too big. Files can be at most 25 MB."), 413

    @app.errorhandler(500)
    def server_error(error):
        # Log the details for us; show the user nothing internal (OWASP A05).
        log.exception("Unhandled error: %s", error)
        return render_template("error.html", code=500, message="Something went wrong. It's been logged."), 500


# ------------------------------------------------------------------ templates

STATUS_CLASSES = {
    "Evidence current": "ok", "Exception": "info", "Evidence stale": "warn",
    "No evidence": "bad", "Exception expired": "bad", "Retired": "muted",
}


def _register_template_helpers(app):
    import json

    @app.template_filter("mapping_list")
    def mapping_list(value):
        """Show a stored JSON list of requirement IDs as readable text."""
        try:
            return ", ".join(r.replace(":", " ") for r in json.loads(value)) or "None"
        except (TypeError, ValueError):
            return value

    @app.context_processor
    def helpers():
        return {
            "csrf_token": csrf_token,
            "current_user": g.get("user"),
            "can": permissions,
            "status_class": lambda label: STATUS_CLASSES.get(label, "muted"),
            "frequencies": controls.FREQUENCIES,
        }
