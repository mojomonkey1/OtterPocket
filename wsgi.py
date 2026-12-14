"""Production entry point. Run behind a reverse proxy that terminates HTTPS, e.g.

    OTTERPOCKET_MASTER_KEY=<from your secrets manager> \
    OTTERPOCKET_DATA=/srv/otterpocket \
    gunicorn --workers 2 --bind 127.0.0.1:8000 wsgi:app

Cookies are always marked Secure here, and HSTS is sent.
"""

import os

from otterpocket.web import create_app

app = create_app(os.environ.get("OTTERPOCKET_DATA", "data"), secure_cookies=True)
