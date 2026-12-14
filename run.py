"""Start OtterPocket on your own computer for a demo.

    python run.py

The first run creates ./data (database, encrypted evidence, master key) and
loads the Otterly Secure Inc. demo data. Then open http://127.0.0.1:5000

This uses Flask's built-in server, which is for local use only. For a real
deployment use wsgi.py behind HTTPS (see README.md).
"""

import argparse
import ipaddress


from otterpocket.seed import DEMO_PASSWORD, USERS, is_seeded, seed
from otterpocket.web import create_app


def is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def main():
    parser = argparse.ArgumentParser(description="Run OtterPocket locally.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--data", default="data", help="folder for the database and evidence")
    parser.add_argument("--no-seed", action="store_true", help="start empty instead of loading demo data")
    args = parser.parse_args()

    # The local server speaks plain HTTP, and some browsers drop "Secure" cookies
    # over HTTP. So we relax that one flag, and only when nobody else can connect.
    if not is_loopback(args.host):
        raise SystemExit("run.py only listens on this computer. For anything else, deploy wsgi.py behind HTTPS.")
    app = create_app(args.data, secure_cookies=False)

    conn = app.connect_db()
    if not args.no_seed and not is_seeded(conn):
        print("Loading demo data for Otterly Secure Inc. (takes a few seconds)…")
        seed(conn, app.keyring, app.config["EVIDENCE_DIR"])
        print("\nDemo users (password for all: %s):" % DEMO_PASSWORD)
        for username, name, role in USERS:
            print(f"  {username:<8} {name:<14} {role}")
        print("Each user sets up an authenticator app the first time they sign in.")
        print("No authenticator handy? `python manage.py demo-code <username>` prints the current code.\n")
    conn.close()

    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
