"""Small admin commands.

    python manage.py create-admin <username> "<Display Name>"   first admin for an empty install
    python manage.py verify                                      check audit-log chain and evidence hashes
    python manage.py demo-code <username>                        DEMO ONLY: print a user's current MFA code

demo-code reads the user's MFA secret using the master key, so it only works
for someone who already controls the server. It exists so a demo can be run
without a phone. Delete it (or never ship it) in a real deployment.
"""

import getpass
import sys
import time

from otterpocket import audit_log, auth, evidence, totp

from otterpocket.web import create_app

DATA = "data"


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    app = create_app(DATA, secure_cookies=False)
    conn = app.connect_db()
    command = argv[1]

    if command == "create-admin" and len(argv) == 4:
        password = getpass.getpass("Password (12+ characters): ")
        auth.create_user(conn, app.keyring, None, argv[2], argv[3], "admin", password)
        print("Admin created. Sign in and set up MFA.")
    elif command == "verify":
        ok, checked, bad = audit_log.verify_chain(conn, app.keyring)
        files, problems = evidence.verify_all(conn, app.keyring, app.config["EVIDENCE_DIR"])
        checkpoint_ok, message = audit_log.verify_checkpoint(conn, app.keyring, app.config["AUDIT_CHECKPOINT"])
        print(f"Audit log: {checked} entries, {'OK' if ok else f'BROKEN at entry #{bad}'}")
        print(f"Checkpoint: {message}")
        ok = ok and checkpoint_ok
        print(f"Evidence: {files} files, {len(problems)} problems")
        for problem in problems:
            print("  " + problem)
        return 0 if ok and not problems else 2
    elif command == "demo-code" and len(argv) == 3:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (argv[2].lower(),)).fetchone()
        if user is None or not user["totp_secret_encrypted"]:
            print("No MFA secret yet. Sign in as that user first so the setup page creates one.")
            return 1
        secret = app.keyring.unwrap(user["totp_secret_encrypted"]).decode()
        now = time.time()
        print(totp.code_at(secret, totp.current_step(now)),
              f"(valid for about {30 - int(now) % 30} more seconds)")
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
