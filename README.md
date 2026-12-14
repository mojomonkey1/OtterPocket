# 🦦 OtterPocket

**Stashing your compliance evidence right where you need it.**

OtterPocket is a control evidence library for GRC audits. Everyone who owns a risk or a control can see the library, keep their evidence current, and track mitigation plans. Auditors get a read-only view, a tamper-evident history, and a one-click evidence export they can verify for themselves.

Security is serious. It doesn't have to be boring.

---

## What it does

| You need to… | OtterPocket gives you… |
|---|---|
| Know whether a control is company-wide or for one tool | Every control is **Organizational** (`CTL-ORG-0001`) or tied to a registered **asset** such as Okta (`CTL-APP-OKTA-0001`) |
| Map controls to frameworks | NIST 800-53, FedRAMP Moderate & High, DoD IL5, ISO 27001, HIPAA and the EU AI Act. Map to NIST once and the FedRAMP/IL5 baselines **inherit** it |
| Attach evidence | Screenshots, logs, PDFs, CSV/JSON exports, up to 25 MB each, **encrypted** with their own key |
| Trace evidence ↔ controls | Every evidence item points to its control *and the control version* it supports. Every control lists its evidence |
| Find things fast | Permanent readable IDs: `CTL-…`, `RSK-0001`, `EVD-000001`, `PLN-0001`, `EXC-0001`. They are never reused |
| Know who's on the hook | Owners for every risk, control and plan, plus a **My work** page per person |
| Hit deadlines | Plan due dates, **overdue** flags, and due dates that only GRC admins can move (with a reason) |
| Prove what changed | Control **version history** with side-by-side comparison. Evidence is never edited, only replaced, and both versions stay |
| Prove where evidence came from | Source system, link or query, date collected (user-supplied), plus uploaded-at and uploaded-by (server-stamped) |
| Handle exceptions | Time-limited (≤ 12 months), approved by a GRC admin who **isn't** the requester, flagged again when they expire |
| Keep it trustworthy | MFA, role-based access, a hash-chained audit log, file integrity checks, and nothing ever hard-deleted |

## Try it

You need Python 3.11 or newer.

```bash
pip install -r requirements.txt
python run.py
```

### Installing on an Intel Mac

From version 49.0, `cryptography` publishes ready-made macOS builds for Apple Silicon only. On an Intel (x86_64) Mac, pip tries to compile it from source and fails with **"Failed to find OpenSSL development headers"**. There are two ways round it.

**Option 1: build the pinned version yourself (fully patched).** With [Homebrew](https://brew.sh), this takes a few minutes:

```bash
brew install rust openssl@3
OPENSSL_DIR="$(brew --prefix openssl@3)" python3 -m pip install -r requirements.txt
```

**Option 2: use cryptography 48.0.1 for local use only.** It's the last version with an Intel Mac build:

```bash
python3 -m pip install flask==3.1.3 cryptography==48.0.1 pytest==9.1.1
```

48.0.1 has three known vulnerabilities (PYSEC-2026-3552, -3553 and -3554). They affect PKCS#7 decryption and X.509 certificate-chain verification, which OtterPocket never uses: it only uses AES-GCM, HKDF and SHA-256 from `cryptography`. Treat this as a documented exception for running locally, not for a deployment. If you use it, `test_A06_dependencies_are_pinned_and_installed_versions_match` will fail, because the installed version no longer matches `requirements.txt`. That failure is expected.

The repository stays pinned to the patched version, and CI's `pip-audit` step fails the build if a pinned dependency has known vulnerabilities.

Open <http://127.0.0.1:5000>. The first run loads **Otterly Secure Inc.**, a fictional company with 13 months of history. That includes stale evidence, an overdue plan, an expired exception, one waiting for approval, and a control that's been edited since its evidence was uploaded.

| Username | Who | Role |
|---|---|---|
| `rosa` | Rosa Rivera, GRC lead | Admin |
| `dana` | Dana Kim, GRC | Admin (a second admin, so approvals have someone to approve them) |
| `sam` | Sam Okafor, IAM | Owner |
| `linh` | Linh Nguyen, Cloud platform | Owner |
| `avi` | Avi Patel, external auditor | Auditor (with download grant) |
| `jordan` | Jordan Lee, curious colleague | Viewer |

All demo users have the password **`otters-hold-hands-2026`**. The first time each person signs in, OtterPocket asks them to set up an authenticator app. If you don't have one handy for a demo, run `python manage.py demo-code sam` in a second terminal to print the current code.

### A five-minute demo

1. Sign in as **sam** and look at **My work**: an evidence item is stale, and a plan is due.
2. Open `CTL-APP-OKTA-0001`. The Q4 screenshot **replaced** the Q3 one, and both are kept.
3. Sign in as **linh** (in a private window) and open exception `EXC-0003`. Linh can't approve her own request.
4. Sign in as **rosa**. Approve `EXC-0003`, open **Program** and press **Verify integrity**.
5. Sign in as **avi** and **Export** FedRAMP Moderate. Check the files against `manifest.csv` with `shasum -a 256`.
6. Sign in as **jordan**. Everything is readable, but nothing can be changed or downloaded.

## Run the tests

```bash
python -m pytest
```

There are about 330 tests: one file per module, plus `tests/test_owasp.py`, which has named tests for each OWASP Top 10 (2021) category. `tests/test_review_fixes.py` and `tests/test_review2_fixes.py` re-run every attack from the two independent security reviews, and `tests/test_edge_cases.py` covers Unicode, date and time-zone edge cases. [SECURITY.md](SECURITY.md) maps each category to the code that defends against it.

## How it works (for non-developers)

Think of OtterPocket as three layers:

1. **Pages** (`otterpocket/web/`) show forms and tables. They contain no business rules.
2. **Rules** (`otterpocket/*.py`) decide what's allowed and what gets saved. Every rule that changes something first checks **who is asking** (`permissions.py`), and then writes the change **and** an audit-log entry together.
3. **Storage**: one SQLite database file and one folder of encrypted evidence files, both in `data/`.

Some of the ideas, in plain words:

- **Envelope encryption** (`keys.py`). One master key lives outside the database. Each evidence file is locked with its own random key, and that key is locked with the master key. Someone who steals the database and the evidence folder still can't read anything.
- **Hash chain** (`audit_log.py`). Every audit-log entry contains a fingerprint of the entry before it, signed with a secret key. Change, delete or reorder any entry and **Verify integrity** shows exactly where the chain breaks.
- **Append-only** (`schema.sql`). The database refuses to edit or delete evidence, control versions and audit-log entries. Corrections are new records.
- **Deny by default** (`permissions.py`). Every permission is a small function on one screen. If a function doesn't say yes, the answer is no.

| File | What's in it |
|---|---|
| `schema.sql` | Every table, plus the triggers that block deletes and edits |
| `controls.py` | Create, edit (with versions), retire, and work out "current / stale / missing" |
| `evidence.py` | Upload checks, encryption, integrity checks, superseding, retiring |
| `frameworks.py`, `seed_frameworks.py` | Framework catalog, baseline inheritance |
| `risks.py`, `plans.py`, `control_exceptions.py` | Risks and links to controls, plans and due dates, exceptions |
| `auth.py`, `passwords.py`, `totp.py` | Accounts, lockout, MFA, sessions |
| `reports.py`, `export.py` | My work, Program view, coverage, auditor zip |

## Deploying it for real

`run.py` is for your own computer only (it refuses to listen on a network address). For a real deployment:

- Serve `wsgi.py` with a production server (e.g. `gunicorn`) behind a reverse proxy that terminates **HTTPS**.
- Set `OTTERPOCKET_MASTER_KEY` from a secrets manager. Don't use the generated `data/master.key` file. Better still, replace the wrapping functions in `keys.py` with AWS KMS or similar.
- Put `data/` on an encrypted volume with backups. Back up the master key **separately**: without it, the evidence can't be read.
- Delete `manage.py demo-code`.
- Swap local sign-in for your SSO provider. `auth.py` explains where it plugs in.
- Decide on **retention and legal hold**. OtterPocket never deletes anything, so you need a policy for how long evidence (which may contain personal data) is kept, and a process to remove it under a legal or privacy obligation.
- Replace the **sample** framework catalog with the official ones. NIST publishes 800-53 and the FedRAMP baselines as OSCAL JSON. The membership lists here are illustrative.

## Limitations, honestly

- The framework catalog is a sample of real requirements, not the full standards.
- One SQLite file suits a team, not an enterprise. The database layer is small enough to move to Postgres.
- No email reminders yet. Overdue items show up in the app.
- There's no QR code on the MFA setup page (to avoid another dependency). The setup key is shown as text.

## License

MIT. See [LICENSE](LICENSE).
