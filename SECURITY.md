# Security

This page maps OtterPocket's defences to the **OWASP Top 10 (2021)**, so a reviewer or auditor can trace each risk to the code and to a test that proves it. Every test named here is in `tests/`, and the whole suite runs with `python -m pytest`.

## OWASP Top 10 (2021) mapping

| # | Category | How OtterPocket defends | Code | Tests (`tests/test_owasp.py` unless noted) |
|---|---|---|---|---|
| **A01** | Broken Access Control | Four roles. Deny by default. Every change re-checks permission inside the domain function, not just the page. Owners can edit only what's assigned to them. Raw evidence downloads are restricted separately from viewing. Every denial is logged. | `permissions.py`; permission checks at the top of each function in `controls.py`, `evidence.py`, `risks.py`, `plans.py`, `control_exceptions.py`, `export.py` | `test_A01_*` (5 tests), `test_permissions.py` |
| **A02** | Cryptographic Failures | AES-256-GCM envelope encryption for evidence, with a per-file key bound to the record ID. MFA secrets encrypted with the master key. Passwords hashed with scrypt and a per-user salt. Session tokens stored only as SHA-256. Cookies `Secure`, `HttpOnly`, `SameSite=Strict`, with `__Host-` names over HTTPS. HSTS. | `keys.py`, `passwords.py`, `auth.py`, `web/__init__.py` | `test_A02_*` (3), `test_keys.py` |
| **A03** | Injection | Every SQL query uses `?` placeholders. Jinja auto-escapes all output. CSP `script-src 'none'` (the app uses no JavaScript). Links are clickable only for `http(s)`. Upload type is checked from file contents, and HTML/SVG/XML is refused. Downloads are always `attachment` + `octet-stream` + sandbox CSP. CSV export cells are protected against formula injection. | `db.py`, `evidence.py`, `export.py`, templates | `test_A03_*` (5+), `test_evidence.py`, `test_export.py` |
| **A04** | Insecure Design | Separation of duties for exceptions (checked in code **and** by a database `CHECK`). Exceptions last at most 12 months. Only admins move due dates (with a reason) or change how often evidence is needed, so an owner can't turn stale evidence green. Owners can't create plans due more than 180 days out. Evidence and history are append-only (database triggers). Optimistic locking on control edits. Account lockout. | `control_exceptions.py`, `plans.py`, `schema.sql`, `controls.py` | `test_A04_*` (3), `test_exceptions.py` |
| **A05** | Security Misconfiguration | Strict security headers on every response (CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `no-store`). CSRF token required on every POST. Generic error pages with no stack traces. Debug off. State changes only via POST. Upload size cap. `run.py` refuses non-loopback addresses. | `web/__init__.py`, `run.py` | `test_A05_*` (5) |
| **A06** | Vulnerable & Outdated Components | Two runtime dependencies (Flask, cryptography), pinned to exact versions. The cryptography primitives come from a maintained library; nothing is hand-rolled. Both TOTP and scrypt are from the standard library. CI runs `pip-audit` and `bandit` (see below). | `requirements.txt`, `.github/workflows/ci.yml` | `test_A06_*` (2) |
| **A07** | Identification & Authentication Failures | Required TOTP MFA, with replay protection and a ±30 s drift window. Lockout after 5 failures (password, MFA code, **or** current password on the change-password form) for 15 minutes. The counter is a single atomic `+ 1`, so parallel guesses can't race past it, and locking ends every session. Every sign-in path runs exactly one scrypt hash, so errors **and** timing are identical for unknown, locked and real users. Each MFA code is claimed atomically, so it works once even if sent many times in parallel. Fresh session after MFA (no session fixation). 30-minute idle timeout, 8-hour absolute timeout, 5-minute timeout for half-finished sign-ins. Sessions revoked on password change, role change or deactivation. 12-character minimum password and a common-password check. | `auth.py`, `totp.py`, `passwords.py`, `web/auth_views.py` | `test_A07_*` (5), `test_auth.py`, `test_passwords_and_totp.py`, `test_review_fixes.py` |
| **A08** | Software & Data Integrity Failures | SHA-256 of every evidence file, checked on every read, export and integrity run. GCM authentication tags detect any change to encrypted bytes. Audit log is an HMAC hash chain keyed outside the database, plus a signed checkpoint file (newest entry number and hash) so deleting entries from the *end* is caught too. Exception decisions are guarded, so two admins deciding at once can't both be logged. The auditor export includes a hash manifest for independent checking. | `evidence.py`, `audit_log.py`, `export.py` | `test_A08_*` (3), `test_audit_log.py`, `test_review_fixes.py` |
| **A09** | Security Logging & Monitoring Failures | Every change, sign-in success/failure for real accounts, lockout, access denial, signed-in CSRF rejection, evidence download, integrity failure and export goes into the tamper-evident audit log. Events from **signed-out** visitors (unknown usernames, forged forms) go to the server log instead, so nobody without an account can flood the audit log. Passwords and secrets are never logged. The audit-log page has a security-events filter and paging. | `audit_log.py`, callers throughout | `test_A09_*` (3), `test_review_fixes.py` |
| **A10** | Server-Side Request Forgery | OtterPocket never makes outbound requests. Source links are stored and displayed as text or links, never fetched. A test fails if any module imports a networking library. | (absence of code) | `test_A10_*` (2) |

## Scanners to run in CI

The development environment for this first version couldn't install packages, so these scanners are set up in `.github/workflows/ci.yml` and run on every push:

| Tool | What it checks |
|---|---|
| `pytest` | All functional and OWASP tests |
| `pip-audit` | Known CVEs in the pinned dependencies (A06) |
| `bandit` | Common Python security mistakes (static analysis) |

For a dynamic scan, run **OWASP ZAP baseline** against a local instance (`python run.py`) before each release.

## Trust boundaries and known limits

- **The master key is the crown jewel.** Anyone holding it plus a copy of the database can decrypt evidence and forge audit-log entries. In production, load it from a secrets manager or replace `keys.py` with a KMS, so the key never sits on the app server's disk.
- **Triggers can be dropped** by someone with direct database access. That's why the audit log is also HMAC-chained and checkpointed: dropping a trigger and editing, removing or cutting off history is detected by **Verify integrity**. Someone who controls the database **and** the checkpoint file can roll both back together to an older, genuinely signed state. Ship the checkpoint (or the audit log itself) to write-once storage such as S3 Object Lock if you need to rule that out.
- **MFA enrollment** shows the setup key to whoever has passed the password step for an account that hasn't enrolled yet (new or just reset). Hand out first passwords securely; a production version should use one-time enrollment links.
- **Rate limiting** is per account (lockout). Put per-IP rate limiting in the reverse proxy.
- **Retention.** Nothing is hard-deleted. A real deployment needs a retention schedule and a legal-hold process, especially because evidence can contain personal data.
- **`manage.py demo-code`** prints a user's MFA code for demos. It requires the master key, but remove it in production anyway.

## Independent review

Before the first release, a separate reviewer that hadn't seen the code tried to break it. It confirmed the access control, injection, upload, session and header claims above, and found these issues, all now fixed, each with a regression test in `tests/test_review_fixes.py` that reproduces the original attack:

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | Medium | Parallel wrong passwords or MFA codes got around the lockout (30 guesses left the account unlocked) | The failure counter is one atomic `failed_logins + 1`, and the lock is re-checked after hashing |
| 2 | Medium | One MFA code sent 8 times in parallel was accepted 8 times | The code is claimed with `WHERE last_totp_step < ?`, so only one request wins |
| 3 | Medium | Two admins deciding one exception at once both got logged, so the log disagreed with the record | The decision update is checked, and the loser's transaction (and log entry) is rolled back |
| 4 | Low | A locked account answered faster than an unknown one, revealing it exists | The locked path runs the same dummy hash |
| 5 | Low | The change-password form allowed unlimited guesses of the current password | Wrong guesses count toward the lockout, and the lock ends all sessions |
| 6 | Low | Signed-out visitors could flood the audit log | Signed-out events go to the server log, and the audit page gained a filter and paging |
| 7 | Low | Deleting the newest audit entries wasn't detected | Signed checkpoint file, checked by **Verify integrity** |
| – | Info | Owners could stretch evidence frequency to hide staleness, or set far-off due dates | Frequency is admin-only, and owners' plans are capped at 180 days |
| – | Info | Cookies could be planted from a sibling subdomain | `__Host-` cookie names over HTTPS |

### Second review and edge-case pass

A second independent reviewer focused on hidden-field tampering, retired records, upload limits, key handling, information disclosure and performance. In parallel, the code was fuzzed: 480 random submissions to 22 form routes across all four roles produced no server errors. Every finding is fixed, with regression tests in `tests/test_review2_fixes.py` and `tests/test_edge_cases.py`. Each security fix was also confirmed to fail against the old code.

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | Medium | **Round-one fix #7 was incomplete.** After the newest audit entries were deleted, the next ordinary audit event moved the checkpoint forward and "blessed" the shortened log | The checkpoint only advances if the current one still verifies. A missing or forged checkpoint is never silently recreated. `verify_chain` also rejects gaps in entry numbers |
| 2 | Medium | Framework and Program pages slowed sharply with library size (16.6 s at 1,000 controls and 20,000 evidence items), and any viewer could load them | Indexes on evidence and mappings. Every control's status is computed in three batched queries. Now 0.07 s at the same size |
| 3 | Low | Unicode digits (`١٢٣٤٥٦`) in the MFA code, or a non-ASCII CSRF token, caused a 500 and skipped the lockout counter | ASCII-only code check. Tokens are compared as bytes |
| 4 | Low | An exception could be approved on a retired control. Controls and risks could be retired twice | Retired controls only allow rejection. Retiring is one-time |
| 5 | Low | Look-alike usernames (Cyrillic `а`, full-width letters) | Usernames are plain ASCII `a-z 0-9 . _ -` |
| 6 | Low | Control characters and right-to-left overrides in titles and filenames ("invoice‮fdp.png") | All text fields reject control, invisible and direction-flipping characters. Windows paths are trimmed to the file name |
| 7 | Low | One damaged evidence file crashed the export with a 500 and left no log entry | The export stops with a clear 409 and logs `evidence.integrity_failed` |
| 8 | Info | "Today" was the UTC day, so users in Alaska or Australia hit false "past/future date" errors | One day of time-zone grace on date checks. Dates must be exactly `YYYY-MM-DD` |
| – | Info | Two admins demoting each other at once could leave no active admin (not reproduced) | Checked inside the write transaction: there's always at least one active admin |
| – | Info | Deactivating a user silently left their controls, risks and plans orphaned | A warning on deactivation, and a "reassign these" list in the Program view |

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather than a public issue.
