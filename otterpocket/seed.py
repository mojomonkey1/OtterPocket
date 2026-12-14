"""Demo data for Otterly Secure Inc., a fictional company.

The seed "time travels": it replays about 13 months of history in date
order, so the audit log, version history, stale evidence, the overdue plan
and the expired exception are all real records created through the normal
code paths, not faked rows.

Every demo user's password is DEMO_PASSWORD. Each person sets up MFA the
first time they sign in.
"""

from datetime import timedelta
from pathlib import Path

from . import assets, auth, control_exceptions, controls, evidence, frameworks, plans, risks
from .db import clock, transaction
from .seed_frameworks import CATALOG

DEMO_PASSWORD = "otters-hold-hands-2026"
SAMPLES = Path(__file__).parent / "sample_evidence"

USERS = [
    # username, display name, role
    ("rosa", "Rosa Rivera", "admin"),     # GRC lead
    ("dana", "Dana Kim", "admin"),        # second GRC admin, so approvals have a different person
    ("sam", "Sam Okafor", "owner"),       # identity & access
    ("linh", "Linh Nguyen", "owner"),     # cloud platform
    ("avi", "Avi Patel", "auditor"),      # external auditor, granted evidence downloads
    ("jordan", "Jordan Lee", "viewer"),   # curious colleague
]


class _TimeMachine:
    """Pretend 'now' is N days ago, then put the clock back."""

    def __init__(self):
        self.real_now = clock.now

    def go(self, days_ago):
        moment = self.real_now() - timedelta(days=days_ago)
        clock.now = lambda: moment

    def restore(self):
        clock.now = self.real_now


def is_seeded(conn):
    return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


def seed(conn, keyring, evidence_dir):
    machine = _TimeMachine()
    try:
        _seed(conn, keyring, evidence_dir, machine)
    finally:
        machine.restore()


def _day(days_from_now, machine):
    return (machine.real_now() + timedelta(days=days_from_now)).date().isoformat()


def _seed(conn, keyring, evidence_dir, machine):
    machine.go(400)
    users = {}
    for username, name, role in USERS:
        users[username] = auth.create_user(conn, keyring, None, username, name, role, DEMO_PASSWORD)
    auth.update_user(conn, keyring, None, users["avi"], "auditor", True, True)
    with transaction(conn):
        frameworks.load_catalog(conn, CATALOG)

    def who(username):
        return auth.get_user(conn, users[username])

    rosa = who("rosa")
    for code, name, description in [
        ("OKTA", "Okta", "Workforce identity provider"),
        ("AWS", "AWS production organization", "All production AWS accounts"),
        ("KELP", "Kelp AI assistant", "Internal generative AI assistant (high-risk uses blocked)"),
    ]:
        assets.create_asset(conn, keyring, rosa, code, name, description)
    asset_ids = {a["code"]: a["id"] for a in assets.list_assets(conn)}

    def control(scope_code, title, description, owner, frequency, reqs):
        scope = "org" if scope_code is None else "asset"
        return controls.create_control(conn, keyring, rosa, scope, asset_ids.get(scope_code), title, description,
                                       users[owner], frequency, reqs)

    N = "NIST-800-53:"
    I = "ISO-27001:"
    H = "HIPAA:"
    E = "EU-AI-ACT:"
    c = {}
    c["mfa"] = control(None, "Multi-factor authentication for all workforce accounts",
                       "Every workforce account must use phishing-resistant MFA to sign in to the identity provider. "
                       "Exceptions are limited to non-interactive service accounts.",
                       "sam", 90, [N + "IA-2", N + "IA-2(1)", N + "IA-2(2)", I + "A.8.5", H + "164.312(d)"])
    c["access_review"] = control(None, "Quarterly user access reviews",
                                 "Managers review their reports' access to in-scope systems every quarter. "
                                 "Removals are completed within 5 business days.",
                                 "sam", 90, [N + "AC-2", N + "AC-6", I + "A.5.18", H + "164.308(a)(4)"])
    c["at_rest"] = control(None, "Encryption of data at rest",
                           "Production data stores and backups are encrypted with customer-managed keys.",
                           "linh", 365, [N + "SC-28", N + "SC-28(1)", N + "SC-12", I + "A.8.24", H + "164.312(a)(2)(iv)"])
    c["in_transit"] = control(None, "Encryption in transit (TLS 1.2+)",
                              "All external and internal service endpoints require TLS 1.2 or higher with strong ciphers.",
                              "linh", 90, [N + "SC-8", N + "SC-13", I + "A.8.24", H + "164.312(e)(1)"])
    c["logging"] = control(None, "Centralized security logging and review",
                           "Security-relevant events from production are sent to the central SIEM, protected from "
                           "tampering, and reviewed daily by the security operations team.",
                           "linh", 30, [N + "AU-2", N + "AU-6", N + "AU-9", N + "AU-9(2)", I + "A.8.15", I + "A.8.16",
                                        H + "164.312(b)", H + "164.308(a)(1)(ii)(D)"])
    c["vulns"] = control(None, "Vulnerability scanning and patch SLAs",
                         "All in-scope assets are scanned monthly. Critical findings are fixed within 15 days, "
                         "high within 30 days.", "linh", 30, [N + "RA-5", N + "SI-2", I + "A.8.8"])
    c["ir"] = control(None, "Incident response plan and annual tabletop",
                      "The incident response plan is reviewed yearly and tested with a tabletop exercise.",
                      "rosa", 365, [N + "IR-4", N + "IR-6", I + "A.5.24", H + "164.308(a)(6)"])
    c["backups"] = control(None, "Backups and restore testing",
                           "Production data is backed up daily and a full restore is tested every quarter.",
                           "linh", 90, [N + "CP-9", N + "CP-10", I + "A.8.13", I + "A.5.30", H + "164.308(a)(7)(ii)(A)"])
    c["change"] = control(None, "Change management",
                          "Production changes need a ticket, peer review and approval before deployment.",
                          "linh", 30, [N + "CM-3", N + "CM-2", I + "A.8.32", I + "A.8.9"])
    c["risk_assessment"] = control(None, "Annual enterprise risk assessment",
                                   "The risk committee performs and approves a risk assessment every year.",
                                   "rosa", 365, [N + "RA-3", N + "PM-9", H + "164.308(a)(1)(ii)(A)", E + "Art. 9"])
    c["okta_admins"] = control("OKTA", "Okta administrator roles are limited and logged",
                               "Admin roles are held by named people with a documented reason, reviewed quarterly, "
                               "and all admin actions are logged.",
                               "sam", 90, [N + "AC-6(9)", N + "AC-2(1)", N + "AC-2(11)", I + "A.8.2"])
    c["aws_guardrails"] = control("AWS", "AWS organization guardrails",
                                  "Service control policies and AWS Config conformance packs enforce baseline "
                                  "settings across every production account.",
                                  "linh", 90, [N + "CM-6", N + "SC-7", N + "CA-7", I + "A.5.23"])
    c["kelp_oversight"] = control("KELP", "Human oversight and logging for the Kelp AI assistant",
                                  "Outputs used for decisions about people need human review before use. "
                                  "Every request is logged, and high-risk use cases are blocked at the gateway.",
                                  "linh", 30, [E + "Art. 12", E + "Art. 14", E + "Art. 26", N + "SI-4"])
    c["kelp_data"] = control("KELP", "Kelp training and grounding data governance",
                             "Data sources used to train or ground Kelp are inventoried, approved, and documented "
                             "with their lineage and known limitations.",
                             "linh", 182, [E + "Art. 10", E + "Art. 11", E + "Art. 13"])

    def risk(title, description, owner, likelihood, impact, linked):
        readable_id = risks.create_risk(conn, keyring, rosa, title, description, users[owner], likelihood, impact)
        for key in linked:
            risks.link_control(conn, keyring, rosa, readable_id, c[key])
        return readable_id

    r = {}
    r["ato"] = risk("Account takeover through phished credentials",
                    "An attacker phishes a workforce password and signs in as that person.", "sam", 4, 5,
                    ["mfa", "okta_admins"])
    r["access_creep"] = risk("Excess access builds up after role changes",
                             "People keep access they no longer need when they move teams.", "sam", 4, 3,
                             ["access_review", "okta_admins"])
    r["exposure"] = risk("Customer data exposed from storage or backups",
                         "A misconfigured store or stolen backup reveals customer data.", "linh", 2, 5,
                         ["at_rest", "in_transit", "backups"])
    r["undetected"] = risk("A breach goes undetected",
                           "Without central logging and review, an intrusion could run for weeks.", "rosa", 3, 5,
                           ["logging", "ir"])
    r["vulns"] = risk("Known vulnerabilities are exploited",
                      "Unpatched systems or drifted configuration give attackers an easy way in.", "linh", 3, 4,
                      ["vulns", "aws_guardrails", "change"])
    r["ai"] = risk("Kelp gives harmful or biased output without review",
                   "AI output is used for a decision about a person without human oversight, or the model was "
                   "grounded on data nobody approved.", "linh", 3, 4, ["kelp_oversight", "kelp_data"])

    def upload(days_ago, owner, key, filename, title, source, collected_days_ago, reference="", supersedes=None):
        machine.go(days_ago)
        data = (SAMPLES / filename).read_bytes()
        return evidence.add_evidence(conn, keyring, evidence_dir, who(owner), c[key], title, "",
                                     source, reference, _day(-collected_days_ago, machine), filename, data, True,
                                     supersedes_readable_id=supersedes)

    # --- an old tabletop, and an exception for it that has since expired
    upload(390, "rosa", "ir", "ir_tabletop_2025.txt", "2025 incident response tabletop report",
           "GRC shared drive", 395)
    machine.go(300)
    exc = control_exceptions.request_exception(
        conn, keyring, who("rosa"), c["ir"], "2026 tabletop exercise",
        "The tabletop is postponed while the new on-call rotation beds in.",
        "Incident runbooks were refreshed and reviewed by the security team.", _day(-20, machine))
    control_exceptions.decide(conn, keyring, who("dana"), exc, True, "Approved for one cycle only.")

    upload(268, "rosa", "risk_assessment", "risk_assessment_2026.pdf", "2026 risk assessment (approved)",
           "Risk committee minutes", 270)

    # --- a plan that was finished on time
    machine.go(200)
    done_plan = plans.create_plan(conn, keyring, who("sam"), "Roll out phishing-resistant MFA to contractors",
                                  "Issue FIDO2 keys to every contractor and turn off SMS codes.",
                                  _day(-150, machine), users["sam"], risk_readable_id=r["ato"])
    upload(160, "linh", "aws_guardrails", "aws_config_rules.png", "AWS Config conformance pack snapshot",
           "AWS Config (org aggregator)", 165)
    upload(158, "linh", "at_rest", "s3_default_encryption.png", "Default encryption on production storage",
           "AWS guardrail report", 160)
    machine.go(155)
    plans.update_status(conn, keyring, who("sam"), done_plan, "done", "All contractors enrolled; SMS disabled.")

    upload(125, "sam", "access_review", "access_review_2026q3.csv", "Q3 access review results",
           "Okta access certification export", 130)
    q3 = upload(118, "sam", "okta_admins", "okta_admin_roles_q3.png", "Okta admin role assignments (Q3)",
                "Okta Admin Console", 120)

    # --- a plan that's now overdue
    machine.go(90)
    late_plan = plans.create_plan(conn, keyring, who("rosa"), "Send all production logs to the central SIEM",
                                  "Onboard the remaining 6 production accounts and the Kelp gateway.",
                                  _day(-15, machine), users["linh"], risk_readable_id=r["undetected"])
    machine.go(60)
    plans.update_status(conn, keyring, who("linh"), late_plan, "in_progress", "4 of 6 accounts onboarded.")

    upload(25, "linh", "change", "change_tickets_nov.csv", "November change tickets sample",
           "Change management system", 25)
    upload(22, "sam", "okta_admins", "okta_admin_roles_q4.png", "Okta admin role assignments (Q4)",
           "Okta Admin Console", 24, supersedes=q3)
    upload(17, "linh", "vulns", "vuln_scan_summary.txt", "November vulnerability scan summary",
           "Vulnerability scanner", 18)
    machine.go(17)
    plans.create_plan(conn, keyring, who("sam"), "Automate quarterly access reviews",
                      "Move the review into Okta access certifications so it can't be skipped.",
                      _day(40, machine), users["sam"], control_readable_id=c["access_review"])

    # --- the backups control is covered by an active exception that's about to expire
    machine.go(15)
    exc = control_exceptions.request_exception(
        conn, keyring, who("linh"), c["backups"], "Q4 full restore test",
        "The restore test environment is being rebuilt in the new region.",
        "Daily backup job success is monitored; a partial restore was tested in October.", _day(25, machine))
    control_exceptions.decide(conn, keyring, who("rosa"), exc, True, "Approved until the new environment is ready.")

    upload(14, "linh", "in_transit", "tls_scan_results.json", "TLS endpoint scan", "Internal TLS audit job", 14,
           reference="https://scanner.otterly.example/runs/2026-11-30")
    upload(13, "linh", "kelp_oversight", "kelp_oversight_log.log", "Kelp gateway oversight log sample",
           "Kelp AI gateway logs", 13)
    upload(12, "sam", "mfa", "mfa_policy.png", "Workforce MFA policy", "Okta Admin Console", 12)

    # --- a control edited after its evidence was uploaded (shows versioning)
    machine.go(10)
    change = controls.get_control(conn, c["change"])
    controls.update_control(conn, keyring, who("linh"), c["change"], change["title"],
                            change["description"] + " Emergency changes are reviewed within 2 business days.",
                            30, "Added the emergency change rule from the November CAB.")
    plans.create_plan(conn, keyring, who("linh"), "Document Kelp training data sources and lineage",
                      "Build the data inventory the EU AI Act technical documentation needs.",
                      _day(75, machine), users["linh"], control_readable_id=c["kelp_data"])

    # --- a request still waiting for a decision
    machine.go(2)
    control_exceptions.request_exception(
        conn, keyring, who("linh"), c["kelp_data"], "Third-party foundation model pre-training data",
        "The model vendor hasn't published full pre-training data lineage.",
        "Contractual data-use terms reviewed; grounding data is fully inventoried.", _day(150, machine))
