"""The starter framework catalog.

IMPORTANT: this is a *sample* of real requirements, chosen to make the demo
meaningful. It is not the complete text of any framework, and the baseline
membership lists are illustrative. For a real program, import the official
catalogs and baselines (NIST publishes 800-53 and the FedRAMP baselines as
OSCAL JSON) into this same format.

Format:
  catalog / standalone frameworks list their own requirements as (ref, title).
  baseline frameworks list `source` (the catalog) and `includes` (refs from it).
"""

NIST_800_53 = [
    ("AC-2", "Account Management"),
    ("AC-2(1)", "Account Management | Automated System Account Management"),
    ("AC-2(11)", "Account Management | Usage Conditions"),
    ("AC-3", "Access Enforcement"),
    ("AC-6", "Least Privilege"),
    ("AC-6(9)", "Least Privilege | Log Use of Privileged Functions"),
    ("AU-2", "Event Logging"),
    ("AU-6", "Audit Record Review, Analysis, and Reporting"),
    ("AU-9", "Protection of Audit Information"),
    ("AU-9(2)", "Protection of Audit Information | Store on Separate Physical Systems or Components"),
    ("CA-7", "Continuous Monitoring"),
    ("CM-2", "Baseline Configuration"),
    ("CM-3", "Configuration Change Control"),
    ("CM-6", "Configuration Settings"),
    ("CP-9", "System Backup"),
    ("CP-10", "System Recovery and Reconstitution"),
    ("IA-2", "Identification and Authentication (Organizational Users)"),
    ("IA-2(1)", "Identification and Authentication | Multi-factor Authentication to Privileged Accounts"),
    ("IA-2(2)", "Identification and Authentication | Multi-factor Authentication to Non-privileged Accounts"),
    ("IA-5", "Authenticator Management"),
    ("IR-4", "Incident Handling"),
    ("IR-6", "Incident Reporting"),
    ("PM-9", "Risk Management Strategy"),
    ("RA-3", "Risk Assessment"),
    ("RA-5", "Vulnerability Monitoring and Scanning"),
    ("SC-7", "Boundary Protection"),
    ("SC-8", "Transmission Confidentiality and Integrity"),
    ("SC-12", "Cryptographic Key Establishment and Management"),
    ("SC-13", "Cryptographic Protection"),
    ("SC-28", "Protection of Information at Rest"),
    ("SC-28(1)", "Protection of Information at Rest | Cryptographic Protection"),
    ("SI-2", "Flaw Remediation"),
    ("SI-4", "System Monitoring"),
    ("SR-3", "Supply Chain Controls and Processes"),
]

_HIGH_ONLY = {"AC-2(11)", "AU-9(2)"}
_NOT_IN_FEDRAMP = {"PM-9"}  # program management controls sit outside the FedRAMP baselines

FEDRAMP_MODERATE = [ref for ref, _ in NIST_800_53 if ref not in _HIGH_ONLY | _NOT_IN_FEDRAMP]
FEDRAMP_HIGH = [ref for ref, _ in NIST_800_53 if ref not in _NOT_IN_FEDRAMP]
IL5 = list(FEDRAMP_HIGH)  # DoD IL5 builds on FedRAMP High; additions are out of scope for this sample

CATALOG = {
    "frameworks": [
        {"id": "NIST-800-53", "name": "NIST SP 800-53 Rev. 5", "kind": "catalog",
         "requirements": NIST_800_53},
        {"id": "FEDRAMP-MOD", "name": "FedRAMP Moderate", "kind": "baseline",
         "source": "NIST-800-53", "includes": FEDRAMP_MODERATE},
        {"id": "FEDRAMP-HIGH", "name": "FedRAMP High", "kind": "baseline",
         "source": "NIST-800-53", "includes": FEDRAMP_HIGH},
        {"id": "DOD-IL5", "name": "DoD Impact Level 5", "kind": "baseline",
         "source": "NIST-800-53", "includes": IL5},
        {"id": "ISO-27001", "name": "ISO/IEC 27001:2022 Annex A", "kind": "standalone", "requirements": [
            ("A.5.15", "Access control"),
            ("A.5.18", "Access rights"),
            ("A.5.23", "Information security for use of cloud services"),
            ("A.5.24", "Information security incident management planning and preparation"),
            ("A.5.30", "ICT readiness for business continuity"),
            ("A.8.2", "Privileged access rights"),
            ("A.8.5", "Secure authentication"),
            ("A.8.8", "Management of technical vulnerabilities"),
            ("A.8.9", "Configuration management"),
            ("A.8.13", "Information backup"),
            ("A.8.15", "Logging"),
            ("A.8.16", "Monitoring activities"),
            ("A.8.24", "Use of cryptography"),
            ("A.8.32", "Change management"),
        ]},
        {"id": "HIPAA", "name": "HIPAA Security Rule", "kind": "standalone", "requirements": [
            ("164.308(a)(1)(ii)(A)", "Risk analysis"),
            ("164.308(a)(1)(ii)(D)", "Information system activity review"),
            ("164.308(a)(4)", "Information access management"),
            ("164.308(a)(5)(ii)(D)", "Password management"),
            ("164.308(a)(6)", "Security incident procedures"),
            ("164.308(a)(7)(ii)(A)", "Data backup plan"),
            ("164.312(a)(1)", "Access control"),
            ("164.312(a)(2)(iv)", "Encryption and decryption"),
            ("164.312(b)", "Audit controls"),
            ("164.312(c)(1)", "Integrity"),
            ("164.312(d)", "Person or entity authentication"),
            ("164.312(e)(1)", "Transmission security"),
        ]},
        {"id": "EU-AI-ACT", "name": "EU AI Act (high-risk system obligations)", "kind": "standalone",
         "requirements": [
            ("Art. 9", "Risk management system"),
            ("Art. 10", "Data and data governance"),
            ("Art. 11", "Technical documentation"),
            ("Art. 12", "Record-keeping"),
            ("Art. 13", "Transparency and provision of information to deployers"),
            ("Art. 14", "Human oversight"),
            ("Art. 15", "Accuracy, robustness and cybersecurity"),
            ("Art. 17", "Quality management system"),
            ("Art. 26", "Obligations of deployers of high-risk AI systems"),
            ("Art. 72", "Post-market monitoring"),
        ]},
    ]
}
