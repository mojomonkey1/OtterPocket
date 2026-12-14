-- OtterPocket database schema (SQLite).
--
-- Design rules you can see in this file:
--   * Every record has a permanent internal UUID (id) and, where people need
--     to talk about it, a human-readable ID (readable_id) that is never reused.
--   * Nothing that matters for an audit is ever hard-deleted. Triggers at the
--     bottom of this file make DELETE fail. Records are "retired" instead.
--   * Evidence, control versions and the audit log are append-only:
--     triggers make UPDATE fail too. Corrections are new rows.

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------- people

CREATE TABLE users (
    id                    TEXT PRIMARY KEY,
    username              TEXT NOT NULL UNIQUE,
    display_name          TEXT NOT NULL,
    role                  TEXT NOT NULL CHECK (role IN ('viewer', 'owner', 'admin', 'auditor')),
    password_hash         TEXT NOT NULL,
    totp_secret_encrypted BLOB,             -- NULL until the user enrolls MFA
    totp_enrolled         INTEGER NOT NULL DEFAULT 0,
    last_totp_step        INTEGER NOT NULL DEFAULT 0,  -- stops a code being reused
    failed_logins         INTEGER NOT NULL DEFAULT 0,
    locked_until          TEXT,
    can_download_evidence INTEGER NOT NULL DEFAULT 0,  -- extra grant for auditors/viewers
    active                INTEGER NOT NULL DEFAULT 1,
    created_at            TEXT NOT NULL
);

-- Server-side sessions. We store a hash of the cookie value, never the value
-- itself, so a copy of the database can't be used to hijack a session.
CREATE TABLE sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id),
    mfa_passed   INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

-- ---------------------------------------------------------------- IDs

CREATE TABLE id_counters (
    prefix     TEXT PRIMARY KEY,
    last_value INTEGER NOT NULL
);

-- ---------------------------------------------------------------- assets

-- A tool, app or product that a control can be specific to (e.g. OKTA).
CREATE TABLE assets (
    id          TEXT PRIMARY KEY,
    code        TEXT NOT NULL UNIQUE,   -- used inside control IDs: CTL-APP-OKTA-0001
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    retired     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

-- ---------------------------------------------------------------- frameworks

-- kind = 'catalog'    a control catalog (NIST 800-53)
--        'baseline'   a selection of catalog requirements (FedRAMP Moderate, IL5)
--        'standalone' its own requirements (ISO 27001, HIPAA, EU AI Act)
CREATE TABLE frameworks (
    id   TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('catalog', 'baseline', 'standalone'))
);

CREATE TABLE requirements (
    id           TEXT PRIMARY KEY,          -- e.g. 'NIST-800-53:AC-2'
    framework_id TEXT NOT NULL REFERENCES frameworks(id),
    ref          TEXT NOT NULL,             -- e.g. 'AC-2'
    title        TEXT NOT NULL
);

-- Which catalog requirements a baseline includes. This is what makes
-- inheritance work: map a control to NIST AC-2 and it counts for every
-- baseline listed here that contains AC-2.
CREATE TABLE baseline_members (
    baseline_id    TEXT NOT NULL REFERENCES frameworks(id),
    requirement_id TEXT NOT NULL REFERENCES requirements(id),
    PRIMARY KEY (baseline_id, requirement_id)
);

-- ---------------------------------------------------------------- controls

CREATE TABLE controls (
    id                   TEXT PRIMARY KEY,
    readable_id          TEXT NOT NULL UNIQUE,
    scope                TEXT NOT NULL CHECK (scope IN ('org', 'asset')),
    asset_id             TEXT REFERENCES assets(id),
    current_version      INTEGER NOT NULL,
    retired              INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT NOT NULL,
    CHECK ((scope = 'org' AND asset_id IS NULL) OR (scope = 'asset' AND asset_id IS NOT NULL))
);

-- Every edit to a control makes a new row here. Old rows never change.
CREATE TABLE control_versions (
    control_id               TEXT NOT NULL REFERENCES controls(id),
    version                  INTEGER NOT NULL,
    title                    TEXT NOT NULL,
    description              TEXT NOT NULL,
    owner_id                 TEXT NOT NULL REFERENCES users(id),
    collection_frequency_days INTEGER NOT NULL,
    requirement_ids_json     TEXT NOT NULL,   -- snapshot of mappings at this version
    change_note              TEXT NOT NULL,
    changed_by               TEXT NOT NULL REFERENCES users(id),
    changed_at               TEXT NOT NULL,
    PRIMARY KEY (control_id, version)
);

-- Current mappings, kept in a table so we can query coverage quickly.
-- The history of mappings lives in control_versions.requirement_ids_json.
CREATE TABLE control_mappings (
    control_id     TEXT NOT NULL REFERENCES controls(id),
    requirement_id TEXT NOT NULL REFERENCES requirements(id),
    PRIMARY KEY (control_id, requirement_id)
);

-- ---------------------------------------------------------------- risks

CREATE TABLE risks (
    id          TEXT PRIMARY KEY,
    readable_id TEXT NOT NULL UNIQUE,
    title       TEXT NOT NULL,
    description TEXT NOT NULL,
    owner_id    TEXT NOT NULL REFERENCES users(id),
    likelihood  INTEGER NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
    impact      INTEGER NOT NULL CHECK (impact BETWEEN 1 AND 5),
    retired     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

-- A risk can be mitigated by many controls, and a control can mitigate many risks.
CREATE TABLE risk_controls (
    risk_id    TEXT NOT NULL REFERENCES risks(id),
    control_id TEXT NOT NULL REFERENCES controls(id),
    PRIMARY KEY (risk_id, control_id)
);

-- ---------------------------------------------------------------- plans

CREATE TABLE plans (
    id           TEXT PRIMARY KEY,
    readable_id  TEXT NOT NULL UNIQUE,
    title        TEXT NOT NULL,
    description  TEXT NOT NULL,
    owner_id     TEXT NOT NULL REFERENCES users(id),
    due_date     TEXT NOT NULL,                 -- YYYY-MM-DD
    status       TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'done')),
    risk_id      TEXT REFERENCES risks(id),
    control_id   TEXT REFERENCES controls(id),
    created_at   TEXT NOT NULL,
    completed_at TEXT,
    CHECK (risk_id IS NOT NULL OR control_id IS NOT NULL)
);

-- ---------------------------------------------------------------- exceptions

CREATE TABLE exceptions (
    id                    TEXT PRIMARY KEY,
    readable_id           TEXT NOT NULL UNIQUE,
    control_id            TEXT NOT NULL REFERENCES controls(id),
    scope_note            TEXT NOT NULL,
    justification         TEXT NOT NULL,
    compensating_controls TEXT NOT NULL DEFAULT '',
    expires_on            TEXT NOT NULL,        -- YYYY-MM-DD, at most 12 months out
    status                TEXT NOT NULL CHECK (status IN ('requested', 'approved', 'rejected')),
    requested_by          TEXT NOT NULL REFERENCES users(id),
    requested_at          TEXT NOT NULL,
    decided_by            TEXT REFERENCES users(id),
    decided_at            TEXT,
    decision_note         TEXT NOT NULL DEFAULT '',
    -- Separation of duties, enforced by the database as a last line of defence.
    CHECK (decided_by IS NULL OR decided_by <> requested_by)
);

-- ---------------------------------------------------------------- evidence

-- Evidence rows are append-only. A correction is a new row whose
-- supersedes_id points at the row it replaces.
CREATE TABLE evidence (
    id                TEXT PRIMARY KEY,
    readable_id       TEXT NOT NULL UNIQUE,
    control_id        TEXT NOT NULL REFERENCES controls(id),
    control_version   INTEGER NOT NULL,   -- the control wording this evidence was uploaded against
    title             TEXT NOT NULL,
    description       TEXT NOT NULL,
    source_system     TEXT NOT NULL,      -- source of truth, e.g. 'Okta Admin Console'
    source_reference  TEXT NOT NULL DEFAULT '',  -- optional link or query
    collected_at      TEXT NOT NULL,      -- when the screenshot/log was captured (user-supplied)
    uploaded_at       TEXT NOT NULL,      -- stamped by the server
    collected_by      TEXT NOT NULL REFERENCES users(id),  -- the signed-in user, never typed in
    original_filename TEXT NOT NULL,
    file_type         TEXT NOT NULL,      -- png, jpg, pdf, txt, csv, json, log
    size_bytes        INTEGER NOT NULL,
    sha256            TEXT NOT NULL,      -- hash of the original (unencrypted) file
    storage_name      TEXT NOT NULL,      -- encrypted file on disk
    wrapped_key       BLOB NOT NULL,      -- this file's own key, encrypted by the master key
    nonce             BLOB NOT NULL,
    pii_attested      INTEGER NOT NULL CHECK (pii_attested = 1),
    supersedes_id     TEXT REFERENCES evidence(id)
);

-- Finding a control's evidence is the most common query; keep it fast.
CREATE INDEX IF NOT EXISTS evidence_by_control ON evidence(control_id, collected_at);
CREATE INDEX IF NOT EXISTS mappings_by_requirement ON control_mappings(requirement_id);

-- A piece of evidence can be replaced only once (no forks in its history).
CREATE UNIQUE INDEX evidence_supersedes_once ON evidence(supersedes_id) WHERE supersedes_id IS NOT NULL;

-- Retiring evidence is recorded as a separate fact rather than by editing
-- the evidence row, so the evidence row itself can stay untouched forever.
CREATE TABLE evidence_retirements (
    evidence_id TEXT PRIMARY KEY REFERENCES evidence(id),
    retired_by  TEXT NOT NULL REFERENCES users(id),
    retired_at  TEXT NOT NULL,
    reason      TEXT NOT NULL
);

-- ---------------------------------------------------------------- audit log

-- Hash-chained: each entry's hash covers its own content plus the previous
-- entry's hash, signed with a key the database doesn't hold.
CREATE TABLE audit_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT NOT NULL,
    actor_id    TEXT,                -- NULL for system events / failed logins
    action      TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id   TEXT NOT NULL,
    details     TEXT NOT NULL,       -- JSON
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);

-- ---------------------------------------------------------------- guard rails

CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence is never deleted; retire it instead'); END;

CREATE TRIGGER evidence_retirements_no_update BEFORE UPDATE ON evidence_retirements
BEGIN SELECT RAISE(ABORT, 'evidence retirements are append-only'); END;
CREATE TRIGGER evidence_retirements_no_delete BEFORE DELETE ON evidence_retirements
BEGIN SELECT RAISE(ABORT, 'evidence retirements are append-only'); END;

CREATE TRIGGER control_versions_no_update BEFORE UPDATE ON control_versions
BEGIN SELECT RAISE(ABORT, 'control versions are append-only'); END;
CREATE TRIGGER control_versions_no_delete BEFORE DELETE ON control_versions
BEGIN SELECT RAISE(ABORT, 'control versions are append-only'); END;

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TRIGGER controls_no_delete BEFORE DELETE ON controls
BEGIN SELECT RAISE(ABORT, 'controls are never deleted; retire them instead'); END;
CREATE TRIGGER risks_no_delete BEFORE DELETE ON risks
BEGIN SELECT RAISE(ABORT, 'risks are never deleted; retire them instead'); END;
CREATE TRIGGER assets_no_delete BEFORE DELETE ON assets
BEGIN SELECT RAISE(ABORT, 'assets are never deleted; retire them instead'); END;
CREATE TRIGGER plans_no_delete BEFORE DELETE ON plans
BEGIN SELECT RAISE(ABORT, 'plans are never deleted'); END;
CREATE TRIGGER exceptions_no_delete BEFORE DELETE ON exceptions
BEGIN SELECT RAISE(ABORT, 'exceptions are never deleted'); END;
CREATE TRIGGER users_no_delete BEFORE DELETE ON users
BEGIN SELECT RAISE(ABORT, 'users are never deleted; deactivate them instead'); END;
