"""Database connection and small helpers.

Every query in OtterPocket goes through sqlite3 with "?" placeholders.
We never build SQL by gluing strings together with user input, which is
what keeps SQL injection out (OWASP A03).
"""

import logging
import sqlite3
import uuid
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

SCHEMA_FILE = Path(__file__).parent / "schema.sql"


class Connection(sqlite3.Connection):
    """A normal SQLite connection that can run a hook after each commit.
    The audit log uses it to save a signed "latest entry" checkpoint outside
    the database (see audit_log.write_checkpoint)."""
    after_commit = None      # a function(conn), or None
    audit_changed = False    # set by audit_log.record


def connect(database_path, after_commit=None):
    """Open a connection with the settings every part of the app relies on."""
    conn = sqlite3.connect(database_path, isolation_level=None,  # we manage transactions ourselves
                           factory=Connection)
    conn.after_commit = after_commit
    conn.row_factory = sqlite3.Row  # rows behave like dicts: row["title"]
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def create_schema(conn):
    conn.executescript(SCHEMA_FILE.read_text())


def upgrade_schema(conn):
    """Small, safe additions for databases created by an older version."""
    conn.execute("CREATE INDEX IF NOT EXISTS evidence_by_control ON evidence(control_id, collected_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS mappings_by_requirement ON control_mappings(requirement_id)")


def schema_exists(conn):
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'users'"
    ).fetchone()
    return row is not None


class transaction:
    """Run a block of work as one all-or-nothing unit.

        with transaction(conn):
            ...several inserts...

    If anything inside raises an error, none of it is saved. This matters
    because a record and its audit-log entry must be written together.
    """

    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        # IMMEDIATE takes the write lock up front, so two requests can't
        # interleave and hand out the same readable ID or audit-log hash.
        self.conn.execute("BEGIN IMMEDIATE")
        return self.conn

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.conn.execute("COMMIT")
            if self.conn.audit_changed and self.conn.after_commit:
                self.conn.audit_changed = False
                try:
                    self.conn.after_commit(self.conn)
                except OSError:
                    # The change is already safely committed. A missed checkpoint
                    # is caught up by the next commit, so log it and carry on.
                    logging.getLogger("otterpocket").exception("Could not write audit checkpoint")
        else:
            self.conn.audit_changed = False
            self.conn.execute("ROLLBACK")
        return False  # never swallow the error


def new_uuid():
    return str(uuid.uuid4())


# ------------------------------------------------------------------ time
# All times are stored in UTC as text like 2026-12-14T21:05:09Z.
# Tests replace `clock.now` to pretend it's a different day.

class _Clock:
    def now(self):
        return datetime.now(timezone.utc)


clock = _Clock()


def utc_now_text():
    return clock.now().strftime("%Y-%m-%dT%H:%M:%SZ")


def today():
    return clock.now().date()


def parse_utc(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# Stored times are UTC, but people pick dates in their own time zone. Anywhere
# from UTC-12 to UTC+14, "today" is at most one day away from UTC's today, so
# "not in the past/future" checks allow one day of grace.
TIMEZONE_GRACE = timedelta(days=1)


def parse_day(text):
    """Parse exactly YYYY-MM-DD. Raises ValueError for anything else
    (Python would otherwise also accept forms like 20261201 or 2026-W49-1)."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text or ""):
        raise ValueError("expected YYYY-MM-DD")
    return date.fromisoformat(text)
