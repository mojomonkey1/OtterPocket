"""The audit log: an append-only, hash-chained record of everything that happens.

Each entry stores:
    prev_hash  = the entry_hash of the entry before it
    entry_hash = HMAC-SHA256(audit_key, prev_hash + this entry's content)

Change, delete or reorder any entry and every hash after it stops matching.
Because the hash is an HMAC with a key that lives outside the database,
someone with database access can't simply recompute the whole chain to
cover their tracks.

A chain alone can't notice entries cut off the END (the remaining entries
still link up perfectly). So after every commit we also save a signed
"checkpoint" file outside the database: the newest entry's number and hash.
If the database ever has fewer entries than the checkpoint says, verification
fails.
"""

import hashlib
import hmac
import json
import os
import logging
import tempfile
from pathlib import Path

from .db import utc_now_text

GENESIS_HASH = "0" * 64
log = logging.getLogger("otterpocket")  # the "previous hash" of the very first entry


def _entry_hash(audit_key, prev_hash, at, actor_id, action, entity_type, entity_id, details_json):
    # Join fields with a separator that can't appear in any of them unescaped
    # (details is JSON, so it can't contain a raw newline).
    content = "\n".join([
        prev_hash, at, actor_id or "", action, entity_type, entity_id, details_json,
    ])
    return hmac.new(audit_key, content.encode(), hashlib.sha256).hexdigest()


def record(conn, keyring, actor_id, action, entity_type, entity_id, details=None):
    """Append one entry. Call this inside the same transaction as the change
    it describes, so the change and its log entry are saved together or not at all.
    """
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
    last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS_HASH
    at = utc_now_text()
    entry_hash = _entry_hash(keyring.audit_key, prev_hash, at, actor_id, action,
                             entity_type, entity_id, details_json)
    conn.execute(
        "INSERT INTO audit_log (at, actor_id, action, entity_type, entity_id, details, prev_hash, entry_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (at, actor_id, action, entity_type, entity_id, details_json, prev_hash, entry_hash),
    )
    conn.audit_changed = True  # tells the transaction to refresh the checkpoint after commit


def record_now(conn, keyring, actor_id, action, entity_type, entity_id, details=None):
    """Append one entry in its own transaction (for events with no other change,
    like a failed login or a permission denial)."""
    from .db import transaction
    with transaction(conn):
        record(conn, keyring, actor_id, action, entity_type, entity_id, details)


def verify_chain(conn, keyring):
    """Walk the whole log and check every link.

    Returns (ok, entries_checked, first_bad_seq). first_bad_seq is None if ok.
    """
    expected_prev = GENESIS_HASH
    checked = 0
    for row in conn.execute("SELECT * FROM audit_log ORDER BY seq"):
        # Entry numbers must run 1, 2, 3... with no gaps. A gap means entries
        # were removed, even if the hashes around it were rebuilt.
        if row["seq"] != checked + 1:
            return False, checked, row["seq"]
        recomputed = _entry_hash(keyring.audit_key, row["prev_hash"], row["at"], row["actor_id"],
                                 row["action"], row["entity_type"], row["entity_id"], row["details"])
        if row["prev_hash"] != expected_prev or not hmac.compare_digest(recomputed, row["entry_hash"]):
            return False, checked, row["seq"]
        expected_prev = row["entry_hash"]
        checked += 1
    return True, checked, None


SECURITY_ACTIONS = ("security.%", "auth.login_failed", "auth.account_locked", "evidence.integrity_failed",
                    "integrity.verified", "user.%")


def entries(conn, limit=200, entity_id=None, security_only=False, before_seq=None):
    """Most recent entries first, with the actor's name attached.
    before_seq pages backwards; security_only keeps just security events."""
    sql = ("SELECT a.*, u.display_name AS actor_name FROM audit_log a "
           "LEFT JOIN users u ON u.id = a.actor_id WHERE 1 = 1 ")
    params = []
    if entity_id:
        sql += "AND a.entity_id = ? "
        params.append(entity_id)
    if before_seq:
        sql += "AND a.seq < ? "
        params.append(before_seq)
    if security_only:
        sql += "AND (" + " OR ".join("a.action LIKE ?" for _ in SECURITY_ACTIONS) + ") "
        params += list(SECURITY_ACTIONS)
    sql += "ORDER BY a.seq DESC LIMIT ?"
    params.append(limit)
    return conn.execute(sql, params).fetchall()


# ------------------------------------------------------------------ checkpoint

def _checkpoint_mac(audit_key, seq, entry_hash):
    return hmac.new(audit_key, f"checkpoint|{seq}|{entry_hash}".encode(), hashlib.sha256).hexdigest()


def write_checkpoint(conn, keyring, path):
    """Move the signed checkpoint forward to the newest entry.

    It only moves forward if the CURRENT checkpoint still checks out (valid
    signature, and the entry it points to is still in the log, unchanged).
    Otherwise someone could delete the newest entries and the very next audit
    event would quietly "bless" the shortened log. If the check fails, the
    checkpoint is left where it is, so Verify integrity keeps reporting the
    problem, and the failure is logged.
    """
    path = Path(path)
    last = conn.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    if last is None:
        return
    if path.exists():
        ok, message = verify_checkpoint(conn, keyring, path)
        if not ok:
            log.critical("Audit checkpoint NOT advanced: %s", message)
            return
        if json.loads(path.read_text())["seq"] >= last["seq"]:
            return  # already up to date (another request got there first)
    elif last["seq"] != 1 and _has_earlier_checkpoint_marker(path):
        log.critical("Audit checkpoint file is missing; NOT recreating it.")
        return
    data = {"seq": last["seq"], "entry_hash": last["entry_hash"],
            "mac": _checkpoint_mac(keyring.audit_key, last["seq"], last["entry_hash"])}
    # Write to a uniquely named temp file, then swap it in. The swap is atomic,
    # so readers never see a half-written file, and parallel writers never
    # trip over each other's temp files.
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".checkpoint-")
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(data))
    os.replace(temporary, path)
    _marker(path).touch(exist_ok=True)


def _marker(path):
    # Records that a checkpoint has existed, so deleting the checkpoint file
    # doesn't simply cause a fresh one to be created over a tampered log.
    return Path(path).with_name(Path(path).name + ".started")


def _has_earlier_checkpoint_marker(path):
    return _marker(path).exists()


def verify_checkpoint(conn, keyring, path):
    """Returns (ok, message). Catches entries deleted from the end of the log."""
    path = Path(path)
    count = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    if not path.exists():
        if count == 0:
            return True, "Empty log, no checkpoint yet."
        return False, "The audit-log checkpoint file is missing."
    try:
        data = json.loads(path.read_text())
        seq, entry_hash, mac = int(data["seq"]), data["entry_hash"], data["mac"]
    except (ValueError, KeyError, TypeError):
        return False, "The audit-log checkpoint file is unreadable."
    if not hmac.compare_digest(mac, _checkpoint_mac(keyring.audit_key, seq, entry_hash)):
        return False, "The audit-log checkpoint signature is wrong."
    row = conn.execute("SELECT entry_hash FROM audit_log WHERE seq = ?", (seq,)).fetchone()
    if row is None:
        return False, f"Entry #{seq} is recorded in the checkpoint but missing from the log: entries were deleted."
    if row["entry_hash"] != entry_hash:
        return False, f"Entry #{seq} doesn't match the checkpoint."
    return True, f"Checkpoint matches entry #{seq}."
