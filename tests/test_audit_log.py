"""The hash-chained audit log."""

import hashlib
import json
import os

from otterpocket import audit_log, keys


def _add_entries(conn, keyring, n=3):
    for i in range(n):
        audit_log.record_now(conn, keyring, None, "test.event", "thing", f"id-{i}", {"i": i})


def _drop_guards(conn):
    """Simulate an attacker with full database access: remove the triggers."""
    conn.execute("DROP TRIGGER audit_log_no_update")
    conn.execute("DROP TRIGGER audit_log_no_delete")


def test_untouched_chain_verifies(conn, keyring):
    _add_entries(conn, keyring)
    ok, checked, bad = audit_log.verify_chain(conn, keyring)
    assert ok and checked == 3 and bad is None


def test_each_entry_points_at_the_previous_one(conn, keyring):
    _add_entries(conn, keyring)
    rows = conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
    assert rows[0]["prev_hash"] == audit_log.GENESIS_HASH
    assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
    assert rows[2]["prev_hash"] == rows[1]["entry_hash"]


def test_edited_entry_is_detected(conn, keyring):
    _add_entries(conn, keyring)
    _drop_guards(conn)
    conn.execute("UPDATE audit_log SET details = ? WHERE seq = 2", (json.dumps({"i": 99}),))
    ok, _, bad = audit_log.verify_chain(conn, keyring)
    assert not ok and bad == 2


def test_deleted_entry_is_detected(conn, keyring):
    _add_entries(conn, keyring)
    _drop_guards(conn)
    conn.execute("DELETE FROM audit_log WHERE seq = 2")
    ok, _, bad = audit_log.verify_chain(conn, keyring)
    assert not ok and bad == 3


def test_attacker_without_the_key_cannot_rebuild_the_chain(conn, keyring):
    """Even rewriting EVERY hash fails, because the hashes are HMACs keyed
    with a secret that isn't in the database."""
    _add_entries(conn, keyring)
    _drop_guards(conn)
    attacker = keys.KeyRing(os.urandom(32))  # the attacker's guess at the key
    prev = audit_log.GENESIS_HASH
    for row in conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall():
        details = json.dumps({"i": "forged"})
        forged = audit_log._entry_hash(attacker.audit_key, prev, row["at"], row["actor_id"], row["action"],
                                       row["entity_type"], row["entity_id"], details)
        conn.execute("UPDATE audit_log SET details = ?, prev_hash = ?, entry_hash = ? WHERE seq = ?",
                     (details, prev, forged, row["seq"]))
        prev = forged
    ok, _, bad = audit_log.verify_chain(conn, keyring)
    assert not ok and bad == 1


def test_plain_sha256_forgery_also_fails(conn, keyring):
    _add_entries(conn, keyring, 1)
    _drop_guards(conn)
    fake = hashlib.sha256(b"anything").hexdigest()
    conn.execute("UPDATE audit_log SET entry_hash = ?", (fake,))
    assert audit_log.verify_chain(conn, keyring)[0] is False


def test_entries_are_listed_newest_first(conn, keyring):
    _add_entries(conn, keyring)
    seqs = [row["seq"] for row in audit_log.entries(conn)]
    assert seqs == sorted(seqs, reverse=True)
