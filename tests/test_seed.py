"""The demo data shows off every feature."""

from otterpocket import audit_log, controls, evidence, reports


def test_demo_data_covers_every_state(seeded, keyring, evidence_dir):
    statuses = {controls.status(seeded, c) for c in controls.list_controls(seeded)}
    assert {"Evidence current", "Evidence stale", "No evidence", "Exception", "Exception expired"} <= statuses
    summary = reports.program_summary(seeded)
    assert summary["overdue_plans"] and summary["expired_exceptions"] and summary["pending_exceptions"]
    assert any(c["current_version"] > 1 for c in controls.list_controls(seeded))
    assert seeded.execute("SELECT 1 FROM evidence WHERE supersedes_id IS NOT NULL").fetchone()


def test_demo_data_passes_integrity_checks(seeded, keyring, evidence_dir):
    assert audit_log.verify_chain(seeded, keyring)[0]
    files, problems = evidence.verify_all(seeded, keyring, evidence_dir)
    assert files > 10 and problems == []


def test_demo_history_is_in_time_order(seeded):
    times = [r["at"] for r in seeded.execute("SELECT at FROM audit_log ORDER BY seq")]
    assert times == sorted(times)
