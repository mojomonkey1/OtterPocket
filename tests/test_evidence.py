"""Evidence upload rules, encryption, integrity, superseding and retiring."""

import sqlite3
from pathlib import Path

import pytest

from otterpocket import controls, evidence
from otterpocket.errors import PermissionDenied, ValidationError

from .conftest import TINY_PNG


@pytest.fixture
def upload(conn, keyring, evidence_dir, owner, control_id, frozen_clock):
    def _upload(filename="shot.png", data=TINY_PNG, actor=owner, attested=True, collected=None, **kwargs):
        collected = collected or frozen_clock.now.date().isoformat()
        return evidence.add_evidence(conn, keyring, evidence_dir, actor, control_id, "Screenshot", "",
                                     "Okta Admin Console", "", collected, filename, data, attested, **kwargs)
    return _upload


# ---------------------------------------------------------------- file type checks

@pytest.mark.parametrize("filename, data, expected", [
    ("a.png", TINY_PNG, "png"),
    ("a.jpeg", b"\xff\xd8\xff\xe0" + b"x" * 10, "jpg"),
    ("a.pdf", b"%PDF-1.4 ...", "pdf"),
    ("a.csv", b"user,role\nsam,admin\n", "csv"),
    ("a.json", b'{"ok": true}', "json"),
    ("a.log", b"2026-01-01 INFO started\n", "log"),
    ("a.txt", "plain text with unicode é".encode(), "txt"),
])
def test_allowed_files(filename, data, expected):
    assert evidence.detect_type(filename, data) == expected


@pytest.mark.parametrize("filename, data", [
    ("a.jpg", TINY_PNG),                                 # name and contents disagree
    ("a.png", b"<html><script>alert(1)</script>"),        # HTML pretending to be an image
    ("a.svg", b"<svg onload=alert(1)>"),                  # SVG not allowed at all
    ("a.txt", b"<!DOCTYPE html><html></html>"),           # HTML pretending to be text
    ("a.txt", b"  <svg xmlns='...'>"),
    ("a.html", b"<p>hi</p>"),
    ("a.exe", b"MZ\x90\x00"),
    ("a.json", b"{not json"),
    ("a.txt", b"binary\x00data"),
    ("a.txt", b"\xff\xfe\xfa not utf8"),
    ("a.png", b""),
    ("noextension", b"hello"),
])
def test_rejected_files(filename, data):
    with pytest.raises(ValidationError):
        evidence.detect_type(filename, data)


def test_files_over_25mb_are_rejected():
    with pytest.raises(ValidationError):
        evidence.detect_type("big.txt", b"a" * (evidence.MAX_FILE_BYTES + 1))


# ---------------------------------------------------------------- upload

def test_upload_records_source_of_truth(conn, upload, owner, control_id, frozen_clock):
    readable = upload()
    item = evidence.get_evidence(conn, readable)
    assert readable == "EVD-000001"
    assert item["collected_by"] == owner["id"]          # server-set, not typed in
    assert item["uploaded_at"].startswith(frozen_clock.now.date().isoformat())
    assert item["source_system"] == "Okta Admin Console"
    assert item["control_readable_id"] == control_id
    assert item["control_version"] == 1
    assert item["pii_attested"] == 1


def test_personal_data_attestation_is_required(upload):
    with pytest.raises(ValidationError):
        upload(attested=False)


def test_collection_date_cannot_be_in_the_future(upload, frozen_clock):
    from datetime import timedelta
    with pytest.raises(ValidationError):
        upload(collected=(frozen_clock.now.date() + timedelta(days=1)).isoformat())
    with pytest.raises(ValidationError):
        upload(collected="yesterday")


def test_file_is_encrypted_on_disk(conn, upload, evidence_dir):
    secret_text = b"user,password_last_rotated\nsam,2026-01-01\n"
    readable = upload("a.csv", secret_text)
    stored = (Path(evidence_dir) / evidence.get_evidence(conn, readable)["storage_name"]).read_bytes()
    assert secret_text not in stored and b"sam" not in stored


def test_read_back_matches_and_is_logged(conn, keyring, evidence_dir, upload, owner):
    readable = upload()
    _, data = evidence.read_file(conn, keyring, evidence_dir, owner, readable)
    assert data == TINY_PNG
    assert conn.execute("SELECT 1 FROM audit_log WHERE action = 'evidence.downloaded'").fetchone()


def test_tampered_file_is_refused(conn, keyring, evidence_dir, upload, owner):
    readable = upload()
    path = Path(evidence_dir) / evidence.get_evidence(conn, readable)["storage_name"]
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 0xFF
    path.write_bytes(bytes(raw))
    with pytest.raises(evidence.IntegrityError):
        evidence.read_file(conn, keyring, evidence_dir, owner, readable)
    assert conn.execute("SELECT 1 FROM audit_log WHERE action = 'evidence.integrity_failed'").fetchone()
    files, problems = evidence.verify_all(conn, keyring, evidence_dir)
    assert files == 1 and len(problems) == 1


def test_missing_file_is_reported(conn, keyring, evidence_dir, upload):
    readable = upload()
    (Path(evidence_dir) / evidence.get_evidence(conn, readable)["storage_name"]).unlink()
    assert len(evidence.verify_all(conn, keyring, evidence_dir)[1]) == 1


def test_evidence_rows_are_immutable(conn, upload):
    upload()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE evidence SET title = 'edited'")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM evidence")


def test_correction_supersedes_and_keeps_history(conn, upload, control_id):
    first = upload()
    second = upload(supersedes_readable_id=first)
    assert evidence.get_evidence(conn, first)["superseded_by"] == second
    assert evidence.get_evidence(conn, second)["supersedes"] == first
    control = controls.get_control(conn, control_id)
    assert [e["readable_id"] for e in evidence.current_for_control(conn, control["id"])] == [second]
    assert len(evidence.list_for_control(conn, control["id"])) == 2


def test_evidence_can_only_be_replaced_once(upload):
    first = upload()
    upload(supersedes_readable_id=first)
    with pytest.raises(ValidationError):
        upload(supersedes_readable_id=first)


def test_cannot_supersede_evidence_on_another_control(conn, keyring, evidence_dir, admin, owner, upload, frozen_clock):
    other = controls.create_control(conn, keyring, admin, "org", None, "Other", "D", owner["id"], 90, [])
    first = upload()
    with pytest.raises(ValidationError):
        evidence.add_evidence(conn, keyring, evidence_dir, owner, other, "x", "", "s", "",
                              frozen_clock.now.date().isoformat(), "a.png", TINY_PNG, True,
                              supersedes_readable_id=first)


def test_retire_keeps_the_record(conn, keyring, upload, owner, control_id):
    readable = upload()
    evidence.retire_evidence(conn, keyring, owner, readable, "Wrong screenshot")
    item = evidence.get_evidence(conn, readable)
    assert item["retired"] and item["retired_reason"] == "Wrong screenshot"
    control = controls.get_control(conn, control_id)
    assert evidence.current_for_control(conn, control["id"]) == []
    with pytest.raises(ValidationError):
        evidence.retire_evidence(conn, keyring, owner, readable, "again")


def test_strangers_cannot_upload_or_download(conn, keyring, evidence_dir, upload, make_user):
    readable = upload()
    stranger = make_user("owner")
    with pytest.raises(PermissionDenied):
        upload(actor=stranger)
    with pytest.raises(PermissionDenied):
        evidence.read_file(conn, keyring, evidence_dir, stranger, readable)


def test_failed_upload_leaves_no_orphan_file(conn, keyring, evidence_dir, owner, control_id, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("database fell over")
    monkeypatch.setattr(evidence.ids, "next_id", boom)
    with pytest.raises(RuntimeError):
        evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "x", "", "s", "",
                              "2020-01-01", "a.png", TINY_PNG, True)
    assert list(Path(evidence_dir).iterdir()) == []


def test_evidence_records_the_control_version_it_supports(conn, keyring, upload, owner, control_id):
    first = upload()
    controls.update_control(conn, keyring, owner, control_id, "Access reviews", "Now by managers.", 90, "who")
    second = upload()
    assert evidence.get_evidence(conn, first)["control_version"] == 1
    assert evidence.get_evidence(conn, second)["control_version"] == 2


@pytest.mark.parametrize("text, is_link", [
    ("https://example.com/x", True), ("HTTP://example.com", True),
    ("javascript:alert(1)", False), ("data:text/html,hi", False), ("SELECT * FROM logs", False), ("", False),
])
def test_only_http_links_become_clickable(text, is_link):
    assert evidence.is_web_link(text) is is_link


def test_download_names_are_safe():
    name = evidence.safe_download_name("EVD-000001", '../../etc/pa"ss\r\nwd;.png', "png")
    assert name.startswith("EVD-000001_") and name.endswith(".png")
    assert all(ch.isalnum() or ch in "-_." for ch in name)
