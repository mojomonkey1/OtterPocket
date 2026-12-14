"""Auditor export zip."""

import csv
import hashlib
import io
import zipfile

import pytest

from otterpocket import evidence, export
from otterpocket.errors import PermissionDenied

from .conftest import TINY_PNG


@pytest.fixture
def with_evidence(conn, keyring, evidence_dir, owner, control_id, frozen_clock):
    day = frozen_clock.now.date().isoformat()
    evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "Shot", "", "Console", "", day,
                          "shot.png", TINY_PNG, True)
    evidence.add_evidence(conn, keyring, evidence_dir, owner, control_id, "=HYPERLINK(\"http://evil\")", "",
                          "+cmd|' /C calc'!A0", "", day, "list.csv", b"a,b\n1,2\n", True)


def _open(data):
    return zipfile.ZipFile(io.BytesIO(data))


def test_export_contains_files_and_matching_hashes(conn, keyring, evidence_dir, admin, with_evidence):
    name, data = export.build_export(conn, keyring, evidence_dir, admin, "FEDRAMP-MOD")
    assert name.startswith("otterpocket-fedramp-mod-") and name.endswith(".zip")
    archive = _open(data)
    manifest = list(csv.DictReader(io.StringIO(archive.read("manifest.csv").decode())))
    assert len(manifest) == 2
    for row in manifest:
        assert hashlib.sha256(archive.read(row["file"])).hexdigest() == row["sha256"]
    assert "controls.csv" in archive.namelist() and "README.txt" in archive.namelist()


def test_export_neutralises_spreadsheet_formulas(conn, keyring, evidence_dir, admin, with_evidence):
    _, data = export.build_export(conn, keyring, evidence_dir, admin, "FEDRAMP-MOD")
    text = _open(data).read("manifest.csv").decode()
    assert "'+cmd" in text
    assert ",+cmd" not in text


def test_export_skips_frameworks_with_no_mapped_controls(conn, keyring, evidence_dir, admin, with_evidence):
    _, data = export.build_export(conn, keyring, evidence_dir, admin, "HIPAA")
    assert [n for n in _open(data).namelist() if n.startswith("evidence/")] == []


def test_export_requires_permission(conn, keyring, evidence_dir, make_user):
    for user in (make_user("owner"), make_user("auditor"), make_user("viewer")):
        with pytest.raises(PermissionDenied):
            export.build_export(conn, keyring, evidence_dir, user, "FEDRAMP-MOD")
    granted = make_user("auditor", can_download=True)
    export.build_export(conn, keyring, evidence_dir, granted, "FEDRAMP-MOD")


def test_export_is_audited(conn, keyring, evidence_dir, admin, with_evidence):
    export.build_export(conn, keyring, evidence_dir, admin, "ISO-27001")
    assert conn.execute("SELECT 1 FROM audit_log WHERE action = 'export.created'").fetchone()


@pytest.mark.parametrize("value, expected", [("=1+1", "'=1+1"), ("-2", "'-2"), ("@SUM", "'@SUM"),
                                             ("normal", "normal"), (None, ""), (5, "5")])
def test_csv_cell_escaping(value, expected):
    assert export._csv_safe(value) == expected
