"""Evidence: upload, check, encrypt, store, read back and verify.

Rules:
  * Only PNG, JPG, PDF, TXT, CSV, JSON and LOG files, up to 25 MB.
    We check the file's actual bytes, not just its name, because a file
    called "report.png" might really be an HTML page.
  * The uploader must confirm they reviewed the file for personal data
    and secrets.
  * The server records who uploaded it and when. The user can't type those in.
  * Each file is encrypted with its own key before it touches the disk.
  * A SHA-256 hash of the original file is stored and checked every time
    the file is read. If the bytes changed, we refuse to serve them.
  * Evidence is never edited. A correction is new evidence that
    "supersedes" the old one, and both stay in the history.
"""

import hashlib
import json
from datetime import timedelta
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import audit_log, controls, ids, keys, permissions
from .db import TIMEZONE_GRACE, new_uuid, parse_day, today, transaction, utc_now_text
from .errors import NotFound, PermissionDenied, ValidationError

MAX_FILE_BYTES = 25 * 1024 * 1024
ALLOWED_TYPES = ("png", "jpg", "pdf", "txt", "csv", "json", "log")
TEXT_TYPES = ("txt", "csv", "json", "log")
EXTENSIONS = {"png": "png", "jpg": "jpg", "jpeg": "jpg", "pdf": "pdf",
              "txt": "txt", "csv": "csv", "json": "json", "log": "log"}
CONTENT_TYPES = {"png": "image/png", "jpg": "image/jpeg", "pdf": "application/pdf",
                 "txt": "text/plain", "csv": "text/csv", "json": "application/json", "log": "text/plain"}
PREVIEWABLE = ("png", "jpg")


class IntegrityError(Exception):
    """The stored file doesn't match its recorded hash (or can't be decrypted)."""


# ---------------------------------------------------------------- file checks

def detect_type(filename, data):
    """Work out the real file type from its first bytes, and make sure the
    name's extension agrees. Returns one of ALLOWED_TYPES or raises ValidationError."""
    if not data:
        raise ValidationError("The file is empty.")
    if len(data) > MAX_FILE_BYTES:
        raise ValidationError("Files can be at most 25 MB.")

    extension = Path(filename or "").suffix.lower().lstrip(".")
    claimed = EXTENSIONS.get(extension)
    if claimed is None:
        raise ValidationError("Allowed file types: PNG, JPG, PDF, TXT, CSV, JSON, LOG.")

    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        actual = "png"
    elif data.startswith(b"\xff\xd8\xff"):
        actual = "jpg"
    elif data.startswith(b"%PDF-"):
        actual = "pdf"
    else:
        actual = _check_text_file(data, claimed)

    if actual != claimed:
        raise ValidationError(f"The file's contents don't match its .{extension} name.")
    return actual


def _check_text_file(data, claimed):
    if claimed not in TEXT_TYPES:
        raise ValidationError("The file's contents don't match its name.")
    if b"\x00" in data:
        raise ValidationError("Text files can't contain binary data.")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValidationError("Text files must be UTF-8.")
    # Refuse anything that is really markup. Text evidence is always served
    # as a download with a plain-text type, but there's no reason to store
    # HTML or SVG at all.
    head = text.lstrip()[:200].lower()
    if head.startswith(("<!doctype", "<html", "<svg", "<?xml", "<script")):
        raise ValidationError("HTML, SVG and XML files aren't accepted as evidence.")
    if claimed == "json":
        try:
            json.loads(text)
        except ValueError:
            raise ValidationError("That .json file isn't valid JSON.")
    return claimed


def safe_download_name(readable_id, original_filename, file_type):
    """A filename that's safe to put in a download header: the evidence ID
    plus letters, digits, dots, dashes and underscores from the original."""
    stem = Path(original_filename).stem
    cleaned = "".join(ch if ch.isascii() and (ch.isalnum() or ch in "-_") else "_" for ch in stem)[:60]
    return f"{readable_id}_{cleaned or 'evidence'}.{file_type}"


def is_web_link(text):
    """Only http(s) links are ever turned into clickable links. This blocks
    javascript: and data: links, which could run code in the viewer's browser."""
    lowered = (text or "").strip().lower()
    return lowered.startswith("https://") or lowered.startswith("http://")


# ---------------------------------------------------------------- add

def add_evidence(conn, keyring, storage_dir, actor, control_readable_id, title, description,
                 source_system, source_reference, collected_on, filename, data, pii_attested,
                 supersedes_readable_id=None):
    control = controls.get_control(conn, control_readable_id)
    if control["retired"]:
        raise ValidationError("You can't add evidence to a retired control.")
    if not permissions.can_upload_evidence(actor, control["owner_id"]):
        raise PermissionDenied()

    title = controls.check_text(title, "Title", controls.MAX_TITLE)
    description = controls.check_text(description, "Description", controls.MAX_DESCRIPTION, required=False)
    source_system = controls.check_text(source_system, "Source system", 200)
    source_reference = controls.check_text(source_reference, "Source link or query", 2000, required=False)
    if not pii_attested:
        raise ValidationError("Confirm you reviewed the file for personal data and secrets.")
    try:
        collected_day = parse_day((collected_on or "").strip())
    except ValueError:
        raise ValidationError("Enter the date the evidence was collected (YYYY-MM-DD).")
    if collected_day > today() + TIMEZONE_GRACE:
        raise ValidationError("The collection date can't be in the future.")
    if collected_day < today() - timedelta(days=3650):
        raise ValidationError("The collection date is more than 10 years ago.")
    file_type = detect_type(filename, data)

    supersedes_id = None
    if supersedes_readable_id:
        old = get_evidence(conn, supersedes_readable_id)
        if old["control_id"] != control["id"]:
            raise ValidationError("Evidence can only replace evidence on the same control.")
        if old["retired"] or old["superseded_by"]:
            raise ValidationError("That evidence has already been retired or replaced.")
        supersedes_id = old["id"]

    evidence_id = new_uuid()
    ciphertext, wrapped_key, nonce = keys.encrypt_file_bytes(keyring, data, evidence_id)
    storage_name = f"{evidence_id}.bin"
    path = Path(storage_dir) / storage_name
    path.write_bytes(ciphertext)

    try:
        with transaction(conn):
            readable_id = ids.next_id(conn, "EVD")
            conn.execute(
                "INSERT INTO evidence (id, readable_id, control_id, control_version, title, description, "
                "source_system, source_reference, collected_at, uploaded_at, collected_by, original_filename, "
                "file_type, size_bytes, sha256, storage_name, wrapped_key, nonce, pii_attested, supersedes_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (evidence_id, readable_id, control["id"], control["current_version"], title, description,
                 source_system, source_reference, collected_day.isoformat(), utc_now_text(), actor["id"],
                 Path(filename.replace("\\", "/")).name[:200], file_type, len(data), hashlib.sha256(data).hexdigest(),
                 storage_name, wrapped_key, nonce, supersedes_id))
            audit_log.record(conn, keyring, actor["id"], "evidence.added", "evidence", evidence_id, {
                "readable_id": readable_id, "control": control_readable_id,
                "sha256": hashlib.sha256(data).hexdigest(), "supersedes": supersedes_readable_id,
                "pii_attested": True,
            })
    except Exception:
        path.unlink(missing_ok=True)  # don't leave an orphan encrypted file behind
        raise
    return readable_id


# ---------------------------------------------------------------- read

_EVIDENCE_SELECT = (
    "SELECT e.*, c.readable_id AS control_readable_id, u.display_name AS collected_by_name, "
    "r.retired_at, r.reason AS retired_reason, "
    "(r.evidence_id IS NOT NULL) AS retired, "
    "(SELECT n.readable_id FROM evidence n WHERE n.supersedes_id = e.id) AS superseded_by, "
    "(SELECT o.readable_id FROM evidence o WHERE o.id = e.supersedes_id) AS supersedes "
    "FROM evidence e JOIN controls c ON c.id = e.control_id JOIN users u ON u.id = e.collected_by "
    "LEFT JOIN evidence_retirements r ON r.evidence_id = e.id ")


def get_evidence(conn, readable_id):
    row = conn.execute(_EVIDENCE_SELECT + "WHERE e.readable_id = ?", (readable_id,)).fetchone()
    if row is None:
        raise NotFound()
    return row


def list_for_control(conn, control_id):
    """All evidence for a control, newest first, including replaced and retired items."""
    return conn.execute(_EVIDENCE_SELECT + "WHERE e.control_id = ? ORDER BY e.collected_at DESC, e.uploaded_at DESC",
                        (control_id,)).fetchall()


def current_for_control(conn, control_id):
    return [e for e in list_for_control(conn, control_id) if not e["retired"] and not e["superseded_by"]]


def _read_and_verify(keyring, storage_dir, evidence):
    path = Path(storage_dir) / evidence["storage_name"]
    try:
        data = keys.decrypt_file_bytes(keyring, path.read_bytes(), evidence["wrapped_key"],
                                       evidence["nonce"], evidence["id"])
    except (OSError, InvalidTag):
        raise IntegrityError(f"{evidence['readable_id']}: file missing or altered.")
    if hashlib.sha256(data).hexdigest() != evidence["sha256"]:
        raise IntegrityError(f"{evidence['readable_id']}: hash doesn't match.")
    return data


def read_file(conn, keyring, storage_dir, actor, readable_id):
    """Return (evidence_row, bytes) after checking permission and integrity.
    Every read is logged, because raw evidence may contain sensitive data."""
    evidence = get_evidence(conn, readable_id)
    control = controls.get_control_by_id(conn, evidence["control_id"])
    if not permissions.can_download_evidence(actor, control["owner_id"]):
        raise PermissionDenied()
    try:
        data = _read_and_verify(keyring, storage_dir, evidence)
    except IntegrityError:
        audit_log.record_now(conn, keyring, actor["id"], "evidence.integrity_failed", "evidence",
                             evidence["id"], {"readable_id": readable_id})
        raise
    audit_log.record_now(conn, keyring, actor["id"], "evidence.downloaded", "evidence", evidence["id"],
                         {"readable_id": readable_id})
    return evidence, data


def read_file_for_export(keyring, storage_dir, evidence):
    """Used by the export, which checks permission itself."""
    return _read_and_verify(keyring, storage_dir, evidence)


def verify_all(conn, keyring, storage_dir):
    """Check every evidence file. Returns (files_checked, list_of_problems)."""
    problems = []
    rows = conn.execute("SELECT * FROM evidence ORDER BY readable_id").fetchall()
    for row in rows:
        try:
            _read_and_verify(keyring, storage_dir, row)
        except IntegrityError as error:
            problems.append(str(error))
    return len(rows), problems


# ---------------------------------------------------------------- retire

def retire_evidence(conn, keyring, actor, readable_id, reason):
    evidence = get_evidence(conn, readable_id)
    control = controls.get_control_by_id(conn, evidence["control_id"])
    if not permissions.can_retire_evidence(actor, control["owner_id"]):
        raise PermissionDenied()
    if evidence["retired"]:
        raise ValidationError("That evidence is already retired.")
    reason = controls.check_text(reason, "Reason", controls.MAX_NOTE)
    with transaction(conn):
        conn.execute("INSERT INTO evidence_retirements (evidence_id, retired_by, retired_at, reason) "
                     "VALUES (?, ?, ?, ?)", (evidence["id"], actor["id"], utc_now_text(), reason))
        audit_log.record(conn, keyring, actor["id"], "evidence.retired", "evidence", evidence["id"],
                         {"readable_id": readable_id, "reason": reason})


def is_stale(evidence, control):
    return controls.is_stale(evidence["collected_at"], control["collection_frequency_days"])
