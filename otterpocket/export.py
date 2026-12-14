"""Auditor export: one zip per framework with the evidence files and a
manifest of their SHA-256 hashes, so the auditor can prove nothing changed
after it left OtterPocket.
"""

import csv
import io
import zipfile

from . import audit_log, controls, frameworks, permissions
from .db import utc_now_text
from .errors import NotFound, PermissionDenied
from .evidence import IntegrityError, current_for_control, read_file_for_export, safe_download_name


def _csv_safe(value):
    """Stop "CSV injection": a cell starting with = + - @ can run as a formula
    when the file is opened in Excel. Prefixing a quote makes it plain text."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _csv_bytes(header, rows):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_csv_safe(v) for v in row])
    return buffer.getvalue().encode("utf-8")


def build_export(conn, keyring, storage_dir, actor, framework_id):
    """Return (zip_filename, zip_bytes)."""
    if not permissions.can_export(actor):
        raise PermissionDenied()
    framework = frameworks.get_framework(conn, framework_id)
    if framework is None:
        raise NotFound()

    control_rows, manifest_rows = [], []
    zip_buffer = io.BytesIO()
    statuses = controls.all_statuses(conn)
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for control in controls.list_controls(conn, framework_id=framework_id):
            mapped = [m["ref"] for m in frameworks.mappings_for_control(conn, control["id"])
                      if m["framework"] == framework["name"]]
            control_rows.append([control["readable_id"], control["title"], control["owner_name"],
                                 f"v{control['current_version']}", statuses[control["id"]],
                                 "; ".join(sorted(set(mapped)))])
            for item in current_for_control(conn, control["id"]):
                try:
                    data = read_file_for_export(keyring, storage_dir, item)  # verifies the hash first
                except IntegrityError:
                    # Never hand an auditor a package with a bad file in it. Stop,
                    # and record why, exactly as a failed download would be recorded.
                    audit_log.record_now(conn, keyring, actor["id"], "evidence.integrity_failed", "evidence",
                                         item["id"], {"readable_id": item["readable_id"], "during": "export"})
                    raise
                name = "evidence/" + safe_download_name(item["readable_id"], item["original_filename"],
                                                        item["file_type"])
                archive.writestr(name, data)
                manifest_rows.append([item["readable_id"], control["readable_id"], f"v{item['control_version']}",
                                      name, item["sha256"], item["size_bytes"], item["source_system"],
                                      item["source_reference"], item["collected_at"], item["uploaded_at"],
                                      item["collected_by_name"]])

        archive.writestr("controls.csv", _csv_bytes(
            ["control_id", "title", "owner", "version", "status", "requirements"], control_rows))
        archive.writestr("manifest.csv", _csv_bytes(
            ["evidence_id", "control_id", "control_version", "file", "sha256", "size_bytes",
             "source_system", "source_reference", "collected_at", "uploaded_at", "collected_by"], manifest_rows))
        archive.writestr("README.txt", (
            f"OtterPocket evidence export\nFramework: {framework['name']}\n"
            f"Exported at (UTC): {utc_now_text()}\nExported by: {actor['display_name']}\n\n"
            "To check a file, compute its SHA-256 and compare with manifest.csv.\n"
            "  macOS/Linux: shasum -a 256 evidence/<file>\n"
            "  Windows:     certutil -hashfile evidence\\<file> SHA256\n").encode())

    audit_log.record_now(conn, keyring, actor["id"], "export.created", "framework", framework_id,
                         {"controls": len(control_rows), "evidence_files": len(manifest_rows)})
    filename = f"otterpocket-{framework_id.lower()}-{utc_now_text()[:10]}.zip"
    return filename, zip_buffer.getvalue()
