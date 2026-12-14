"""Assets: the tools, apps and products a control can be specific to."""

from . import audit_log, ids, permissions
from .controls import check_text
from .db import new_uuid, transaction, utc_now_text
from .errors import PermissionDenied, ValidationError


def list_assets(conn, include_retired=False):
    sql = "SELECT * FROM assets "
    if not include_retired:
        sql += "WHERE retired = 0 "
    return conn.execute(sql + "ORDER BY code").fetchall()


def create_asset(conn, keyring, actor, code, name, description):
    if not permissions.can_manage_library(actor):
        raise PermissionDenied()
    code = (code or "").strip().upper()
    if not ids.ASSET_CODE_PATTERN.match(code):
        raise ValidationError("Asset code must be 2-10 capital letters or digits, like OKTA.")
    name = check_text(name, "Name", 120)
    description = check_text(description, "Description", 1000, required=False)
    asset_id = new_uuid()
    with transaction(conn):
        if conn.execute("SELECT 1 FROM assets WHERE code = ?", (code,)).fetchone():
            raise ValidationError("That asset code is already used.")
        conn.execute("INSERT INTO assets (id, code, name, description, created_at) VALUES (?, ?, ?, ?, ?)",
                     (asset_id, code, name, description, utc_now_text()))
        audit_log.record(conn, keyring, actor["id"], "asset.created", "asset", asset_id,
                         {"code": code, "name": name})
    return code
