"""Human-readable IDs like CTL-ORG-0001, RSK-0001 and EVD-000001.

Each prefix has its own counter. Counters only go up, so an ID is never
handed out twice, even after the record it named has been retired.
"""

import re

# How many digits each kind of ID uses.
WIDTHS = {
    "CTL": 4,
    "RSK": 4,
    "PLN": 4,
    "EXC": 4,
    "EVD": 6,
}

ASSET_CODE_PATTERN = re.compile(r"^[A-Z0-9]{2,10}$")


def next_id(conn, prefix):
    """Return the next ID for `prefix`. Call this inside a transaction.

    prefix examples: "RSK", "EVD", "CTL-ORG", "CTL-APP-OKTA"
    """
    kind = prefix.split("-")[0]
    width = WIDTHS[kind]
    row = conn.execute(
        "SELECT last_value FROM id_counters WHERE prefix = ?", (prefix,)
    ).fetchone()
    value = 1 if row is None else row["last_value"] + 1
    conn.execute(
        "INSERT INTO id_counters (prefix, last_value) VALUES (?, ?) "
        "ON CONFLICT(prefix) DO UPDATE SET last_value = excluded.last_value",
        (prefix, value),
    )
    return f"{prefix}-{value:0{width}d}"


def control_prefix(scope, asset_code=None):
    if scope == "org":
        return "CTL-ORG"
    if not asset_code or not ASSET_CODE_PATTERN.match(asset_code):
        raise ValueError("Asset code must be 2-10 capital letters or digits.")
    return f"CTL-APP-{asset_code}"
