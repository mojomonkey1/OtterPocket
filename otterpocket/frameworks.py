"""Frameworks, their requirements, and how baselines inherit from catalogs.

Example of inheritance: FedRAMP Moderate is a *baseline* that selects
requirements from the NIST 800-53 *catalog*. Map a control to NIST AC-2
once, and it automatically counts toward FedRAMP Moderate, FedRAMP High
and IL5, because each of those baselines includes AC-2.

ISO 27001, HIPAA and the EU AI Act are *standalone*: they have their own
requirements, which you map to directly.
"""

from .errors import ValidationError


def list_frameworks(conn):
    return conn.execute("SELECT * FROM frameworks ORDER BY kind, name").fetchall()


def get_framework(conn, framework_id):
    return conn.execute("SELECT * FROM frameworks WHERE id = ?", (framework_id,)).fetchone()


def requirements_for(conn, framework_id):
    """All requirements a framework expects, including inherited ones for baselines."""
    framework = get_framework(conn, framework_id)
    if framework is None:
        return []
    if framework["kind"] == "baseline":
        return conn.execute(
            "SELECT r.* FROM baseline_members b JOIN requirements r ON r.id = b.requirement_id "
            "WHERE b.baseline_id = ? ORDER BY r.ref", (framework_id,)).fetchall()
    return conn.execute(
        "SELECT * FROM requirements WHERE framework_id = ? ORDER BY ref", (framework_id,)).fetchall()


def mappable_requirements(conn):
    """Requirements you can map a control to directly (catalogs and standalone
    frameworks; baselines are never mapped to directly, they inherit)."""
    return conn.execute(
        "SELECT r.*, f.name AS framework_name FROM requirements r "
        "JOIN frameworks f ON f.id = r.framework_id "
        "WHERE f.kind IN ('catalog', 'standalone') ORDER BY f.name, r.ref").fetchall()


def check_requirement_ids(conn, requirement_ids):
    """Make sure every ID exists and is directly mappable. Returns a sorted, de-duplicated list."""
    cleaned = sorted(set(requirement_ids))
    valid = {row["id"] for row in mappable_requirements(conn)}
    unknown = [r for r in cleaned if r not in valid]
    if unknown:
        raise ValidationError("Unknown framework requirement: " + ", ".join(unknown[:5]))
    return cleaned


def mappings_for_control(conn, control_id):
    """Every framework this control counts toward, direct and inherited.

    Returns a list of dicts: framework, ref, title, how ('direct' or 'via NIST-800-53:AC-2').
    """
    direct = conn.execute(
        "SELECT r.id, r.ref, r.title, f.name AS framework FROM control_mappings m "
        "JOIN requirements r ON r.id = m.requirement_id JOIN frameworks f ON f.id = r.framework_id "
        "WHERE m.control_id = ? ORDER BY f.name, r.ref", (control_id,)).fetchall()
    inherited = conn.execute(
        "SELECT r.id, r.ref, r.title, f.name AS framework FROM control_mappings m "
        "JOIN baseline_members b ON b.requirement_id = m.requirement_id "
        "JOIN frameworks f ON f.id = b.baseline_id JOIN requirements r ON r.id = m.requirement_id "
        "WHERE m.control_id = ? ORDER BY f.name, r.ref", (control_id,)).fetchall()
    result = [dict(framework=row["framework"], ref=row["ref"], title=row["title"], how="direct")
              for row in direct]
    result += [dict(framework=row["framework"], ref=row["ref"], title=row["title"],
                    how="inherited via " + row["id"].split(":")[0])
               for row in inherited]
    return result


def controls_for_requirement(conn, requirement_id):
    return conn.execute(
        "SELECT c.id FROM control_mappings m JOIN controls c ON c.id = m.control_id "
        "WHERE m.requirement_id = ? AND c.retired = 0", (requirement_id,)).fetchall()


# ---------------------------------------------------------------- loading catalogs

def load_catalog(conn, catalog):
    """Load frameworks from a plain dict (see seed_frameworks.py for the format).

    This is deliberately simple. A future version can read NIST's OSCAL JSON
    and produce the same dict, so full catalogs can be imported.
    """
    for fw in catalog["frameworks"]:
        conn.execute("INSERT OR IGNORE INTO frameworks (id, name, kind) VALUES (?, ?, ?)",
                     (fw["id"], fw["name"], fw["kind"]))
        for ref, title in fw.get("requirements", []):
            conn.execute("INSERT OR IGNORE INTO requirements (id, framework_id, ref, title) VALUES (?, ?, ?, ?)",
                         (f"{fw['id']}:{ref}", fw["id"], ref, title))
    for fw in catalog["frameworks"]:
        for ref in fw.get("includes", []):
            requirement_id = f"{fw['source']}:{ref}"
            conn.execute("INSERT OR IGNORE INTO baseline_members (baseline_id, requirement_id) VALUES (?, ?)",
                         (fw["id"], requirement_id))
