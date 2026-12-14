"""Read-only views that pull several modules together: My Work, the
Program view, and framework coverage."""

from . import control_exceptions, controls, frameworks, plans, risks
from .evidence import current_for_control


def my_work(conn, user):
    """Everything assigned to one person that needs attention."""
    my_controls = controls.list_controls(conn, owner_id=user["id"])
    needs_evidence = []
    for control in my_controls:
        state, newest = controls.evidence_state(conn, control)
        if state != "current":
            needs_evidence.append({"control": control, "state": state, "newest": newest})

    my_control_ids = {c["id"] for c in my_controls}
    expiring = [x for x in control_exceptions.expiring_within(conn, 30) if x["control_id"] in my_control_ids]
    my_requests = [x for x in control_exceptions.list_exceptions(conn, status="requested")
                   if x["requested_by"] == user["id"]]
    return {
        "risks": risks.list_risks(conn, owner_id=user["id"]),
        "plans": plans.list_plans(conn, owner_id=user["id"], open_only=True),
        "controls": my_controls,
        "needs_evidence": needs_evidence,
        "expiring_exceptions": expiring,
        "pending_requests": my_requests,
    }


def framework_coverage(conn, framework_id, statuses=None):
    """For each requirement: which controls cover it and whether evidence is current.

    A requirement is "covered" when at least one active control maps to it
    AND that control has current evidence or an active exception.
    Pass `statuses` (from controls.all_statuses) when working out several
    frameworks in one request, so it's only computed once.
    """
    statuses = statuses if statuses is not None else controls.all_statuses(conn)
    active = {c["id"]: c for c in controls.list_controls(conn)}
    by_requirement = {}
    for row in conn.execute("SELECT requirement_id, control_id FROM control_mappings ORDER BY control_id"):
        if row["control_id"] in active:
            by_requirement.setdefault(row["requirement_id"], []).append(active[row["control_id"]])

    rows = []
    for requirement in frameworks.requirements_for(conn, framework_id):
        mapped = [{"control": c, "status": statuses[c["id"]]} for c in by_requirement.get(requirement["id"], [])]
        mapped.sort(key=lambda m: m["control"]["readable_id"])
        covered = any(m["status"] in ("Evidence current", "Exception") for m in mapped)
        rows.append({"requirement": requirement, "controls": mapped, "covered": covered})
    covered_count = sum(1 for r in rows if r["covered"])
    mapped_count = sum(1 for r in rows if r["controls"])
    return {
        "rows": rows,
        "total": len(rows),
        "covered": covered_count,
        "mapped": mapped_count,
        "percent": round(100 * covered_count / len(rows)) if rows else 0,
    }


def program_summary(conn):
    """The GRC admin / auditor overview."""
    statuses = controls.all_statuses(conn)
    coverage = []
    for framework in frameworks.list_frameworks(conn):
        if framework["kind"] == "catalog":
            continue  # the catalog itself is huge; baselines are what get audited
        result = framework_coverage(conn, framework["id"], statuses)
        coverage.append({"framework": framework, **{k: result[k] for k in ("total", "covered", "mapped", "percent")}})

    all_controls = controls.list_controls(conn)
    status_counts = {}
    for control in all_controls:
        label = statuses[control["id"]]
        status_counts[label] = status_counts.get(label, 0) + 1

    # Only list an expired exception if it's still the latest word on its control.
    expired = [x for x in control_exceptions.expired(conn)
               if controls.exception_state(conn, x["control_id"])[1]["id"] == x["id"]]

    return {
        "inactive_owner_items": items_owned_by_inactive_users(conn),
        "coverage": coverage,
        "status_counts": status_counts,
        "control_count": len(all_controls),
        "overdue_plans": [p for p in plans.list_plans(conn, open_only=True) if p["overdue"]],
        "expired_exceptions": expired,
        "pending_exceptions": control_exceptions.list_exceptions(conn, status="requested"),
    }


def evidence_counts(conn, control_id):
    return len(current_for_control(conn, control_id))


def items_owned_by_inactive_users(conn):
    """Controls, risks and open plans whose owner has been deactivated.
    Deactivating someone doesn't move their work, so GRC needs to see what to reassign."""
    rows = []
    for control in controls.list_controls(conn):
        if not _is_active(conn, control["owner_id"]):
            rows.append({"kind": "Control", "readable_id": control["readable_id"], "title": control["title"],
                         "owner": control["owner_name"]})
    for risk in risks.list_risks(conn):
        if not _is_active(conn, risk["owner_id"]):
            rows.append({"kind": "Risk", "readable_id": risk["readable_id"], "title": risk["title"],
                         "owner": risk["owner_name"]})
    for plan in plans.list_plans(conn, open_only=True):
        if not _is_active(conn, plan["owner_id"]):
            rows.append({"kind": "Plan", "readable_id": plan["readable_id"], "title": plan["title"],
                         "owner": plan["owner_name"]})
    return rows


def _is_active(conn, user_id):
    row = conn.execute("SELECT active FROM users WHERE id = ?", (user_id,)).fetchone()
    return bool(row and row["active"])


def owned_item_count(conn, user_id):
    """How many active controls, risks and open plans someone owns."""
    return (len(controls.list_controls(conn, owner_id=user_id))
            + len(risks.list_risks(conn, owner_id=user_id))
            + len(plans.list_plans(conn, owner_id=user_id, open_only=True)))
