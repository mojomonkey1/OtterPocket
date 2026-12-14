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


def framework_coverage(conn, framework_id):
    """For each requirement: which controls cover it and whether evidence is current.

    A requirement is "covered" when at least one active control maps to it
    AND that control has current evidence or an active exception.
    """
    rows = []
    for requirement in frameworks.requirements_for(conn, framework_id):
        mapped = []
        for row in frameworks.controls_for_requirement(conn, requirement["id"]):
            control = controls.get_control_by_id(conn, row["id"])
            mapped.append({"control": control, "status": controls.status(conn, control)})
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
    coverage = []
    for framework in frameworks.list_frameworks(conn):
        if framework["kind"] == "catalog":
            continue  # the catalog itself is huge; baselines are what get audited
        result = framework_coverage(conn, framework["id"])
        coverage.append({"framework": framework, **{k: result[k] for k in ("total", "covered", "mapped", "percent")}})

    all_controls = controls.list_controls(conn)
    status_counts = {}
    for control in all_controls:
        label = controls.status(conn, control)
        status_counts[label] = status_counts.get(label, 0) + 1

    # Only list an expired exception if it's still the latest word on its control.
    expired = [x for x in control_exceptions.expired(conn)
               if controls.exception_state(conn, x["control_id"])[1]["id"] == x["id"]]

    return {
        "coverage": coverage,
        "status_counts": status_counts,
        "control_count": len(all_controls),
        "overdue_plans": [p for p in plans.list_plans(conn, open_only=True) if p["overdue"]],
        "expired_exceptions": expired,
        "pending_exceptions": control_exceptions.list_exceptions(conn, status="requested"),
    }


def evidence_counts(conn, control_id):
    return len(current_for_control(conn, control_id))
