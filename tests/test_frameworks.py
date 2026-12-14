"""Framework catalog, inheritance and coverage."""

import pytest

from otterpocket import frameworks, reports
from otterpocket.errors import ValidationError
from otterpocket.seed_frameworks import FEDRAMP_HIGH, FEDRAMP_MODERATE, NIST_800_53


def test_baselines_are_subsets_of_the_catalog():
    refs = {ref for ref, _ in NIST_800_53}
    assert set(FEDRAMP_MODERATE) <= set(FEDRAMP_HIGH) <= refs


def test_baseline_requirements_come_from_the_catalog(conn):
    reqs = frameworks.requirements_for(conn, "FEDRAMP-MOD")
    assert len(reqs) == len(FEDRAMP_MODERATE)
    assert all(r["framework_id"] == "NIST-800-53" for r in reqs)


def test_high_includes_requirements_moderate_does_not(conn):
    mod = {r["ref"] for r in frameworks.requirements_for(conn, "FEDRAMP-MOD")}
    high = {r["ref"] for r in frameworks.requirements_for(conn, "FEDRAMP-HIGH")}
    assert "AU-9(2)" in high and "AU-9(2)" not in mod


def test_baselines_cannot_be_mapped_directly(conn):
    mappable = {r["framework_id"] for r in frameworks.mappable_requirements(conn)}
    assert "FEDRAMP-MOD" not in mappable and "NIST-800-53" in mappable and "EU-AI-ACT" in mappable


def test_unknown_requirement_ids_are_rejected(conn):
    with pytest.raises(ValidationError):
        frameworks.check_requirement_ids(conn, ["NIST-800-53:XX-99"])
    with pytest.raises(ValidationError):
        frameworks.check_requirement_ids(conn, ["FEDRAMP-MOD:AC-2"])


def test_requirement_ids_are_deduplicated_and_sorted(conn):
    assert frameworks.check_requirement_ids(conn, ["HIPAA:164.312(b)", "HIPAA:164.312(b)", "EU-AI-ACT:Art. 9"]) == \
        ["EU-AI-ACT:Art. 9", "HIPAA:164.312(b)"]


def test_coverage_counts_mapped_but_not_evidenced_as_uncovered(conn, control_id):
    result = reports.framework_coverage(conn, "FEDRAMP-MOD")
    row = next(r for r in result["rows"] if r["requirement"]["ref"] == "AC-2")
    assert row["controls"] and not row["covered"]
    assert result["mapped"] == 1 and result["covered"] == 0


def test_unknown_framework_has_no_requirements(conn):
    assert frameworks.requirements_for(conn, "MADE-UP") == []
