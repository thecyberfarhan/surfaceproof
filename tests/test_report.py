"""Output formats and the coverage receipt."""
import json

from surfaceproof import report
from conftest import find


def test_json_is_valid_and_carries_findings_and_coverage(run):
    findings, cov = run()
    doc = json.loads(report.to_json(findings, cov))
    assert doc["tool"] == "surfaceproof"
    assert doc["coverage"]["package"] == "com.example.vault"
    assert any(f["verdict"] == "CONFIRMED" for f in doc["findings"])
    # evidence survives as JSON-friendly lists
    for f in doc["findings"]:
        assert all(isinstance(e, list) for e in f["evidence"])


def test_markdown_has_a_section_per_confirmed_finding(run):
    findings, cov = run()
    md = report.to_markdown(findings, cov)
    assert "# surfaceproof report" in md
    assert md.count("## [CONFIRMED]") == len(find(findings, verdict="CONFIRMED"))
    assert "Fix:" in md


def test_sarif_is_2_1_0_with_error_and_warning_levels(run):
    findings, cov = run()
    doc = json.loads(report.to_sarif(findings, cov))
    assert doc["version"] == "2.1.0"
    run0 = doc["runs"][0]
    assert run0["tool"]["driver"]["name"] == "surfaceproof"
    levels = {r["level"] for r in run0["results"]}
    assert levels <= {"error", "warning"}
    assert any(r["level"] == "error" for r in run0["results"])  # CONFIRMED -> error


def test_console_receipt_never_claims_all_clear_when_confirmed(run):
    findings, cov = run()
    text = report.report(findings, cov, use_color=False)
    assert "No exploitable exposure confirmed" not in text
    assert "CONFIRMED" in text and "Coverage" in text


def test_coverage_counts_internal_components(run):
    _, cov = run()
    assert cov["internal_components"] >= 2
    assert cov["exported_components"] >= 1
    assert cov["counts"]["CONFIRMED"] >= 1
