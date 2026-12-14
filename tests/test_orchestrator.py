"""
Orchestrator tests. The routing functions are pure, so these need no graph and
no network. They assert the one property that keeps the "agentic" orchestrator
safe: routing is decided by state, deterministically -- never by a model.
"""

from __future__ import annotations

from agents.orchestrator import (
    MAX_RECON_ATTEMPTS,
    orchestrator_node,
    route_after_recon,
    route_after_vuln_id,
)
from agents.state import CandidateVulnerability, ConfidenceLevel


def test_clean_recon_routes_to_vuln_id():
    assert route_after_recon({"recon_errors": []}) == "vuln_id"


def test_recon_error_retries_while_attempts_remain():
    assert route_after_recon({"recon_errors": ["boom"], "recon_attempts": 1}) == "recon"


def test_recon_error_routes_to_report_when_exhausted():
    assert route_after_recon(
        {"recon_errors": ["boom"], "recon_attempts": MAX_RECON_ATTEMPTS}
    ) == "report"


def test_vuln_id_routes_to_exploit_with_candidates():
    cand = CandidateVulnerability("CWE-89", "A03", "sqli", ConfidenceLevel.HIGH)
    assert route_after_vuln_id({"candidate_vulns": [cand]}) == "exploit"


def test_vuln_id_routes_to_report_without_candidates():
    assert route_after_vuln_id({"candidate_vulns": []}) == "report"


def test_orchestrator_node_sets_plan_and_counter():
    out = orchestrator_node({"target_host": "127.0.0.1", "target_port": 3000})
    assert out["recon_attempts"] == 0
    assert "127.0.0.1:3000" in out["orchestrator_plan"]
