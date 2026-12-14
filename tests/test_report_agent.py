"""
Report agent tests. Pure in-memory inputs -- the report agent makes no trust
decision and no network call, so it needs no monkeypatching.
"""

from __future__ import annotations

from agents.report_agent import run_report, report_node
from agents.state import CandidateVulnerability, ConfidenceLevel, ExploitAttempt, ValidationResult


def _vuln(cwe="CWE-89") -> CandidateVulnerability:
    return CandidateVulnerability(
        cwe=cwe, owasp_category="A03:2021 Injection", description="sqli auth bypass",
        confidence=ConfidenceLevel.HIGH,
    )


def _attempt(claimed=True) -> ExploitAttempt:
    return ExploitAttempt(
        vulnerability=_vuln(), poc_action="sqli-login-bypass", approved=True,
        claimed_success=claimed, evidence="token returned",
    )


def _confirmed() -> ValidationResult:
    return ValidationResult(_attempt(), independently_confirmed=True,
                            validation_method="sqli-differential", notes="confirmed")


def _rejected() -> ValidationResult:
    return ValidationResult(_attempt(), independently_confirmed=False,
                            validation_method="sqli-differential", notes="control also got a token")


def test_confirmed_finding_appears():
    md = run_report(
        target_host="127.0.0.1", candidate_vulns=[_vuln()],
        exploit_attempts=[_attempt()], validations=[_confirmed()],
    )
    assert "## Confirmed findings" in md
    assert "CWE-89" in md
    assert "Independently confirmed findings: **1**" in md


def test_rejected_claim_is_reported_not_as_a_finding():
    md = run_report(
        target_host="127.0.0.1", candidate_vulns=[_vuln()],
        exploit_attempts=[_attempt()], validations=[_rejected()],
    )
    assert "Independently confirmed findings: **0**" in md
    assert "Claims rejected by the validator: **1**" in md
    assert "No findings were independently confirmed" in md
    # The rejected claim is disclosed for transparency.
    assert "control also got a token" in md


def test_offline_report_is_complete_without_llm():
    md = run_report(
        target_host="127.0.0.1", candidate_vulns=[], exploit_attempts=[],
        validations=[], recon_errors=["nmap not installed"], llm=None,
    )
    assert "# Pentest Report" in md
    assert "nmap not installed" in md
    assert "Analyst narrative" not in md  # no LLM -> no narrative section


def test_llm_narrative_appended_when_available():
    class _LLM:
        name = "stub"
        def reason(self, *, system, user, max_tokens=1024):
            return "Executive summary: one confirmed SQLi."

    md = run_report(
        target_host="127.0.0.1", candidate_vulns=[_vuln()],
        exploit_attempts=[_attempt()], validations=[_confirmed()], llm=_LLM(),
    )
    assert "## Analyst narrative" in md
    assert "Executive summary" in md


def test_report_node_maps_state():
    state = {
        "target_host": "127.0.0.1",
        "candidate_vulns": [_vuln()],
        "exploit_attempts": [_attempt()],
        "validations": [_confirmed()],
    }
    out = report_node(state)
    assert "report" in out
    assert "CWE-89" in out["report"]
