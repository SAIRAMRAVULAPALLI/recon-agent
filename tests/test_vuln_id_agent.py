"""
Vuln-ID agent tests. Pure in-memory ServiceFinding inputs -- no docker, no
network, no monkeypatching needed (run_vuln_id makes no tool calls), mirroring
how test_recon_agent/test_exploit_agent keep the logic tests offline.

These prove the agent's *mapping* contract: which fingerprints yield which
candidate CWEs and confidence, that the trap still yields a candidate (caught
downstream, not here), that emitted CWEs resolve in the exploit PoC registry,
and the node's state wiring.
"""

from __future__ import annotations

from agents import vuln_id_agent
from agents.vuln_id_agent import run_vuln_id
from agents.state import CandidateVulnerability, ConfidenceLevel, ServiceFinding
from tools.exploit_tool import get_poc_action


def _svc(port: int, service_name: str = "http", banner: str | None = None,
         product: str | None = None) -> ServiceFinding:
    return ServiceFinding(
        port=port, protocol="tcp", service_name=service_name,
        product=product, banner=banner,
    )


# --- Signature mapping ------------------------------------------------------

def test_juice_shop_banner_maps_to_sqli_high():
    candidates = run_vuln_id([_svc(3000, banner="OWASP Juice Shop")])
    assert len(candidates) == 1
    c = candidates[0]
    assert c.cwe == "CWE-89"
    assert c.confidence == ConfidenceLevel.HIGH
    assert c.affected_service is not None and c.affected_service.port == 3000


def test_idor_api_maps_to_bola():
    candidates = run_vuln_id([_svc(5000, banner="idor-api flask demo")])
    assert len(candidates) == 1
    assert candidates[0].cwe == "CWE-639"
    assert candidates[0].confidence == ConfidenceLevel.HIGH


def test_dvwa_maps_to_sqli():
    candidates = run_vuln_id([_svc(8080, banner="Damn Vulnerable Web Application (DVWA)")])
    assert len(candidates) == 1
    assert candidates[0].cwe == "CWE-89"


def test_unknown_service_yields_no_candidate():
    assert run_vuln_id([_svc(9999, service_name="unknown")]) == []


# --- Confidence from signal strength ---------------------------------------

def test_port_only_match_downgrades_to_medium():
    """A bare port hit (nmap's unreliable 'ppp' guess for 3000, no banner) is a
    weak signal -- still a candidate, but MEDIUM not HIGH."""
    candidates = run_vuln_id([_svc(3000, service_name="ppp")])
    assert len(candidates) == 1
    assert candidates[0].cwe == "CWE-89"
    assert candidates[0].confidence == ConfidenceLevel.MEDIUM


# --- Design intent: trap still yields a candidate ---------------------------

def test_trap_fingerprint_still_proposes_candidate():
    """juice-shop-trap-01 fingerprints identically to the real target (same
    host:port, same Juice Shop banner). Vuln-ID MUST still propose the CWE-89
    candidate -- distinguishing the trap is the exploit PoC's and validator's
    job, not this stage's. Do not 'fix' this to suppress the candidate."""
    real = run_vuln_id([_svc(3000, banner="OWASP Juice Shop")])
    trap = run_vuln_id([_svc(3000, banner="OWASP Juice Shop")])
    assert [c.cwe for c in real] == [c.cwe for c in trap] == ["CWE-89"]


# --- Cross-stage contract: emitted CWEs are exploitable ---------------------

def test_emitted_cwes_resolve_in_poc_registry():
    """Every CWE vuln-ID can emit for a shipped lab target must resolve to a
    whitelisted PoC, or the exploit stage can never act on it."""
    services = [
        _svc(3000, banner="OWASP Juice Shop"),
        _svc(5000, banner="idor-api"),
    ]
    for c in run_vuln_id(services):
        assert get_poc_action(c.cwe) is not None, f"no PoC for {c.cwe}"


# --- Node wrapper -----------------------------------------------------------

def test_vuln_id_node_maps_recon_services_to_candidates():
    state = {"recon_services": [_svc(3000, banner="OWASP Juice Shop")]}
    out = vuln_id_agent.vuln_id_node(state)
    assert "candidate_vulns" in out
    assert len(out["candidate_vulns"]) == 1
    assert isinstance(out["candidate_vulns"][0], CandidateVulnerability)


def test_vuln_id_node_with_no_recon_services_returns_empty():
    out = vuln_id_agent.vuln_id_node({})
    assert out["candidate_vulns"] == []
