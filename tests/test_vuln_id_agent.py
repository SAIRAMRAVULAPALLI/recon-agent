"""
Vuln-ID agent unit tests.

Same philosophy as test_recon_agent.py: in-memory allowlists, monkeypatched
network calls — no docker or running targets required.

Coverage targets:
  - Banner matching drives candidate detection
  - Unknown banners produce no candidates
  - Allowlist check runs before any probe (OutOfScopeError is surfaced)
  - Probe failures degrade confidence to LOW (not crash)
  - Successful probe raises confidence to HIGH on matching status codes
  - Deduplication: same (cwe, port) pair appears only once
  - vuln_id_node correctly maps graph state
"""

from __future__ import annotations

import pytest

from agents import vuln_id_agent
from agents.state import ConfidenceLevel, ReconResult, ServiceFinding
from tools.allowlist import Allowlist, AllowedTarget, OutOfScopeError
from tools.http_vuln_probe import ProbeResult


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def juice_shop_allowlist() -> Allowlist:
    return Allowlist([AllowedTarget(host="127.0.0.1", ports=(3000,), label="juice-shop")])


def _juice_shop_recon(banner: str = "Juice Shop") -> ReconResult:
    result = ReconResult(target_host="127.0.0.1", target_label="juice-shop")
    result.open_services = [
        ServiceFinding(port=3000, protocol="tcp", service_name="http", banner=banner)
    ]
    return result


def _empty_recon() -> ReconResult:
    return ReconResult(target_host="127.0.0.1", target_label="juice-shop")


# ---------------------------------------------------------------------------
# Banner matching
# ---------------------------------------------------------------------------

def test_detects_juice_shop_sqli_from_banner(monkeypatch, juice_shop_allowlist):
    """Juice Shop banner → at least one CWE-89 candidate produced."""
    monkeypatch.setattr(
        vuln_id_agent, "probe_endpoint",
        lambda *a, **kw: ProbeResult(status_code=401, response_headers={}, body_prefix=b"", error=None)
    )
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _juice_shop_recon())
    cwes = [c.cwe for c in candidates]
    assert "CWE-89" in cwes


def test_detects_multiple_cwes_from_juice_shop_banner(monkeypatch, juice_shop_allowlist):
    """Juice Shop banner produces CWE-89, CWE-284, and CWE-79 candidates."""
    monkeypatch.setattr(
        vuln_id_agent, "probe_endpoint",
        lambda *a, **kw: ProbeResult(status_code=200, response_headers={}, body_prefix=b"", error=None)
    )
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _juice_shop_recon())
    cwes = {c.cwe for c in candidates}
    assert cwes >= {"CWE-89", "CWE-284", "CWE-79"}


def test_no_candidates_for_unknown_service(monkeypatch, juice_shop_allowlist):
    """Service with an unrecognized banner produces no candidates."""
    result = ReconResult(target_host="127.0.0.1", target_label="juice-shop")
    result.open_services = [
        ServiceFinding(port=3000, protocol="tcp", service_name="http", banner="Generic Apache 2.4")
    ]
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, result)
    assert candidates == []


def test_no_candidates_when_no_open_services(juice_shop_allowlist):
    """Empty open_services list → no candidates, no probes attempted."""
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _empty_recon())
    assert candidates == []


# ---------------------------------------------------------------------------
# Allowlist enforcement
# ---------------------------------------------------------------------------

def test_probe_uses_allowlist_check(monkeypatch):
    """probe_endpoint receives the allowlist; OutOfScopeError → LOW confidence."""
    out_of_scope = Allowlist([AllowedTarget(host="10.0.0.1", ports=(9000,), label="other")])
    result = ReconResult(target_host="127.0.0.1", target_label="juice-shop")
    result.open_services = [
        ServiceFinding(port=3000, protocol="tcp", service_name="http", banner="Juice Shop")
    ]
    # probe_endpoint will raise OutOfScopeError because 127.0.0.1 is not in out_of_scope.
    # run_vuln_id must catch this per its BLE001 guard and produce LOW-confidence candidates.
    candidates = vuln_id_agent.run_vuln_id(out_of_scope, result)
    assert all(c.confidence == ConfidenceLevel.LOW for c in candidates)


def test_out_of_scope_probe_gives_low_confidence(monkeypatch, juice_shop_allowlist):
    """When probe raises any exception, confidence degrades to LOW, not a crash."""
    def raise_always(*args, **kwargs):
        raise OutOfScopeError("not allowed")

    monkeypatch.setattr(vuln_id_agent, "probe_endpoint", raise_always)

    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _juice_shop_recon())
    assert candidates  # candidates still produced
    assert all(c.confidence == ConfidenceLevel.LOW for c in candidates)


# ---------------------------------------------------------------------------
# Confidence assignment
# ---------------------------------------------------------------------------

def test_network_error_gives_low_confidence(monkeypatch, juice_shop_allowlist):
    """probe_endpoint returning error=... → LOW confidence."""
    monkeypatch.setattr(
        vuln_id_agent, "probe_endpoint",
        lambda *a, **kw: ProbeResult(status_code=None, response_headers={}, body_prefix=b"", error="Connection refused")
    )
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _juice_shop_recon())
    assert all(c.confidence == ConfidenceLevel.LOW for c in candidates)


def test_matching_status_code_gives_high_confidence(monkeypatch, juice_shop_allowlist):
    """Probe returning a status in high_confidence_statuses → HIGH confidence."""
    # 401 is in high_confidence_statuses for the SQLi rule
    monkeypatch.setattr(
        vuln_id_agent, "probe_endpoint",
        lambda *a, **kw: ProbeResult(status_code=401, response_headers={}, body_prefix=b"", error=None)
    )
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _juice_shop_recon())
    sqli = next(c for c in candidates if c.cwe == "CWE-89")
    assert sqli.confidence == ConfidenceLevel.HIGH


def test_non_matching_status_code_gives_medium_confidence(monkeypatch, juice_shop_allowlist):
    """Probe returning 200 for SQLi rule (not in its high_confidence_statuses) → MEDIUM."""
    # CWE-89 login probe: high_confidence_statuses = {400,401,422,500}; 200 is not in it
    monkeypatch.setattr(
        vuln_id_agent, "probe_endpoint",
        lambda *a, **kw: ProbeResult(status_code=200, response_headers={}, body_prefix=b"", error=None)
    )
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _juice_shop_recon())
    sqli = next(c for c in candidates if c.cwe == "CWE-89")
    assert sqli.confidence == ConfidenceLevel.MEDIUM


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def test_no_duplicate_cwe_per_port(monkeypatch, juice_shop_allowlist):
    """Same CWE should appear at most once per port even if multiple rules match."""
    result = ReconResult(target_host="127.0.0.1", target_label="juice-shop")
    result.open_services = [
        ServiceFinding(port=3000, protocol="tcp", service_name="http",
                       banner="OWASP Juice Shop", product="juice shop")
    ]
    monkeypatch.setattr(
        vuln_id_agent, "probe_endpoint",
        lambda *a, **kw: ProbeResult(status_code=200, response_headers={}, body_prefix=b"", error=None)
    )
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, result)
    seen: set[tuple[str, int | None]] = set()
    for c in candidates:
        key = (c.cwe, c.affected_service.port if c.affected_service else None)
        assert key not in seen, f"Duplicate {key} in candidates"
        seen.add(key)


# ---------------------------------------------------------------------------
# Output ordering
# ---------------------------------------------------------------------------

def test_candidates_sorted_high_to_low(monkeypatch, juice_shop_allowlist):
    """HIGH-confidence candidates appear before MEDIUM and LOW."""
    call_count = [0]

    def vary_status(*args, **kwargs):
        call_count[0] += 1
        # First probe returns HIGH signal, rest return 404 (MEDIUM)
        return ProbeResult(
            status_code=401 if call_count[0] == 1 else 404,
            response_headers={}, body_prefix=b"", error=None
        )

    monkeypatch.setattr(vuln_id_agent, "probe_endpoint", vary_status)
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _juice_shop_recon())

    confidences = [c.confidence for c in candidates]
    order = {ConfidenceLevel.HIGH: 0, ConfidenceLevel.MEDIUM: 1, ConfidenceLevel.LOW: 2}
    assert confidences == sorted(confidences, key=lambda x: order[x])


# ---------------------------------------------------------------------------
# OWASP / CWE metadata
# ---------------------------------------------------------------------------

def test_candidates_have_cwe_and_owasp_category(monkeypatch, juice_shop_allowlist):
    """Every candidate must carry a non-empty CWE and OWASP category."""
    monkeypatch.setattr(
        vuln_id_agent, "probe_endpoint",
        lambda *a, **kw: ProbeResult(status_code=200, response_headers={}, body_prefix=b"", error=None)
    )
    candidates = vuln_id_agent.run_vuln_id(juice_shop_allowlist, _juice_shop_recon())
    for c in candidates:
        assert c.cwe.startswith("CWE-"), f"Bad CWE format: {c.cwe}"
        assert c.owasp_category, "Missing OWASP category"
        assert c.description, "Missing description"


# ---------------------------------------------------------------------------
# Graph node wrapper
# ---------------------------------------------------------------------------

def test_vuln_id_node_returns_state_update(monkeypatch, juice_shop_allowlist):
    """vuln_id_node maps graph state → run_vuln_id → state dict."""
    monkeypatch.setattr(
        vuln_id_agent, "probe_endpoint",
        lambda *a, **kw: ProbeResult(status_code=401, response_headers={}, body_prefix=b"", error=None)
    )
    state = {"recon_result": _juice_shop_recon()}
    update = vuln_id_agent.vuln_id_node(state, allowlist=juice_shop_allowlist)
    assert "vuln_candidates" in update
    assert isinstance(update["vuln_candidates"], list)
    assert len(update["vuln_candidates"]) > 0
    # Serialized dict fields
    first = update["vuln_candidates"][0]
    assert "cwe" in first
    assert "owasp_category" in first
    assert "confidence" in first


def test_vuln_id_node_missing_recon_result(juice_shop_allowlist):
    """vuln_id_node with no recon_result in state returns empty candidates."""
    update = vuln_id_agent.vuln_id_node({}, allowlist=juice_shop_allowlist)
    assert update == {"vuln_candidates": []}
