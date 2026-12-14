"""
Recon agent + eval runner tests. Uses in-memory allowlists and monkeypatches
the tool layer (nmap_tool.scan_target / http_probe.probe_http) so these run
without docker or a real nmap binary -- CI shouldn't need lab containers up
just to prove the recon agent's own logic (merging nmap + http results,
error handling, allowlist enforcement) is correct.
"""

from __future__ import annotations

import pytest

from agents import recon_agent
from agents.state import ServiceFinding
from tools.allowlist import Allowlist, AllowedTarget, OutOfScopeError


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist([AllowedTarget(host="127.0.0.1", ports=(3000,), label="juice-shop")])


def test_run_recon_merges_nmap_and_http(monkeypatch, allowlist):
    def fake_scan_target(al, host, port=None, arguments="-sV -T4"):
        return [ServiceFinding(port=3000, protocol="tcp", service_name="http")], 1.2

    def fake_probe_http(al, host, port, scheme="http", timeout_seconds=5.0):
        return ServiceFinding(port=port, protocol="tcp", service_name="http", banner="Juice Shop"), 0.3

    monkeypatch.setattr(recon_agent, "scan_target", fake_scan_target)
    monkeypatch.setattr(recon_agent, "probe_http", fake_probe_http)

    result = recon_agent.run_recon(allowlist, "127.0.0.1", 3000)

    assert result.target_host == "127.0.0.1"
    assert len(result.open_services) == 1
    assert result.open_services[0].banner == "Juice Shop"
    assert result.scan_duration_seconds == pytest.approx(1.5)
    assert result.errors == []


def test_run_recon_out_of_scope_target_never_calls_tools(monkeypatch, allowlist):
    """
    An out-of-scope target must be rejected before any tool call --
    scan_target itself raises OutOfScopeError, so run_recon should record it
    as an error, not silently return an empty (falsely reassuring) result.
    """
    result = recon_agent.run_recon(allowlist, "evil.example.com", 80)
    assert result.errors  # nmap stage failed and was caught
    assert result.open_services == []


def test_run_recon_skips_http_probe_for_non_http_service(monkeypatch, allowlist):
    def fake_scan_target(al, host, port=None, arguments="-sV -T4"):
        return [ServiceFinding(port=3000, protocol="tcp", service_name="ssh")], 0.5

    def fail_if_called(*args, **kwargs):
        raise AssertionError("probe_http should not be called for a non-HTTP service")

    monkeypatch.setattr(recon_agent, "scan_target", fake_scan_target)
    monkeypatch.setattr(recon_agent, "probe_http", fail_if_called)

    result = recon_agent.run_recon(allowlist, "127.0.0.1", 3000)
    assert result.open_services[0].service_name == "ssh"
