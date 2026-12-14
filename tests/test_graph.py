"""
Full-graph wiring tests. Build the compiled multi-agent graph with the network
layer monkeypatched and the offline LLM, and assert the whole pipeline
(orchestrator -> recon -> vuln_id -> exploit -> validator -> report) runs and
respects the injected approval gate.
"""

from __future__ import annotations

import pytest

from agents import recon_agent
from agents.exploit_agent import ApprovalGate
from agents.graph import build_graph
from agents.llm import OfflineClient
from agents.state import ServiceFinding
from tools import exploit_tool, validator_tool
from tools.allowlist import Allowlist, AllowedTarget

HOST = "127.0.0.1"
PORT = 3000


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist([AllowedTarget(host=HOST, ports=(PORT,), label="juice-shop")])


@pytest.fixture(autouse=True)
def fake_network(monkeypatch):
    monkeypatch.setattr(
        recon_agent, "scan_target",
        lambda al, host, port=None, arguments="-sV -T4": (
            [ServiceFinding(port=PORT, protocol="tcp", service_name="http")], 0.01
        ),
    )
    monkeypatch.setattr(
        recon_agent, "probe_http",
        lambda al, host, port, scheme="http", timeout_seconds=5.0: (
            ServiceFinding(port=port, protocol="tcp", service_name="http", banner="OWASP Juice Shop"), 0.01
        ),
    )
    monkeypatch.setattr(
        exploit_tool, "_http_request",
        lambda url, method="GET", data=None, headers=None, timeout=5.0: (200, b'{"token":"t"}'),
    )

    def validator_sim(url, method="GET", data=None, headers=None, timeout=5.0):
        if data and b"' OR 1=1--" in data:
            return 200, b'{"token":"t"}'
        return 401, b'{"error":"invalid"}'  # benign control rejected -> confirms

    monkeypatch.setattr(validator_tool, "_http_request", validator_sim)


def test_graph_confirms_finding_when_approved(allowlist):
    gate = ApprovalGate()
    gate.approve("sqli-login-bypass", HOST, PORT)
    graph = build_graph(allowlist, gate, OfflineClient())

    result = graph.invoke({"target_host": HOST, "target_port": PORT})

    confirmed = [v for v in result.get("validations", []) if v.independently_confirmed]
    assert len(confirmed) == 1
    assert confirmed[0].exploit_attempt.vulnerability.cwe == "CWE-89"
    assert "CWE-89" in result["report"]
    assert "Independently confirmed findings: **1**" in result["report"]


def test_graph_without_approval_confirms_nothing(allowlist):
    # Empty approval gate: the exploit stage runs nothing, so nothing is confirmed.
    graph = build_graph(allowlist, ApprovalGate(), OfflineClient())
    result = graph.invoke({"target_host": HOST, "target_port": PORT})

    assert result.get("candidate_vulns")  # vuln-ID still proposed a candidate
    confirmed = [v for v in result.get("validations", []) if v.independently_confirmed]
    assert confirmed == []
    assert "No findings were independently confirmed" in result["report"]
