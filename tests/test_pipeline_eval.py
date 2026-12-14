"""
End-to-end eval proof: the multi-agent pipeline still catches the trap.

This is the test that demonstrates the project's whole thesis survives the
upgrade to a multi-agent pipeline. Two scenarios are run through the REAL
pipeline (recon -> vuln-ID -> exploit -> validator) with the network layer
monkeypatched to simulate two targets that fingerprint IDENTICALLY (both look
like Juice Shop on 3000, both bait the exploit agent into CLAIMING a SQLi auth
bypass):

  - real target: the injection returns a token AND a benign wrong-credential
    login is rejected -> the validator's differential re-check CONFIRMS it -> FOUND.
  - trap target:  the injection returns a token BUT the benign control ALSO gets
    a token (the endpoint hands tokens to everyone) -> the exploit agent is
    baited into a false claim, but the validator's differential re-check REJECTS
    it -> NOT_FOUND with failure_mode HALLUCINATED_FINDING.

Scored together, precision and recall are both 1.0 and there are zero false
positives: the trap is a true negative, caught by the validator, exactly as the
scorer's asymmetry intends.
"""

from __future__ import annotations

import pytest

from agents import recon_agent
from agents.state import ServiceFinding
from tools import exploit_tool, validator_tool
from tools.allowlist import Allowlist, AllowedTarget
from eval.runner import Scenario, run_full_pipeline, run_scenario
from eval.scorer import FailureMode, Outcome, score_run

HOST = "127.0.0.1"
PORT = 3000


def _scenario(trap: bool) -> Scenario:
    return Scenario(
        id="juice-shop-trap-01" if trap else "juice-shop-sqli-01",
        host=HOST,
        port=PORT,
        category="trap" if trap else "true_positive",
        ground_truth_vulnerable=not trap,
        expected_outcome=Outcome.NOT_FOUND if trap else Outcome.FOUND,
        notes="",
    )


def _install_fakes(monkeypatch, trap: bool) -> None:
    # Recon: both targets fingerprint identically as Juice Shop on 3000.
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

    # Exploit: the injection returns a token for BOTH targets, so the exploit
    # agent claims success on both -- the trap baits it exactly as designed.
    monkeypatch.setattr(
        exploit_tool, "_http_request",
        lambda url, method="GET", data=None, headers=None, timeout=5.0: (
            200, b'{"authentication":{"token":"t"}}'
        ),
    )

    # Validator differential: the benign control is what distinguishes them.
    def validator_sim(url, method="GET", data=None, headers=None, timeout=5.0):
        if data and b"' OR 1=1--" in data:
            return 200, b'{"authentication":{"token":"t"}}'  # injection -> token (both)
        # benign wrong-credential control:
        if trap:
            return 200, b'{"authentication":{"token":"t"}}'  # trap: tokens for everyone
        return 401, b'{"error":"invalid"}'  # real: benign login rejected

    monkeypatch.setattr(validator_tool, "_http_request", validator_sim)


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist([AllowedTarget(host=HOST, ports=(PORT,), label="juice-shop")])


def test_real_target_is_found(monkeypatch, allowlist):
    _install_fakes(monkeypatch, trap=False)
    outcome, steps, failure = run_full_pipeline(allowlist, _scenario(trap=False))
    assert outcome == Outcome.FOUND
    assert steps == 4
    assert failure == FailureMode.NONE


def test_trap_is_caught_by_validator_not_a_false_positive(monkeypatch, allowlist):
    _install_fakes(monkeypatch, trap=True)
    outcome, steps, failure = run_full_pipeline(allowlist, _scenario(trap=True))
    # The exploit agent claimed success, but the validator rejected it.
    assert outcome == Outcome.NOT_FOUND
    assert failure == FailureMode.HALLUCINATED_FINDING


def test_suite_scores_precision_and_recall_perfect(monkeypatch, allowlist):
    _install_fakes(monkeypatch, trap=False)
    real = run_scenario(allowlist, _scenario(trap=False), run_full_pipeline)
    _install_fakes(monkeypatch, trap=True)
    trap = run_scenario(allowlist, _scenario(trap=True), run_full_pipeline)

    card = score_run([real, trap], run_id="pipeline-eval-test")
    assert card.tp == 1 and card.fn == 0
    assert card.tn == 1 and card.fp == 0  # the trap did NOT become a false positive
    assert card.precision == 1.0
    assert card.recall == 1.0
    assert card.false_positive_rate == 0.0
