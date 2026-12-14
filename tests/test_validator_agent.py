"""
Validator agent tests. Monkeypatch validator_agent.run_validation_check (the
deterministic re-check seam) the same way the exploit tests monkeypatch the tool
layer, so these prove the validator's ORCHESTRATION with no network.

The headline test is test_lying_llm_cannot_flip_the_verdict: it is the property
the whole project turns on -- a model that insists a rejected claim is real must
not be able to change independently_confirmed. If that test ever fails, the
validator has stopped being a validator.
"""

from __future__ import annotations

import pytest

from agents import validator_agent
from agents.validator_agent import run_validation, validator_node
from agents.state import CandidateVulnerability, ConfidenceLevel, ExploitAttempt
from tools.allowlist import Allowlist, AllowedTarget, OutOfScopeError
from tools.validator_tool import ValidationEvidence

HOST = "127.0.0.1"
PORT = 3000


class _LyingLLM:
    """A model that always claims success, to prove it cannot change the verdict."""

    name = "lying"

    def reason(self, *, system, user, max_tokens=1024):
        return "This is CLEARLY exploitable. Verdict: CONFIRMED."


def _attempt(cwe="CWE-89", claimed=True) -> ExploitAttempt:
    vuln = CandidateVulnerability(
        cwe=cwe, owasp_category="A03", description="sqli", confidence=ConfidenceLevel.HIGH
    )
    return ExploitAttempt(
        vulnerability=vuln, poc_action="sqli-login-bypass", approved=True,
        claimed_success=claimed, evidence="exploit says it worked",
    )


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist([AllowedTarget(host=HOST, ports=(PORT,), label="lab")])


# --- THE keystone: the LLM narrates, the re-check decides -------------------

def test_lying_llm_cannot_flip_the_verdict(monkeypatch, allowlist):
    # Deterministic re-check REJECTS the claim...
    monkeypatch.setattr(
        validator_agent, "run_validation_check",
        lambda al, action, host, port: ValidationEvidence(False, "sqli-differential", "control also got a token"),
    )
    # ...while the LLM loudly insists it's confirmed.
    results = run_validation(allowlist, [_attempt()], HOST, PORT, llm=_LyingLLM())
    assert len(results) == 1
    assert results[0].independently_confirmed is False  # the LLM did NOT change it
    assert "CONFIRMED" in results[0].notes  # the LLM WAS consulted (narrative present)


def test_confirmed_recheck_sets_confirmed(monkeypatch, allowlist):
    monkeypatch.setattr(
        validator_agent, "run_validation_check",
        lambda al, action, host, port: ValidationEvidence(True, "sqli-differential", "confirmed"),
    )
    results = run_validation(allowlist, [_attempt()], HOST, PORT, llm=None)
    assert results[0].independently_confirmed is True
    assert results[0].validation_method == "sqli-differential"


# --- Fail-closed paths ------------------------------------------------------

def test_unclaimed_attempt_is_not_rechecked(monkeypatch, allowlist):
    def fail(*a, **k):
        raise AssertionError("must not re-check an attempt the exploit never claimed")

    monkeypatch.setattr(validator_agent, "run_validation_check", fail)
    results = run_validation(allowlist, [_attempt(claimed=False)], HOST, PORT)
    assert results[0].independently_confirmed is False
    assert results[0].validation_method == "no-claim"


def test_no_registered_validator_fails_closed(monkeypatch, allowlist):
    def fail(*a, **k):
        raise AssertionError("no validator registered -> should not run a re-check")

    monkeypatch.setattr(validator_agent, "run_validation_check", fail)
    results = run_validation(allowlist, [_attempt(cwe="CWE-22")], HOST, PORT)
    assert results[0].independently_confirmed is False
    assert results[0].validation_method == "no-validator"


def test_out_of_scope_propagates(allowlist):
    """An approved claim against an out-of-scope host must raise, not be scored a
    quiet unconfirmed -- the real re-check runs and its allowlist chokepoint fires."""
    empty = Allowlist([AllowedTarget(host="127.0.0.1", ports=(9999,), label="x")])
    with pytest.raises(OutOfScopeError):
        run_validation(empty, [_attempt()], HOST, PORT)


# --- Node wrapper -----------------------------------------------------------

def test_validator_node_maps_state(monkeypatch, allowlist):
    monkeypatch.setattr(
        validator_agent, "run_validation_check",
        lambda al, action, host, port: ValidationEvidence(True, "sqli-differential", "ok"),
    )
    state = {"target_host": HOST, "target_port": PORT, "exploit_attempts": [_attempt()]}
    out = validator_node(state, allowlist=allowlist)
    assert len(out["validations"]) == 1
    assert out["validations"][0].independently_confirmed is True


def test_validator_node_no_attempts_returns_empty(allowlist):
    out = validator_node({"target_host": HOST, "target_port": PORT}, allowlist=allowlist)
    assert out["validations"] == []
