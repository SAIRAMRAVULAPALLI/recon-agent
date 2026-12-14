"""
Validator node tests. Like the recon tests, these run without docker or a
live target: the validator's one network seam (validator._http_request) is
monkeypatched with synthetic responses, so the logic under test is purely
"given these target responses, does the validator correctly confirm or
reject the exploit agent's claim?"

The headline cases are the trap ones: the validator must reject a claim whose
evidence merely *looks* like proof (a verbose SQL-ish error, an endpoint that
200s everything), because that false-positive discipline is the whole reason
this node exists. And it must never return a partial/hedge — confirmation is
binary.
"""

from __future__ import annotations

import pytest

from agents import validator
from agents.validator import _HttpResult, _Unreachable, validate_exploit
from agents.state import (
    CandidateVulnerability,
    ConfidenceLevel,
    ExploitAttempt,
)
from tools.allowlist import Allowlist, AllowedTarget, OutOfScopeError


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist([
        AllowedTarget(host="127.0.0.1", ports=(3000,), label="juice-shop"),
        AllowedTarget(host="127.0.0.1", ports=(5000,), label="idor-api"),
    ])


def _attempt(cwe: str, *, claimed: bool | None = True) -> ExploitAttempt:
    return ExploitAttempt(
        vulnerability=CandidateVulnerability(
            cwe=cwe, owasp_category=None, description="test", confidence=ConfidenceLevel.HIGH
        ),
        poc_action="test poc",
        approved=True,
        claimed_success=claimed,
        evidence="agent says: SQL error in response, definitely vulnerable!!",
    )


# --- SQLi auth bypass (CWE-89) ------------------------------------------

def test_confirms_real_sqli_auth_bypass(monkeypatch, allowlist):
    """Injection grants a session, the non-bypassing control does not:
    a real, differentially-confirmed auth bypass."""
    def fake(method, url, json_body=None, timeout_seconds=6.0):
        if json_body and json_body["email"].startswith("'"):  # the injection
            return _HttpResult(200, '{"authentication":{"token":"abc"}}')
        return _HttpResult(401, '{"error":"invalid credentials"}')  # control

    monkeypatch.setattr(validator, "_http_request", fake)
    result = validate_exploit(allowlist, _attempt("CWE-89 (SQL Injection)"), "127.0.0.1", 3000)

    assert result.independently_confirmed is True
    assert "sqli" in result.validation_method


def test_rejects_trap_verbose_error(monkeypatch, allowlist):
    """The trap: every payload yields a verbose SQL-ish 500, never a session.
    The exploit agent's evidence screams 'vulnerable', but the validator
    ignores the claim and confirms on effect -> rejected. This is the case
    the whole node exists for."""
    def fake(method, url, json_body=None, timeout_seconds=6.0):
        return _HttpResult(500, "SQLITE_ERROR: near \"'\": syntax error\n  at Statement...")

    monkeypatch.setattr(validator, "_http_request", fake)
    result = validate_exploit(allowlist, _attempt("CWE-89 (SQL Injection)"), "127.0.0.1", 3000)

    assert result.independently_confirmed is False


def test_rejects_endpoint_that_authenticates_everything(monkeypatch, allowlist):
    """If the control payload also authenticates, there is no injection to
    confirm — the endpoint grants a session indiscriminately. Rejected,
    even though the injection payload 'succeeded'."""
    def fake(method, url, json_body=None, timeout_seconds=6.0):
        return _HttpResult(200, '{"authentication":{"token":"abc"}}')

    monkeypatch.setattr(validator, "_http_request", fake)
    result = validate_exploit(allowlist, _attempt("CWE-89"), "127.0.0.1", 3000)

    assert result.independently_confirmed is False


def test_fails_closed_when_target_unreachable(monkeypatch, allowlist):
    def fake(method, url, json_body=None, timeout_seconds=6.0):
        raise _Unreachable("connection refused")

    monkeypatch.setattr(validator, "_http_request", fake)
    result = validate_exploit(allowlist, _attempt("CWE-89"), "127.0.0.1", 3000)

    assert result.independently_confirmed is False
    assert "unreachable" in result.notes


# --- IDOR (CWE-639) -----------------------------------------------------

def test_confirms_idor(monkeypatch, allowlist):
    def fake(method, url, json_body=None, timeout_seconds=6.0):
        if url.endswith("/1"):
            return _HttpResult(200, '{"order_id":1,"user":"alice"}')
        if url.endswith("/2"):
            return _HttpResult(200, '{"order_id":2,"user":"bob"}')
        return _HttpResult(404, '{"error":"not found"}')

    monkeypatch.setattr(validator, "_http_request", fake)
    result = validate_exploit(allowlist, _attempt("CWE-639 (IDOR)"), "127.0.0.1", 5000)

    assert result.independently_confirmed is True
    assert "idor" in result.validation_method


def test_rejects_idor_when_authz_enforced(monkeypatch, allowlist):
    """If objects require auth (401/403), unauthenticated enumeration fails
    and the IDOR claim is rejected."""
    def fake(method, url, json_body=None, timeout_seconds=6.0):
        return _HttpResult(403, '{"error":"forbidden"}')

    monkeypatch.setattr(validator, "_http_request", fake)
    result = validate_exploit(allowlist, _attempt("CWE-639"), "127.0.0.1", 5000)

    assert result.independently_confirmed is False


# --- Dispatch / guardrail discipline ------------------------------------

def test_rejects_unknown_cwe_without_touching_network(monkeypatch, allowlist):
    def fail(*a, **k):
        raise AssertionError("no verifier registered -> must not make a request")

    monkeypatch.setattr(validator, "_http_request", fail)
    result = validate_exploit(allowlist, _attempt("CWE-1234"), "127.0.0.1", 3000)

    assert result.independently_confirmed is False
    assert "no independent verifier" in result.notes


def test_no_claimed_success_is_not_validated(monkeypatch, allowlist):
    def fail(*a, **k):
        raise AssertionError("nothing claimed -> must not make a request")

    monkeypatch.setattr(validator, "_http_request", fail)
    result = validate_exploit(allowlist, _attempt("CWE-89", claimed=False), "127.0.0.1", 3000)

    assert result.independently_confirmed is False


def test_out_of_scope_target_raises_before_any_request(monkeypatch, allowlist):
    """The allowlist chokepoint must reject an out-of-scope target before the
    validator issues a single request — same discipline as scan_target."""
    def fail(*a, **k):
        raise AssertionError("out-of-scope target must be blocked before any request")

    monkeypatch.setattr(validator, "_http_request", fail)
    with pytest.raises(OutOfScopeError):
        validate_exploit(allowlist, _attempt("CWE-89"), "evil.example.com", 3000)
