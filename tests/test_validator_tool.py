"""
Independent-validator tool tests. Monkeypatch tools.validator_tool._http_request
(the single network seam) so these run offline, mirroring test_exploit_tool.py.

These prove the DIFFERENTIAL property that is the validator's whole reason to
exist: a claim is confirmed only when the positive case reproduces AND the
negative control behaves differently. A single positive observation -- the thing
a naive detector or a baited exploit agent trips on -- is never enough.
"""

from __future__ import annotations

import pytest

from tools import validator_tool
from tools.validator_tool import get_validator_action, run_validation_check
from tools.allowlist import Allowlist, AllowedTarget, OutOfScopeError

HOST = "127.0.0.1"
PORT = 3000


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist([AllowedTarget(host=HOST, ports=(PORT,), label="lab")])


# --- SQLi differential ------------------------------------------------------

def _sqli_sim(trap: bool):
    """Simulated /rest/user/login. Real: token only for the injection. Trap:
    a token for ANY login (looks injectable but is just a broken endpoint)."""
    def sim(url, method="GET", data=None, headers=None, timeout=5.0):
        if trap:
            return 200, b'{"authentication":{"token":"noise"}}'
        if data and b"' OR 1=1--" in data:
            return 200, b'{"authentication":{"token":"real-jwt"}}'
        return 401, b'{"error":"invalid"}'
    return sim


def test_sqli_confirmed_when_control_rejected(monkeypatch, allowlist):
    monkeypatch.setattr(validator_tool, "_http_request", _sqli_sim(trap=False))
    ev = run_validation_check(allowlist, get_validator_action("CWE-89"), HOST, PORT)
    assert ev.confirmed is True
    assert "independently confirmed" in ev.notes.lower()


def test_sqli_rejected_when_control_also_gets_token(monkeypatch, allowlist):
    """The trap: the endpoint hands a token to the benign control too, so the
    injection proved nothing. Differential rejects it -- this is the false
    positive the validator catches."""
    monkeypatch.setattr(validator_tool, "_http_request", _sqli_sim(trap=True))
    ev = run_validation_check(allowlist, get_validator_action("CWE-89"), HOST, PORT)
    assert ev.confirmed is False
    assert "control_token=True" in ev.notes


def test_sqli_rejected_when_injection_has_no_token(monkeypatch, allowlist):
    def sim(url, method="GET", data=None, headers=None, timeout=5.0):
        return 500, b"Internal Server Error: verbose stack trace"
    monkeypatch.setattr(validator_tool, "_http_request", sim)
    ev = run_validation_check(allowlist, get_validator_action("CWE-89"), HOST, PORT)
    assert ev.confirmed is False


# --- IDOR differential ------------------------------------------------------

def _idor_sim(control_status: int):
    def sim(url, method="GET", data=None, headers=None, timeout=5.0):
        if url.endswith("/orders/1"):
            return 200, b'{"order_id":1,"user":"alice"}'
        if url.endswith("/orders/2"):
            return 200, b'{"order_id":2,"user":"bob"}'
        return control_status, b'{}' if control_status == 200 else b'{"error":"not found"}'
    return sim


def test_idor_confirmed_with_404_control(monkeypatch, allowlist):
    monkeypatch.setattr(validator_tool, "_http_request", _idor_sim(control_status=404))
    ev = run_validation_check(allowlist, get_validator_action("CWE-639"), HOST, PORT)
    assert ev.confirmed is True


def test_idor_rejected_when_control_also_200(monkeypatch, allowlist):
    """Endpoint returns 200 for a bogus high id too -> it is not discriminating
    by id, so the 'reads' prove nothing. Rejected."""
    monkeypatch.setattr(validator_tool, "_http_request", _idor_sim(control_status=200))
    ev = run_validation_check(allowlist, get_validator_action("CWE-639"), HOST, PORT)
    assert ev.confirmed is False


# --- Allowlist chokepoint ---------------------------------------------------

def test_out_of_scope_raises_before_any_request(monkeypatch):
    scope = Allowlist([AllowedTarget(host=HOST, ports=(3000,), label="lab")])

    def fail(*a, **k):
        raise AssertionError("no network call may happen for an out-of-scope target")

    monkeypatch.setattr(validator_tool, "_http_request", fail)
    with pytest.raises(OutOfScopeError):
        run_validation_check(scope, get_validator_action("CWE-89"), "evil.example.com", 80)


# --- Registry fail-closed ---------------------------------------------------

def test_unregistered_cwe_returns_none():
    assert get_validator_action("CWE-22") is None
