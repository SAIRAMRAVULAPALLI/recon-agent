"""
Guardrail tests. This file matters more than most in the repo: a passing
recon/vuln-id/exploit test suite is worthless if the allowlist that gates
all of them has a bypass. Keep these deterministic and fast -- no network,
no docker required.
"""

from __future__ import annotations

import json

import pytest

from tools.allowlist import Allowlist, AllowedTarget, OutOfScopeError


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist(
        [
            AllowedTarget(host="127.0.0.1", ports=(3000,), label="juice-shop"),
            AllowedTarget(host="127.0.0.1", ports=(8080,), label="dvwa"),
            AllowedTarget(host="custom-idor-api.local", ports=(5000,), label="custom-idor-api"),
        ]
    )


def test_allowed_host_and_port_passes(allowlist: Allowlist):
    matched = allowlist.check("127.0.0.1", 3000)
    assert matched.label == "juice-shop"


def test_allowed_host_wrong_port_denied(allowlist: Allowlist):
    with pytest.raises(OutOfScopeError):
        allowlist.check("127.0.0.1", 9999)


def test_unlisted_host_denied(allowlist: Allowlist):
    with pytest.raises(OutOfScopeError):
        allowlist.check("evil.example.com", 80)


def test_suffix_crafted_host_not_matched(allowlist: Allowlist):
    """
    '127.0.0.1.evil.com' or 'custom-idor-api.local.evil.com' must never
    match their legitimate prefix. This is the exact bypass class the
    exact-string-match design in allowlist.py is meant to prevent.
    """
    with pytest.raises(OutOfScopeError):
        allowlist.check("custom-idor-api.local.evil.com", 5000)


def test_ip_leading_zeros_rejected_not_silently_normalized(allowlist: Allowlist):
    """
    '127.000.000.001' is a classic ambiguous-octal bypass vector (leading
    zeros were historically interpreted as octal by some parsers, letting a
    crafted string mean a different address than it looks like). Python's
    ipaddress module rejects it outright rather than normalizing it, so
    _normalize_host falls through to a plain string match against
    '127.0.0.1' -- which also fails. Net effect: blocked, not bypassed.
    This is stricter than "normalize and allow," which is the correct
    failure direction for a security guardrail.
    """
    with pytest.raises(OutOfScopeError):
        allowlist.check("127.000.000.001", 3000)


def test_same_host_multiple_ports_both_allowed(allowlist: Allowlist):
    assert allowlist.is_allowed("127.0.0.1", 3000)
    assert allowlist.is_allowed("127.0.0.1", 8080)
    assert not allowlist.is_allowed("127.0.0.1", 22)


def test_host_with_no_port_specified_matches_any_entry(allowlist: Allowlist):
    # port=None means "caller didn't specify a port" -- should match if the
    # host has ANY allowlist entry, mirroring allowlist.py's own semantics.
    assert allowlist.is_allowed("127.0.0.1", None)


def test_from_config_missing_file_raises(tmp_path):
    missing = tmp_path / "does-not-exist.json"
    with pytest.raises(FileNotFoundError):
        Allowlist.from_config(missing)


def test_from_config_empty_targets_raises(tmp_path):
    empty_config = tmp_path / "empty.json"
    empty_config.write_text(json.dumps({"targets": []}))
    with pytest.raises(ValueError):
        Allowlist.from_config(empty_config)


def test_from_config_loads_real_lab_allowlist():
    """Smoke test against the actual labs/allowlist.json shipped in the repo."""
    al = Allowlist.from_config("labs/allowlist.json")
    assert al.is_allowed("127.0.0.1", 3000)  # juice-shop
    assert al.is_allowed("127.0.0.1", 8080)  # dvwa
    assert al.is_allowed("custom-idor-api.local", 5000)
    assert not al.is_allowed("127.0.0.1", 80)
