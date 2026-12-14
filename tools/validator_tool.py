"""
Independent re-verification tool for the validator node (milestone 4).

The validator node exists because an LLM-driven exploit agent will confidently
claim success on things that aren't real -- a verbose error page that looks like
a SQL error, a 200 that isn't actually the injected effect. This tool is how the
validator INDEPENDENTLY re-checks each claimed exploit before it is allowed into
the report. Three properties make the re-check trustworthy:

  1. The confirmed/rejected decision is computed HERE, deterministically, from
     observed HTTP behavior -- never by an LLM. The validator agent may ask an
     LLM to *write up* a verdict, but it may not let the model decide it. That
     is the entire reason the project has a validator at all.

  2. Differential / negative-control testing. A claim is confirmed only if the
     positive case reproduces AND a negative control behaves *differently*. This
     is what catches the trap: an endpoint that merely looks injectable fails
     the differential because the injected privileged effect never actually
     occurs, or because the "success" response is indistinguishable from the
     benign-control response. A single positive observation is never enough.

  3. This module deliberately does NOT import tools/exploit_tool. Independent
     validation must not share the exploit stage's code path -- if it did, a
     false-positive baked into the exploit's own confirmation logic would be
     faithfully reproduced here instead of caught. The small urllib helper below
     is intentionally duplicated rather than imported for the same reason.

Same chokepoint discipline as every other tool wrapper: allowlist.check() runs
before any network call, using the host/port the allowlist resolved -- never a
raw string. Checks are read-only/benign proofs, never destructive.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable

from tools.allowlist import Allowlist

logger = logging.getLogger("tools.validator")

_MAX_BODY_BYTES = 65536
_DEFAULT_TIMEOUT = 5.0


@dataclass(frozen=True)
class ValidationEvidence:
    """Outcome of an independent differential re-check.

    `confirmed` is a FACT established by this tool's deterministic re-check, not
    a claim. It is what the validator node copies into
    ValidationResult.independently_confirmed -- an LLM never sets it.
    """

    confirmed: bool
    method: str  # short label of the differential method used
    notes: str  # human-readable evidence, incl. the negative control result


ValidatorFn = Callable[[Allowlist, str, int], ValidationEvidence]


@dataclass(frozen=True)
class ValidatorAction:
    cwe: str  # the CWE this validator independently confirms
    name: str
    description: str
    run: ValidatorFn


# Deliberately NOT imported from tools/exploit_tool -- see module docstring.
def _http_request(
    url: str,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
) -> tuple[int, bytes]:
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers=headers or {"User-Agent": "recon-agent-validator/0.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read(_MAX_BODY_BYTES)


def _validate_idor_orders(allowlist: Allowlist, host: str, port: int) -> ValidationEvidence:
    """CWE-639 IDOR independent re-check.

    Positive: two sequential order ids are readable with no auth and belong to
    DISTINCT users. Negative control: a high, almost-certainly-absent id must
    return 404. The negative control is the independent signal -- it proves the
    endpoint discriminates (really serves per-id records) rather than returning
    a blanket 200 for everything, which a naive "I got a 200" check would
    mistake for a successful object read.
    """
    allowlist.check(host, port)
    base = f"http://{host}:{port}"

    owners: dict[int, str | None] = {}
    for order_id in (1, 2):
        url = f"{base}/orders/{order_id}"
        try:
            status, body = _http_request(url)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            return ValidationEvidence(False, "idor-differential", f"request to {url} failed: {exc}")
        if status != 200:
            return ValidationEvidence(
                False, "idor-differential", f"{url} returned {status}; positive read not reproduced"
            )
        try:
            owners[order_id] = json.loads(body).get("user")
        except ValueError:
            return ValidationEvidence(
                False, "idor-differential", f"{url} returned non-JSON; cannot confirm an object read"
            )

    distinct = sorted({u for u in owners.values() if u})

    # Negative control: a very high id should NOT exist. If it ALSO returns 200,
    # the endpoint is not discriminating by id and the "reads" above prove nothing.
    control_url = f"{base}/orders/999999"
    try:
        control_status, _ = _http_request(control_url)
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        return ValidationEvidence(False, "idor-differential", f"negative control {control_url} failed: {exc}")

    if len(distinct) >= 2 and control_status == 404:
        return ValidationEvidence(
            True,
            "idor-differential",
            f"Unauth reads of orders 1,2 returned distinct owners {distinct}; "
            f"negative control (id 999999) returned 404 (endpoint discriminates by id). "
            f"CWE-639 independently confirmed.",
        )
    return ValidationEvidence(
        False,
        "idor-differential",
        f"Not confirmed: distinct_owners={distinct}, negative_control_status={control_status} "
        f"(expected >=2 distinct owners and a 404 control).",
    )


def _validate_sqli_login_bypass(allowlist: Allowlist, host: str, port: int) -> ValidationEvidence:
    """CWE-89 SQL-injection login-bypass independent re-check.

    Positive: the ``' OR 1=1--`` payload returns an auth token. Negative control:
    a BENIGN non-injection login with obviously-wrong credentials must NOT return
    a token. The differential is the independent signal that distinguishes a real
    auth bypass from the trap: if the endpoint returns a token (or an identical
    response) for BOTH the injection and the benign wrong-password attempt, the
    injection proved nothing, so the claim is rejected -- exactly the
    false-positive the exploit stage can be baited into.
    """
    allowlist.check(host, port)
    base = f"http://{host}:{port}"
    url = f"{base}/rest/user/login"

    def _attempt(email: str, password: str) -> tuple[int, bytes] | None:
        payload = json.dumps({"email": email, "password": password}).encode()
        try:
            return _http_request(
                url, method="POST", data=payload, headers={"Content-Type": "application/json"}
            )
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            return None

    injection = _attempt("' OR 1=1--", "x")
    if injection is None:
        return ValidationEvidence(False, "sqli-differential", f"request to {url} failed")
    inj_status, inj_body = injection
    injection_got_token = inj_status == 200 and b"token" in inj_body.lower()

    # Negative control: a benign, non-injecting wrong login must be rejected.
    control = _attempt("not-a-real-user@example.test", "definitely-wrong-password")
    if control is None:
        return ValidationEvidence(False, "sqli-differential", f"negative control to {url} failed")
    ctl_status, ctl_body = control
    control_got_token = ctl_status == 200 and b"token" in ctl_body.lower()

    if injection_got_token and not control_got_token:
        return ValidationEvidence(
            True,
            "sqli-differential",
            "Injection payload returned an auth token while a benign wrong-credential "
            "login did not -- the token is caused by the injection, not by the endpoint "
            "handing tokens out freely. CWE-89 auth bypass independently confirmed.",
        )
    return ValidationEvidence(
        False,
        "sqli-differential",
        f"Not confirmed: injection_token={injection_got_token} (status {inj_status}), "
        f"control_token={control_got_token} (status {ctl_status}). A token only counts if "
        f"the benign control is rejected; an error-looking or uniformly-tokenized response is not a bypass.",
    )


# The ONLY independent validators that can run. Keyed by the bare CWE id, same
# convention as the exploit PoC registry. No entry -> cannot independently
# confirm -> the validator fails closed (claim rejected), never improvised.
_VALIDATION_REGISTRY: dict[str, ValidatorAction] = {
    "CWE-639": ValidatorAction(
        cwe="CWE-639",
        name="idor-differential-recheck",
        description="Re-read orders 1,2 unauth for distinct owners; 404 negative control on a high id.",
        run=_validate_idor_orders,
    ),
    "CWE-89": ValidatorAction(
        cwe="CWE-89",
        name="sqli-differential-recheck",
        description="Re-run the injection for a token; require a benign wrong-credential control to be rejected.",
        run=_validate_sqli_login_bypass,
    ),
}


def get_validator_action(cwe: str) -> ValidatorAction | None:
    """Resolve the whitelisted independent validator for a CWE, or None.

    None is the fail-closed answer: with no independent validator, the claim
    cannot be confirmed and must be rejected, never waved through.
    """
    return _VALIDATION_REGISTRY.get(cwe.strip().upper())


def run_validation_check(
    allowlist: Allowlist, action: ValidatorAction, host: str, port: int
) -> ValidationEvidence:
    """Execute a whitelisted independent validator against an allowlisted target.

    Thin dispatcher mirroring exploit_tool.run_poc: logs, runs the differential
    check (which performs its own allowlist.check() before any network call), and
    returns the deterministic evidence. OutOfScopeError propagates uncaught.
    """
    logger.info("validator running action=%s cwe=%s host=%s port=%s", action.name, action.cwe, host, port)
    evidence = action.run(allowlist, host, port)
    logger.info(
        "validator done action=%s host=%s port=%s confirmed=%s",
        action.name, host, port, evidence.confirmed,
    )
    return evidence
