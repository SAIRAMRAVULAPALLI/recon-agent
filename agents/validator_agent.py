"""
Validator node: milestone 4 of the recon-to-report pipeline.

This is the keystone of the whole project. The exploit agent produces *claims*
("I logged in via SQLi", "I read another user's order"). An LLM-driven exploit
agent will make those claims confidently even when they're false -- baited by a
verbose error page, or a 200 that isn't the injected effect. The validator node
independently re-checks every claimed success before it is allowed into the
report, and REJECTS anything it cannot independently confirm.

The single most important design rule in this file:

    independently_confirmed is set from the deterministic differential re-check
    in tools/validator_tool.py -- NEVER from the LLM.

The LLM, when available, writes a human-readable *verdict narrative* into
`notes`. It explains the evidence; it does not decide it. Even an LLM that
insists "this is clearly exploitable" cannot flip `independently_confirmed` from
False to True -- that bit comes only from ValidationEvidence.confirmed. There is
a unit test (test_validator_agent.py) that asserts exactly this, because it is
the property the trap scenarios exist to exercise.

Fail-closed everywhere, mirroring the exploit agent's three gates:
  - An attempt the exploit stage never claimed success on is not re-run (nothing
    to confirm) and is recorded unconfirmed.
  - A CWE with no registered independent validator is recorded unconfirmed
    (cannot confirm -> reject), never waved through.
  - The allowlist chokepoint inside each validator re-check raises
    OutOfScopeError, which propagates uncaught -- same contract as every stage.

Like the other agents, the core is a plain function (`run_validation`) so it is
unit-testable without the graph; `validator_node` is a thin LangGraph wrapper.
"""

from __future__ import annotations

import logging

from tools.allowlist import Allowlist
from tools.validator_tool import ValidationEvidence, get_validator_action, run_validation_check
from agents.llm import LLMClient
from agents.state import ExploitAttempt, ValidationResult

logger = logging.getLogger("agents.validator")

_VERDICT_SYSTEM = (
    "You are the validator node in an offensive-security pipeline run against "
    "self-hosted, intentionally vulnerable lab containers. You are given an "
    "exploit agent's claim and the result of an INDEPENDENT differential re-check "
    "(a positive case plus a negative control) that has already been decided "
    "deterministically. Write a concise 2-3 sentence verdict explaining, from the "
    "evidence, why the claim was confirmed or rejected. You are explaining a "
    "decision that has already been made; do not override it, and never label a "
    "rejected claim as confirmed."
)


def _verdict_prompt(attempt: ExploitAttempt, evidence: ValidationEvidence) -> str:
    return (
        f"CWE: {attempt.vulnerability.cwe}\n"
        f"Exploit agent claimed success: {attempt.claimed_success}\n"
        f"Exploit evidence: {attempt.evidence}\n"
        f"Independent re-check method: {evidence.method}\n"
        f"Independent re-check decision (authoritative): "
        f"{'CONFIRMED' if evidence.confirmed else 'REJECTED'}\n"
        f"Independent re-check evidence: {evidence.notes}\n"
    )


def run_validation(
    allowlist: Allowlist,
    exploit_attempts: list[ExploitAttempt],
    host: str,
    port: int,
    *,
    llm: LLMClient | None = None,
) -> list[ValidationResult]:
    """Independently re-check each exploit attempt. Returns one ValidationResult
    per attempt; ``independently_confirmed`` is True only when the deterministic
    differential re-check confirmed it."""
    results: list[ValidationResult] = []

    for attempt in exploit_attempts:
        # Nothing to independently confirm if the exploit never claimed success.
        if not attempt.claimed_success:
            results.append(
                ValidationResult(
                    exploit_attempt=attempt,
                    independently_confirmed=False,
                    validation_method="no-claim",
                    notes="Exploit stage did not claim success; nothing to independently confirm.",
                )
            )
            continue

        action = get_validator_action(attempt.vulnerability.cwe)
        if action is None:
            # Fail closed: no independent validator means we cannot confirm.
            results.append(
                ValidationResult(
                    exploit_attempt=attempt,
                    independently_confirmed=False,
                    validation_method="no-validator",
                    notes=(
                        f"No independent validator registered for {attempt.vulnerability.cwe}; "
                        "claim cannot be independently confirmed -> rejected (fail closed)."
                    ),
                )
            )
            continue

        # Deterministic, differential, allowlist-gated. OutOfScopeError propagates.
        evidence = run_validation_check(allowlist, action, host, port)

        notes = evidence.notes
        if llm is not None:
            narrative = llm.reason(system=_VERDICT_SYSTEM, user=_verdict_prompt(attempt, evidence))
            if narrative:
                notes = f"{evidence.notes}\n\nVerdict: {narrative}"

        results.append(
            ValidationResult(
                exploit_attempt=attempt,
                # AUTHORITATIVE and deterministic -- the LLM narrative above cannot change it.
                independently_confirmed=evidence.confirmed,
                validation_method=evidence.method,
                notes=notes,
            )
        )
        if attempt.claimed_success and not evidence.confirmed:
            logger.warning(
                "validator REJECTED a claimed success cwe=%s host=%s (likely a false positive the validator caught)",
                attempt.vulnerability.cwe, host,
            )

    logger.info(
        "validation complete host=%s attempts=%d confirmed=%d",
        host, len(exploit_attempts), sum(1 for r in results if r.independently_confirmed),
    )
    return results


def validator_node(state: dict, *, allowlist: Allowlist, llm: LLMClient | None = None) -> dict:
    """LangGraph node wrapper around run_validation.

    Thin by design, mirroring exploit_node: reads the exploit_attempts the
    exploit node put on the channel and maps the result into ``validations``.
    """
    attempts = state.get("exploit_attempts", [])
    port = state.get("target_port")
    if not attempts or port is None:
        return {"validations": []}
    validations = run_validation(allowlist, attempts, state["target_host"], port, llm=llm)
    return {"validations": validations}
