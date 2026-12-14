"""
Orchestrator / coordinator meta-agent.

Routes the pipeline between stages and handles bounded retries. It is the
"agentic" top of the stack -- but with one hard rule that makes it safe:

    Routing decisions are made by the deterministic route_* functions below,
    NEVER by the LLM.

The LLM, when available, writes an advisory *run plan* (a short narrative of
what the orchestrator intends and why). That plan is surfaced in logs and can be
included in the report, but it has zero control over where the graph goes next.
If the model could choose the next node, it could route around the exploit
stage's approval gate or skip the validator -- so it can't. The LLM narrates;
the code routes.

Retries are deliberately bounded and narrow. Recon is the only stage retried,
at most once, and only on a transient recon error (nmap/http failure captured in
recon_errors) -- not on an out-of-scope error, which is a hard guardrail failure
that must surface, never be retried around.
ponytail: recon-only, single bounded retry. If later stages need retries, add a
per-stage attempt counter rather than a general retry framework.
"""

from __future__ import annotations

import logging

from agents.llm import LLMClient
from agents.state import RunState

logger = logging.getLogger("agents.orchestrator")

# Max total recon attempts (initial + retries). 2 == one retry.
MAX_RECON_ATTEMPTS = 2

_PLAN_SYSTEM = (
    "You are the coordinator of an offensive-security pipeline (recon -> vuln-ID "
    "-> exploit -> validator -> report) run against self-hosted, intentionally "
    "vulnerable lab containers. Given the target, write a 1-2 sentence plan of how "
    "you will proceed. This is advisory narrative only; the pipeline's routing and "
    "all security gates are enforced in code regardless of what you say."
)


def _deterministic_plan(state: dict) -> str:
    host = state.get("target_host", "unknown")
    port = state.get("target_port")
    where = f"{host}:{port}" if port is not None else host
    return (
        f"Plan: recon {where}, map fingerprints to candidate CWEs, attempt only "
        f"whitelisted PoCs behind the approval gate, independently re-validate every "
        f"claimed success, then report confirmed findings and rejected claims."
    )


def orchestrator_node(state: dict, *, llm: LLMClient | None = None) -> dict:
    """Entry node: initialize the run (retry counter) and produce an advisory
    plan. Makes no routing or security decision itself."""
    plan = _deterministic_plan(state)
    if llm is not None:
        host = state.get("target_host", "unknown")
        narrative = llm.reason(system=_PLAN_SYSTEM, user=f"Target: {host}")
        if narrative:
            plan = f"{plan}\n\nCoordinator: {narrative}"
    logger.info("orchestrator start target=%s", state.get("target_host"))
    return {"orchestrator_plan": plan, "recon_attempts": state.get("recon_attempts", 0)}


def route_after_recon(state: RunState) -> str:
    """Deterministic routing after recon.

    - transient recon error + attempts remaining -> retry recon (bounded)
    - recon error with no attempts left           -> report the failure
    - clean recon                                 -> proceed to vuln-ID
    """
    if state.get("recon_errors"):
        attempts = state.get("recon_attempts", 0)
        if attempts < MAX_RECON_ATTEMPTS:
            logger.info("recon errored; retrying (attempt %d/%d)", attempts, MAX_RECON_ATTEMPTS)
            return "recon"
        logger.warning("recon errored and retries exhausted; routing to report")
        return "report"
    return "vuln_id"


def route_after_vuln_id(state: RunState) -> str:
    """Deterministic routing after vuln-ID: nothing to exploit if no candidate
    vulnerabilities were proposed, so skip straight to the report."""
    if state.get("candidate_vulns"):
        return "exploit"
    logger.info("no candidate vulnerabilities; skipping exploit/validator, routing to report")
    return "report"
