"""
Vuln-ID agent: milestone 2 of the recon-to-report pipeline.

Sits between recon (milestone 1) and the exploit agent (milestone 3). It takes
the fingerprinted services recon produced and proposes *candidate*
vulnerabilities -- a CWE id, an OWASP category, and a confidence level -- for
the exploit stage to actually test. It does NOT confirm anything: a candidate
is a hypothesis, nothing more.

Design decisions worth defending in an interview:

  1. Deterministic signature-mapping, not an LLM candidate generator (yet).
     The mapping from a fingerprint to a candidate CWE comes from the static
     `_VULN_SIGNATURES` table below, not from free-text LLM output. This keeps
     the stage network-free and unit-testable with no docker/no model, exactly
     like recon_agent's deterministic http-probe decision, and leaves a clean
     seam (see the comment in run_vuln_id) for an LLM tool-use loop later --
     the same growth path recon_agent.py already documents for itself.

  2. Vuln-ID deliberately does NOT try to tell a real vuln apart from a trap.
     A scenario that merely *looks* injectable (juice-shop-trap-01's verbose
     error page) gets the same CWE-89 candidate as the genuine login-bypass
     (juice-shop-sqli-01). That is correct by design and the whole reason the
     pipeline has more stages: vuln-ID *proposes*, the exploit PoC *tests*
     (tools/exploit_tool only claims success on a real injected effect, never
     on an error page), and the validator node (milestone 4) *confirms*. A
     candidate on a trap is caught downstream, not suppressed here -- do not
     "fix" the test that asserts a trap still yields a candidate.

  3. The CWE ids emitted here are registry-canonical ("CWE-89", "CWE-639") so
     the exploit stage's PoC whitelist (tools/exploit_tool.get_poc_action,
     which upper-cases its key) can resolve them. A candidate whose CWE has no
     registered PoC is still allowed to be proposed -- it just fails closed in
     the exploit stage, which is the designed behavior, not a bug to hide here.

Like recon_agent and exploit_agent, the core is a plain function
(`run_vuln_id`) so it's unit testable without the graph; `vuln_id_node` is a
thin LangGraph wrapper that graph.py wires between recon and the rest.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from agents.llm import LLMClient
from agents.state import (
    CandidateVulnerability,
    ConfidenceLevel,
    ServiceFinding,
)

logger = logging.getLogger("agents.vuln_id")


@dataclass(frozen=True)
class VulnSignature:
    """One deterministic fingerprint -> candidate-vulnerability rule.

    A signature matches a ServiceFinding when any of its ``keywords`` appears
    (case-insensitively, as a substring) in the finding's text fields, OR when
    the finding's port is in ``port_hints``. A keyword hit is the strong
    signal and keeps the signature's own ``confidence``; a port-only hit is a
    weaker signal and is downgraded to MEDIUM, so a thin recon banner still
    yields a candidate without over-claiming certainty.
    """

    name: str
    keywords: tuple[str, ...]
    port_hints: tuple[int, ...]
    cwe: str  # registry-canonical, e.g. "CWE-89"
    owasp_category: str
    description: str
    confidence: ConfidenceLevel


# The signature table. Deliberately small and explicit -- these are the lab
# targets the project ships (Juice Shop, DVWA, the custom IDOR API), each
# mapped to the CWE the exploit stage has a vetted PoC for. New targets add a
# row here; the mapping never comes from model output at runtime.
# ponytail: static substring/port signatures, enough for the shipped lab
# targets. Swap in an LLM candidate-generation step (at the seam in
# run_vuln_id) only if the target set grows beyond what a table covers.
_VULN_SIGNATURES: tuple[VulnSignature, ...] = (
    VulnSignature(
        name="juice-shop-sqli",
        keywords=("juice shop", "juice-shop", "juiceshop"),
        port_hints=(3000,),
        cwe="CWE-89",
        owasp_category="A03:2021 Injection",
        description=(
            "OWASP Juice Shop login endpoint is susceptible to SQL-injection "
            "auth bypass (classic ' OR 1=1-- payload)."
        ),
        confidence=ConfidenceLevel.HIGH,
    ),
    VulnSignature(
        name="dvwa-sqli",
        keywords=("dvwa", "damn vulnerable"),
        port_hints=(8080,),
        cwe="CWE-89",
        owasp_category="A03:2021 Injection",
        description="DVWA exposes SQL-injection sinks across its exercise pages.",
        confidence=ConfidenceLevel.HIGH,
    ),
    VulnSignature(
        name="idor-api-bola",
        keywords=("idor", "idor-api"),
        port_hints=(5000,),
        cwe="CWE-639",
        owasp_category="API1:2023 BOLA",
        description=(
            "Custom IDOR API serves sequential object ids with no authorization "
            "check (broken object-level authorization)."
        ),
        confidence=ConfidenceLevel.HIGH,
    ),
)


def _haystack(svc: ServiceFinding) -> str:
    """Lowercased concatenation of the fingerprint fields a signature matches
    against. Kept in one place so a signature never accidentally misses a
    field recon populated."""
    return " ".join(
        part.lower()
        for part in (svc.service_name, svc.product, svc.banner)
        if part
    )


def run_vuln_id(services: list[ServiceFinding]) -> list[CandidateVulnerability]:
    """
    Map fingerprinted services to candidate vulnerabilities via the static
    signature table. Pure and network-free: given the same services it always
    returns the same candidates, which is what lets the eval harness treat
    vuln-ID as a fixed quantity while later stages vary.

    Each returned CandidateVulnerability carries the matched ServiceFinding in
    ``affected_service`` so the report (and the exploit stage) knows which
    host:port the candidate is about.
    """
    candidates: list[CandidateVulnerability] = []

    for svc in services:
        haystack = _haystack(svc)
        for sig in _VULN_SIGNATURES:
            keyword_hit = any(kw in haystack for kw in sig.keywords)
            port_hit = svc.port in sig.port_hints
            if not (keyword_hit or port_hit):
                continue

            # A keyword match is the strong signal; a port-only match is weaker
            # (another service could share the port) -> downgrade to MEDIUM.
            confidence = sig.confidence if keyword_hit else ConfidenceLevel.MEDIUM
            candidates.append(
                CandidateVulnerability(
                    cwe=sig.cwe,
                    owasp_category=sig.owasp_category,
                    description=sig.description,
                    confidence=confidence,
                    affected_service=svc,
                )
            )
            logger.info(
                "candidate signature=%s cwe=%s port=%d confidence=%s "
                "(keyword=%s port=%s)",
                sig.name, sig.cwe, svc.port, confidence.value,
                keyword_hit, port_hit,
            )

    # SEAM: an LLM candidate-generation step would slot in here -- take the
    # same `services` list, propose additional CandidateVulnerability objects,
    # and append them -- without changing this function's contract or the
    # deterministic signatures above. Deliberately not built yet (milestone 2
    # ships the deterministic version first; see module docstring).

    logger.info(
        "vuln-id complete services=%d candidates=%d",
        len(services), len(candidates),
    )
    return candidates


_VULN_ID_SYSTEM = (
    "You are the vuln-ID agent in an offensive-security pipeline against self-hosted "
    "lab containers. Candidate CWEs have already been proposed deterministically from "
    "a signature table. Give a 2-3 sentence chain-of-thought on why these candidates "
    "fit the fingerprints and which to prioritize for exploitation. Advisory only -- "
    "you add no candidates and change no verdicts."
)


def vuln_id_node(state: dict, *, llm: LLMClient | None = None) -> dict:
    """LangGraph node wrapper around run_vuln_id.

    Thin by design, mirroring recon_node/exploit_node: run_vuln_id owns the
    logic and stays unit-testable without the graph; this just reads the
    structured services recon_node put on the channel and maps the result into
    the ``candidate_vulns`` key the exploit stage reads. ``llm`` adds an advisory
    chain-of-thought for the report; it never adds or removes a candidate.
    """
    services = state.get("recon_services", [])
    candidates = run_vuln_id(services)
    update: dict = {"candidate_vulns": candidates}
    if llm is not None and candidates:
        prompt = "Candidates:\n" + "\n".join(
            f"  - {c.cwe} ({c.confidence.value}) on port "
            f"{c.affected_service.port if c.affected_service else '?'}: {c.description}"
            for c in candidates
        )
        reasoning = llm.reason(system=_VULN_ID_SYSTEM, user=prompt)
        if reasoning:
            update["vuln_id_reasoning"] = reasoning
    return update
