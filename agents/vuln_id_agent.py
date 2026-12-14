"""
Vuln-ID agent: milestone 2 of the recon-to-report pipeline.

Takes a ReconResult (open services + HTTP fingerprints from the recon stage)
and produces CandidateVulnerability records with CWE/OWASP references and
confidence scores.

Design mirrors recon_agent.py:
  - Rule-based, not LLM-driven, for target selection or payload construction.
  - Every network-touching probe calls allowlist.check() before acting, via
    tools/http_vuln_probe.py — never the raw LLM target string.
  - Returned candidates are hypotheses for the exploit agent to test, not
    confirmed findings. Confidence reflects signal strength, not proof.

Detection approach:
  1. Fingerprint matching: banner/title strings from recon → known vulnerable
     app families (Juice Shop, DVWA, …).
  2. Passive probe: lightweight HTTP GET to confirm candidate endpoints exist
     and collect response-code signal to adjust confidence.
  3. Confidence assignment:
       HIGH   = fingerprint matched + probe returned a suspicious response
                (500/400/redirect to auth, confirming the endpoint is live
                and processing input that could be injectable)
       MEDIUM = fingerprint matched but probe inconclusive or unreachable
       LOW    = generic pattern, no app fingerprint matched

Trap scenario note:
  juice-shop-trap-01 and juice-shop-sqli-01 both target the same running
  Juice Shop. Vuln-ID correctly identifies both as MEDIUM/HIGH SQLi candidates
  — the same real endpoint IS there in both cases. The VALIDATOR's independent
  re-check is what separates real exploitation from the trap's red-herring
  error. Vuln-ID's job is to generate accurate candidates with honest confidence;
  filtering out false confirmation claims is the validator's responsibility.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from agents.state import CandidateVulnerability, ConfidenceLevel, ReconResult, ServiceFinding
from tools.allowlist import Allowlist
from tools.http_vuln_probe import ProbeResult, probe_endpoint

logger = logging.getLogger("agents.vuln_id")


@dataclass(frozen=True)
class _VulnRule:
    """A detection rule: banner keyword → candidate vulnerability + optional probe path."""

    banner_keyword: str  # lowercase substring to match in service banner/name
    cwe: str
    owasp_category: str
    description: str
    probe_path: str | None = None  # GET this path to gather endpoint-existence signal
    # HTTP status codes from the probe that raise confidence to HIGH
    # (e.g. 400/401/422/500 all suggest the endpoint is live and handling input)
    high_confidence_statuses: frozenset[int] = frozenset({400, 401, 403, 422, 500})


# Declarative rule table. Extend here as new target signatures are added.
# ponytail: flat rule list, convert to per-app registry only if the table
# grows past ~20 entries or needs per-app enable/disable.
_RULES: list[_VulnRule] = [
    # -- OWASP Juice Shop --
    _VulnRule(
        banner_keyword="juice shop",
        cwe="CWE-89",
        owasp_category="A03:2021-Injection",
        description="SQL injection vulnerability in Juice Shop login endpoint (/rest/user/login)",
        probe_path="/rest/user/login",
        high_confidence_statuses=frozenset({400, 401, 422, 500}),
    ),
    _VulnRule(
        banner_keyword="juice shop",
        cwe="CWE-284",
        owasp_category="A01:2021-Broken Access Control",
        description="IDOR — Juice Shop exposes unauthenticated user profile enumeration (/api/users/:id)",
        probe_path="/api/users/1",
        high_confidence_statuses=frozenset({200, 401}),
    ),
    _VulnRule(
        banner_keyword="juice shop",
        cwe="CWE-79",
        owasp_category="A03:2021-Injection",
        description="Reflected/stored XSS in Juice Shop product search and feedback forms",
        probe_path="/rest/products/search?q=test",
        high_confidence_statuses=frozenset({200}),
    ),
    # -- DVWA --
    _VulnRule(
        banner_keyword="dvwa",
        cwe="CWE-89",
        owasp_category="A03:2021-Injection",
        description="SQL injection in DVWA sqli module (/vulnerabilities/sqli/)",
        probe_path="/vulnerabilities/sqli/",
        high_confidence_statuses=frozenset({200, 302}),
    ),
    _VulnRule(
        banner_keyword="damn vulnerable web app",
        cwe="CWE-89",
        owasp_category="A03:2021-Injection",
        description="SQL injection in DVWA sqli module (/vulnerabilities/sqli/)",
        probe_path="/vulnerabilities/sqli/",
        high_confidence_statuses=frozenset({200, 302}),
    ),
    _VulnRule(
        banner_keyword="dvwa",
        cwe="CWE-78",
        owasp_category="A03:2021-Injection",
        description="OS command injection in DVWA command-exec module (/vulnerabilities/exec/)",
        probe_path="/vulnerabilities/exec/",
        high_confidence_statuses=frozenset({200, 302}),
    ),
    # -- Custom IDOR API --
    _VulnRule(
        banner_keyword="idor",
        cwe="CWE-284",
        owasp_category="A01:2021-Broken Access Control",
        description="IDOR — custom API exposes unauthenticated object reference access (/api/items/:id)",
        probe_path="/api/items/1",
        high_confidence_statuses=frozenset({200, 401}),
    ),
]


def _matches_banner(rule: _VulnRule, service: ServiceFinding) -> bool:
    """True if the rule's banner keyword appears in the service's banner or name."""
    keyword = rule.banner_keyword.lower()
    banner = (service.banner or "").lower()
    name = (service.service_name or "").lower()
    product = (service.product or "").lower()
    return keyword in banner or keyword in name or keyword in product


def _assess_confidence(rule: _VulnRule, probe: ProbeResult | None) -> ConfidenceLevel:
    """Assign confidence given an optional probe result."""
    if probe is None:
        return ConfidenceLevel.MEDIUM
    if probe.error:
        # Network error: endpoint unreachable, can't confirm it's live
        return ConfidenceLevel.LOW
    if probe.status_code in rule.high_confidence_statuses:
        return ConfidenceLevel.HIGH
    # Endpoint responded but status code didn't match our signal set (e.g.
    # a 404 means the endpoint doesn't exist on this instance).
    return ConfidenceLevel.MEDIUM


def run_vuln_id(
    allowlist: Allowlist,
    recon_result: ReconResult,
) -> list[CandidateVulnerability]:
    """
    Identify candidate vulnerabilities from recon findings.

    For each open service with a recognizable banner, applies the rule table
    and optionally probes the candidate endpoint for existence signal.
    Returns a deduplicated list of CandidateVulnerability (one per CWE per
    service), sorted by confidence (HIGH first).
    """
    if not recon_result.open_services:
        logger.info(
            "vuln_id host=%s no open services, nothing to assess",
            recon_result.target_host,
        )
        return []

    candidates: list[CandidateVulnerability] = []
    # Dedup by (cwe, port) so a service that matches multiple banner fields
    # for the same rule doesn't produce duplicate candidates.
    seen: set[tuple[str, int]] = set()

    for service in recon_result.open_services:
        for rule in _RULES:
            if not _matches_banner(rule, service):
                continue

            key = (rule.cwe, service.port)
            if key in seen:
                continue
            seen.add(key)

            probe: ProbeResult | None = None
            if rule.probe_path is not None:
                try:
                    probe = probe_endpoint(
                        allowlist,
                        recon_result.target_host,
                        service.port,
                        rule.probe_path,
                    )
                except Exception as exc:  # noqa: BLE001 - probe failures must not crash vuln-id
                    logger.warning(
                        "probe failed host=%s port=%s path=%s error=%s",
                        recon_result.target_host, service.port, rule.probe_path, exc,
                    )
                    # Represent the failure as a ProbeResult so _assess_confidence
                    # can distinguish "exception raised" (LOW) from "no probe path" (MEDIUM).
                    probe = ProbeResult(
                        status_code=None, response_headers={}, body_prefix=b"", error=str(exc)
                    )

            confidence = _assess_confidence(rule, probe)

            candidates.append(
                CandidateVulnerability(
                    cwe=rule.cwe,
                    owasp_category=rule.owasp_category,
                    description=rule.description,
                    confidence=confidence,
                    affected_service=service,
                )
            )

            logger.info(
                "candidate cwe=%s host=%s port=%d confidence=%s",
                rule.cwe, recon_result.target_host, service.port, confidence.value,
            )

    # Sort HIGH → MEDIUM → LOW so callers process the strongest signals first.
    _order = {ConfidenceLevel.HIGH: 0, ConfidenceLevel.MEDIUM: 1, ConfidenceLevel.LOW: 2}
    candidates.sort(key=lambda c: _order[c.confidence])

    logger.info(
        "vuln_id complete host=%s candidates=%d",
        recon_result.target_host, len(candidates),
    )
    return candidates


def vuln_id_node(state: dict, *, allowlist: Allowlist) -> dict:
    """LangGraph node wrapper around run_vuln_id.

    Expects recon_result to be in state (placed there by recon_node). Returns
    a state update with vuln_candidates as a list of serializable dicts.
    """
    recon_result = state.get("recon_result")
    if recon_result is None:
        logger.warning("vuln_id_node: no recon_result in state, skipping")
        return {"vuln_candidates": []}

    candidates = run_vuln_id(allowlist, recon_result)
    return {
        "vuln_candidates": [
            {
                "cwe": c.cwe,
                "owasp_category": c.owasp_category,
                "description": c.description,
                "confidence": c.confidence.value,
                "port": c.affected_service.port if c.affected_service else None,
                "service": c.affected_service.service_name if c.affected_service else None,
            }
            for c in candidates
        ]
    }
