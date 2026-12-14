"""
Report agent: final stage of the recon-to-report pipeline.

Synthesizes a human-readable, pentest-style report from everything the earlier
stages produced -- the confirmed findings, the exploit evidence, and (crucially)
the claims the validator REJECTED. Reporting rejected claims is as important as
reporting confirmed ones: "the exploit agent claimed X but the validator could
not independently confirm it" is exactly the honesty this pipeline is built to
enforce.

Division of labor, same as every other stage:
  - The deterministic core builds a complete, correct report from the data. It
    is pure synthesis -- it makes NO trust decision. A finding appears in the
    "Confirmed" section only if validation.independently_confirmed is True, a
    value the validator set deterministically; the report never re-judges it.
  - The LLM, when available, adds an analyst narrative (an executive summary and
    recommendations). If no LLM is available (offline/CI), the deterministic
    report stands on its own -- it never degrades to empty.

Because it makes no trust decision and touches no network, this stage needs no
allowlist and no approval gate.
"""

from __future__ import annotations

import logging

from agents.llm import LLMClient
from agents.state import CandidateVulnerability, ExploitAttempt, ValidationResult

logger = logging.getLogger("agents.report")

_REPORT_SYSTEM = (
    "You are the reporting agent in an offensive-security pipeline run against "
    "self-hosted, intentionally vulnerable lab containers. Given a structured "
    "summary of confirmed findings, rejected claims, and evidence, write a short "
    "pentest-style narrative: an executive summary, then one paragraph of "
    "remediation guidance per confirmed finding. Only treat a finding as real if "
    "it is listed as independently confirmed; describe rejected claims as "
    "unconfirmed and do not recommend remediation for them. Be concise and factual."
)


def _confirmed(validations: list[ValidationResult]) -> list[ValidationResult]:
    return [v for v in validations if v.independently_confirmed]


def _rejected(validations: list[ValidationResult]) -> list[ValidationResult]:
    return [v for v in validations if not v.independently_confirmed]


def _llm_prompt(
    target_host: str,
    candidate_vulns: list[CandidateVulnerability],
    validations: list[ValidationResult],
) -> str:
    lines = [f"Target: {target_host}", f"Candidate vulnerabilities proposed: {len(candidate_vulns)}", ""]
    confirmed = _confirmed(validations)
    rejected = _rejected(validations)
    lines.append(f"Independently confirmed findings ({len(confirmed)}):")
    for v in confirmed:
        lines.append(f"  - {v.exploit_attempt.vulnerability.cwe} via {v.validation_method}: {v.notes}")
    lines.append(f"Rejected / unconfirmed claims ({len(rejected)}):")
    for v in rejected:
        claimed = v.exploit_attempt.claimed_success
        lines.append(f"  - {v.exploit_attempt.vulnerability.cwe} (exploit claimed={claimed}): {v.notes}")
    return "\n".join(lines)


def run_report(
    *,
    target_host: str,
    candidate_vulns: list[CandidateVulnerability],
    exploit_attempts: list[ExploitAttempt],
    validations: list[ValidationResult],
    recon_errors: list[str] | None = None,
    llm: LLMClient | None = None,
) -> str:
    """Build the pentest-style report (Markdown). Deterministic and complete on
    its own; an LLM analyst narrative is appended when one is available."""
    recon_errors = recon_errors or []
    confirmed = _confirmed(validations)
    rejected = _rejected(validations)

    md: list[str] = [
        f"# Pentest Report — {target_host}",
        "",
        "## Summary",
        "",
        f"- Candidate vulnerabilities proposed: **{len(candidate_vulns)}**",
        f"- Exploit attempts: **{len(exploit_attempts)}**",
        f"- Independently confirmed findings: **{len(confirmed)}**",
        f"- Claims rejected by the validator: **{len(rejected)}**",
        "",
    ]

    if recon_errors:
        md += ["## Recon errors", ""]
        md += [f"- {e}" for e in recon_errors]
        md += [""]

    md += ["## Confirmed findings", ""]
    if confirmed:
        for v in confirmed:
            vuln = v.exploit_attempt.vulnerability
            md += [
                f"### {vuln.cwe} — {vuln.owasp_category or 'uncategorized'}",
                "",
                f"- **Description:** {vuln.description}",
                f"- **Independent validation method:** `{v.validation_method}`",
                f"- **Exploit evidence:** {v.exploit_attempt.evidence}",
                f"- **Validator verdict:** {v.notes}",
                "",
            ]
    else:
        md += ["_No findings were independently confirmed._", ""]

    md += ["## Rejected / unconfirmed claims", ""]
    if rejected:
        md += [
            "These were proposed and/or claimed by earlier stages but the validator "
            "could not independently confirm them. They are reported for transparency "
            "and are NOT treated as findings.",
            "",
        ]
        for v in rejected:
            vuln = v.exploit_attempt.vulnerability
            md += [
                f"- **{vuln.cwe}** (exploit claimed success: "
                f"`{v.exploit_attempt.claimed_success}`) — {v.notes}",
            ]
        md += [""]
    else:
        md += ["_None._", ""]

    report = "\n".join(md)

    if llm is not None:
        narrative = llm.reason(
            system=_REPORT_SYSTEM,
            user=_llm_prompt(target_host, candidate_vulns, validations),
            max_tokens=1500,
        )
        if narrative:
            report += "\n## Analyst narrative\n\n" + narrative + "\n"

    logger.info(
        "report complete host=%s confirmed=%d rejected=%d",
        target_host, len(confirmed), len(rejected),
    )
    return report


def report_node(state: dict, *, llm: LLMClient | None = None) -> dict:
    """LangGraph node wrapper around run_report. Reads what the earlier nodes put
    on the channel and maps the Markdown report into ``report``."""
    report = run_report(
        target_host=state.get("target_host", "unknown"),
        candidate_vulns=state.get("candidate_vulns", []),
        exploit_attempts=state.get("exploit_attempts", []),
        validations=state.get("validations", []),
        recon_errors=state.get("recon_errors", []),
        llm=llm,
    )
    return {"report": report}
