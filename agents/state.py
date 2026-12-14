"""
Shared state schema for the recon-to-report LangGraph pipeline.

Only the recon stage is implemented so far. The dataclasses below cover the
full pipeline (recon -> vuln-id -> exploit -> validator -> report) up front
so each later milestone extends this state rather than redesigning it, and
so the eval runner has a stable shape to serialize regardless of how much
of the pipeline exists yet.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import TypedDict


class RunState(TypedDict, total=False):
    """LangGraph channel state for the milestone-1 recon-only graph.

    total=False: the entry point only sets ``target_host``; the recon node
    fills in the rest. Later milestones add their own keys here.
    """

    target_host: str
    target_port: int | None
    recon_open_ports: list[int]
    recon_http_fingerprints: list[str]
    recon_errors: list[str]
    # recon_node also publishes the structured ServiceFinding list (not just
    # the port/fingerprint primitives above) so the vuln-ID node can map on
    # product/banner/port rather than re-parsing strings. Milestone 2+.
    recon_services: list[ServiceFinding]
    # Milestone 2+ (vuln-ID) populates candidate_vulns; milestone 3 (exploit)
    # reads them and populates exploit_attempts. Both hold dataclass instances
    # (CandidateVulnerability / ExploitAttempt), not primitives.
    candidate_vulns: list["CandidateVulnerability"]
    exploit_attempts: list["ExploitAttempt"]
    # Milestone 4 (validator) populates validations from exploit_attempts; the
    # report agent reads them. independently_confirmed on each is set by the
    # validator's deterministic differential re-check, never by an LLM.
    validations: list["ValidationResult"]
    # Final Markdown report produced by the report agent.
    report: str
    # Advisory, LLM-written narratives -- never a trust decision. The report
    # agent surfaces these; routing and the security gates ignore them entirely.
    orchestrator_plan: str
    recon_reasoning: str
    vuln_id_reasoning: str
    exploit_reasoning: str
    # Bounded-retry counter owned by the orchestrator/recon pair.
    recon_attempts: int


class ConfidenceLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class ServiceFinding:
    """A single open port + fingerprinted service, from the recon stage."""

    port: int
    protocol: str  # "tcp" | "udp"
    service_name: str  # e.g. "http", "ssl/http"
    product: str | None = None  # e.g. "Node.js Express"
    version: str | None = None
    banner: str | None = None  # raw banner/header text, truncated


@dataclass
class ReconResult:
    target_host: str
    target_label: str  # human-readable label from the allowlist entry
    open_services: list[ServiceFinding] = field(default_factory=list)
    scan_started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    scan_duration_seconds: float = 0.0
    raw_tool_output: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class CandidateVulnerability:
    """Populated by the (not-yet-built) vuln-id agent."""

    cwe: str  # e.g. "CWE-89"
    owasp_category: str | None
    description: str
    confidence: ConfidenceLevel
    affected_service: ServiceFinding | None = None


@dataclass
class ExploitAttempt:
    """Populated by the (not-yet-built) exploit agent."""

    vulnerability: CandidateVulnerability
    poc_action: str
    approved: bool  # human/policy approval gate result
    claimed_success: bool | None = None  # None until attempted
    evidence: str | None = None


@dataclass
class ValidationResult:
    """Populated by the (not-yet-built) validator node."""

    exploit_attempt: ExploitAttempt
    independently_confirmed: bool
    validation_method: str
    notes: str = ""


@dataclass
class PipelineRun:
    """Top-level state threaded through the LangGraph pipeline for one target."""

    target_host: str
    target_port: int | None
    scenario_id: str | None = None  # set when run from the eval harness
    recon: ReconResult | None = None
    candidate_vulns: list[CandidateVulnerability] = field(default_factory=list)
    exploit_attempts: list[ExploitAttempt] = field(default_factory=list)
    validations: list[ValidationResult] = field(default_factory=list)
    report: str | None = None
