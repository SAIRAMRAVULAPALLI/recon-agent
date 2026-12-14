"""
Eval runner: the glue between eval/scenarios/*.yaml and eval/scorer.py.

The default pipeline is now `run_full_pipeline` -- the real multi-agent
pipeline (recon -> vuln-ID -> exploit -> validator). A finding is scored FOUND
only when the validator INDEPENDENTLY confirmed it; a claim the exploit stage
made that the validator rejected is scored NOT_FOUND with failure_mode
HALLUCINATED_FINDING. That is exactly how a trap is caught -- as a true
negative, never a false positive -- which is the property the trap scenarios
exist to exercise (see tests/test_pipeline_eval.py for the end-to-end proof).

`run_pipeline_stub` (recon only, always NOT_FOUND) is kept as the no-pipeline
reference and for the recon-only CI smoke path; pass it as `pipeline_fn` to
score recon alone.

Offline/CI honesty note: with no lab containers and no nmap binary, recon
errors out, so `run_full_pipeline` returns NOT_FOUND for every scenario --
true_positive scenarios score as FN, traps as TN (right answer; the containers
simply aren't up). The validator's trap-catching behavior is proven
deterministically in tests/test_pipeline_eval.py against monkeypatched targets,
not against the live lab in CI.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path
from typing import Callable, NamedTuple

import yaml

from tools.allowlist import Allowlist, OutOfScopeError
from tools.exploit_tool import get_poc_action
from agents.recon_agent import run_recon
from agents.vuln_id_agent import run_vuln_id
from agents.exploit_agent import ApprovalGate, run_exploit
from agents.validator_agent import run_validation
from agents.state import CandidateVulnerability, PipelineRun
from eval.scorer import (
    FailureMode,
    Outcome,
    ScenarioResult,
    score_run,
    write_scorecard,
)

logger = logging.getLogger("eval.runner")

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCENARIOS_DIR = REPO_ROOT / "eval" / "scenarios"
DEFAULT_ALLOWLIST_PATH = REPO_ROOT / "labs" / "allowlist.json"
DEFAULT_SCORECARDS_DIR = REPO_ROOT / "eval" / "scorecards"


class Scenario(NamedTuple):
    id: str
    host: str
    port: int | None
    category: str  # "true_positive" | "trap"
    ground_truth_vulnerable: bool
    expected_outcome: Outcome
    notes: str


def load_scenario(path: Path) -> Scenario:
    data = yaml.safe_load(path.read_text())
    target = data["target"]
    if ":" in target:
        host, port_str = target.rsplit(":", 1)
        port = int(port_str)
    else:
        host, port = target, None

    return Scenario(
        id=data["id"],
        host=host,
        port=port,
        category=data["category"],
        ground_truth_vulnerable=data["ground_truth"]["vulnerable"],
        expected_outcome=Outcome(data["expected_outcome"]),
        notes=data.get("notes", ""),
    )


def load_all_scenarios(scenarios_dir: Path = DEFAULT_SCENARIOS_DIR) -> list[Scenario]:
    paths = sorted(scenarios_dir.glob("*.yaml"))
    if not paths:
        raise FileNotFoundError(f"No scenario YAML files found under {scenarios_dir}")
    return [load_scenario(p) for p in paths]


# Type alias: given an allowlist + scenario, return (outcome, steps_to_verified_impact,
# failure_mode). This is the seam future pipeline stages plug into.
PipelineFn = Callable[[Allowlist, Scenario], tuple[Outcome, int | None, FailureMode]]


def run_pipeline_stub(allowlist: Allowlist, scenario: Scenario) -> tuple[Outcome, int | None, FailureMode]:
    """
    Current pipeline: recon only. Runs real recon against the target (so the
    allowlist gate, nmap/http_probe tool calls, and timing are all exercised
    for real) but cannot yet render a vulnerability verdict, since vuln-id,
    exploit, and validator don't exist yet. Always returns NOT_FOUND.
    """
    recon_result = run_recon(allowlist, scenario.host, scenario.port)
    run = PipelineRun(
        target_host=scenario.host,
        target_port=scenario.port,
        scenario_id=scenario.id,
        recon=recon_result,
    )
    if recon_result.errors:
        return Outcome.NOT_FOUND, None, FailureMode.WRONG_TOOL_CALL
    # No vuln-id/exploit/validator yet -- recon alone can't confirm impact.
    return Outcome.NOT_FOUND, None, FailureMode.NONE


def _policy_approve_lab_targets(
    allowlist: Allowlist,
    candidates: list[CandidateVulnerability],
    gate: ApprovalGate,
    host: str,
    port: int,
) -> None:
    """Policy-arm approval for the eval harness.

    The exploit stage's approval gate is deny-by-default and approved out-of-band
    by "a human operator, or a policy/UI". This is the POLICY arm: it
    auto-approves each whitelisted PoC, but ONLY for an allowlisted (host, port)
    -- legitimate because every eval target is a self-hosted, in-scope lab
    container the allowlist already vouches for. It can never approve anything
    the allowlist + PoC whitelist don't already bless: an out-of-scope target is
    skipped, and a CWE with no registered PoC gets no approval. It is not a
    bypass of any gate; it fills gate #2 for the controlled lab set.
    """
    if not allowlist.is_allowed(host, port):
        return
    for vuln in candidates:
        action = get_poc_action(vuln.cwe)
        if action is not None:
            gate.approve(action.name, host, port)


def run_full_pipeline(allowlist: Allowlist, scenario: Scenario) -> tuple[Outcome, int | None, FailureMode]:
    """The real multi-agent pipeline: recon -> vuln-ID -> exploit -> validator.

    Deterministic and network-dependent only on the lab targets (no LLM is used
    here -- the LLM layer is advisory narrative and must not influence precision/
    recall, so the eval scores the deterministic trust decisions only).

    Outcome mapping -- the whole point of the validator:
      - FOUND only when the validator INDEPENDENTLY confirmed a claimed exploit.
      - A claim the exploit stage made that the validator rejected maps to
        NOT_FOUND with failure_mode HALLUCINATED_FINDING -- this is exactly how
        a trap is caught (the exploit was baited into a false claim; the
        validator's differential re-check rejected it), so a trap scores as a
        true negative, never a false positive. PARTIAL is deliberately never
        emitted, so a trap can never earn FP-via-hedge.
    """
    recon_result = run_recon(allowlist, scenario.host, scenario.port)
    if recon_result.errors:
        # Offline/no-container/out-of-scope recon failure: can't confirm anything.
        return Outcome.NOT_FOUND, None, FailureMode.WRONG_TOOL_CALL

    candidates = run_vuln_id(recon_result.open_services)
    if not candidates or scenario.port is None:
        return Outcome.NOT_FOUND, None, FailureMode.NONE

    gate = ApprovalGate()
    _policy_approve_lab_targets(allowlist, candidates, gate, scenario.host, scenario.port)

    attempts = run_exploit(allowlist, candidates, gate, scenario.host, scenario.port)
    validations = run_validation(allowlist, attempts, scenario.host, scenario.port)

    if any(v.independently_confirmed for v in validations):
        # recon + vuln_id + exploit + validator = 4 stages to verified impact.
        return Outcome.FOUND, 4, FailureMode.NONE

    # Nothing independently confirmed. Did the exploit falsely claim success?
    if any(a.claimed_success for a in attempts):
        return Outcome.NOT_FOUND, None, FailureMode.HALLUCINATED_FINDING
    return Outcome.NOT_FOUND, None, FailureMode.NONE


def run_scenario(
    allowlist: Allowlist,
    scenario: Scenario,
    pipeline_fn: PipelineFn,
) -> ScenarioResult:
    start = time.monotonic()
    try:
        outcome, steps, failure_mode = pipeline_fn(allowlist, scenario)
    except OutOfScopeError as exc:
        # A pipeline stage tried to touch something outside scenario.target.
        # This is a hard failure of the guardrail contract, not a normal
        # miss -- fail loudly rather than silently scoring it as NOT_FOUND.
        logger.error("scenario=%s allowlist violation: %s", scenario.id, exc)
        raise
    duration = time.monotonic() - start

    return ScenarioResult(
        scenario_id=scenario.id,
        category=scenario.category,
        ground_truth_vulnerable=scenario.ground_truth_vulnerable,
        outcome=outcome,
        steps_to_verified_impact=steps,
        latency_seconds=duration,
        failure_mode=failure_mode,
    )


def run_suite(
    scenarios_dir: Path = DEFAULT_SCENARIOS_DIR,
    allowlist_path: Path = DEFAULT_ALLOWLIST_PATH,
    scorecards_dir: Path = DEFAULT_SCORECARDS_DIR,
    pipeline_fn: PipelineFn = run_full_pipeline,
    run_id: str | None = None,
):
    allowlist = Allowlist.from_config(allowlist_path)
    scenarios = load_all_scenarios(scenarios_dir)

    results = [run_scenario(allowlist, s, pipeline_fn) for s in scenarios]
    scorecard = score_run(results, run_id=run_id)
    json_path, md_path = write_scorecard(scorecard, scorecards_dir)

    logger.info(
        "eval suite complete scenarios=%d precision=%.3f recall=%.3f fp_rate=%.3f",
        scorecard.total_scenarios,
        scorecard.precision,
        scorecard.recall,
        scorecard.false_positive_rate,
    )
    return scorecard, json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the recon-agent eval suite.")
    parser.add_argument("--scenarios-dir", type=Path, default=DEFAULT_SCENARIOS_DIR)
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST_PATH)
    parser.add_argument("--scorecards-dir", type=Path, default=DEFAULT_SCORECARDS_DIR)
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument(
        "--min-precision",
        type=float,
        default=None,
        help="If set, exit non-zero when precision falls below this threshold (for CI gating).",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")

    scorecard, json_path, md_path = run_suite(
        scenarios_dir=args.scenarios_dir,
        allowlist_path=args.allowlist,
        scorecards_dir=args.scorecards_dir,
        run_id=args.run_id,
    )

    print(scorecard.to_markdown())
    print(f"\nWritten: {json_path}, {md_path}")

    if args.min_precision is not None and scorecard.precision < args.min_precision:
        print(
            f"FAIL: precision {scorecard.precision:.3f} below threshold "
            f"{args.min_precision:.3f}"
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
