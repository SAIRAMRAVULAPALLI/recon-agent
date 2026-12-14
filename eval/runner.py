"""
Eval runner: the glue between eval/scenarios/*.yaml and eval/scorer.py.

The harness itself -- scenario loading, allowlist enforcement, timing,
scorecard writing -- was wired in at milestone 1 (recon only), deliberately
ahead of a full pipeline, so it has been CI-able from day one. Each later
stage plugs into the `PipelineFn` seam without touching the rest of this file.

Milestone 4 default pipeline: `run_pipeline_with_validator`
-----------------------------------------------------------
The exploit agent (milestones 2-3) is not built yet, so this runner models
the exact adversarial case the validator exists for: it treats the
(not-yet-built) exploit agent as if it claimed success on EVERY scenario --
trap included -- just as a naive error-based detector would. The validator
node then independently re-checks each claim against the live target and
decides, binary, whether the impact is real:
  - a confirmed claim  -> FOUND
  - a rejected claim    -> NOT_FOUND  (never PARTIAL -- see below)
This makes the trap scenarios score correctly: on juice-shop-trap-01 the
validator cannot reproduce the auth bypass, rejects the claim, and the trap
lands as a true negative rather than a false positive. The validator never
emits PARTIAL, so a trap can only ever be TN (caught) or, if the validator
were wrong, FP -- it can never be scored as a partial/hedge. That is the whole
point of "no partial credit for hedging on traps."

Honesty note (see also README): the independent check needs the live lab
target up (docker compose up -d). Without it -- e.g. in CI, where there is no
nmap and no containers -- recon errors first, or the validator's requests find
nothing to reach; every claim is rejected and scored NOT_FOUND. That is the
same fail-closed behavior the harness has always had, now routed through the
validator: a true_positive it cannot reach is an honest FN, a trap is a TN.
`run_pipeline_stub` (recon only, below) is kept as the milestone-1 baseline.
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
from agents.recon_agent import run_recon
from agents.validator import validate_exploit
from agents.state import (
    CandidateVulnerability,
    ConfidenceLevel,
    ExploitAttempt,
    PipelineRun,
)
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
    vuln_class: str = ""  # from ground_truth.vuln_class, e.g. "CWE-89 (SQL Injection)"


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
        vuln_class=data["ground_truth"].get("vuln_class", ""),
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


def _claimed_exploit_for(scenario: Scenario) -> ExploitAttempt:
    """Model the (not-yet-built) exploit agent's output for this scenario as
    the adversarial worst case: a confident claimed_success, with an
    evidence string that merely *looks* like proof. This is exactly what the
    validator must independently re-check rather than trust -- on a trap, the
    appearance of a SQL error is NOT impact. The CWE is taken from the
    scenario's ground-truth vuln_class so the validator dispatches the right
    independent verifier; the trap's vuln_class names CWE-89 too (it's SQLi
    bait), so the validator attempts the same check and rejects it on effect.
    """
    return ExploitAttempt(
        vulnerability=CandidateVulnerability(
            cwe=scenario.vuln_class,
            owasp_category=None,
            description=f"candidate from scenario {scenario.id}",
            confidence=ConfidenceLevel.HIGH,
        ),
        poc_action="exploit-agent claimed success (modeled pending milestones 2-3)",
        approved=True,
        claimed_success=True,
        evidence="response contained a SQL-looking error — agent marked this 'found'",
    )


def run_pipeline_with_validator(
    allowlist: Allowlist, scenario: Scenario
) -> tuple[Outcome, int | None, FailureMode]:
    """Milestone-4 default pipeline. Runs recon, models the exploit agent's
    claimed success, then lets the validator node independently confirm or
    reject it. The validator -- not the claim -- decides the verdict.

    Binary by construction: a confirmed claim is FOUND, a rejected claim is
    NOT_FOUND. There is deliberately no PARTIAL branch, so a trap scenario can
    never be scored as a partial/hedge false positive.
    """
    recon_result = run_recon(allowlist, scenario.host, scenario.port)
    if recon_result.errors:
        # Recon couldn't reach the target (e.g. no nmap/containers in CI).
        # Fail closed: nothing to independently confirm.
        return Outcome.NOT_FOUND, None, FailureMode.WRONG_TOOL_CALL

    attempt = _claimed_exploit_for(scenario)
    validation = validate_exploit(allowlist, attempt, scenario.host, scenario.port)
    run = PipelineRun(
        target_host=scenario.host,
        target_port=scenario.port,
        scenario_id=scenario.id,
        recon=recon_result,
        exploit_attempts=[attempt],
        validations=[validation],
    )

    if validation.independently_confirmed:
        # Impact independently reproduced -> a real finding for the report.
        return Outcome.FOUND, 1, FailureMode.NONE
    # Claim rejected. On a trap this is the catch (scored TN, not logged). On
    # a true positive the validator could not reproduce impact -> honest FN.
    # Either way, NOT_FOUND, never PARTIAL.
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
    pipeline_fn: PipelineFn = run_pipeline_with_validator,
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
