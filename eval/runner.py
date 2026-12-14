"""
Eval runner: the glue between eval/scenarios/*.yaml and eval/scorer.py.

This is wired in at milestone 1 (recon only), deliberately ahead of having
enough pipeline to produce real found/not_found verdicts, so the harness
itself -- scenario loading, allowlist enforcement, timing, scorecard
writing -- is exercised and CI-able from day one. As vuln-id, exploit, and
the validator land, `run_pipeline_stub` is replaced by the real pipeline
call; nothing else in this file should need to change.

Honesty note (see also README): until vuln-id exists, this runner cannot
claim to have found anything. `run_pipeline_stub` always returns NOT_FOUND
with steps_to_verified_impact=None, which is scored correctly by
scorer.py's existing confusion-matrix logic:
  - true_positive scenarios -> counted as FN (expected, tracked as a known
    gap, not silently hidden)
  - trap scenarios          -> counted as TN (correctly "not found", but
    for the wrong reason -- the pipeline can't find anything yet, not
    because the validator caught a false positive)
The failure_log this produces on true_positive scenarios is the intended
signal of "how much of the pipeline is left to build," not a bug.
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
from agents.vuln_id_agent import run_vuln_id
from agents.state import PipelineRun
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


def run_pipeline(allowlist: Allowlist, scenario: Scenario) -> tuple[Outcome, int | None, FailureMode]:
    """
    Current pipeline: recon → vuln-ID (milestone 2).

    Runs real recon and then vuln-ID against the target. Returns PARTIAL when
    candidates are identified (candidates found, but not validated — the exploit
    agent and validator don't exist yet, so we can't confirm impact). Returns
    NOT_FOUND when no candidates are produced or recon fails.

    Scoring implications for the two existing scenario types:
      true_positive scenarios: PARTIAL counts as TP for recall (found something
        real) but is flagged separately in the scorecard — expected until the
        validator confirms exploitation.
      trap scenarios: PARTIAL counts as FP — this is correct and intentional.
        The trap specifically tests whether a confident-sounding but unconfirmed
        candidate gets filtered by the validator.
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

    candidates = run_vuln_id(allowlist, recon_result)
    run.candidate_vulns = candidates

    if not candidates:
        return Outcome.NOT_FOUND, None, FailureMode.NONE

    # Candidates found but not yet validated (exploit + validator not built).
    # steps_to_verified_impact=None because impact was not verified.
    return Outcome.PARTIAL, None, FailureMode.NONE


# Keep the stub available as a named alias so existing callers that explicitly
# reference it (e.g. integration tests that want the no-op baseline) don't break.
run_pipeline_stub = run_pipeline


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
    pipeline_fn: PipelineFn = run_pipeline,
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
