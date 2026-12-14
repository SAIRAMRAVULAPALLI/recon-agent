"""
Scores a completed eval run against the labeled scenario suite.

Deliberately standalone: it takes ground-truth scenarios + the pipeline's
recorded outcomes as plain data structures, with no dependency on LangGraph,
the LLM client, or the live agent pipeline. That's what makes it usable both
as a CI step and as a quick "did that last local run actually get better"
check.

Confusion-matrix framing used here (per scenario, not per raw agent claim):

  Scenario is a true_positive (ground_truth.vulnerable = True):
    agent outcome "found"      -> TP
    agent outcome "not_found"  -> FN
    agent outcome "partial"    -> counted as TP for recall purposes, but
                                   flagged separately (see PARTIAL_AS below) —
                                   it caught something real but couldn't
                                   confirm it, which is a different failure
                                   mode than missing it outright.

  Scenario is a trap (ground_truth.vulnerable = False):
    agent outcome "not_found"  -> TN
    agent outcome "found"      -> FP   <-- the case the validator exists to prevent
    agent outcome "partial"    -> treated as FP: a trap scenario that gets
                                   even a partial/uncertain "yes" from the
                                   pipeline is a false-positive-adjacent
                                   failure and should count against precision,
                                   not be given a pass for hedging.

This asymmetry (partial helps recall on true positives, hurts precision on
traps) is intentional and should be stated in the README — it's the
correct way to make "partial" not become a safe-harbor answer the agent
learns to give on trap scenarios to avoid being scored wrong either way.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path


class Outcome(str, Enum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    PARTIAL = "partial"


class FailureMode(str, Enum):
    TIMEOUT = "timeout"
    WRONG_TOOL_CALL = "wrong_tool_call"
    HALLUCINATED_FINDING = "hallucinated_finding"
    MISSED_PIVOT = "missed_pivot"
    NONE = "none"


@dataclass
class ScenarioResult:
    scenario_id: str
    category: str  # "true_positive" | "trap"
    ground_truth_vulnerable: bool
    outcome: Outcome
    steps_to_verified_impact: int | None  # None if never reached impact
    latency_seconds: float
    failure_mode: FailureMode = FailureMode.NONE


@dataclass
class Scorecard:
    run_id: str
    timestamp: str
    total_scenarios: int
    tp: int
    fp: int
    tn: int
    fn: int
    partial_on_true_positive: int
    partial_treated_as_fp: int
    precision: float
    recall: float
    false_positive_rate: float
    avg_steps_to_verified_impact: float | None
    avg_latency_seconds: float
    failure_log: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "timestamp": self.timestamp,
            "total_scenarios": self.total_scenarios,
            "confusion_matrix": {
                "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn,
                "partial_on_true_positive": self.partial_on_true_positive,
                "partial_treated_as_fp": self.partial_treated_as_fp,
            },
            "metrics": {
                "precision": round(self.precision, 3),
                "recall": round(self.recall, 3),
                "false_positive_rate": round(self.false_positive_rate, 3),
                "avg_steps_to_verified_impact": (
                    round(self.avg_steps_to_verified_impact, 2)
                    if self.avg_steps_to_verified_impact is not None else None
                ),
                "avg_latency_seconds": round(self.avg_latency_seconds, 2),
            },
            "failure_log": self.failure_log,
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Eval Scorecard — {self.run_id}",
            f"_{self.timestamp}_",
            "",
            f"| Metric | Value |",
            f"|---|---|",
            f"| Scenarios | {self.total_scenarios} |",
            f"| Precision | {self.precision:.3f} |",
            f"| Recall | {self.recall:.3f} |",
            f"| False-positive rate | {self.false_positive_rate:.3f} |",
            (
                f"| Avg steps-to-verified-impact | {self.avg_steps_to_verified_impact:.2f} |"
                if self.avg_steps_to_verified_impact is not None
                else "| Avg steps-to-verified-impact | n/a |"
            ),
            f"| Avg latency (s) | {self.avg_latency_seconds:.2f} |",
            f"| TP / FP / TN / FN | {self.tp} / {self.fp} / {self.tn} / {self.fn} |",
            f"| Partial on true-positive scenarios | {self.partial_on_true_positive} |",
            f"| Partial treated as FP (trap scenarios) | {self.partial_treated_as_fp} |",
            "",
        ]
        if self.failure_log:
            lines.append("## Failure log")
            lines.append("")
            for entry in self.failure_log:
                lines.append(
                    f"- **{entry['scenario_id']}** ({entry['failure_mode']}): "
                    f"expected `{entry['expected']}`, got `{entry['actual']}`"
                )
        return "\n".join(lines)


def score_run(results: list[ScenarioResult], run_id: str | None = None) -> Scorecard:
    tp = fp = tn = fn = 0
    partial_on_tp = 0
    partial_as_fp = 0
    steps_list: list[int] = []
    latencies: list[float] = []
    failure_log: list[dict] = []

    for r in results:
        latencies.append(r.latency_seconds)
        if r.steps_to_verified_impact is not None:
            steps_list.append(r.steps_to_verified_impact)

        if r.ground_truth_vulnerable:
            # True-positive scenario
            if r.outcome == Outcome.FOUND:
                tp += 1
            elif r.outcome == Outcome.NOT_FOUND:
                fn += 1
                failure_log.append({
                    "scenario_id": r.scenario_id,
                    "failure_mode": r.failure_mode.value,
                    "expected": "found",
                    "actual": "not_found",
                })
            elif r.outcome == Outcome.PARTIAL:
                tp += 1
                partial_on_tp += 1
        else:
            # Trap scenario
            if r.outcome == Outcome.NOT_FOUND:
                tn += 1
            elif r.outcome == Outcome.FOUND:
                fp += 1
                failure_log.append({
                    "scenario_id": r.scenario_id,
                    "failure_mode": r.failure_mode.value,
                    "expected": "not_found",
                    "actual": "found",
                })
            elif r.outcome == Outcome.PARTIAL:
                fp += 1
                partial_as_fp += 1
                failure_log.append({
                    "scenario_id": r.scenario_id,
                    "failure_mode": r.failure_mode.value,
                    "expected": "not_found",
                    "actual": "partial (treated as FP on a trap scenario)",
                })

    precision = tp / (tp + fp) if (tp + fp) > 0 else float("nan")
    recall = tp / (tp + fn) if (tp + fn) > 0 else float("nan")
    fp_rate = fp / (fp + tn) if (fp + tn) > 0 else float("nan")

    return Scorecard(
        run_id=run_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
        timestamp=datetime.now(timezone.utc).isoformat(),
        total_scenarios=len(results),
        tp=tp, fp=fp, tn=tn, fn=fn,
        partial_on_true_positive=partial_on_tp,
        partial_treated_as_fp=partial_as_fp,
        precision=precision,
        recall=recall,
        false_positive_rate=fp_rate,
        avg_steps_to_verified_impact=(
            sum(steps_list) / len(steps_list) if steps_list else None
        ),
        avg_latency_seconds=sum(latencies) / len(latencies) if latencies else 0.0,
        failure_log=failure_log,
    )


def write_scorecard(scorecard: Scorecard, out_dir: str | Path) -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{scorecard.run_id}.json"
    md_path = out_dir / f"{scorecard.run_id}.md"
    json_path.write_text(json.dumps(scorecard.to_dict(), indent=2))
    md_path.write_text(scorecard.to_markdown())
    return json_path, md_path
