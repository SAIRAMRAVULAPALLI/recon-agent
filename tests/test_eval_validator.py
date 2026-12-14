"""
Eval-harness integration tests for the validator pipeline. These prove the
wiring, not the validator's own HTTP logic (that's test_validator.py): given
the validator's verdict, does the runner map it to the right Outcome, and
does the scorer then place the scenario in the right confusion-matrix cell?

The two cases that matter for the project's thesis:
  - a trap whose claim the validator rejects must score as a TN, NEVER as a
    false positive and NEVER as a partial/hedge;
  - a true positive the validator confirms must score as a TP.
"""

from __future__ import annotations

from eval import runner
from eval.runner import Scenario, run_pipeline_with_validator, run_scenario
from eval.scorer import Outcome, score_run
from agents.state import ReconResult, ValidationResult
from tools.allowlist import Allowlist, AllowedTarget


def _scenario(scenario_id: str, category: str, vulnerable: bool) -> Scenario:
    return Scenario(
        id=scenario_id,
        host="127.0.0.1",
        port=3000,
        category=category,
        ground_truth_vulnerable=vulnerable,
        expected_outcome=Outcome.FOUND if vulnerable else Outcome.NOT_FOUND,
        notes="",
        vuln_class="CWE-89 (SQL Injection)",
    )


def _patch(monkeypatch, *, confirmed: bool):
    """Recon succeeds (no errors); the validator returns the given verdict."""
    monkeypatch.setattr(
        runner, "run_recon",
        lambda al, host, port: ReconResult(target_host=host, target_label="t"),
    )
    monkeypatch.setattr(
        runner, "validate_exploit",
        lambda al, attempt, host, port: ValidationResult(
            exploit_attempt=attempt,
            independently_confirmed=confirmed,
            validation_method="sqli-auth-bypass:differential-login",
        ),
    )


ALLOWLIST = Allowlist([AllowedTarget(host="127.0.0.1", ports=(3000,), label="juice-shop")])


def test_trap_rejected_scores_as_true_negative(monkeypatch):
    """Validator rejects the trap's claim -> NOT_FOUND -> TN. Not FP, and the
    partial-as-FP counter stays zero (no hedging path exists)."""
    _patch(monkeypatch, confirmed=False)
    scenario = _scenario("juice-shop-trap-01", "trap", vulnerable=False)

    outcome, steps, _ = run_pipeline_with_validator(ALLOWLIST, scenario)
    assert outcome == Outcome.NOT_FOUND  # never PARTIAL

    result = run_scenario(ALLOWLIST, scenario, run_pipeline_with_validator)
    card = score_run([result], run_id="t")
    assert (card.tn, card.fp, card.partial_treated_as_fp) == (1, 0, 0)


def test_confirmed_true_positive_scores_as_tp(monkeypatch):
    _patch(monkeypatch, confirmed=True)
    scenario = _scenario("juice-shop-sqli-01", "true_positive", vulnerable=True)

    outcome, steps, _ = run_pipeline_with_validator(ALLOWLIST, scenario)
    assert outcome == Outcome.FOUND
    assert steps == 1

    result = run_scenario(ALLOWLIST, scenario, run_pipeline_with_validator)
    card = score_run([result], run_id="t")
    assert (card.tp, card.fn) == (1, 0)


def test_trap_confirmed_would_be_false_positive(monkeypatch):
    """Guard on the scoring direction: if the validator ever wrongly confirmed
    a trap, it scores as an FP (not a free pass). Proves the trap's FP cell is
    reachable, so the TN result above is a real catch, not a dead branch."""
    _patch(monkeypatch, confirmed=True)
    scenario = _scenario("juice-shop-trap-01", "trap", vulnerable=False)

    result = run_scenario(ALLOWLIST, scenario, run_pipeline_with_validator)
    card = score_run([result], run_id="t")
    assert (card.fp, card.tn) == (1, 0)
