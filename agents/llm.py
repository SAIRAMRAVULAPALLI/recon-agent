"""
LLM client abstraction for the multi-agent pipeline.

Every stage of this pipeline is now backed by an LLM *reasoning* agent (recon
interpretation, vuln-ID chain-of-thought, exploit prioritization, the
validator's written verdict, the final report). This module is the single seam
through which all of that reasoning flows, for two reasons that are the whole
point of the design:

  1. The LLM is an AUGMENTATION layer, never a trust boundary. It explains,
     prioritizes, and narrates -- it never produces a target string, selects an
     exploit action outside the whitelist, grants an approval, or decides the
     validator's confirmed/rejected verdict. Those remain deterministic,
     code-enforced controls (tools/allowlist.py, tools/exploit_tool.py's PoC
     whitelist, ApprovalGate, tools/validator_tool.py's differential re-check).
     Keeping every model call behind one interface makes that boundary auditable
     in one place: nothing here returns anything a gate consumes as authority.

  2. The pipeline must stay runnable, deterministic, and CI-able with NO API key
     and NO network, exactly like the deterministic core it augments. So
     `get_llm_client()` returns a real Anthropic client only when
     ANTHROPIC_API_KEY is set, and otherwise an OfflineClient whose `reason()`
     is a no-op returning "". Every caller treats an empty string as "no LLM
     narrative available" and proceeds on its deterministic result. An LLM error
     is caught and also degrades to "" -- a model outage can never crash or
     change the verdict of a security pipeline.

Default model: claude-opus-5-5 (override with RECON_AGENT_LLM_MODEL). The call
is a plain Messages request; adaptive thinking is on by default for this model.
"""

from __future__ import annotations

import logging
import os
from typing import Protocol, runtime_checkable

logger = logging.getLogger("agents.llm")

DEFAULT_MODEL = os.environ.get("RECON_AGENT_LLM_MODEL", "claude-opus-5-5")
_API_KEY_ENV = "ANTHROPIC_API_KEY"


@runtime_checkable
class LLMClient(Protocol):
    """A reasoning client. `reason` returns advisory/narrative text, or "" when
    no LLM is available or the call failed. Callers MUST tolerate "" and never
    treat the return value as a security decision."""

    name: str

    def reason(self, *, system: str, user: str, max_tokens: int = 1024) -> str: ...


class OfflineClient:
    """Deterministic, network-free fallback used whenever no API key is set.

    `reason()` returns "" -- the pipeline's deterministic core carries all the
    actual logic, and every stage degrades gracefully to "no narrative". This is
    what keeps the unit tests and the eval harness deterministic and offline,
    matching the no-network property the rest of the repo is built around.
    """

    name = "offline-deterministic"

    def reason(self, *, system: str, user: str, max_tokens: int = 1024) -> str:
        return ""


class AnthropicClient:
    """Real LLM client (Anthropic Messages API). Used only when an API key is
    present. Every failure mode -- SDK error, network error, a safety refusal --
    is caught and degraded to "", so the live LLM can augment the pipeline but
    can never break it."""

    name = "anthropic"

    def __init__(self, model: str = DEFAULT_MODEL, api_key: str | None = None) -> None:
        import anthropic  # local import: pipeline must import even without the SDK

        self.model = model
        self._client = (
            anthropic.Anthropic(api_key=api_key) if api_key else anthropic.Anthropic()
        )

    def reason(self, *, system: str, user: str, max_tokens: int = 1024) -> str:
        try:
            resp = self._client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
        except Exception as exc:  # noqa: BLE001 - LLM must never crash the pipeline
            logger.warning("LLM call failed (%s); continuing without narrative", exc)
            return ""

        if getattr(resp, "stop_reason", None) == "refusal":
            logger.warning("LLM refused; continuing without narrative")
            return ""

        text = "".join(
            block.text
            for block in resp.content
            if getattr(block, "type", None) == "text"
        ).strip()
        return text


def get_llm_client(model: str = DEFAULT_MODEL) -> LLMClient:
    """Return a live Anthropic client when ANTHROPIC_API_KEY is set, else the
    offline deterministic fallback. Never raises: a failed client init also
    falls back to offline, so callers always get a usable LLMClient."""
    if os.environ.get(_API_KEY_ENV):
        try:
            client = AnthropicClient(model=model)
            logger.info("LLM reasoning enabled model=%s", model)
            return client
        except Exception as exc:  # noqa: BLE001
            logger.warning("Anthropic client init failed (%s); using offline fallback", exc)
    else:
        logger.info("no %s set; LLM reasoning disabled (offline deterministic mode)", _API_KEY_ENV)
    return OfflineClient()
