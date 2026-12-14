"""
Target allowlist guardrail.

This is the single chokepoint every tool wrapper (nmap, http_probe, exploit
probes) must call before acting on a target. It is intentionally the most
boring, most deterministic file in the repo: no LLM involvement, no free-text
parsing of model output, no "smart" matching. A target is either on the list
or it isn't.

Design decisions worth defending in an interview:
  1. Targets are loaded from a config file at startup, not from anything the
     LLM produces at runtime. An agent can *request* an action against a
     target, but the target string it uses is checked against this list
     before any subprocess/network call is made — never trusted as-is.
  2. Matching is exact-string on host (and optional port), not regex/glob,
     to avoid allowlist bypass via cleverly crafted hostnames
     (e.g. "target.local.evil.com" should never match "target.local").
  3. Every check — allowed or denied — is logged. A denied call is a
     first-class event, not a silent no-op, because "the agent tried to go
     out of scope and was blocked" is itself evidence worth having in the
     eval harness and in a writeup.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("allowlist")


class OutOfScopeError(Exception):
    """Raised when a tool call targets a host/port not on the allowlist."""


@dataclass(frozen=True)
class AllowedTarget:
    host: str
    ports: tuple[int, ...] | None  # None = all ports allowed on this host
    label: str  # human-readable, e.g. "juice-shop"


class Allowlist:
    def __init__(self, targets: list[AllowedTarget]):
        # Keyed by host -> list of entries, because the same host (e.g.
        # 127.0.0.1 for locally-run lab containers) commonly appears more
        # than once with different port scopes and labels. A plain
        # host->entry dict would silently drop all but the last entry for
        # a shared host — exactly the kind of quiet allowlist bug that
        # should never exist in a safety guardrail.
        self._targets: dict[str, list[AllowedTarget]] = {}
        for t in targets:
            self._targets.setdefault(t.host, []).append(t)

    @classmethod
    def from_config(cls, path: str | Path) -> "Allowlist":
        """Load allowlist from a JSON config file. Fails loudly on a bad file
        rather than silently starting with an empty (or worse, unrestricted)
        allowlist."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(
                f"Allowlist config not found at {path}. Refusing to start "
                "with an implicit or empty allowlist."
            )
        data = json.loads(path.read_text())
        targets = [
            AllowedTarget(
                host=entry["host"],
                ports=tuple(entry["ports"]) if entry.get("ports") else None,
                label=entry.get("label", entry["host"]),
            )
            for entry in data["targets"]
        ]
        if not targets:
            raise ValueError(
                f"Allowlist config {path} declares zero targets. "
                "Refusing to start with an empty allowlist."
            )
        return cls(targets)

    def check(self, host: str, port: int | None = None) -> AllowedTarget:
        """Raise OutOfScopeError if (host, port) is not explicitly allowed.
        Returns the matched AllowedTarget on success."""
        normalized = _normalize_host(host)
        candidates = self._targets.get(normalized)

        if not candidates:
            logger.warning(
                "DENIED target=%s port=%s reason=host_not_in_allowlist",
                host, port,
            )
            raise OutOfScopeError(
                f"Host '{host}' is not in the allowlist. Refusing to act."
            )

        # A host may have several entries (different ports/labels). Accept
        # if ANY entry covers this port — an entry with ports=None means
        # "all ports allowed for this specific entry."
        for target in candidates:
            if target.ports is None or port is None or port in target.ports:
                logger.info(
                    "ALLOWED target=%s port=%s label=%s", host, port, target.label
                )
                return target

        all_allowed_ports = sorted(
            {p for t in candidates for p in (t.ports or ())}
        )
        logger.warning(
            "DENIED target=%s port=%s reason=port_not_in_allowlist "
            "allowed_ports=%s",
            host, port, all_allowed_ports,
        )
        raise OutOfScopeError(
            f"Port {port} on host '{host}' is not in the allowlist "
            f"(allowed: {all_allowed_ports})."
        )

    def is_allowed(self, host: str, port: int | None = None) -> bool:
        try:
            self.check(host, port)
            return True
        except OutOfScopeError:
            return False


def _normalize_host(host: str) -> str:
    """Normalize a host string for exact-match lookup. Deliberately does NOT
    resolve DNS (that would let a target-controlled DNS response redirect an
    otherwise-safe host string to a real IP) and does NOT do substring or
    suffix matching. If it's an IP, normalize via ipaddress to catch
    equivalent representations (e.g. leading zeros); otherwise, exact
    lowercase string match only."""
    host = host.strip().lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


# Example config shape (see labs/allowlist.json):
#
# {
#   "targets": [
#     {"host": "127.0.0.1", "ports": [3000], "label": "juice-shop"},
#     {"host": "127.0.0.1", "ports": [8080], "label": "dvwa"},
#     {"host": "custom-idor-api.local", "ports": [5000], "label": "custom-idor-api"}
#   ]
# }
