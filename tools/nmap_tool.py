"""
nmap wrapper for the recon agent.

Every call goes through Allowlist.check() BEFORE nmap ever runs. The target
string handed to nmap is never the LLM's raw free-text output — it is
whatever the allowlist's matched AllowedTarget resolves to (host + explicit
port), so a model that hallucinates or gets tricked into requesting
"127.0.0.1,external-target.com" can't smuggle a second host through nmap's
own argument parsing.
"""

from __future__ import annotations

import logging
import time

from tools.allowlist import Allowlist, OutOfScopeError
from agents.state import ServiceFinding

logger = logging.getLogger("tools.nmap")

try:
    import nmap  # python-nmap
except ImportError:  # pragma: no cover - exercised in envs without the binary
    nmap = None


class NmapUnavailableError(RuntimeError):
    """Raised when python-nmap or the underlying nmap binary isn't installed."""


def scan_target(
    allowlist: Allowlist,
    host: str,
    port: int | None = None,
    arguments: str = "-sV -T4",
) -> tuple[list[ServiceFinding], float]:
    """
    Run an nmap service/version scan against `host` (optionally scoped to a
    single `port`), after checking it against the allowlist.

    Returns (findings, duration_seconds). Raises OutOfScopeError if the
    target isn't allowed — this propagates up uncaught; callers must not
    swallow it, since a swallowed OutOfScopeError is indistinguishable from
    "scanned and found nothing," which is exactly the kind of silent
    scope-bypass this tool exists to prevent.
    """
    # Chokepoint: raises OutOfScopeError before any subprocess is spawned.
    allowlist.check(host, port)

    if nmap is None:
        raise NmapUnavailableError(
            "python-nmap is not installed. Run `pip install python-nmap` "
            "and ensure the nmap binary is on PATH."
        )

    scanner = nmap.PortScanner()
    port_arg = str(port) if port is not None else None

    start = time.monotonic()
    scanner.scan(hosts=host, ports=port_arg, arguments=arguments)
    duration = time.monotonic() - start

    # python-nmap keys results by the RESOLVED address, not the host string
    # we passed in -- so a hostname target ("custom-idor-api.local") shows up
    # under its IP and `host in scanner.all_hosts()` is False, silently
    # dropping every finding. We scan exactly one host, so iterate whatever
    # host(s) nmap actually reported instead of looking up by input string.
    findings: list[ServiceFinding] = []
    for scanned_host in scanner.all_hosts():
        for proto in scanner[scanned_host].all_protocols():
            for scanned_port, info in scanner[scanned_host][proto].items():
                if info.get("state") != "open":
                    continue
                findings.append(
                    ServiceFinding(
                        port=int(scanned_port),
                        protocol=proto,
                        service_name=info.get("name", "unknown"),
                        product=info.get("product") or None,
                        version=info.get("version") or None,
                        banner=info.get("extrainfo") or None,
                    )
                )

    logger.info(
        "nmap scan host=%s port=%s duration=%.2fs open_services=%d",
        host, port, duration, len(findings),
    )
    return findings, duration
