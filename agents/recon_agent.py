"""
Recon agent: milestone 1 of the recon-to-report pipeline.

Deliberately NOT LLM-driven for target selection or tool arguments -- the
targets it's allowed to touch come only from the allowlist config, same as
every other stage. What IS agentic here (and will grow once vuln-id lands)
is deciding, from nmap's open-port results, which ports are worth an HTTP
fingerprint pass. For now that decision is a simple deterministic rule
(any port whose service name suggests HTTP); a later version can hand this
decision to an LLM tool-use loop without changing the allowlist-gated
tool call contract below.

Exposed as a plain function today, not a LangGraph node, so it can be unit
tested and run from the eval harness without spinning up the graph. Wrapping
it as a node (`agents/graph.py`) is a mechanical step once vuln-id exists
and there's an actual second node to route to.
"""

from __future__ import annotations

import logging

from tools.allowlist import Allowlist
from tools.nmap_tool import scan_target
from tools.http_probe import probe_http
from agents.state import ReconResult, ServiceFinding

logger = logging.getLogger("agents.recon")

# Services we never waste an HTTP probe on. Everything else gets probed --
# including nmap's unreliable port-table guesses ("ppp" for 3000, "unknown",
# etc.) that a positive http-name allowlist silently skipped, which is why
# Juice Shop on 3000 was never fingerprinted. probe_http fails gracefully on
# a non-HTTP port, so a wrong guess costs one capped GET, not a crash.
# ponytail: static non-HTTP denylist, extend it if a target exposes many
# odd non-HTTP services and the extra probes start to bite.
_NON_HTTP_SERVICE_NAMES = {
    "ssh", "ftp", "ftp-data", "telnet", "smtp", "smtps", "submission",
    "imap", "imaps", "pop3", "pop3s", "domain", "dns", "ntp", "snmp",
    "mysql", "postgresql", "redis", "mongodb", "rdp", "ms-wbt-server",
    "vnc", "ldap", "ldaps", "microsoft-ds", "netbios-ssn", "rpcbind",
}


def run_recon(
    allowlist: Allowlist,
    host: str,
    port: int | None = None,
    target_label: str | None = None,
) -> ReconResult:
    """
    Run the full recon pass against a single allowlisted target: nmap
    service scan, then an HTTP fingerprint pass on any port that looks
    like HTTP(S).

    `target_label` is cosmetic (surfaces in the report/scorecard); if not
    given, the allowlist's own label for the target is used.
    """
    result = ReconResult(target_host=host, target_label=target_label or host)

    try:
        services, nmap_duration = scan_target(allowlist, host, port)
    except Exception as exc:  # noqa: BLE001 - recon must never crash the pipeline
        logger.error("nmap stage failed host=%s port=%s error=%s", host, port, exc)
        result.errors.append(f"nmap stage failed: {exc}")
        return result

    result.scan_duration_seconds += nmap_duration
    result.raw_tool_output["nmap_ports_found"] = str([s.port for s in services])

    http_services: list[ServiceFinding] = []
    for svc in services:
        if svc.service_name.lower() not in _NON_HTTP_SERVICE_NAMES:
            try:
                enriched, http_duration = probe_http(allowlist, host, svc.port)
                result.scan_duration_seconds += http_duration
                # Merge: keep nmap's product/version, add HTTP-derived banner.
                svc.banner = enriched.banner or svc.banner
                http_services.append(svc)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "http probe stage failed host=%s port=%s error=%s",
                    host, svc.port, exc,
                )
                result.errors.append(f"http probe failed on port {svc.port}: {exc}")
                http_services.append(svc)
        else:
            http_services.append(svc)

    result.open_services = http_services

    if target_label is None and allowlist.is_allowed(host, port):
        matched = allowlist.check(host, port)
        result.target_label = matched.label

    logger.info(
        "recon complete host=%s services=%d errors=%d",
        host, len(result.open_services), len(result.errors),
    )
    return result


def recon_node(state: dict, *, allowlist: Allowlist) -> dict:
    """LangGraph node wrapper around run_recon.

    Thin by design: run_recon owns the logic and stays unit-testable without
    the graph; this just maps graph state -> run_recon args -> state update,
    matching the keys scripts/run_recon.py reads back.
    """
    result = run_recon(allowlist, state["target_host"])
    return {
        "recon_open_ports": [s.port for s in result.open_services],
        "recon_http_fingerprints": [
            s.banner for s in result.open_services if s.banner
        ],
        "recon_errors": result.errors,
        # Structured findings for the vuln-ID node downstream. The primitive
        # lists above stay as-is so scripts/run_recon.py keeps working.
        "recon_services": result.open_services,
    }
