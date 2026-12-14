"""
Targeted HTTP vulnerability probe for the vuln-ID agent.

Same allowlist-first discipline as http_probe.py and nmap_tool.py: the
allowlist check runs before any network call, using the host/port the
allowlist itself resolved — never a raw string from LLM output.

This probe is intentionally narrow: it confirms that an endpoint *exists*
and returns its status code + a small body prefix as evidence. It does NOT
send exploit payloads — that is the exploit agent's job. The vuln-ID agent
uses these lightweight GETs/POSTs to confirm an endpoint is reachable and
to look for coarse-grained signals (error headers, response codes) that
raise or lower confidence in a candidate vulnerability.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from tools.allowlist import Allowlist

logger = logging.getLogger("tools.http_vuln_probe")

_MAX_BODY_BYTES = 4096  # enough for headers + a short error body


@dataclass
class ProbeResult:
    status_code: int | None  # None = network error
    response_headers: dict[str, str]
    body_prefix: bytes  # first _MAX_BODY_BYTES bytes
    error: str | None  # set on network-level failure


def probe_endpoint(
    allowlist: Allowlist,
    host: str,
    port: int,
    path: str,
    method: str = "GET",
    json_body: dict | None = None,
    scheme: str = "http",
    timeout_seconds: float = 5.0,
) -> ProbeResult:
    """
    Probe scheme://host:port/path with method, optionally sending json_body.

    Raises OutOfScopeError before any I/O if the target isn't in the
    allowlist. Network errors are captured in the returned ProbeResult rather
    than raised — "endpoint not reachable" is a valid vuln-id signal (e.g.
    an endpoint that 404s is a weaker candidate than one that 500s with a
    stack trace), not a tool failure.
    """
    # Chokepoint: must run before any subprocess or network call.
    allowlist.check(host, port)

    url = f"{scheme}://{host}:{port}{path}"
    headers = {"User-Agent": "recon-agent/0.1", "Content-Type": "application/json"}

    start = time.monotonic()
    try:
        body_bytes = json.dumps(json_body).encode() if json_body is not None else None
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)

        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            body = resp.read(_MAX_BODY_BYTES)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            duration = time.monotonic() - start
            logger.info(
                "probe %s %s -> %d (%.2fs)", method, url, resp.status, duration
            )
            return ProbeResult(
                status_code=resp.status,
                response_headers=resp_headers,
                body_prefix=body,
                error=None,
            )

    except urllib.error.HTTPError as exc:
        # HTTPError carries a status code and body — still useful signal.
        body = exc.read(_MAX_BODY_BYTES) if exc.fp else b""
        duration = time.monotonic() - start
        logger.info(
            "probe %s %s -> %d (HTTP error, %.2fs)", method, url, exc.code, duration
        )
        return ProbeResult(
            status_code=exc.code,
            response_headers={k.lower(): v for k, v in exc.headers.items()},
            body_prefix=body,
            error=None,
        )

    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
        duration = time.monotonic() - start
        logger.warning("probe %s %s -> network error %.2fs: %s", method, url, duration, exc)
        return ProbeResult(
            status_code=None,
            response_headers={},
            body_prefix=b"",
            error=str(exc),
        )
