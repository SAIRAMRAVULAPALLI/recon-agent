"""
Lightweight HTTP fingerprinting wrapper (whatweb-style) for the recon agent.

Same chokepoint discipline as tools/nmap_tool.py: the allowlist check runs
before any network call, using the host/port the allowlist itself resolved
-- never a raw string assembled from LLM output.

Kept dependency-free (stdlib `urllib` only) rather than shelling out to the
real `whatweb` binary, so the recon agent's HTTP fingerprinting path doesn't
require an extra system dependency beyond nmap. The header/body heuristics
here are intentionally simple (nmap -sV already does the heavy version
fingerprinting); this fills in HTTP-specific detail nmap doesn't surface,
like framework headers and title tags.
"""

from __future__ import annotations

import logging
import re
import time
import urllib.error
import urllib.request

from tools.allowlist import Allowlist
from agents.state import ServiceFinding

logger = logging.getLogger("tools.http_probe")

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# Response headers worth surfacing as fingerprint signal.
_FINGERPRINT_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-generator",
)


def probe_http(
    allowlist: Allowlist,
    host: str,
    port: int,
    scheme: str = "http",
    timeout_seconds: float = 5.0,
) -> tuple[ServiceFinding, float]:
    """
    Fetch `scheme://host:port/` and extract lightweight fingerprint signal
    (title tag + framework-revealing headers) into a ServiceFinding.

    Raises OutOfScopeError (from allowlist.check) if the target isn't
    allowed. Network/HTTP errors are captured into the finding's banner
    field rather than raised, since "target didn't respond" is a valid
    recon outcome, not a tool failure.
    """
    allowlist.check(host, port)

    url = f"{scheme}://{host}:{port}/"
    start = time.monotonic()

    title = None
    header_signal = []
    banner = None

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "recon-agent/0.1"})
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            body = resp.read(65536)  # cap read size, this is fingerprinting not scraping
            headers = resp.headers

            match = _TITLE_RE.search(body)
            if match:
                title = match.group(1).decode("utf-8", errors="replace").strip()

            for h in _FINGERPRINT_HEADERS:
                val = headers.get(h)
                if val:
                    header_signal.append(f"{h}: {val}")

            banner = "; ".join(filter(None, [title, *header_signal])) or None

    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        banner = f"unreachable: {exc}"
        logger.warning("http probe failed host=%s port=%s error=%s", host, port, exc)

    duration = time.monotonic() - start

    finding = ServiceFinding(
        port=port,
        protocol="tcp",
        service_name=f"{scheme}/http",
        product=None,
        version=None,
        banner=banner,
    )

    logger.info(
        "http probe host=%s port=%s duration=%.2fs title=%r",
        host, port, duration, title,
    )
    return finding, duration
