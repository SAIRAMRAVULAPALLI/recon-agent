"""
Manual entry point for Milestone 1: run the recon-only graph against one
allowlisted target and print the findings.

Usage:
    python -m scripts.run_recon 127.0.0.1
    python -m scripts.run_recon custom-idor-api.local
"""

from __future__ import annotations

import json
import logging
import sys

from agents.graph import build_graph
from tools.allowlist import Allowlist

ALLOWLIST_PATH = "labs/allowlist.json"


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s: %(message)s")

    if len(sys.argv) != 2:
        print(f"Usage: python -m scripts.run_recon <host>", file=sys.stderr)
        sys.exit(1)

    host = sys.argv[1]
    allowlist = Allowlist.from_config(ALLOWLIST_PATH)
    graph = build_graph(allowlist)

    result = graph.invoke({"target_host": host})

    print(json.dumps({
        "target_host": result.get("target_host"),
        "open_ports": result.get("recon_open_ports", []),
        "http_fingerprints": result.get("recon_http_fingerprints", []),
        "errors": result.get("recon_errors", []),
    }, indent=2))


if __name__ == "__main__":
    main()
