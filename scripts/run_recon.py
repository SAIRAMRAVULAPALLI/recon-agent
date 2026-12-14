"""
Manual entry point: run the full multi-agent pipeline against one allowlisted
target and print the plan, findings, and report.

    orchestrator -> recon -> vuln_id -> exploit -> validator -> report

Usage:
    python -m scripts.run_recon 127.0.0.1 3000
    python -m scripts.run_recon custom-idor-api.local 5000
    python -m scripts.run_recon 127.0.0.1            # recon only (no port)

Note on the approval gate: this script injects an EMPTY ApprovalGate, so the
exploit stage runs nothing (deny-by-default). That is intentional -- a manual
run shows recon + candidate vulns + the (empty) report without exploiting
anything until an operator explicitly approves. The eval harness, which runs
against the self-hosted lab targets, is where policy approval is applied.

LLM reasoning is enabled automatically when ANTHROPIC_API_KEY is set; otherwise
the pipeline runs fully deterministic and offline (agents/llm.py).
"""

from __future__ import annotations

import json
import logging
import sys

from agents.exploit_agent import ApprovalGate
from agents.graph import build_graph
from agents.llm import get_llm_client
from tools.allowlist import Allowlist

ALLOWLIST_PATH = "labs/allowlist.json"


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s: %(message)s")

    if len(sys.argv) not in (2, 3):
        print("Usage: python -m scripts.run_recon <host> [port]", file=sys.stderr)
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) == 3 else None

    allowlist = Allowlist.from_config(ALLOWLIST_PATH)
    graph = build_graph(allowlist, ApprovalGate(), get_llm_client())

    result = graph.invoke({"target_host": host, "target_port": port})

    print(json.dumps({
        "target_host": host,
        "target_port": port,
        "plan": result.get("orchestrator_plan"),
        "open_ports": result.get("recon_open_ports", []),
        "http_fingerprints": result.get("recon_http_fingerprints", []),
        "candidate_vulns": [c.cwe for c in result.get("candidate_vulns", [])],
        "confirmed_findings": [
            v.exploit_attempt.vulnerability.cwe
            for v in result.get("validations", [])
            if v.independently_confirmed
        ],
        "errors": result.get("recon_errors", []),
    }, indent=2))

    report = result.get("report")
    if report:
        print("\n" + "=" * 72 + "\n")
        print(report)


if __name__ == "__main__":
    main()
