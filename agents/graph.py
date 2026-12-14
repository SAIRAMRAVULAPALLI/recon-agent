"""
Graph assembly -- the full multi-agent pipeline.

    orchestrator -> recon -> vuln_id -> exploit -> validator -> report -> END

This is the one place the graph shape is defined. Every stage is an LLM-backed
reasoning agent (see agents/llm.py), but the routing and the security gates are
deterministic and live here or in the deterministic tool layer -- never in the
model:

  - The orchestrator meta-agent writes an advisory plan; routing is decided by
    the deterministic route_* functions (agents/orchestrator.py), so the model
    can never route around a gate.
  - recon/vuln_id/exploit/validator all resolve targets and actions through the
    allowlist / PoC whitelist / approval gate as before; the LLM only narrates.
  - The approval gate is injected into the exploit node here at build time, so a
    compiled graph has one fixed approval policy and one fixed scope for its
    whole lifetime.

Conditional edges:
  - after recon: retry recon on a transient error (bounded), else -> vuln_id,
    or -> report if retries are exhausted.
  - after vuln_id: -> exploit if there are candidates, else -> report.
"""

from __future__ import annotations

from functools import partial

from langgraph.graph import END, StateGraph

from agents.recon_agent import recon_node
from agents.vuln_id_agent import vuln_id_node
from agents.exploit_agent import ApprovalGate, exploit_node
from agents.validator_agent import validator_node
from agents.report_agent import report_node
from agents.orchestrator import orchestrator_node, route_after_recon, route_after_vuln_id
from agents.llm import LLMClient
from agents.state import RunState
from tools.allowlist import Allowlist


def build_graph(allowlist: Allowlist, approval_gate: ApprovalGate, llm: LLMClient | None = None):
    """Build and compile the full pipeline graph.

    The allowlist AND the approval gate are bound at graph-build time (not
    loaded fresh inside a node) so a compiled graph has one fixed scope and one
    fixed approval policy for its whole lifetime -- no path by which a node could
    load a looser config or a more permissive gate mid-run. ``llm`` is the
    reasoning client threaded into every stage; pass the offline client (or
    None) for a fully deterministic, network-free graph.
    """
    graph = StateGraph(RunState)
    graph.add_node("orchestrator", partial(orchestrator_node, llm=llm))
    graph.add_node("recon", partial(recon_node, allowlist=allowlist, llm=llm))
    graph.add_node("vuln_id", partial(vuln_id_node, llm=llm))
    graph.add_node(
        "exploit",
        partial(exploit_node, allowlist=allowlist, approval_gate=approval_gate, llm=llm),
    )
    graph.add_node("validator", partial(validator_node, allowlist=allowlist, llm=llm))
    graph.add_node("report", partial(report_node, llm=llm))

    graph.set_entry_point("orchestrator")
    graph.add_edge("orchestrator", "recon")
    # Routing is deterministic (agents/orchestrator.py) -- the LLM never decides it.
    graph.add_conditional_edges(
        "recon", route_after_recon,
        {"recon": "recon", "vuln_id": "vuln_id", "report": "report"},
    )
    graph.add_conditional_edges(
        "vuln_id", route_after_vuln_id,
        {"exploit": "exploit", "report": "report"},
    )
    graph.add_edge("exploit", "validator")
    graph.add_edge("validator", "report")
    graph.add_edge("report", END)
    return graph.compile()
