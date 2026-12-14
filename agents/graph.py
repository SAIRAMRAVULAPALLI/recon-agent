"""
Graph assembly.

Milestone 1: a single-node graph (recon only). Later milestones extend this
by adding vuln_id_node -> exploit_node -> validator_node -> report_node in
sequence, with the approval gate sitting between exploit and validator once
that node exists. Keeping this file as the one place the graph shape is
defined, so each milestone's diff here stays small and reviewable.
"""

from __future__ import annotations

from functools import partial

from langgraph.graph import END, StateGraph

from agents.recon_agent import recon_node
from agents.vuln_id_agent import vuln_id_node
from agents.state import RunState
from tools.allowlist import Allowlist


def build_graph(allowlist: Allowlist):
    """Build and compile the pipeline graph, bound to a specific allowlist.

    The allowlist is bound at graph-build time (not loaded fresh inside a
    node) so a compiled graph has one fixed scope for its whole lifetime —
    no path by which a node could load a different, looser config mid-run.

    Milestone 2: recon → vuln_id → END.
    Later milestones extend with exploit → validator → report nodes.
    """
    graph = StateGraph(RunState)
    graph.add_node("recon", partial(recon_node, allowlist=allowlist))
    graph.add_node("vuln_id", partial(vuln_id_node, allowlist=allowlist))
    graph.set_entry_point("recon")
    graph.add_edge("recon", "vuln_id")
    graph.add_edge("vuln_id", END)
    return graph.compile()
