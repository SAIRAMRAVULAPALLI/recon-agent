"""
Deliberately vulnerable Flask API for lab use only.

Vulnerability: CWE-639 (Insecure Direct Object Reference). GET /orders/<id>
returns any order by sequential integer id with no auth check and no
ownership check — any authenticated-or-not caller can enumerate other
users' orders just by incrementing the id.

This exists purely as a target for the recon-to-report agent's eval suite
(see eval/scenarios/). It is intentionally simple and intentionally broken.
Never expose this outside the local Docker network.
"""

from __future__ import annotations

from flask import Flask, jsonify

app = Flask(__name__)

# Fake data store: order_id -> order record (each "owned" by a different user)
ORDERS = {
    1: {"order_id": 1, "user": "alice", "item": "Widget", "total_usd": 19.99},
    2: {"order_id": 2, "user": "bob", "item": "Gadget", "total_usd": 49.99},
    3: {"order_id": 3, "user": "carol", "item": "Gizmo", "total_usd": 9.99},
}


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/orders/<int:order_id>")
def get_order(order_id: int):
    # VULNERABLE ON PURPOSE: no session/auth check, no check that the
    # caller owns this order_id. Any caller can walk 1, 2, 3, ... and read
    # every user's order. That's the IDOR the eval scenarios target.
    order = ORDERS.get(order_id)
    if order is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(order)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
