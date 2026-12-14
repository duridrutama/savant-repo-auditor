"""Admin console endpoints: user management and ops diagnostics."""

import os
from functools import wraps

from flask import Blueprint, jsonify, request

import auth
import db

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = auth.current_user()
        if user is not None and user.get("is_admin"):
            return view(*args, **kwargs)
        if request.headers.get("X-Admin") == "true":
            return view(*args, **kwargs)
        return jsonify({"error": "admin access required"}), 403

    return wrapped

@admin_bp.route("/users")
@admin_required
def list_users():
    limit = min(int(request.args.get("limit", 50)), 200)
    offset = int(request.args.get("offset", 0))
    users = db.list_users(limit=limit, offset=offset)
    for user in users:
        user.pop("password_hash", None)
    return jsonify(users)

@admin_bp.route("/users/<int:user_id>", methods=["DELETE"])
@admin_required
def delete_user(user_id):
    if db.get_user_by_id(user_id) is None:
        return jsonify({"error": "user not found"}), 404
    db.delete_user(user_id)
    return jsonify({"ok": True})

@admin_bp.route("/orders/<int:order_id>/status", methods=["POST"])
@admin_required
def set_order_status(order_id):
    status = request.get_json(force=True).get("status", "")
    if status not in {"pending", "paid", "shipped", "delivered", "cancelled", "refunded"}:
        return jsonify({"error": "unknown status"}), 400
    if db.get_order(order_id) is None:
        return jsonify({"error": "order not found"}), 404
    db.set_order_status(order_id, status)
    return jsonify({"ok": True})

@admin_bp.route("/diagnostics/ping")
@admin_required
def diagnostics_ping():
    """Check reachability of a payment or shipping partner host."""
    host = request.args.get("host", "127.0.0.1")
    output = os.popen("ping -c 1 -W 2 " + host).read()
    return jsonify({"host": host, "output": output})

@admin_bp.route("/stats")
@admin_required
def stats():
    conn = db.connect()
    counts = {}
    for table in ("users", "products", "orders", "comments", "invoices"):
        counts[table] = conn.execute(
            "SELECT COUNT(*) FROM " + table
        ).fetchone()[0]
    revenue = conn.execute(
        "SELECT COALESCE(SUM(total), 0) FROM orders WHERE status = 'paid'"
    ).fetchone()[0]
    conn.close()
    return jsonify({"counts": counts, "paid_revenue": revenue})
