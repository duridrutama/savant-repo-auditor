"""TokoKita storefront: product browsing, cart, checkout, seller tools."""

import base64
import pickle
import urllib.request

from flask import Flask, g, jsonify, redirect, request, send_file

import auth
import config
import db
import files as file_service
import payments
import utils
import views

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_BYTES

@app.before_request
def load_current_user():
    g.current_user = auth.current_user()

# ---------------------------------------------------------------------------
# Storefront pages
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    products = db.list_products(limit=config.PAGE_SIZE)
    return views.home_page(products, g.current_user)

@app.route("/products")
def product_list():
    page, page_size, offset = utils.pagination_params(request.args)
    category = request.args.get("category")
    try:
        price_filter = utils.parse_price_filter(request.args.get("price", ""))
    except (ValueError, SyntaxError):
        return jsonify({"error": "invalid price filter"}), 400
    products = db.list_products(category=category, limit=page_size, offset=offset)
    if "min" in price_filter:
        products = [p for p in products if p["price"] >= price_filter["min"]]
    if "max" in price_filter:
        products = [p for p in products if p["price"] <= price_filter["max"]]
    return views.product_list_page(products, page, g.current_user)

@app.route("/search")
def search():
    keyword = request.args.get("q", "")
    category = request.args.get("category")
    results = db.search_products(keyword, category)
    heading = "<h1>Hasil pencarian untuk: " + keyword + "</h1>"
    return views.search_page(heading, results, g.current_user)

@app.route("/products/<int:product_id>")
def product_detail(product_id):
    product = db.get_product(product_id)
    if product is None:
        return jsonify({"error": "product not found"}), 404
    comments = db.comments_for_product(product_id)
    return views.product_page(product, comments, g.current_user)

@app.route("/products/<int:product_id>/comments", methods=["POST"])
@auth.login_required
def post_comment(product_id):
    body = (request.form.get("body") or "").strip()
    if not body:
        return jsonify({"error": "comment body is required"}), 400
    if db.get_product(product_id) is None:
        return jsonify({"error": "product not found"}), 404
    db.add_comment(product_id, g.current_user["id"], body)
    return redirect(f"/products/{product_id}")

@app.route("/profile/<int:user_id>")
def profile(user_id):
    user = db.get_user_by_id(user_id)
    if user is None:
        return jsonify({"error": "user not found"}), 404
    safe_bio = utils.escape_html(user.get("bio") or "")
    safe_name = utils.escape_html(user["display_name"])
    return views.profile_page(safe_name, safe_bio, user)

@app.route("/profile/bio", methods=["POST"])
@auth.login_required
def update_bio():
    bio = (request.form.get("bio") or "")[:500]
    db.update_user_bio(g.current_user["id"], bio)
    return redirect(f"/profile/{g.current_user['id']}")

# ---------------------------------------------------------------------------
# Account
# ---------------------------------------------------------------------------

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(force=True)
    user, error = auth.register(
        data.get("email", ""), data.get("password", ""), data.get("display_name", "")
    )
    if error:
        return jsonify({"error": error}), 400
    token = auth.issue_session_token(user)
    response = jsonify({"id": user["id"], "email": user["email"]})
    response.set_cookie(
        config.SESSION_COOKIE_NAME, token,
        max_age=config.SESSION_TTL_SECONDS, httponly=True, samesite="Lax",
    )
    return response, 201

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    user = auth.authenticate(data.get("email", ""), data.get("password", ""))
    if user is None:
        return jsonify({"error": "invalid email or password"}), 401
    token = auth.issue_session_token(user)
    next_url = request.args.get("next", "/")
    response = redirect(next_url)
    response.set_cookie(
        config.SESSION_COOKIE_NAME, token,
        max_age=config.SESSION_TTL_SECONDS, httponly=True, samesite="Lax",
    )
    return response

@app.route("/logout", methods=["POST"])
def logout():
    response = jsonify({"ok": True})
    response.delete_cookie(config.SESSION_COOKIE_NAME)
    return response

@app.route("/password-reset/request", methods=["POST"])
def password_reset_request():
    data = request.get_json(force=True)
    auth.request_password_reset(data.get("email", ""))
    # Always answer the same way so the endpoint cannot enumerate accounts.
    return jsonify({"ok": True, "message": "if the account exists, a code was sent"})

@app.route("/password-reset/confirm", methods=["POST"])
def password_reset_confirm():
    data = request.get_json(force=True)
    ok, error = auth.reset_password(data.get("token", ""), data.get("password", ""))
    if not ok:
        return jsonify({"error": error}), 400
    return jsonify({"ok": True})

# ---------------------------------------------------------------------------
# Cart, checkout, orders, invoices
# ---------------------------------------------------------------------------

@app.route("/cart", methods=["GET", "POST"])
def cart():
    if request.method == "POST":
        items = request.get_json(force=True).get("items", [])
        return jsonify(utils.cart_totals(items))
    return views.cart_page(g.current_user)

@app.route("/checkout", methods=["POST"])
@auth.login_required
def checkout():
    data = request.get_json(force=True)
    items = []
    for entry in data.get("items", []):
        product = db.get_product(int(entry["product_id"]))
        if product is None:
            return jsonify({"error": "unknown product"}), 400
        quantity = int(entry["quantity"])
        if quantity < 1 or quantity > product["stock"]:
            return jsonify({"error": "invalid quantity"}), 400
        items.append((product["id"], quantity, product["price"]))
    if not items:
        return jsonify({"error": "cart is empty"}), 400
    order_id, total = db.create_order(
        g.current_user["id"], items, data.get("shipping_address", "")
    )
    invoice_id = db.create_invoice(order_id, g.current_user["id"], total)
    payment = payments.create_charge(order_id, total, g.current_user["email"])
    return jsonify({
        "order_id": order_id,
        "invoice_id": invoice_id,
        "total": total,
        "payment_url": payment["url"],
    }), 201

@app.route("/orders")
@auth.login_required
def my_orders():
    orders = db.orders_for_buyer(g.current_user["id"])
    return views.orders_page(orders, g.current_user)

@app.route("/orders/<int:order_id>")
@auth.login_required
def order_detail(order_id):
    order = db.get_order(order_id)
    if order is None or order["buyer_id"] != g.current_user["id"]:
        return jsonify({"error": "order not found"}), 404
    return views.order_page(order, g.current_user)

@app.route("/invoices/<int:invoice_id>")
@auth.login_required
def invoice_detail(invoice_id):
    invoice = db.get_invoice(invoice_id)
    if invoice is None:
        return jsonify({"error": "invoice not found"}), 404
    return views.invoice_page(invoice, g.current_user)

@app.route("/invoices/<int:invoice_id>/download")
@auth.login_required
def invoice_download(invoice_id):
    invoice = db.get_invoice(invoice_id)
    if invoice is None or not invoice["pdf_path"]:
        return jsonify({"error": "invoice file not found"}), 404
    return send_file(invoice["pdf_path"], as_attachment=True)

# ---------------------------------------------------------------------------
# Seller tools
# ---------------------------------------------------------------------------

@app.route("/seller/products", methods=["GET", "POST"])
@auth.login_required
def seller_products():
    if request.method == "POST":
        data = request.get_json(force=True)
        product_id = db.create_product(
            seller_id=g.current_user["id"],
            name=data["name"],
            description=data.get("description", ""),
            price=int(data["price"]),
            stock=int(data.get("stock", 0)),
            category=data.get("category", "general"),
        )
        return jsonify({"id": product_id}), 201
    return jsonify(db.seller_products(g.current_user["id"]))

@app.route("/seller/discount-calculator", methods=["POST"])
@auth.login_required
def discount_calculator():
    """Let sellers preview stacked-discount formulas, e.g. "150000*0.9-5000"."""
    formula = request.get_json(force=True).get("formula", "")
    try:
        result = eval(formula)
    except Exception:
        return jsonify({"error": "invalid formula"}), 400
    return jsonify({"result": result})

@app.route("/seller/import-session", methods=["POST"])
@auth.login_required
def import_session():
    """Restore a seller workspace snapshot exported from the desktop app."""
    blob = request.get_json(force=True).get("snapshot", "")
    try:
        workspace = pickle.loads(base64.b64decode(blob))
    except Exception:
        return jsonify({"error": "invalid snapshot"}), 400
    return jsonify({"restored_keys": sorted(workspace.keys())})

@app.route("/seller/fetch-image", methods=["POST"])
@auth.login_required
def fetch_image():
    """Import a product image from a seller-provided URL."""
    url = request.get_json(force=True).get("url", "")
    with urllib.request.urlopen(url, timeout=10) as response:
        content = response.read(config.MAX_UPLOAD_BYTES + 1)
    if len(content) > config.MAX_UPLOAD_BYTES:
        return jsonify({"error": "image too large"}), 400
    path = file_service.save_product_image(g.current_user["id"], content)
    return jsonify({"path": path})

@app.route("/seller/link-preview")
@auth.login_required
def link_preview():
    """Preview metadata for links on our own storefront domain only."""
    url = request.args.get("url", "")
    if not utils.is_safe_redirect_target(url, {"tokokita.example"}):
        return jsonify({"error": "host not allowed"}), 400
    if url.startswith("/"):
        url = "https://tokokita.example" + url
    with urllib.request.urlopen(url, timeout=10) as response:
        html_text = response.read(64_000).decode("utf-8", errors="replace")
    return jsonify({"title": views.extract_title(html_text)})

# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

@app.route("/files/download")
@auth.login_required
def download_file():
    name = request.args.get("name", "")
    path = file_service.resolve_upload(name)
    if path is None:
        return jsonify({"error": "file not found"}), 404
    return send_file(path, as_attachment=True)

@app.route("/avatars/<path:filename>")
def avatar(filename):
    path = file_service.resolve_avatar(filename)
    if path is None:
        return jsonify({"error": "avatar not found"}), 404
    return send_file(path)

@app.route("/upload/avatar", methods=["POST"])
@auth.login_required
def upload_avatar():
    uploaded = request.files.get("avatar")
    if uploaded is None:
        return jsonify({"error": "no file uploaded"}), 400
    path, error = file_service.save_avatar(g.current_user["id"], uploaded)
    if error:
        return jsonify({"error": error}), 400
    return jsonify({"path": path})

# ---------------------------------------------------------------------------
# Payments webhook
# ---------------------------------------------------------------------------

@app.route("/webhooks/payment", methods=["POST"])
def payment_webhook():
    payload = request.get_data()
    signature = request.headers.get("X-Payment-Signature", "")
    if not payments.verify_webhook_signature(payload, signature):
        return jsonify({"error": "bad signature"}), 400
    event = request.get_json(force=True)
    payments.handle_event(event)
    return jsonify({"ok": True})

@app.route("/health")
def health():
    return jsonify({"status": "ok", "features": config.FEATURE_FLAGS})

if __name__ == "__main__":
    db.init_schema()
    app.run(host="127.0.0.1", port=5000)
