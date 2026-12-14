"""Server-side HTML rendering for the storefront pages."""

import re

import utils

def _layout(title, body, user):
    account_link = (
        f'<a href="/profile/{user["id"]}">{utils.escape_html(user["display_name"])}</a>'
        if user else '<a href="/login">Masuk</a>'
    )
    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <title>{utils.escape_html(title)} — TokoKita</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <header>
    <a class="brand" href="/">TokoKita</a>
    <form action="/search" method="get">
      <input name="q" placeholder="Cari produk…">
      <button type="submit">Cari</button>
    </form>
    <nav><a href="/products">Produk</a> <a href="/cart">Keranjang</a> {account_link}</nav>
  </header>
  <main>{body}</main>
  <div id="welcome-banner"></div>
  <script src="/static/app.js"></script>
</body>
</html>"""

def _product_card(product):
    return f"""
    <article class="product-card">
      <h3><a href="/products/{product['id']}">{utils.escape_html(product['name'])}</a></h3>
      <p>{utils.escape_html(utils.truncate(product['description']))}</p>
      <p class="price">{utils.format_rupiah(product['price'])}</p>
      <p class="stock">Stok: {product['stock']}</p>
    </article>"""

def home_page(products, user):
    cards = "\n".join(_product_card(p) for p in products)
    body = f"<h1>Produk terbaru</h1><section class='grid'>{cards}</section>"
    return _layout("Beranda", body, user)

def product_list_page(products, page, user):
    cards = "\n".join(_product_card(p) for p in products)
    body = (
        f"<h1>Semua produk</h1><section class='grid'>{cards}</section>"
        f"<p>Halaman {page}</p>"
    )
    return _layout("Produk", body, user)

def search_page(heading_html, results, user):
    cards = "\n".join(_product_card(p) for p in results)
    if not results:
        cards = "<p>Tidak ada produk yang cocok.</p>"
    body = heading_html + f"<section class='grid'>{cards}</section>"
    return _layout("Pencarian", body, user)

def product_page(product, comments, user):
    comment_items = []
    for comment in comments:
        comment_items.append(
            "<li class='comment'>"
            f"<strong>{utils.escape_html(comment['author_name'])}</strong> "
            f"<time>{utils.format_date(comment['created_at'])}</time>"
            f"<div class='comment-body'>{comment['body']}</div>"
            "</li>"
        )
    body = f"""
    <h1>{utils.escape_html(product['name'])}</h1>
    <p>{utils.escape_html(product['description'])}</p>
    <p class="price">{utils.format_rupiah(product['price'])}</p>
    <p>Stok: {product['stock']} · Kategori: {utils.escape_html(product['category'])}</p>
    <h2>Komentar</h2>
    <ul class="comments">{''.join(comment_items)}</ul>
    <form action="/products/{product['id']}/comments" method="post">
      <textarea name="body" rows="3" placeholder="Tulis komentar…"></textarea>
      <button type="submit">Kirim</button>
    </form>"""
    return _layout(product["name"], body, user)

def profile_page(safe_name, safe_bio, user):
    body = f"""
    <h1>{safe_name}</h1>
    <p class="bio">{safe_bio}</p>
    <p>Bergabung {utils.format_date(user['created_at'])}</p>"""
    return _layout(user["display_name"], body, user)

def cart_page(user):
    body = """
    <h1>Keranjang</h1>
    <div id="cart-items"></div>
    <p id="cart-total"></p>
    <button id="checkout-button">Checkout</button>"""
    return _layout("Keranjang", body, user)

def orders_page(orders, user):
    rows = []
    for order in orders:
        rows.append(
            f"<li><a href='/orders/{order['id']}'>Pesanan #{order['id']}</a> — "
            f"{utils.format_rupiah(order['total'])} — "
            f"{utils.escape_html(utils.order_status_label(order['status']))}</li>"
        )
    body = "<h1>Pesanan saya</h1><ul>" + "".join(rows) + "</ul>"
    return _layout("Pesanan", body, user)

def order_page(order, user):
    body = f"""
    <h1>Pesanan #{order['id']}</h1>
    <p>Total: {utils.format_rupiah(order['total'])}</p>
    <p>Status: {utils.escape_html(utils.order_status_label(order['status']))}</p>
    <p>Alamat: {utils.escape_html(order['shipping_address'])}</p>
    <p>Dibuat {utils.format_date(order['created_at'])}</p>"""
    return _layout(f"Pesanan #{order['id']}", body, user)

def invoice_page(invoice, user):
    body = f"""
    <h1>Invoice #{invoice['id']}</h1>
    <p>Pesanan: #{invoice['order_id']}</p>
    <p>Jumlah: {utils.format_rupiah(invoice['amount'])}</p>
    <p>Diterbitkan {utils.format_date(invoice['issued_at'])}</p>
    <a href="/invoices/{invoice['id']}/download">Unduh PDF</a>"""
    return _layout(f"Invoice #{invoice['id']}", body, user)

def extract_title(html_text):
    match = re.search(r"<title>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:200]
