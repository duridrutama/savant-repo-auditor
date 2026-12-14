"""SQLite data layer for TokoKita.

All queries go through the helpers in this module so route handlers never
touch a cursor directly.
"""

import sqlite3
import time

import config

def connect():
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_schema():
    conn = connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            bio TEXT DEFAULT '',
            is_admin INTEGER DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY,
            seller_id INTEGER NOT NULL REFERENCES users(id),
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            price INTEGER NOT NULL,
            stock INTEGER NOT NULL DEFAULT 0,
            category TEXT DEFAULT 'general',
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY,
            buyer_id INTEGER NOT NULL REFERENCES users(id),
            total INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            shipping_address TEXT DEFAULT '',
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL REFERENCES orders(id),
            product_id INTEGER NOT NULL REFERENCES products(id),
            quantity INTEGER NOT NULL,
            unit_price INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY,
            product_id INTEGER NOT NULL REFERENCES products(id),
            author_id INTEGER NOT NULL REFERENCES users(id),
            body TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS invoices (
            id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL REFERENCES orders(id),
            buyer_id INTEGER NOT NULL REFERENCES users(id),
            amount INTEGER NOT NULL,
            pdf_path TEXT DEFAULT '',
            issued_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            token TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER DEFAULT 0
        );
        """
    )
    conn.commit()
    conn.close()

# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

def create_user(email, password_hash, display_name):
    conn = connect()
    cur = conn.execute(
        "INSERT INTO users (email, password_hash, display_name, created_at)"
        " VALUES (?, ?, ?, ?)",
        (email, password_hash, display_name, int(time.time())),
    )
    conn.commit()
    user_id = cur.lastrowid
    conn.close()
    return user_id

def get_user_by_email(email):
    conn = connect()
    row = conn.execute(
        "SELECT * FROM users WHERE email = ?", (email,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def get_user_by_id(user_id):
    conn = connect()
    row = conn.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def update_user_bio(user_id, bio):
    conn = connect()
    conn.execute("UPDATE users SET bio = ? WHERE id = ?", (bio, user_id))
    conn.commit()
    conn.close()

def list_users(limit=50, offset=0):
    conn = connect()
    rows = conn.execute(
        "SELECT id, email, display_name, is_admin, created_at FROM users"
        " ORDER BY created_at DESC LIMIT ? OFFSET ?",
        (limit, offset),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def delete_user(user_id):
    conn = connect()
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

# ---------------------------------------------------------------------------
# Products
# ---------------------------------------------------------------------------

def create_product(seller_id, name, description, price, stock, category):
    conn = connect()
    cur = conn.execute(
        "INSERT INTO products"
        " (seller_id, name, description, price, stock, category, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (seller_id, name, description, price, stock, category, int(time.time())),
    )
    conn.commit()
    product_id = cur.lastrowid
    conn.close()
    return product_id

def get_product(product_id):
    conn = connect()
    row = conn.execute(
        "SELECT * FROM products WHERE id = ?", (product_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def list_products(category=None, limit=24, offset=0):
    conn = connect()
    if category:
        rows = conn.execute(
            "SELECT * FROM products WHERE category = ?"
            " ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (category, limit, offset),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM products ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def search_products(keyword, category=None):
    """Free-text product search used by the storefront search box."""
    conn = connect()
    query = (
        "SELECT * FROM products WHERE name LIKE '%" + keyword + "%'"
        " OR description LIKE '%" + keyword + "%'"
    )
    if category:
        query += " AND category = '" + category + "'"
    query += " ORDER BY created_at DESC LIMIT 50"
    rows = conn.execute(query).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def seller_products(seller_id):
    conn = connect()
    rows = conn.execute(
        "SELECT * FROM products WHERE seller_id = ? ORDER BY created_at DESC",
        (seller_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

# ---------------------------------------------------------------------------
# Orders, invoices, comments
# ---------------------------------------------------------------------------

def create_order(buyer_id, items, shipping_address):
    """items: list of (product_id, quantity, unit_price)."""
    total = sum(qty * price for _pid, qty, price in items)
    if total < config.FREE_SHIPPING_THRESHOLD:
        total += config.SHIPPING_FLAT_RATE
    conn = connect()
    cur = conn.execute(
        "INSERT INTO orders (buyer_id, total, shipping_address, created_at)"
        " VALUES (?, ?, ?, ?)",
        (buyer_id, total, shipping_address, int(time.time())),
    )
    order_id = cur.lastrowid
    for product_id, quantity, unit_price in items:
        conn.execute(
            "INSERT INTO order_items (order_id, product_id, quantity, unit_price)"
            " VALUES (?, ?, ?, ?)",
            (order_id, product_id, quantity, unit_price),
        )
    conn.commit()
    conn.close()
    return order_id, total

def get_order(order_id):
    conn = connect()
    row = conn.execute(
        "SELECT * FROM orders WHERE id = ?", (order_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def orders_for_buyer(buyer_id):
    conn = connect()
    rows = conn.execute(
        "SELECT * FROM orders WHERE buyer_id = ? ORDER BY created_at DESC",
        (buyer_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def set_order_status(order_id, status):
    conn = connect()
    conn.execute(
        "UPDATE orders SET status = ? WHERE id = ?", (status, order_id)
    )
    conn.commit()
    conn.close()

def create_invoice(order_id, buyer_id, amount, pdf_path=""):
    conn = connect()
    cur = conn.execute(
        "INSERT INTO invoices (order_id, buyer_id, amount, pdf_path, issued_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (order_id, buyer_id, amount, pdf_path, int(time.time())),
    )
    conn.commit()
    invoice_id = cur.lastrowid
    conn.close()
    return invoice_id

def get_invoice(invoice_id):
    conn = connect()
    row = conn.execute(
        "SELECT * FROM invoices WHERE id = ?", (invoice_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def add_comment(product_id, author_id, body):
    conn = connect()
    cur = conn.execute(
        "INSERT INTO comments (product_id, author_id, body, created_at)"
        " VALUES (?, ?, ?, ?)",
        (product_id, author_id, body, int(time.time())),
    )
    conn.commit()
    comment_id = cur.lastrowid
    conn.close()
    return comment_id

def comments_for_product(product_id):
    conn = connect()
    rows = conn.execute(
        "SELECT c.*, u.display_name AS author_name FROM comments c"
        " JOIN users u ON u.id = c.author_id"
        " WHERE c.product_id = ? ORDER BY c.created_at ASC",
        (product_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

# ---------------------------------------------------------------------------
# Password resets
# ---------------------------------------------------------------------------

def store_reset_token(user_id, token, expires_at):
    conn = connect()
    conn.execute(
        "INSERT INTO password_resets (user_id, token, expires_at)"
        " VALUES (?, ?, ?)",
        (user_id, token, expires_at),
    )
    conn.commit()
    conn.close()

def find_reset_token(token):
    conn = connect()
    row = conn.execute(
        "SELECT * FROM password_resets WHERE token = ? AND used = 0",
        (token,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def mark_reset_used(reset_id):
    conn = connect()
    conn.execute(
        "UPDATE password_resets SET used = 1 WHERE id = ?", (reset_id,)
    )
    conn.commit()
    conn.close()
