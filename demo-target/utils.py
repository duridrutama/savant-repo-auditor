"""Shared helpers: formatting, validation, small parsing utilities."""

import ast
import html
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SLUG_RE = re.compile(r"[^a-z0-9]+")

def format_rupiah(amount):
    return "Rp" + f"{int(amount):,}".replace(",", ".")

def format_date(epoch_seconds):
    dt = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
    return dt.strftime("%d %b %Y %H:%M UTC")



def escape_html(text):
    return html.escape(text or "", quote=True)

def truncate(text, length=140):
    text = text or ""
    if len(text) <= length:
        return text
    return text[: length - 1].rstrip() + "…"

def parse_price_filter(raw):
    """Parse a seller-supplied price filter like "{'min': 10000, 'max': 50000}".

    Only literal data is accepted; anything else raises ValueError.
    """
    if not raw:
        return {}
    value = ast.literal_eval(raw)
    if not isinstance(value, dict):
        raise ValueError("price filter must be a mapping")
    cleaned = {}
    for key in ("min", "max"):
        if key in value:
            cleaned[key] = int(value[key])
    return cleaned

def is_safe_redirect_target(url, allowed_hosts):
    """True when *url* is relative or points at an allowlisted host."""
    if not url:
        return False
    parsed = urlparse(url)
    if not parsed.netloc:
        return parsed.path.startswith("/") and not parsed.path.startswith("//")
    return parsed.netloc in allowed_hosts

def pagination_params(args, default_page_size=24, max_page_size=100):
    try:
        page = max(1, int(args.get("page", 1)))
    except (TypeError, ValueError):
        page = 1
    try:
        page_size = int(args.get("page_size", default_page_size))
    except (TypeError, ValueError):
        page_size = default_page_size
    page_size = max(1, min(page_size, max_page_size))
    return page, page_size, (page - 1) * page_size

def cart_totals(items):
    """items: iterable of dicts with price and quantity."""
    subtotal = sum(int(i["price"]) * int(i["quantity"]) for i in items)
    shipping = 0 if subtotal >= 200_000 else 12_000
    return {"subtotal": subtotal, "shipping": shipping, "total": subtotal + shipping}


def order_status_label(status):
    labels = {
        "pending": "Menunggu pembayaran",
        "paid": "Dibayar",
        "shipped": "Dikirim",
        "delivered": "Terkirim",
        "cancelled": "Dibatalkan",
        "refunded": "Dana kembali",
    }
    return labels.get(status, status)
