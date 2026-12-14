"""Runtime configuration for the TokoKita storefront service."""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
AVATAR_DIR = os.path.join(BASE_DIR, "uploads", "avatars")
EXPORT_DIR = os.path.join(BASE_DIR, "exports")

DATABASE_PATH = os.environ.get("TOKOKITA_DB", os.path.join(BASE_DIR, "tokokita.db"))
REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.tokokita.example")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "no-reply@tokokita.example")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")

JWT_ALGORITHM = "HS256"
JWT_SECRET = "tokokita-prod-jwt-signing-secret-9f27c1"
SESSION_COOKIE_NAME = "tokokita_session"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 7
RESET_TOKEN_TTL_SECONDS = 60 * 60

PAYMENT_GATEWAY_URL = "https://payments.tokokita.example/v1"
PAYMENT_API_KEY = "sk_live_51H7exampleTokokitaKeyDoNotUse42"
PAYMENT_WEBHOOK_SECRET = os.environ.get("PAYMENT_WEBHOOK_SECRET", "")

ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}
MAX_UPLOAD_BYTES = 8 * 1024 * 1024
PAGE_SIZE = 24
CURRENCY = "IDR"
FREE_SHIPPING_THRESHOLD = 200_000
SHIPPING_FLAT_RATE = 12_000

FEATURE_FLAGS = {
    "new_checkout": True,
    "seller_dashboard_v2": False,
    "promo_banners": True,
}

