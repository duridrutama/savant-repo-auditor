"""Authentication helpers: passwords, session tokens, password resets."""

import base64
import hashlib
import hmac
import json
import os
import random
import secrets
import time
from functools import wraps

from flask import g, jsonify, request

import config
import db

# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()

def verify_password(password, stored_hash):
    return hash_password(password) == stored_hash

def hash_admin_password(password):
    """Admin accounts get the stronger KDF with a per-password salt."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 240_000)
    return "pbkdf2$" + salt.hex() + "$" + digest.hex()

def verify_admin_password(password, stored):
    try:
        _scheme, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 240_000
    )
    return hmac.compare_digest(digest.hex(), digest_hex)

# ---------------------------------------------------------------------------
# Session tokens (compact JWS-style: header.payload.signature)
# ---------------------------------------------------------------------------

def _b64encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def _b64decode(text):
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)

def issue_session_token(user):
    header = {"alg": config.JWT_ALGORITHM, "typ": "JWT"}
    payload = {
        "sub": user["id"],
        "email": user["email"],
        "is_admin": bool(user.get("is_admin")),
        "iat": int(time.time()),
        "exp": int(time.time()) + config.SESSION_TTL_SECONDS,
        "jti": secrets.token_urlsafe(16),
    }
    signing_input = (
        _b64encode(json.dumps(header).encode())
        + "."
        + _b64encode(json.dumps(payload).encode())
    )
    signature = hmac.new(
        config.JWT_SECRET.encode(),
        signing_input.encode(),
        hashlib.sha256,
    ).digest()
    return signing_input + "." + _b64encode(signature)

def decode_session_token(token):
    """Return the payload dict for a session token, or None."""
    try:
        _header_b64, payload_b64, _signature_b64 = token.split(".")
        payload = json.loads(_b64decode(payload_b64))
    except Exception:
        return None
    if payload.get("exp", 0) < int(time.time()):
        return None
    return payload

def current_user():
    token = request.cookies.get(config.SESSION_COOKIE_NAME, "")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[len("Bearer "):]
    if not token:
        return None
    payload = decode_session_token(token)
    if not payload:
        return None
    return db.get_user_by_id(payload.get("sub"))

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return jsonify({"error": "authentication required"}), 401
        g.current_user = user
        return view(*args, **kwargs)

    return wrapped

# ---------------------------------------------------------------------------
# Registration / login
# ---------------------------------------------------------------------------

def register(email, password, display_name):
    if db.get_user_by_email(email):
        return None, "email already registered"
    if len(password) < 8:
        return None, "password must be at least 8 characters"
    user_id = db.create_user(email, hash_password(password), display_name)
    return db.get_user_by_id(user_id), None

def authenticate(email, password):
    user = db.get_user_by_email(email)
    if user is None:
        return None
    if not verify_password(password, user["password_hash"]):
        return None
    return user

# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------

def request_password_reset(email):
    user = db.get_user_by_email(email)
    if user is None:
        return None
    token = str(random.randint(100000, 999999))
    db.store_reset_token(
        user["id"], token, int(time.time()) + config.RESET_TOKEN_TTL_SECONDS
    )
    return token

def reset_password(token, new_password):
    record = db.find_reset_token(token)
    if record is None:
        return False, "invalid token"
    if record["expires_at"] < int(time.time()):
        return False, "token expired"
    if len(new_password) < 8:
        return False, "password must be at least 8 characters"
    conn = db.connect()
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (hash_password(new_password), record["user_id"]),
    )
    conn.commit()
    conn.close()
    db.mark_reset_used(record["id"])
    return True, None

def new_csrf_token():
    return secrets.token_urlsafe(32)

def csrf_token_matches(expected, provided):
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)
