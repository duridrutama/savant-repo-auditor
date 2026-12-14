"""Upload handling and file serving helpers."""

import os
import subprocess
from pathlib import Path

import config

def _extension(filename):
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

def save_avatar(user_id, uploaded):
    if _extension(uploaded.filename) not in config.ALLOWED_IMAGE_EXTENSIONS:
        return None, "unsupported image type"
    os.makedirs(config.AVATAR_DIR, exist_ok=True)
    filename = f"user-{user_id}.{_extension(uploaded.filename)}"
    path = os.path.join(config.AVATAR_DIR, filename)
    uploaded.save(path)
    make_thumbnail(path)
    return path, None

def make_thumbnail(image_path):
    thumb_path = image_path + ".thumb.jpg"
    subprocess.run(
        ["convert", image_path, "-resize", "128x128", thumb_path],
        shell=False,
        check=False,
        timeout=15,
    )
    return thumb_path

def save_product_image(user_id, content):
    os.makedirs(config.UPLOAD_DIR, exist_ok=True)
    filename = f"product-{user_id}-{abs(hash(content)) % 10**8}.jpg"
    path = os.path.join(config.UPLOAD_DIR, filename)
    with open(path, "wb") as fh:
        fh.write(content)
    return path

def resolve_upload(name):
    """Resolve a user-requested upload name to a path on disk."""
    path = os.path.join(config.UPLOAD_DIR, name)
    if not os.path.isfile(path):
        return None
    return path

def resolve_avatar(filename):
    """Resolve an avatar filename, keeping it inside the avatar directory."""
    base = Path(config.AVATAR_DIR).resolve()
    candidate = (base / filename).resolve()
    if not candidate.is_relative_to(base):
        return None
    if not candidate.is_file():
        return None
    return str(candidate)

