"""Configuration settings and LAN host discovery for IntraSocial."""

from __future__ import annotations

import os
import secrets
import socket
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("INTRASOCIAL_DATA_DIR", str(BASE_DIR / "data")))
DB_PATH = Path(os.getenv("INTRASOCIAL_DB_PATH", str(DATA_DIR / "intrasocial.db")))
SECRET_FILE = DATA_DIR / ".token_secret"

API_HOST = os.getenv("INTRASOCIAL_API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("INTRASOCIAL_API_PORT", "8000"))
UI_HOST = os.getenv("INTRASOCIAL_UI_HOST", "0.0.0.0")
UI_PORT = int(os.getenv("INTRASOCIAL_UI_PORT", "8501"))
API_BASE_URL = os.getenv("INTRASOCIAL_API_URL", f"http://127.0.0.1:{API_PORT}")
TOKEN_TTL_SECONDS = int(os.getenv("INTRASOCIAL_TOKEN_TTL", "86400"))


def ensure_data_dir() -> Path:
    """Create the runtime data directory if it does not exist."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return DATA_DIR


def get_token_secret() -> str:
    """Return a persistent HMAC signing secret for session tokens."""
    env_secret = os.getenv("INTRASOCIAL_TOKEN_SECRET")
    if env_secret:
        return env_secret

    ensure_data_dir()
    if SECRET_FILE.exists():
        secret = SECRET_FILE.read_text(encoding="utf-8").strip()
        if len(secret) >= 32:
            return secret

    secret = secrets.token_hex(32)
    SECRET_FILE.write_text(secret, encoding="utf-8")
    return secret


def get_lan_ip() -> str:
    """Detect the active LAN IPv4 address for local network access."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()

    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        if hostname_ip and not hostname_ip.startswith("127."):
            return hostname_ip
    except OSError:
        pass

    return "127.0.0.1"
