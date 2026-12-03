"""
DropFlow — configuration and security constants.

Everything tunable lives here so `main.py` stays focused on behaviour and
`index.html` stays focused on the interface. Values can be overridden with
environment variables (see the names in each section).

Security note: if DROPFLOW_SECRET_KEY is not supplied an ephemeral key is
generated at process start. That is fine for a single dev run but *must* be
set explicitly in production so TURN credentials and any signed material
stay valid across restarts.
"""

from __future__ import annotations

import os
import secrets

# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------
APP_NAME = "DropFlow"
APP_VERSION = "1.0.0"
APP_TAGLINE = "Transfer files instantly. No setup. No signup."
APP_AUTHORS = "Made by DK, JK & SS"

# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
HOST = os.getenv("DROPFLOW_HOST", "0.0.0.0")
PORT = int(os.getenv("DROPFLOW_PORT", "8000"))
SSL_KEYFILE = os.getenv("DROPFLOW_SSL_KEYFILE", "key.pem")
SSL_CERTFILE = os.getenv("DROPFLOW_SSL_CERTFILE", "cert.pem")

# ---------------------------------------------------------------------------
# Security
# ---------------------------------------------------------------------------
# Used for HMAC-signed TURN credentials. Set this in production.
SECRET_KEY = os.getenv("DROPFLOW_SECRET_KEY") or secrets.token_urlsafe(48)

# Sliding-window rate limits (requests per client IP per 60 seconds).
RATE_LIMIT_WS_PER_MIN = int(os.getenv("DROPFLOW_RATE_WS", "30"))
RATE_LIMIT_API_PER_MIN = int(os.getenv("DROPFLOW_RATE_API", "90"))
RATE_LIMIT_PAIR_PER_MIN = int(os.getenv("DROPFLOW_RATE_PAIR", "12"))

# Reject WebSocket frames larger than this (bytes). SDP/ICE are small.
MAX_WS_MESSAGE_BYTES = int(os.getenv("DROPFLOW_MAX_WS_BYTES", str(256 * 1024)))

# Reject transfers whose advertised size exceeds this (defence in depth; the
# browser also enforces MAX_FILE_SIZE before sending).
MAX_FILE_SIZE = int(os.getenv("DROPFLOW_MAX_FILE_SIZE", str(2 * 1024**3)))
MAX_FILES_PER_TRANSFER = int(os.getenv("DROPFLOW_MAX_FILES", "100"))
MAX_TEXT_LENGTH = int(os.getenv("DROPFLOW_MAX_TEXT", str(64 * 1024)))

# ---------------------------------------------------------------------------
# Lifecycle / capacity
# ---------------------------------------------------------------------------
ROOM_TTL_SECONDS = int(os.getenv("DROPFLOW_ROOM_TTL", "1800"))
PAIR_CODE_TTL_SECONDS = int(os.getenv("DROPFLOW_PAIR_TTL", "300"))
CLEANUP_INTERVAL_SECONDS = int(os.getenv("DROPFLOW_CLEANUP_INTERVAL", "30"))
STALE_CLIENT_SECONDS = int(os.getenv("DROPFLOW_STALE_CLIENT", "120"))
MAX_CLIENTS = int(os.getenv("DROPFLOW_MAX_CLIENTS", "500"))
MAX_ROOM_SIZE = int(os.getenv("DROPFLOW_MAX_ROOM_SIZE", "50"))

# ---------------------------------------------------------------------------
# ICE / TURN
# ---------------------------------------------------------------------------
STUN_URLS = [
    url.strip()
    for url in os.getenv(
        "DROPFLOW_STUN_URLS", "stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302"
    ).split(",")
    if url.strip()
]

# For coturn's REST API credential scheme:
#   DROPFLOW_TURN_URLS=turn:turn.example.com:3478
#   DROPFLOW_TURN_SECRET=<shared secret from turnserver.conf static-auth-secret>
TURN_URLS = [
    url.strip()
    for url in os.getenv("DROPFLOW_TURN_URLS", "").split(",")
    if url.strip()
]
TURN_SECRET = os.getenv("DROPFLOW_TURN_SECRET", "")
TURN_TTL_SECONDS = int(os.getenv("DROPFLOW_TURN_TTL", "3600"))

# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------
# The app is a single self-contained page, so inline script/style are allowed.
# Everything else is locked to same-origin. `blob:`/`data:` are required for
# file previews and generated QR codes.
CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "media-src 'self' data: blob:; "
    "font-src 'self'; "
    "connect-src 'self' ws: wss:; "
    "worker-src 'self' blob:; "
    "manifest-src 'self'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'"
)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": CSP,
}
