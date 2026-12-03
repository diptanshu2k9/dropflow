"""
DropFlow — WebRTC signaling server.

This process never sees file contents. It only relays WebRTC signaling
(offer / answer / ICE) between browsers, brokers 6-digit pairing codes,
tracks ephemeral public rooms and hands out time-limited TURN credentials.

Run:
    python main.py
    # or
    uvicorn main:app --ssl-keyfile=key.pem --ssl-certfile=cert.pem
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import string
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

import config

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("dropflow")

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"

TRUST_PROXY = os.getenv("DROPFLOW_TRUST_PROXY", "0").lower() in {"1", "true", "yes"}


# ---------------------------------------------------------------------------
# In-memory state (no database, by design)
# ---------------------------------------------------------------------------


@dataclass
class Client:
    client_id: str
    ws: WebSocket
    name: str
    ip: str
    room: str | None = None
    pair_hashes: set[str] = field(default_factory=set)
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


CLIENTS: dict[str, Client] = {}
PAIR_CODES: dict[str, dict] = {}
ROOMS: dict[str, float] = {}  # room code -> created_at


class RateLimiter:
    """Tiny sliding-window limiter keyed by '<scope>:<ip>'."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def allow(self, key: str, limit: int, window: float = 60.0) -> bool:
        now = time.monotonic()
        async with self._lock:
            bucket = self._hits[key]
            while bucket and now - bucket[0] > window:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


limiter = RateLimiter()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def client_ip(conn: Request | WebSocket) -> str:
    if TRUST_PROXY:
        forwarded = conn.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    client = getattr(conn, "client", None)
    return client.host if client else "0.0.0.0"


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def sanitize_id(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("clientId must be a string")
    value = value.strip()
    if not 8 <= len(value) <= 64:
        raise ValueError("clientId length")
    if not all(ch.isalnum() or ch in "-_" for ch in value):
        raise ValueError("clientId charset")
    return value


def sanitize_name(value: object) -> str:
    if not isinstance(value, str):
        return "Anonymous"
    cleaned = " ".join(value.split())[:32]
    return cleaned or "Anonymous"


def sanitize_room(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    code = value.strip().upper()
    if len(code) != 5 or not code.isalpha():
        return None
    return code


def sanitize_hashes(value: object) -> set[str]:
    if not isinstance(value, list):
        return set()
    out: set[str] = set()
    for item in value[:50]:
        if isinstance(item, str):
            candidate = item.strip().lower()
            if len(candidate) == 64 and all(ch in "0123456789abcdef" for ch in candidate):
                out.add(candidate)
    return out


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def peer_payload(client: Client) -> dict:
    return {"id": client.client_id, "name": client.name}


def visible_peers(client: Client) -> list[Client]:
    """A peer is visible if it shares a room, a pairing secret, or a network."""
    result: list[Client] = []
    client_private = is_private_ip(client.ip)
    for other in CLIENTS.values():
        if other.client_id == client.client_id:
            continue
        if client.room and other.room == client.room:
            result.append(other)
        elif client.pair_hashes and (client.pair_hashes & other.pair_hashes):
            result.append(other)
        elif client_private and is_private_ip(other.ip):
            result.append(other)
        elif client.ip == other.ip:
            result.append(other)
    return result


async def send_json(client: Client, payload: dict) -> None:
    try:
        async with client.send_lock:
            await client.ws.send_text(json.dumps(payload))
    except Exception:
        # Peer vanished mid-send; the receive loop will clean it up.
        pass


async def refresh_all_peers() -> None:
    for client in list(CLIENTS.values()):
        peers = []
        for other in visible_peers(client):
            payload = peer_payload(other)
            payload["paired"] = bool(client.pair_hashes and (client.pair_hashes & other.pair_hashes))
            payload["room"] = other.room
            peers.append(payload)
        await send_json(client, {"type": "peers", "peers": peers})


def generate_pair_code() -> str:
    for _ in range(1000):
        code = f"{secrets.randbelow(1_000_000):06d}"
        if code not in PAIR_CODES:
            return code
    raise HTTPException(status_code=503, detail="Could not allocate pairing code")


def generate_room_code() -> str:
    alphabet = string.ascii_uppercase
    for _ in range(1000):
        code = "".join(secrets.choice(alphabet) for _ in range(5))
        if code not in ROOMS:
            return code
    raise HTTPException(status_code=503, detail="Could not allocate room code")


def build_ice_servers(client_id: str) -> list[dict]:
    servers: list[dict] = []
    if config.STUN_URLS:
        servers.append({"urls": config.STUN_URLS})
    if config.TURN_URLS and config.TURN_SECRET:
        username = f"{int(time.time()) + config.TURN_TTL_SECONDS}:{client_id}"
        digest = hmac.new(
            config.TURN_SECRET.encode("utf-8"), username.encode("utf-8"), hashlib.sha1
        ).digest()
        servers.append(
            {
                "urls": config.TURN_URLS,
                "username": username,
                "credential": base64.b64encode(digest).decode("ascii"),
            }
        )
    return servers


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class PairCreateRequest(BaseModel):
    clientId: str = Field(min_length=8, max_length=64)


class PairClaimRequest(BaseModel):
    clientId: str = Field(min_length=8, max_length=64)
    code: str = Field(min_length=6, max_length=6)


# ---------------------------------------------------------------------------
# Background cleanup
# ---------------------------------------------------------------------------


async def cleanup_loop() -> None:
    while True:
        await asyncio.sleep(config.CLEANUP_INTERVAL_SECONDS)
        now = time.time()

        for code in list(PAIR_CODES):
            if now - PAIR_CODES[code]["created"] > config.PAIR_CODE_TTL_SECONDS:
                PAIR_CODES.pop(code, None)

        for code in list(ROOMS):
            in_use = any(client.room == code for client in CLIENTS.values())
            if not in_use and now - ROOMS[code] > config.ROOM_TTL_SECONDS:
                ROOMS.pop(code, None)

        for client in list(CLIENTS.values()):
            if now - client.last_seen > config.STALE_CLIENT_SECONDS:
                try:
                    await client.ws.close(code=4408)
                except Exception:
                    pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    task = asyncio.create_task(cleanup_loop())
    logger.info("%s %s listening on %s:%s", config.APP_NAME, config.APP_VERSION, config.HOST, config.PORT)
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title=config.APP_NAME,
    version=config.APP_VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for key, value in config.SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme)
    if scheme == "https":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


@app.middleware("http")
async def api_rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        ip = client_ip(request)
        if not await limiter.allow(f"api:{ip}", config.RATE_LIMIT_API_PER_MIN):
            return JSONResponse({"detail": "Too many requests"}, status_code=429)
    return await call_next(request)


# ---------------------------------------------------------------------------
# HTTP routes
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    try:
        return HTMLResponse(INDEX_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return HTMLResponse("<h1>DropFlow</h1><p>index.html is missing.</p>", status_code=500)


@app.get("/healthz")
async def healthz() -> dict:
    return {
        "status": "ok",
        "app": config.APP_NAME,
        "version": config.APP_VERSION,
        "clients": len(CLIENTS),
        "rooms": len(ROOMS),
    }


@app.get("/api/config")
async def get_config(clientId: str = "") -> dict:
    safe_id = clientId if clientId and len(clientId) <= 64 else "anonymous"
    return {
        "name": config.APP_NAME,
        "version": config.APP_VERSION,
        "tagline": config.APP_TAGLINE,
        "authors": config.APP_AUTHORS,
        "maxFileSize": config.MAX_FILE_SIZE,
        "maxFiles": config.MAX_FILES_PER_TRANSFER,
        "maxTextLength": config.MAX_TEXT_LENGTH,
        "roomTtl": config.ROOM_TTL_SECONDS,
        "iceServers": build_ice_servers(safe_id),
    }


@app.post("/api/pair/create")
async def pair_create(payload: PairCreateRequest, request: Request) -> dict:
    ip = client_ip(request)
    if not await limiter.allow(f"pair:{ip}", config.RATE_LIMIT_PAIR_PER_MIN):
        raise HTTPException(status_code=429, detail="Too many pairing attempts")

    try:
        owner_id = sanitize_id(payload.clientId)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    code = generate_pair_code()
    PAIR_CODES[code] = {
        "owner": owner_id,
        "secret": secrets.token_urlsafe(24),
        "created": time.time(),
        "used": False,
    }
    return {"code": code, "expiresIn": config.PAIR_CODE_TTL_SECONDS}


@app.post("/api/pair/claim")
async def pair_claim(payload: PairClaimRequest, request: Request) -> dict:
    ip = client_ip(request)
    if not await limiter.allow(f"pair:{ip}", config.RATE_LIMIT_PAIR_PER_MIN):
        raise HTTPException(status_code=429, detail="Too many pairing attempts")

    try:
        claimer_id = sanitize_id(payload.clientId)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    entry = PAIR_CODES.get(payload.code)
    if entry is None or entry["used"] or time.time() - entry["created"] > config.PAIR_CODE_TTL_SECONDS:
        raise HTTPException(status_code=404, detail="Invalid or expired pairing code")

    entry["used"] = True
    secret = entry["secret"]
    owner_id = entry["owner"]
    shared_hash = hash_secret(secret)

    owner = CLIENTS.get(owner_id)
    if owner is not None:
        owner.pair_hashes.add(shared_hash)
        await send_json(
            owner,
            {
                "type": "paired",
                "peerId": claimer_id,
                "secret": secret,
                "name": CLIENTS[claimer_id].name if claimer_id in CLIENTS else None,
            },
        )

    claimer = CLIENTS.get(claimer_id)
    if claimer is not None:
        claimer.pair_hashes.add(shared_hash)

    await refresh_all_peers()
    return {
        "secret": secret,
        "peerId": owner_id,
        "name": owner.name if owner else None,
        "ownerOnline": owner is not None,
    }


@app.post("/api/room/create")
async def room_create(request: Request) -> dict:
    ip = client_ip(request)
    if not await limiter.allow(f"room:{ip}", config.RATE_LIMIT_API_PER_MIN):
        raise HTTPException(status_code=429, detail="Too many requests")
    code = generate_room_code()
    ROOMS.setdefault(code, time.time())
    return {"code": code, "ttl": config.ROOM_TTL_SECONDS}


@app.get("/api/room/{code}")
async def room_info(code: str) -> dict:
    normalized = sanitize_room(code)
    if normalized is None:
        raise HTTPException(status_code=400, detail="Invalid room code")
    members = sum(1 for client in CLIENTS.values() if client.room == normalized)
    return {"code": normalized, "active": normalized in ROOMS or members > 0, "members": members}


# ---------------------------------------------------------------------------
# WebSocket signaling
# ---------------------------------------------------------------------------


async def handle_message(client: Client, message: dict) -> None:
    kind = message.get("type")

    if kind == "ping":
        await send_json(client, {"type": "pong"})
        return

    if kind == "update-name":
        client.name = sanitize_name(message.get("name"))
        await refresh_all_peers()
        return

    if kind == "join-room":
        room = sanitize_room(message.get("room"))
        if room is None:
            return
        if sum(1 for c in CLIENTS.values() if c.room == room) >= config.MAX_ROOM_SIZE:
            await send_json(client, {"type": "error", "code": "room_full"})
            return
        client.room = room
        ROOMS.setdefault(room, time.time())
        await send_json(client, {"type": "room", "room": room})
        await refresh_all_peers()
        return

    if kind == "leave-room":
        client.room = None
        await send_json(client, {"type": "room", "room": None})
        await refresh_all_peers()
        return

    if kind == "pair-hashes":
        client.pair_hashes = sanitize_hashes(message.get("hashes"))
        await refresh_all_peers()
        return

    if kind == "signal":
        target_id = message.get("to")
        signal = message.get("signal")
        if not isinstance(target_id, str) or not isinstance(signal, dict):
            return
        allowed = {peer.client_id for peer in visible_peers(client)}
        if target_id not in allowed:
            return
        target = CLIENTS.get(target_id)
        if target is not None:
            await send_json(
                target,
                {"type": "signal", "from": client.client_id, "signal": signal},
            )
        return


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    ip = client_ip(ws)
    if not await limiter.allow(f"ws:{ip}", config.RATE_LIMIT_WS_PER_MIN):
        await ws.close(code=4429)
        return
    if len(CLIENTS) >= config.MAX_CLIENTS:
        await ws.close(code=1013)
        return

    await ws.accept()
    client: Client | None = None

    try:
        raw = await asyncio.wait_for(ws.receive_text(), timeout=15)
        if len(raw) > config.MAX_WS_MESSAGE_BYTES:
            await ws.close(code=4400)
            return
        join = json.loads(raw)
        if join.get("type") != "join":
            await ws.close(code=4400)
            return

        client_id = sanitize_id(join.get("clientId"))
        name = sanitize_name(join.get("name"))
        room = sanitize_room(join.get("room"))
        pair_hashes = sanitize_hashes(join.get("pairHashes"))
        if room is not None and sum(1 for c in CLIENTS.values() if c.room == room) >= config.MAX_ROOM_SIZE:
            room = None

        previous = CLIENTS.get(client_id)
        if previous is not None and previous is not client:
            try:
                await previous.ws.close(code=4000)
            except Exception:
                pass

        if room is not None:
            ROOMS.setdefault(room, time.time())

        client = Client(
            client_id=client_id,
            ws=ws,
            name=name,
            ip=ip,
            room=room,
            pair_hashes=pair_hashes,
        )
        CLIENTS[client_id] = client

        await send_json(client, {"type": "welcome", "clientId": client_id, "name": name})
        await send_json(client, {"type": "room", "room": room})
        await refresh_all_peers()

        while True:
            raw = await ws.receive_text()
            client.last_seen = time.time()
            if len(raw) > config.MAX_WS_MESSAGE_BYTES:
                await ws.close(code=4400)
                break
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(message, dict):
                await handle_message(client, message)

    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    except (ValueError, json.JSONDecodeError):
        try:
            await ws.close(code=4400)
        except Exception:
            pass
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("websocket error: %s", exc)
    finally:
        if client is not None and CLIENTS.get(client.client_id) is client:
            CLIENTS.pop(client.client_id, None)
            await refresh_all_peers()


# ---------------------------------------------------------------------------
# PWA assets (kept inline so the project stays at three files)
# ---------------------------------------------------------------------------

MANIFEST = {
    "name": f"{config.APP_NAME} — {config.APP_TAGLINE}",
    "short_name": config.APP_NAME,
    "description": config.APP_TAGLINE,
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "orientation": "any",
    "background_color": "#0f172a",
    "theme_color": "#00bfa6",
    "icons": [
        {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
        {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "maskable"},
    ],
}

ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="DropFlow">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#00bfa6"/><stop offset="1" stop-color="#0891b2"/>
</linearGradient></defs>
<rect width="512" height="512" rx="112" fill="#0f172a"/>
<path d="M256 88c-66 82-124 140-124 214a124 124 0 0 0 248 0c0-74-58-132-124-214z" fill="url(#g)"/>
<path d="M210 300l46 46 46-46" fill="none" stroke="#0f172a" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M256 346V232" fill="none" stroke="#0f172a" stroke-width="26" stroke-linecap="round"/>
</svg>"""

SERVICE_WORKER = """
const CACHE = 'dropflow-v1';
const ASSETS = ['/', '/manifest.json', '/icon.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname === '/ws') return;

  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put('/', copy));
          return res;
        })
        .catch(() => caches.match('/'))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((cached) => {
      if (cached) return cached;
      return fetch(req).then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put(req, copy));
        }
        return res;
      });
    })
  );
});
"""


@app.get("/manifest.json")
async def manifest() -> JSONResponse:
    return JSONResponse(MANIFEST, media_type="application/manifest+json")


@app.get("/icon.svg")
async def icon() -> Response:
    return Response(ICON_SVG, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/sw.js")
async def service_worker() -> Response:
    return Response(
        SERVICE_WORKER,
        media_type="application/javascript",
        headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"},
    )


if __name__ == "__main__":
    import uvicorn

    use_ssl = os.path.exists(config.SSL_KEYFILE) and os.path.exists(config.SSL_CERTFILE)
    if not use_ssl:
        logger.warning("TLS certs not found — starting over plain HTTP (WebRTC/PWA need HTTPS).")
    uvicorn.run(
        "main:app",
        host=config.HOST,
        port=config.PORT,
        ssl_keyfile=config.SSL_KEYFILE if use_ssl else None,
        ssl_certfile=config.SSL_CERTFILE if use_ssl else None,
        log_level="info",
    )
