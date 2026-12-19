"""The hub's web service: sensor API, dashboard API and the phone dashboard itself."""

import asyncio
import hashlib
import ipaddress
import json
from pathlib import Path
import sqlite3
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse

from . import PRODUCT_NAME
from ..security import HEADERS, Rejected, authenticate
from ..server import RANGES as V1_RANGES, validate_reading
from .alerts import offline_after
from .db import DEVICE_KINDS
from .protocol import EVENTS_PATH, MAX_BODY, PAIR_PATH, VERSION, InvalidEvents, parse_events

STATIC = Path(__file__).with_name("static")
COOKIE = "guardian_session"
CSRF_HEADER = "x-guardian"


class RateLimiter:
    """Token buckets keyed by client and purpose."""

    def __init__(self, clock):
        self.clock = clock
        self.buckets = {}
        self.lock = threading.Lock()

    def allow(self, key, rate, burst):
        now = self.clock()
        with self.lock:
            tokens, last = self.buckets.get(key, (burst, now))
            tokens = min(burst, tokens + (now - last) * rate)
            if tokens < 1:
                self.buckets[key] = (tokens, now)
                return False
            self.buckets[key] = (tokens - 1, now)
            if len(self.buckets) > 10000:
                self.buckets.clear()
            return True


    def blocked(self, key, rate, burst):
        """True when the bucket is empty, without spending a token."""
        now = self.clock()
        with self.lock:
            tokens, last = self.buckets.get(key, (burst, now))
            return min(burst, tokens + (now - last) * rate) < 1


class Changes:
    """A version counter that the live dashboard stream watches."""

    def __init__(self):
        self.version = 0
        self.lock = threading.Lock()

    def bump(self):
        with self.lock:
            self.version += 1


def client_ip(request):
    return request.client.host if request.client else "unknown"


def is_loopback(request):
    try:
        return ipaddress.ip_address(client_ip(request)).is_loopback
    except ValueError:
        return False


async def read_body(request, limit):
    lengths = request.headers.getlist("content-length")
    if request.headers.getlist("transfer-encoding"):
        raise Rejected(400, "Transfer-Encoding is unsupported")
    if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 10:
        raise Rejected(411, "Content-Length required")
    if int(lengths[0]) > limit:
        raise Rejected(413, "Request body too large")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise Rejected(413, "Request body too large")
    if len(body) != int(lengths[0]):
        raise Rejected(400, "Incomplete request body")
    return body


def device_status(device, now):
    if device["revoked_at"]:
        return "removed"
    if not device["paired_at"]:
        return "waiting"
    seen = device["last_seen"] or device["paired_at"]
    return "offline" if now - seen > offline_after(device["interval_s"]) else "online"


def create_app(store, engine, notifier=None, clock=time.time, vapid_public=None, force_secure_cookies=False,
               ca_fingerprint=None, sensor_url=None):
    app = FastAPI(title=PRODUCT_NAME, docs_url=None, redoc_url=None, openapi_url=None)
    limiter = RateLimiter(clock)
    changes = Changes()
    engine.changed = changes.bump
    app.state.store, app.state.engine, app.state.changes = store, engine, changes

    def now():
        return int(clock())

    rejections = {}
    app.state.rejections = rejections
    REASONS = {401: "bad signature, unknown sensor or stale clock", 409: "replayed request",
               413: "oversized request", 422: "invalid data", 429: "rate limited"}

    @app.exception_handler(Rejected)
    async def rejected(request, error):
        if request.url.path in (EVENTS_PATH, "/v1/readings", PAIR_PATH):
            reason = REASONS.get(error.status, "malformed request")
            rejections[reason] = rejections.get(reason, 0) + 1
        return JSONResponse({"error": str(error)}, status_code=error.status, headers={"Cache-Control": "no-store"})

    @app.exception_handler(sqlite3.Error)
    async def storage_error(_, error):
        return JSONResponse({"error": "Storage temporarily unavailable"}, status_code=503)

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    # ------------------------------------------------------------------ sensors
    class DeviceKeys:
        def get(self, device_id):
            return store.device_key(device_id)

    def check_auth_headers(request):
        if any(len(request.headers.getlist(name)) != 1 for name in HEADERS):
            raise Rejected(401, "Authentication failed")

    def require_json(request):
        types = request.headers.getlist("content-type")
        if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
            raise Rejected(415, "Content-Type must be application/json")

    @app.post(PAIR_PATH)
    async def pair(request: Request):
        # Only failed attempts count, so pairing a whole house at once is fine
        # but guessing codes is limited to a handful per minute.
        fail_key = ("pair-fail", client_ip(request))
        if limiter.blocked(fail_key, rate=5 / 60, burst=5):
            raise Rejected(429, "Too many failed pairing attempts; wait a minute")
        if request.url.scheme != "https" and not is_loopback(request):
            raise Rejected(403, "Pairing requires HTTPS")
        require_json(request)
        body = await read_body(request, 512)
        try:
            code = json.loads(body)["code"]
            if not isinstance(code, str):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise Rejected(422, 'Expected {"code": "XXXX-XXXX-XXXX"}') from None
        result = await asyncio.to_thread(store.redeem_pairing, code, now())
        if result is None:
            limiter.allow(fail_key, rate=5 / 60, burst=5)
            store.audit(now(), "anonymous", "pair.failed", {"ip": client_ip(request)})
            raise Rejected(401, "Pairing code is wrong, used or expired")
        device, key = result
        changes.bump()
        return {"device_id": device["id"], "key": key.hex(), "protocol": VERSION,
                "events_path": EVENTS_PATH, "interval_s": device["interval_s"]}

    async def authenticated_device(request, body, version, path):
        check_auth_headers(request)
        stamp_now = clock()
        device, nonce, stamp = authenticate(DeviceKeys(), request.method, path, request.headers, body,
                                            stamp_now, version)
        if not limiter.allow(("device", device), rate=1.0, burst=30):
            raise Rejected(429, "Sending too fast")
        return device, nonce, stamp, int(stamp_now)

    @app.post(EVENTS_PATH)
    async def events(request: Request):
        if not limiter.allow(("ip", client_ip(request)), rate=20, burst=100):
            raise Rejected(429, "Too many requests")
        require_json(request)
        body = await read_body(request, MAX_BODY)
        device, nonce, stamp, at = await authenticated_device(request, body, VERSION, EVENTS_PATH)
        try:
            parsed = parse_events(body, at)
        except InvalidEvents as error:
            raise Rejected(422, str(error)) from None
        result, stored = await asyncio.to_thread(store.ingest, device, nonce, stamp, at, parsed)
        await asyncio.to_thread(engine.on_events, device, stored, at)
        changes.bump()
        return result

    @app.post("/v1/readings", status_code=201)
    async def v1_reading(request: Request):
        """Protocol v1 compatibility: one reading becomes three events."""
        if not limiter.allow(("ip", client_ip(request)), rate=20, burst=100):
            raise Rejected(429, "Too many requests")
        require_json(request)
        body = await read_body(request, 4096)
        device, nonce, stamp, at = await authenticated_device(request, body, "iot-guardian-v1", "/v1/readings")
        reading = validate_reading(body)
        events = [{"id": hashlib.sha256(f"{nonce}:{kind}".encode()).hexdigest()[:32], "at": stamp,
                   "kind": kind, "value": float(reading[kind])} for kind in V1_RANGES]
        result, stored = await asyncio.to_thread(store.ingest, device, nonce, stamp, at, events)
        await asyncio.to_thread(engine.on_events, device, stored, at)
        changes.bump()
        return {"device_id": device, "accepted": result["accepted"] > 0}

    # ---------------------------------------------------------------- dashboard
    def user_for(request, mutating=False):
        if mutating:
            # Browsers cannot add a custom header to a cross-site request without a CORS
            # preflight, which this app never approves; with SameSite=Strict cookies that blocks CSRF.
            if request.headers.get(CSRF_HEADER) != "1":
                raise HTTPException(403, "Cross-site request refused")
        user = store.session_user(request.cookies.get(COOKIE), now())
        if not user:
            raise HTTPException(401, "Sign in first")
        return user

    async def json_body(request, limit=4096):
        body = await read_body(request, limit)
        try:
            value = json.loads(body or b"{}")
        except ValueError:
            raise HTTPException(422, "Body must be JSON") from None
        if not isinstance(value, dict):
            raise HTTPException(422, "Body must be a JSON object")
        return value

    @app.post("/api/login")
    async def login(request: Request):
        if request.headers.get(CSRF_HEADER) != "1":
            raise HTTPException(403, "Cross-site request refused")
        if not limiter.allow(("login", client_ip(request)), rate=5 / 60, burst=5):
            raise HTTPException(429, "Too many sign-in attempts; wait a minute")
        data = await json_body(request, 1024)
        name, password = str(data.get("user", ""))[:32], str(data.get("password", ""))[:256]
        token = await asyncio.to_thread(store.login, name, password, now())
        if not token:
            raise HTTPException(401, "Wrong user name or password")
        response = JSONResponse({"user": name})
        response.set_cookie(COOKIE, token, max_age=30 * 24 * 3600, httponly=True, samesite="strict",
                            secure=force_secure_cookies or request.url.scheme == "https", path="/")
        return response

    @app.get("/auth/one-time")
    async def one_time_login(request: Request, token: str = ""):
        """Used by `iot-guardian try`: a single-use link that signs the demo user in."""
        tokens = getattr(app.state, "one_time_tokens", {})
        user = tokens.pop(token, None) if token else None
        if not user:
            raise HTTPException(404, "Link already used or expired")
        session = store.create_session(user, now())
        response = Response(status_code=303, headers={"Location": "/"})
        response.set_cookie(COOKIE, session, httponly=True, samesite="lax", path="/",
                            secure=force_secure_cookies or request.url.scheme == "https")
        return response

    @app.post("/api/logout")
    async def logout(request: Request):
        user_for(request, mutating=True)
        store.logout(request.cookies.get(COOKIE))
        response = JSONResponse({"ok": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.get("/api/me")
    async def me(request: Request):
        return {"user": user_for(request), "product": PRODUCT_NAME, "push_key": vapid_public,
                "ca_fingerprint": ca_fingerprint}

    @app.get("/api/overview")
    async def overview(request: Request):
        user_for(request)
        at = now()
        devices = await asyncio.to_thread(store.devices)
        for device in devices:
            device["status"] = device_status(device, at)
            device["offline_after"] = offline_after(device["interval_s"])
        alerts = await asyncio.to_thread(store.alerts, True)
        return {"now": at, "devices": devices, "alerts": alerts, "settings": store.settings(),
                "rejected": dict(rejections)}

    @app.get("/api/devices/{device_id}/history")
    async def history(request: Request, device_id: str, kind: str, hours: int = 24):
        user_for(request)
        if not 1 <= hours <= 24 * 365:
            raise HTTPException(422, "hours must be 1..8760")
        points = await asyncio.to_thread(store.history, device_id, kind, now() - hours * 3600)
        return {"device": device_id, "kind": kind, "points": points}

    @app.post("/api/devices")
    async def add_device(request: Request):
        user = user_for(request, mutating=True)
        data = await json_body(request)
        try:
            device_id, code = store.create_device(data.get("name", ""), data.get("room", ""), data.get("kind", ""),
                                                  data.get("interval_s", 300), now(), "user:" + user)
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        changes.bump()
        return pairing_response(request, device_id, code)

    def pairing_response(request, device_id, code):
        import segno

        # Sensors need the hub's home-network HTTPS address, not the proxy address the phone used.
        hub = sensor_url or str(request.base_url).rstrip("/")
        payload = json.dumps({"hub": hub, "code": code["code"]}, separators=(",", ":"))
        qr = segno.make(payload, error="m").svg_inline(scale=5, dark="#0f172a", light="#ffffff")
        return {"device_id": device_id, "code": code["code"], "expires_at": code["expires_at"], "hub": hub,
                "qr_svg": qr, "kinds": sorted(DEVICE_KINDS)}

    @app.patch("/api/devices/{device_id}")
    async def edit_device(request: Request, device_id: str):
        user = user_for(request, mutating=True)
        data = await json_body(request)
        try:
            store.update_device(device_id, data, now(), "user:" + user)
        except KeyError:
            raise HTTPException(404, "No such sensor") from None
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        changes.bump()
        return {"ok": True}

    @app.post("/api/devices/{device_id}/repair")
    async def repair(request: Request, device_id: str):
        user = user_for(request, mutating=True)
        try:
            code = store.repair_device(device_id, now(), "user:" + user)
        except KeyError:
            raise HTTPException(404, "No such sensor") from None
        return pairing_response(request, device_id, code)

    @app.delete("/api/devices/{device_id}")
    async def remove_device(request: Request, device_id: str):
        user = user_for(request, mutating=True)
        try:
            store.revoke_device(device_id, now(), "user:" + user)
        except KeyError:
            raise HTTPException(404, "No such sensor") from None
        changes.bump()
        return {"ok": True}

    @app.get("/api/alerts")
    async def alerts(request: Request, all: bool = False):
        user_for(request)
        return {"alerts": await asyncio.to_thread(store.alerts, not all)}

    @app.post("/api/alerts/{alert_id}/ack")
    async def ack(request: Request, alert_id: int):
        user = user_for(request, mutating=True)
        if not await asyncio.to_thread(engine.acknowledge, alert_id, user, now()):
            raise HTTPException(404, "Alert not found or already acknowledged")
        return {"ok": True}

    @app.get("/api/settings")
    async def get_settings(request: Request):
        user_for(request)
        return store.settings()

    @app.patch("/api/settings")
    async def set_settings(request: Request):
        user = user_for(request, mutating=True)
        data = await json_body(request)
        try:
            result = store.update_settings(data, now(), "user:" + user)
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        await asyncio.to_thread(engine.tick, now())
        changes.bump()
        return result

    @app.post("/api/push/subscribe")
    async def subscribe(request: Request):
        user = user_for(request, mutating=True)
        data = await json_body(request)
        try:
            endpoint, keys = data["endpoint"], data["keys"]
            p256dh, auth = keys["p256dh"], keys["auth"]
            if not (isinstance(endpoint, str) and endpoint.startswith("https://") and len(endpoint) < 1024
                    and isinstance(p256dh, str) and isinstance(auth, str) and len(p256dh) < 200 and len(auth) < 100):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise HTTPException(422, "Invalid push subscription") from None
        store.add_push(user, endpoint, p256dh, auth, now())
        return {"ok": True}

    @app.post("/api/notify/test")
    async def test_notification(request: Request):
        user_for(request, mutating=True)
        if notifier is None:
            raise HTTPException(503, "Notifications are not configured")
        notifier.enqueue({"title": f"{PRODUCT_NAME} test", "body": "Notifications from your hub are working.",
                          "severity": "info", "tag": "test"})
        return {"ok": True}

    @app.get("/api/notify/log")
    async def notify_log(request: Request):
        user_for(request)
        return {"sent": list(reversed(notifier.sent)) if notifier else []}

    @app.get("/api/audit")
    async def audit(request: Request):
        user_for(request)
        return {"entries": await asyncio.to_thread(store.audit_entries),
                "verification": await asyncio.to_thread(store.verify_audit)}

    @app.get("/api/stream")
    async def stream(request: Request):
        user_for(request)

        async def events():
            seen = -1
            quiet = 0
            while not await request.is_disconnected():
                if changes.version != seen:
                    seen = changes.version
                    quiet = 0
                    yield f"event: changed\ndata: {seen}\n\n"
                elif quiet >= 15:
                    quiet = 0
                    yield ": keep-alive\n\n"
                await asyncio.sleep(1)
                quiet += 1

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    # ------------------------------------------------------------ static files
    def static(name, media_type=None, cache=False):
        headers = {"Cache-Control": "no-cache"} if not cache else {"Cache-Control": "max-age=3600"}
        return FileResponse(STATIC / name, media_type=media_type, headers=headers)

    @app.get("/")
    async def index():
        return static("index.html", "text/html")

    @app.get("/sw.js")
    async def service_worker():
        return static("sw.js", "text/javascript")

    @app.get("/manifest.webmanifest")
    async def manifest():
        return static("manifest.webmanifest", "application/manifest+json")

    @app.get("/static/{name}")
    async def asset(name: str):
        allowed = {p.name for p in STATIC.iterdir() if p.is_file()}
        if name not in allowed:
            raise HTTPException(404, "Not found")
        return static(name)

    @app.get("/healthz")
    async def health():
        return {"ok": True}

    return app
