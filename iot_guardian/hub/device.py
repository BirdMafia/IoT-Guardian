"""Sensor-side client for protocol v2: pairing, signing, offline queue and safe retries.

This mirrors what the ESP32 firmware does, so the simulator exercises the
same behavior as real hardware.
"""

import json
import secrets
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, Request, build_opener

from ..client import NoRedirect, validate_url
from ..security import signed_headers
from .protocol import EVENTS_PATH, MAX_EVENTS, PAIR_PATH, VERSION, encode_events


def _open(url, method, body, headers, ca=None, timeout=10):
    context = ssl.create_default_context(cafile=ca)
    opener = build_opener(NoRedirect(), HTTPSHandler(context=context))
    request = Request(url, data=body, headers={"Content-Type": "application/json", **headers}, method=method)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, json.loads(response.read() or b"{}")
    except HTTPError as error:
        with error:
            try:
                return error.code, json.loads(error.read())
            except ValueError:
                return error.code, {"error": "Unexpected response"}


def pair(hub_url, code, ca=None):
    """Redeem a pairing code. Returns {"device_id", "key"(hex), ...} or raises ValueError."""
    origin = validate_url(hub_url)
    status, result = _open(origin + PAIR_PATH, "POST", json.dumps({"code": code}).encode(), {}, ca)
    if status != 200:
        raise ValueError(result.get("error", f"Pairing failed with HTTP {status}"))
    return result


def new_event(kind, value, at=None):
    return {"id": secrets.token_hex(16), "at": int(time.time()) if at is None else int(at), "kind": kind,
            "value": value}


class Sensor:
    """A paired sensor. Events wait in a local queue until the hub confirms them."""

    def __init__(self, hub_url, device_id, key, ca=None, max_queue=2000):
        self.origin = validate_url(hub_url)
        self.device_id = device_id
        self.key = bytes.fromhex(key) if isinstance(key, str) else key
        self.ca = ca
        self.max_queue = max_queue
        self.queue = []
        self.last_response = None

    def record(self, kind, value, at=None):
        self.queue.append(new_event(kind, value, at))
        del self.queue[:-self.max_queue]  # oldest readings are dropped first if the hub is gone for days

    def signed_post(self, events, timestamp=None, nonce=None):
        body = encode_events(events)
        headers = signed_headers(self.key, "POST", EVENTS_PATH, self.device_id, body, timestamp, nonce, VERSION)
        return body, headers

    def post(self, body, headers):
        return _open(self.origin + EVENTS_PATH, "POST", body, headers, self.ca)

    def flush(self):
        """Send queued events in batches. Returns True when the queue is empty."""
        while self.queue:
            batch = self.queue[:MAX_EVENTS]
            try:
                status, result = self.post(*self.signed_post(batch))
            except (URLError, OSError, TimeoutError):
                return False  # keep everything; the same event IDs are retried next time
            self.last_response = (status, result)
            if status == 200:
                confirmed = {r["id"] for r in result.get("results", [])}
                self.queue = [e for e in self.queue if e["id"] not in confirmed]
            elif status in (401, 403):
                return False  # key revoked or clock wrong; keep data, needs attention
            elif status == 422:
                self.queue = self.queue[len(batch):]  # unfixable data; do not retry forever
            else:
                return False
        return True
