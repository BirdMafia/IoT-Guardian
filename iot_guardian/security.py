"""Versioned request signing shared by the server and simulator."""

import hashlib
import hmac
import re
import secrets
import time

WINDOW_SECONDS = 60
DEVICE_ID = re.compile(r"[a-zA-Z0-9_-]{1,48}\Z")
NONCE = re.compile(r"[0-9a-f]{32}\Z")
SIGNATURE = re.compile(r"[0-9a-f]{64}\Z")
HEADERS = ("X-Device-ID", "X-Timestamp", "X-Nonce", "X-Signature")


class Rejected(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def sign(key, method, path, device, timestamp, nonce, body, version="iot-guardian-v1"):
    digest = hashlib.sha256(body).hexdigest()
    message = "\n".join((version, method, path, device, timestamp, nonce, digest))
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def signed_headers(key, method, path, device, body=b"", timestamp=None, nonce=None, version="iot-guardian-v1"):
    stamp = str(int(time.time()) if timestamp is None else timestamp)
    nonce = secrets.token_hex(16) if nonce is None else nonce
    return {
        "X-Device-ID": device,
        "X-Timestamp": stamp,
        "X-Nonce": nonce,
        "X-Signature": sign(key, method, path, device, stamp, nonce, body, version),
    }


def authenticate(keys, method, path, headers, body, now=None, version="iot-guardian-v1"):
    device, stamp, nonce, signature = (headers.get(name, "") for name in HEADERS)
    if not (DEVICE_ID.fullmatch(device) and re.fullmatch(r"[0-9]{1,12}", stamp)
            and NONCE.fullmatch(nonce) and SIGNATURE.fullmatch(signature)):
        raise Rejected(401, "Authentication failed")
    now = time.time() if now is None else now
    key = keys.get(device)
    if key is None or abs(now - int(stamp)) > WINDOW_SECONDS:
        raise Rejected(401, "Authentication failed")
    expected = sign(key, method, path, device, stamp, nonce, body, version)
    if not hmac.compare_digest(expected, signature):
        raise Rejected(401, "Authentication failed")
    return device, nonce, int(stamp)
