"""Small loopback/TLS HTTP adapter; intended for a local engineering lab."""

import ipaddress
import json
import math
import sqlite3
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .security import HEADERS, Rejected, authenticate
from .storage import Store

MAX_BODY = 4096
RANGES = {"temperature_c": (-50, 150), "humidity_pct": (0, 100), "battery_v": (0, 6)}


def validate_reading(body):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate field")
            result[key] = value
        return result

    try:
        reading = json.loads(body.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(reading, dict) or set(reading) != set(RANGES):
            raise ValueError("Incorrect fields")
        for field, (low, high) in RANGES.items():
            value = reading[field]
            if type(value) not in (int, float) or not math.isfinite(value) or not low <= value <= high:
                raise ValueError("Invalid value")
        return reading
    except (ValueError, UnicodeDecodeError, OverflowError, RecursionError):
        raise Rejected(422, "Expected finite temperature_c [-50,150], humidity_pct [0,100], battery_v [0,6]") from None


class Handler(BaseHTTPRequestHandler):
    server_version = "IoTGuardian/0.1"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, format, *args):
        # No request headers, secrets, or raw payloads in console logs.
        pass

    def respond(self, status, value):
        body = json.dumps(value, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def handle_request(self):
        try:
            if self.path != "/v1/readings":
                raise Rejected(404, "Endpoint not found")
            if self.headers.get_all("Transfer-Encoding"):
                raise Rejected(400, "Transfer-Encoding is unsupported")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) > 1 or (lengths and len(lengths[0]) > 10) or (lengths and not lengths[0].isascii()) or (
                lengths and not lengths[0].isdigit()
            ):
                raise Rejected(400, "Invalid Content-Length")
            if self.command == "POST" and not lengths:
                raise Rejected(411, "Content-Length required")
            length = int(lengths[0]) if lengths else 0
            if length > MAX_BODY:
                raise Rejected(413, "Request body too large")
            if self.command == "GET" and length:
                raise Rejected(400, "GET body is unsupported")
            if self.command == "POST":
                types = self.headers.get_all("Content-Type", [])
                if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
                    raise Rejected(415, "Content-Type must be application/json")
            if any(len(self.headers.get_all(name, [])) != 1 for name in HEADERS):
                raise Rejected(401, "Authentication failed")
            body = self.rfile.read(length)
            if len(body) != length:
                raise Rejected(400, "Incomplete request body")
            now = time.time()
            device, nonce, stamp = authenticate(
                self.server.keys, self.command, self.path, self.headers, body, now,
            )
            reading = validate_reading(body) if self.command == "POST" else None
            result = self.server.store.accept(device, nonce, stamp, int(now), reading)
            self.respond(201 if reading is not None else 200, result)
        except Rejected as error:
            self.respond(error.status, {"error": str(error)})
        except sqlite3.Error:
            self.respond(503, {"error": "Storage temporarily unavailable"})
        except (TimeoutError, ConnectionError):
            self.close_connection = True

    do_POST = handle_request
    do_GET = handle_request


def make_server(keys, db_path, host="127.0.0.1", port=8765, cert=None, key=None):
    if bool(cert) != bool(key):
        raise ValueError("Supply both --cert and --key")
    # IP literals only; no DNS-based loopback exception.
    address = ipaddress.ip_address(host)
    if address.version != 4:
        raise ValueError("Use an IPv4 bind address")
    if not address.is_loopback and not cert:
        raise ValueError("Non-loopback listening requires a TLS certificate and key")
    context = None
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
    store = Store(db_path)
    server = ThreadingHTTPServer((host, port), Handler)
    server.keys = keys
    server.store = store
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
