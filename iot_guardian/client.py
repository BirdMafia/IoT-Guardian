"""Signed HTTP client used by simulated devices."""

import ipaddress
import json
import ssl
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from .security import signed_headers

PATH = "/v1/readings"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_url(base_url):
    parsed = urlsplit(base_url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username
            or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("Use a plain http(s) origin without credentials or a path")
    if parsed.scheme == "http":
        try:
            loopback = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise ValueError("HTTP is permitted only for literal loopback addresses; use HTTPS remotely")
    return base_url.rstrip("/")


def encode_reading(reading):
    return json.dumps(reading, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def request(base_url, method, headers, body=b"", ca=None):
    origin = validate_url(base_url)
    context = ssl.create_default_context(cafile=ca)
    opener = build_opener(NoRedirect(), HTTPSHandler(context=context))
    outgoing = dict(headers)
    if method == "POST":
        outgoing["Content-Type"] = "application/json"
    req = Request(origin + PATH, data=body if method == "POST" else None, headers=outgoing, method=method)
    try:
        with opener.open(req, timeout=5) as response:
            return response.status, json.loads(response.read())
    except HTTPError as error:
        with error:
            payload = error.read()
            try:
                return error.code, json.loads(payload)
            except ValueError:
                return error.code, {"error": "Unexpected HTTP response"}


def send_reading(base_url, device, key, reading, ca=None):
    body = encode_reading(reading)
    headers = signed_headers(key, "POST", PATH, device, body)
    return request(base_url, "POST", headers, body, ca)
