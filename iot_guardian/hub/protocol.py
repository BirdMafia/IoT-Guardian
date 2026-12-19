"""Protocol v2: batched, idempotent sensor events.

Requests are signed exactly like v1 (see docs/protocol.md) with the version
label ``iot-guardian-v2``. Each event carries its own ID, so a sensor that never
saw the hub's reply can resend the same events under a new nonce; the hub
reports them as duplicates instead of storing them twice.
"""

import json
import math
import re

VERSION = "iot-guardian-v2"
EVENTS_PATH = "/v2/events"
PAIR_PATH = "/v2/pair"
MAX_BODY = 16384
MAX_EVENTS = 50
MAX_BACKLOG_SECONDS = 7 * 24 * 3600
FUTURE_SKEW_SECONDS = 60
EVENT_ID = re.compile(r"[0-9a-f]{32}\Z")

# kind -> (python types accepted, (low, high) for numbers or None)
KINDS = {
    "temperature_c": ("number", (-50, 150)),
    "humidity_pct": ("number", (0, 100)),
    "battery_v": ("number", (0, 6)),
    "leak": ("bool", None),
    "contact_open": ("bool", None),
    "motion": ("bool", None),
    "heartbeat": ("null", None),
}


class InvalidEvents(ValueError):
    pass


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidEvents("Duplicate field")
        result[key] = value
    return result


def _check_value(kind, value):
    expected, bounds = KINDS[kind]
    if expected == "number":
        if type(value) not in (int, float) or not math.isfinite(value):
            raise InvalidEvents(f"{kind} must be a finite number")
        low, high = bounds
        if not low <= value <= high:
            raise InvalidEvents(f"{kind} must be within {low}..{high}")
        return float(value)
    if expected == "bool":
        if type(value) is not bool:
            raise InvalidEvents(f"{kind} must be true or false")
        return value
    if value is not None:
        raise InvalidEvents(f"{kind} takes no value")
    return None


def parse_events(body, now):
    """Validate a v2 body and return a list of normalized event dicts."""
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise InvalidEvents(str(error) if isinstance(error, InvalidEvents) else "Body must be JSON") from None
    if not isinstance(data, dict) or set(data) != {"events"}:
        raise InvalidEvents('Body must be {"events": [...]}')
    events = data["events"]
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS:
        raise InvalidEvents(f"Send 1..{MAX_EVENTS} events")
    parsed, seen = [], set()
    for event in events:
        if not isinstance(event, dict) or set(event) != {"id", "at", "kind", "value"}:
            raise InvalidEvents("Each event needs exactly id, at, kind and value")
        event_id, at, kind = event["id"], event["at"], event["kind"]
        if not isinstance(event_id, str) or not EVENT_ID.fullmatch(event_id):
            raise InvalidEvents("Event id must be 32 lowercase hex characters")
        if event_id in seen:
            raise InvalidEvents("Event ids must be unique within a request")
        seen.add(event_id)
        if type(at) is not int or not now - MAX_BACKLOG_SECONDS <= at <= now + FUTURE_SKEW_SECONDS:
            raise InvalidEvents("Event time must be a Unix timestamp within the last 7 days")
        if kind not in KINDS:
            raise InvalidEvents(f"Unknown event kind: {kind!r}"[:120])
        parsed.append({"id": event_id, "at": at, "kind": kind, "value": _check_value(kind, event["value"])})
    return parsed


def encode_events(events):
    return json.dumps({"events": events}, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
