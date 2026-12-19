# Request protocol, version 1

## Endpoints

| Method | Path | Behavior |
| --- | --- | --- |
| POST | `/v1/readings` | Accept one reading from the authenticated device |
| GET | `/v1/readings` | Return that device's latest 100 readings, newest first |

Both endpoints require authentication. Query strings and alternate paths are unsupported. GET has an empty body. POST uses `Content-Type: application/json` and `Content-Length`. Transfer-Encoding and duplicate authentication or Content-Length headers are rejected.

## Headers

- `X-Device-ID`: 1–48 ASCII letters, digits, underscores, or hyphens
- `X-Timestamp`: Unix time in seconds, decimal ASCII integer
- `X-Nonce`: 16 random bytes represented as 32 lowercase hexadecimal characters
- `X-Signature`: 32-byte HMAC-SHA256 represented as 64 lowercase hexadecimal characters

Generate a fresh nonce for each new request, including GET. A request accepted once returns 409 when repeated within its acceptance window. A request outside the 60-second freshness window returns 401. Device clocks must be synchronized; the comparison uses the receiver's wall clock.

## Signing bytes

Join these seven fields with a single LF (`\n`) separator, without a trailing LF, then UTF-8 encode:

```text
iot-guardian-v1
<HTTP method, uppercase>
/v1/readings
<device ID>
<exact timestamp header text>
<nonce>
<lowercase SHA256 hex digest of the exact transmitted body bytes>
```

Compute HMAC-SHA256 with the device's 32-byte key. GET hashes zero body bytes. POST signs the exact transmitted bytes, so whitespace or key ordering changes after signing invalidate the signature. The simulator uses compact JSON with sorted keys, but the receiver does not require that serialization if the actual bytes are signed.

## Reading schema

```json
{"temperature_c": 24.5, "humidity_pct": 47, "battery_v": 3.8}
```

All three fields are required and no additional fields are permitted. Values must be finite JSON numbers, not booleans or strings. Ranges are -50..150 °C, 0..100% humidity, and 0..6 V. These are application validation bounds, not specifications for any particular physical sensor. Duplicate JSON keys are rejected.

The device ID comes exclusively from verified authentication headers. Clients cannot specify a different owner in the JSON body.

## Responses

| Status | Meaning |
| --- | --- |
| 201 | Reading stored |
| 200 | Device history returned |
| 400 | Invalid framing, GET body, or unsupported transfer encoding |
| 401 | Missing/malformed authentication, bad signature, unknown identity, or expired request |
| 404 | Unsupported endpoint |
| 409 | Nonce already accepted for this device |
| 411 | POST missing Content-Length |
| 413 | Body exceeds 4096 bytes |
| 415 | Unsupported content type |
| 422 | Invalid reading |
| 503 | Storage unavailable |

Example accepted reading:

```json
{"id": 1, "device_id": "sensor-a", "accepted": true}
```

The client does not follow redirects. If a response is lost after a commit, retrying the identical request returns 409; version 1 does not return the original success response. Creating a new nonce may create a duplicate measurement. Reliable offline buffering and idempotent event IDs are future work.

---

# Request protocol, version 2 (hub)

Version 2 is used by the home sensor hub. Signing is identical to version 1 except for the first line of the signing bytes, which is `iot-guardian-v2`, and the path, which is `/v2/events`. A version 1 signature is never valid for version 2 and vice versa. The hub still accepts version 1 readings at `/v1/readings` from paired sensors.

## Pairing

`POST /v2/pair` with `{"code": "ABCD-EFGH-JKMN"}` and no authentication headers. Codes are 12 characters from an alphabet without look-alike characters (about 59 bits), are created from the dashboard, expire after 10 minutes and work once. Pairing requires HTTPS unless the request comes from the hub's own loopback interface. Five failed codes per minute per address are allowed; beyond that the hub answers 429.

A successful response returns the sensor's identity and a fresh key, once:

```json
{"device_id": "kitchen-sink", "key": "<64 hex characters>", "protocol": "iot-guardian-v2",
 "events_path": "/v2/events", "interval_s": 60}
```

Redeeming a re-pair code replaces the sensor's key, so the old key stops working.

## Sending events

`POST /v2/events`, signed with the version 2 label, `Content-Type: application/json`, body at most 16 KiB:

```json
{"events": [
  {"id": "9f2c0d7e5b1a4c3d8e6f7a8b9c0d1e2f", "at": 1766100000, "kind": "temperature_c", "value": 21.4},
  {"id": "0a1b2c3d4e5f60718293a4b5c6d7e8f9", "at": 1766100000, "kind": "leak", "value": false}
]}
```

| Field | Rule |
| --- | --- |
| `id` | 32 lowercase hex characters, random per event, unique within the request |
| `at` | Unix time when the reading was taken: within the last 7 days and at most 60 seconds ahead |
| `kind` | One of the kinds below |
| `value` | Matches the kind |

| Kind | Value |
| --- | --- |
| `temperature_c` | number, -50..150 |
| `humidity_pct` | number, 0..100 |
| `battery_v` | number, 0..6 |
| `leak`, `contact_open`, `motion` | `true` or `false` |
| `heartbeat` | `null` |

Send 1 to 50 events per request. Each request still needs a fresh nonce and a timestamp within 60 seconds of the hub's clock; only the events inside may be older, which is how a sensor uploads readings queued while offline.

## Response and retries

`200` with one result per event:

```json
{"accepted": 1, "duplicates": 1, "results": [
  {"id": "9f2c...", "status": "stored"}, {"id": "0a1b...", "status": "duplicate"}]}
```

If a sensor never sees the reply, it signs the same events again with a new nonce and timestamp. Events the hub already has come back as `duplicate`, so nothing is stored twice. A sensor removes an event from its queue once it appears in `results` with either status.

| Status | Meaning |
| --- | --- |
| 200 | Events processed |
| 401 | Bad signature, unknown or removed sensor, or clock more than 60 s off |
| 409 | This exact request (nonce) was already accepted |
| 411 / 413 / 415 | Missing length, body over 16 KiB, wrong content type |
| 422 | Invalid events; the sensor should drop that batch rather than retry forever |
| 429 | Sensor sending faster than about one request per second, or too many failed pairings |
