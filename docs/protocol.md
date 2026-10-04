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
