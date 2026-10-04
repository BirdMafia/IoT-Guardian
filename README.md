# IoT Guardian

[![Tests](https://github.com/BirdMafia/IoT-Guardian/actions/workflows/tests.yml/badge.svg)](https://github.com/BirdMafia/IoT-Guardian/actions/workflows/tests.yml)

An authenticated telemetry lab that accepts readings from simulated devices, rejects tampered or replayed requests, and stores readings in SQLite. It runs without physical sensors or third-party Python runtime dependencies.

This project explores a problem shared by embedded systems and cybersecurity: **how does a receiver establish which device sent a reading, whether the payload changed, and whether the request has already been accepted?**

## What works

- Two simulated sensors with independently generated 256-bit keys
- HMAC-SHA256 signing of the request identity, method, path, timestamp, nonce, and payload hash
- Constant-time signature comparison and a 60-second freshness window
- Persistent replay detection with transactional nonce registration
- Device-scoped read access: devices retrieve only their own most recent 100 readings
- Strict field validation, finite numbers, and a 4 KiB body limit
- SQLite persistence and parameterized queries
- Loopback-only plaintext transport; non-loopback listening requires TLS
- HTTPS client certificate verification and disabled redirects
- Unit and HTTP integration tests, plus a one-command demonstration

The receiver uses Python's standard-library HTTP server for a local learning lab. It is not a production deployment template. See [threat model and limitations](docs/threat-model.md).

## Quick demo

Requires Python 3.12 or newer. Run from the repository root:

```bash
python -m iot_guardian demo
```

On Windows, `py -3` can replace `python` if you installed Python with its launcher.

The demo starts a temporary local server, provisions fresh keys, submits requests, checks the responses, and cleans up. It exercises valid readings, replay, payload tampering, expired timestamps, identity spoofing, invalid sensor values, and isolation between devices. It prints a JSON report and exits nonzero if a check fails.

```bash
python -m iot_guardian demo --output examples/demo-output.json
```

See the [sanitized example report](examples/demo-output.json). It contains no credentials. Tests and the report demonstrate the scenarios they cover; they do not establish comprehensive security assurance.

## Run the receiver and simulator separately

Create local device credentials once:

```bash
python -m iot_guardian init
```

Credentials are saved in `.local/devices.json`, which is ignored by Git. Existing credentials are never overwritten by `init`.

Start the receiver in terminal 1:

```bash
python -m iot_guardian serve
```

Use terminal 2 to submit readings and inspect stored history:

```bash
python -m iot_guardian simulate --device sensor-a --count 5
python -m iot_guardian simulate --device sensor-b --count 5
python -m iot_guardian read --device sensor-a
```

The default URL is `http://127.0.0.1:8765`. Press Ctrl+C in terminal 1 to stop the receiver. Restarting it keeps `.local/telemetry.db` and its replay records.

To provision a different device set into a separate configuration:

```bash
python -m iot_guardian init --config .local/other-devices.json --devices greenhouse-1 greenhouse-2
```

Pass that `--config` path to the receiver and clients. Do not enroll a real device with the shared simulator configuration; distribute only its individual key.

## Architecture

```mermaid
flowchart LR
    A[Simulated sensor A] -->|Signed requests| API[Telemetry receiver]
    B[Simulated sensor B] -->|Signed requests| API
    API --> Auth[Verify identity and payload]
    Auth --> Validate[Validate reading]
    Validate --> TX[Atomic nonce and data transaction]
    TX --> DB[(SQLite)]
    API -->|Device-scoped history| A
    API -->|Device-scoped history| B
```

GET requests authenticate and consume a nonce too, but do not contain a reading. HTTP is used only for the local demo; HTTPS is required by this implementation for remote device traffic.

## Tests

```bash
python -m unittest discover -s tests -v
```

The initial suite contains 17 test methods, including concurrent replay attempts, replay after storage reinitialization, and CLI provisioning/simulation/history. GitHub Actions runs the tests and demo on Windows and Linux with Python 3.12 and 3.13.

## Repository guide

| Path | Purpose |
| --- | --- |
| `iot_guardian/security.py` | Versioned signing and authentication |
| `iot_guardian/storage.py` | Atomic replay detection and persistence |
| `iot_guardian/server.py` | HTTP adapter and payload validation |
| `iot_guardian/client.py` | Signed client and transport restrictions |
| `iot_guardian/config.py` | Local key provisioning |
| `iot_guardian/demo.py` | End-to-end demonstration |
| `tests/` | Security behavior and integration checks |
| `docs/protocol.md` | Wire format and status codes |
| `docs/threat-model.md` | Trust boundaries, tradeoffs, and limits |
| `docs/hardware-roadmap.md` | Future ESP32/Raspberry Pi integration |

## Engineering decisions

**HMAC instead of a bearer token:** possession of the device key authenticates the exact request, rather than simply sending a reusable secret on every request. HMAC does not encrypt readings; transport confidentiality requires TLS.

**SQLite instead of an in-memory nonce set:** a unique `(device, nonce)` constraint and one transaction prevent two concurrent duplicate submissions from both writing a reading. Persisting nonce state also preserves protection across receiver restarts.

**No hardware dependency:** a simulator makes the security and storage behavior reproducible before firmware integration. Physical device integration remains future work.

**Readable standard-library implementation:** request processing is explicit and has no runtime package installation step. A production service would use a hardened server and stronger operational controls.

## Development context

Created as a new portfolio learning project with AI assistance. This repository makes no claims about commercial deployment, real sensor measurements, or independent security review. The demo data is synthetic. Use the tests and protocol documentation to explore the implementation and build your own hardware extension.
