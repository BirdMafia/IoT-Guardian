# Home Guardian (working name)

[![Tests](https://github.com/BirdMafia/IoT-Guardian/actions/workflows/tests.yml/badge.svg)](https://github.com/BirdMafia/IoT-Guardian/actions/workflows/tests.yml)

A secure, local-first home sensor hub. Cheap ESP32 sensors (water leak, temperature and humidity, door) send **signed** readings to a small hub that runs on a Raspberry Pi or on any Windows, Mac or Linux computer. You watch everything and get alerts from a phone dashboard that installs like an app on iPhone, Android and desktop. No cloud account is needed.

Most DIY sensor setups trust anything on the Wi-Fi. This hub proves every reading came from the right sensor, unchanged and not replayed, and it tells you when a sensor goes quiet instead of silently showing old numbers.

<p align="center">
  <img src="docs/images/home.png" width="250" alt="Home screen with an urgent leak alert, away mode switch and sensors grouped by room">
  <img src="docs/images/device.png" width="250" alt="Sensor detail with 24-hour temperature and humidity charts">
  <img src="docs/images/pairing.png" width="250" alt="Adding a sensor with a one-time pairing code and QR code">
</p>

> Status: **v0.2 software release.** The hub, dashboard, alerts and a full simulator work today and are tested on Windows, macOS and Linux. ESP32 firmware and real-hardware measurements come next (see [roadmap](#roadmap)).

## Try it in one command

Requires Python 3.12 or newer.

```bash
pip install .
iot-guardian try
```

This starts a throwaway hub with a simulated house and opens the dashboard, already signed in. Over the next minute you will see the garage cool past the freeze warning, the kitchen sink sensor detect water, the front door get left open, and an attacker's replayed, tampered and forged messages get refused. After about three minutes the silent basement sensor is reported offline. Everything is deleted when you press Ctrl+C.

For an automated check with a JSON report instead:

```bash
iot-guardian hub-demo
```

## What it does

**Sensors and security**
- Each sensor gets its own random 256-bit key through a one-time pairing code (typed in or scanned as a QR code). Codes expire after 10 minutes, work once, and failed guesses are rate limited.
- Every request is signed with HMAC-SHA256 over the method, path, sensor ID, timestamp, a fresh nonce and the body hash. Replays, tampering, old requests and one sensor posing as another are refused.
- Sensors queue readings while Wi-Fi is down and upload up to a week of backlog later. Every event has its own ID, so a retry after a lost reply is never stored twice.
- Sensors on the home network talk to the hub over TLS. The hub creates its own local certificate authority on first start; sensors are given its certificate when they are set up.
- Removing a sensor or re-pairing it revokes the old key immediately.

**Alerts**
- Water detected (urgent), too cold (freeze risk), too hot, humid, battery low, door left open, door opened or motion while you are away, and sensor offline.
- One open alert per sensor and problem, so a sensor reporting every minute cannot spam your phone.
- Leak and away-mode alerts stay until someone marks them as seen, so a leak that dried up before anyone looked is still reported. Condition alerts clear on their own, with a small dead band so they do not flap.
- Offline sensors are flagged and their values are greyed out as stale.

**Dashboard and notifications**
- Installable web app (PWA) served by the hub: home overview by room, alert inbox, history charts, sensor management, thresholds and away mode. Live updates without refreshing.
- Phone push notifications (Web Push), plus [ntfy](https://ntfy.sh) as an alternative.
- Password sign-in (scrypt hashed), sessions in HttpOnly SameSite cookies, CSRF protection, strict Content Security Policy, and sign-in rate limiting.
- A tamper-evident audit log: every change is recorded in a hash chain that the database refuses to edit or delete, and the dashboard verifies the chain.

## Run it for real

The short version for a Raspberry Pi or Linux box:

```bash
sudo ./deploy/install-linux.sh
sudo -u guardian /opt/home-guardian/venv/bin/iot-guardian user YOURNAME --data /var/lib/home-guardian
sudo tailscale serve --bg 8765     # phone access at home and away, with a real HTTPS certificate
```

Windows, macOS, Docker and the phone setup are covered step by step in **[docs/setup.md](docs/setup.md)**.

## Architecture

```mermaid
flowchart LR
    subgraph home[Home network]
        S1[Leak sensor] -- signed events over TLS --> HUB
        S2[Climate sensor] -- signed events over TLS --> HUB
        S3[Door sensor] -- signed events over TLS --> HUB
        HUB[Hub: FastAPI + SQLite] --> AL[Alert engine]
    end
    AL -- Web Push / ntfy --> PHONE[Phone]
    PHONE -- dashboard over Tailscale HTTPS --> HUB
```

| Path | Purpose |
| --- | --- |
| `iot_guardian/hub/app.py` | Web service: sensor API, dashboard API, security headers, rate limits |
| `iot_guardian/hub/protocol.py` | Protocol v2 event format and validation |
| `iot_guardian/hub/db.py` | SQLite storage, pairing, sessions, hash-chained audit log |
| `iot_guardian/hub/alerts.py` | Alert rules, de-duplication, offline detection, expiry |
| `iot_guardian/hub/notify.py` | Retrying delivery to Web Push and ntfy |
| `iot_guardian/hub/tls.py` | Local certificate authority for sensor TLS |
| `iot_guardian/hub/device.py` | Sensor-side client (what the firmware does), with offline queue |
| `iot_guardian/hub/simulator.py` | The virtual house used by `try` and the tests |
| `iot_guardian/hub/static/` | The phone dashboard (no build step) |
| `iot_guardian/security.py` | Request signing shared by v1 and v2 |
| `iot_guardian/server.py`, `client.py` | The original v1 security lab (still runs, see below) |

Read more: [protocol](docs/protocol.md) · [threat model](docs/threat-model.md) · [setup](docs/setup.md) · [hardware roadmap](docs/hardware-roadmap.md)

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite covers protocol validation, pairing expiry and reuse, idempotent ingest, every alert rule, dashboard sign-in, CSRF refusal, rate limits, key rotation and revocation, TLS verification against the local CA, the audit chain, and the original v1 lab. GitHub Actions runs it on Windows, macOS and Linux with Python 3.12 and 3.13, builds single-file apps for all three systems and smoke-tests each one, and builds the Docker image.

## The original security lab (protocol v1)

This repository started as a small standard-library lab showing how a receiver can tell which device sent a reading, whether it changed, and whether it was replayed. That lab still works unchanged, and the hub accepts its v1 requests:

```bash
python -m iot_guardian demo
python -m iot_guardian init && python -m iot_guardian serve
python -m iot_guardian simulate --device sensor-a --count 5
```

## Roadmap

- **v0.3, real hardware:** ESP32 firmware (PlatformIO, C++) with cross-checked signature test vectors, deep sleep and an offline queue; wiring guides and parts lists; Home Assistant bridge over MQTT; published measurements of battery life, alert delay, missed and false alerts.
- **v0.4, kits:** signed over-the-air firmware updates, 3D-printable cases, pre-flashed starter kits, an optional hosted relay for remote access, and email alerts.

## Development context

Built as a portfolio project with AI assistance, growing out of the IoT Guardian security lab and the hardware experience from [DriveNAV](https://github.com/BirdMafia/DriveNAV). It has not had an independent security review, and all data in the demos is synthetic. See the [threat model](docs/threat-model.md) for what it does and does not protect against.

MIT licensed.
