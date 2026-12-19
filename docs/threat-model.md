# Threat model and deployment limits

## Hub (protocol v2)

The hub adds a dashboard, users and alerting on top of the lab below. What changed:

| Threat | Control in the hub | Remaining limit |
| --- | --- | --- |
| Guessing a pairing code | 12-character one-time codes (~59 bits), 10-minute expiry, 5 failed attempts per minute per address, HTTPS-only pairing off-box | Someone who sees a fresh code on your screen can pair first; the dashboard then shows an unexpected sensor |
| Stolen or retired sensor | Remove or re-pair revokes its key at once; nonces for that sensor are cleared | Readings it sent before removal stay in history |
| Lost reply leading to duplicates | Per-event IDs with a unique constraint; retries are reported as duplicates | Event IDs come from the sensor, so a buggy sensor that reuses IDs loses readings |
| Flooding the hub | Per-sensor and per-address rate limits, 16 KiB body cap, Uvicorn concurrency limit | No protection against a flood at the network level |
| Dashboard password guessing | scrypt hashes, 5 sign-ins per minute per address, equal work for unknown users | No second factor yet; passkeys are planned |
| Cross-site request forgery | Required custom request header plus SameSite=Strict cookies; no CORS is ever granted | Relies on browsers enforcing CORS preflight |
| Script injection in the dashboard | All sensor names are escaped; Content Security Policy allows only the hub's own scripts and styles | |
| Someone editing history to hide an event | Audit log rows are hash chained and SQLite triggers refuse updates and deletes; the dashboard verifies the chain | Anyone with write access to the database file can drop the triggers and rebuild the whole chain; for stronger guarantees ship the log off the box |
| Snooping on the home network | Sensor traffic uses TLS checked against the hub's own CA; the dashboard only listens on loopback and is reached through an HTTPS proxy | The CA private key sits in the data folder; protect that folder |
| Push or ntfy provider reading alerts | Web Push payloads are end-to-end encrypted to the phone | ntfy messages are visible to the ntfy server and to anyone who knows the topic name |

The hub still holds every sensor key (HMAC is symmetric), so a compromised hub can forge any reading. A legitimate but faulty sensor can report false values; authentication proves who sent a reading, not that it is physically true.

# The original lab (protocol v1)

## Scope

An attacker may submit arbitrary requests, edit a captured payload, reuse accepted requests, or possess one device's key. The receiver, its key configuration, its database, and the host operating system are trusted. A legitimate device can submit false readings; message authentication cannot establish physical truth.

## Controls and residual risks

| Threat | Implemented control | Remaining limit |
| --- | --- | --- |
| Payload alteration | HMAC over identity, method, path, timestamp, nonce, and body hash | Stolen keys allow valid forgeries for their device |
| Identity impersonation | Per-device keys and signed identity | The receiver holds every device key |
| Accepted-request replay | Unique device/nonce constraint, persistent storage, atomic write | Restoring an older DB snapshot or clock rollback can affect replay guarantees |
| Reading another device's data | Queries use only the authenticated device identity | No operator account, roles, or cross-device API |
| Malformed sensor data | Exact fields, ranges, finite numbers, duplicate-key rejection | No physical plausibility or anomaly detection |
| SQL injection | Parameterized statements | Host/database compromise is outside scope |
| Readings intercepted in transit | Optional server TLS and verified HTTPS client | Local demo uses unencrypted loopback HTTP |
| Redirected client credentials | Redirects disabled | A compromised destination or client remains trusted |
| Excessive request body | 4 KiB body cap and socket timeout | No rate limiter or bounded worker pool; denial of service remains possible |

Freshness is checked before database processing. Nonces are pruned only after their signed timestamp falls outside the stored acceptance window; future-dated accepted requests retain replay protection for the full window.

## Local keys

`init` generates independent random 32-byte secrets and saves them to the ignored `.local/devices.json`. This is a development configuration, not a secret vault. File access is governed by the host's filesystem permissions; no claim is made that the program sets Windows ACLs or encrypts the configuration. Protect the file and database, and never upload them.

The local simulator shares the receiver configuration for convenience. For hardware integration, provision each device with only its own key. Loaded receiver keys remain in memory until restart. To revoke a device in this version, remove its entry from the configuration and restart the receiver. Automated rotation and enrollment are future work.

Public test fixtures use deterministic test keys only. The demo generates fresh temporary credentials and prints no secrets.

## TLS-enabled lab setup

Supply a certificate and key already issued for your receiver hostname:

```bash
python -m iot_guardian serve --host 0.0.0.0 --cert .local/server.pem --key .local/server.key
python -m iot_guardian simulate --url https://receiver.example:8765 --ca .local/ca.pem
```

Both `--cert` and `--key` are required together. Non-loopback binding without TLS is refused. HTTPS uses default certificate/hostname verification; `--ca` supplies a trusted issuer rather than disabling verification. There is no insecure verification bypass flag.

These commands are illustrative; certificates and DNS must match your actual lab. TLS-specific certificate-chain interoperability is not exercised by the initial automated test suite. Test it in your lab before attaching devices.

## Before production

Python documents that `http.server` is not recommended for production. This receiver is a learning adapter. Production work would require a hardened server, request rate/concurrency limits, secret management, revocation/rotation, metrics and audit retention, storage retention/backup rules, synchronized clocks, and operational security review. The current implementation has no append-only audit log and does not bound database growth.

## References

- [Python HMAC documentation](https://docs.python.org/3.12/library/hmac.html)
- [Python SQLite documentation](https://docs.python.org/3.12/library/sqlite3.html)
- [Python HTTP server documentation](https://docs.python.org/3.12/library/http.server.html)
- [Python SSL documentation](https://docs.python.org/3.12/library/ssl.html)
