# Future hardware integration

The current project uses simulated devices. It has not been tested on an ESP32 or Raspberry Pi.

1. Run the existing receiver on a Raspberry Pi with Python 3.12+, or move the HTTP adapter to a hardened server before broader use.
2. Add an ESP32 sensor client that reproduces the signing bytes in `protocol.md` exactly.
3. Provision each ESP32 with its own key and trusted TLS issuer. Do not distribute the receiver's full key configuration.
4. Synchronize the device clock before submitting readings and generate a fresh random nonce for every request.
5. Check cross-language signatures against Python-generated fixtures before hardware networking tests.
6. Add event IDs and explicitly defined retry semantics before implementing offline queues.
7. Test reconnection, stale clocks, power loss, certificate validation, revoked device keys, and storage failures.

A useful first hardware demo would connect two ESP32 sensors to a Raspberry Pi receiver, with one device's key unable to authorize requests as the other. Choose actual sensors and document wiring and validation bounds at that stage.
