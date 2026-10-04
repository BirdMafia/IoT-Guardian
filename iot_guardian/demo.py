"""Executable end-to-end demonstration with fresh temporary credentials."""

from contextlib import contextmanager
from pathlib import Path
import tempfile
import threading
import time

from .client import PATH, encode_reading, request
from .config import provision
from .security import signed_headers
from .server import make_server


@contextmanager
def running_server(keys, db_path):
    server = make_server(keys, db_path, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def run_demo():
    with tempfile.TemporaryDirectory(prefix="iot-guardian-") as directory:
        root = Path(directory)
        keys = provision(root / "devices.json", ["sensor-a", "sensor-b"])
        with running_server(keys, root / "telemetry.db") as url:
            results = []
            body = encode_reading({"temperature_c": 24.5, "humidity_pct": 47, "battery_v": 3.8})
            headers = signed_headers(keys["sensor-a"], "POST", PATH, "sensor-a", body)

            def record(scenario, method, headers, body, expected):
                status, result = request(url, method, headers, body)
                results.append({"scenario": scenario, "expected_status": expected,
                                "actual_status": status, "passed": status == expected})
                return result

            record("Authenticated sensor-a reading", "POST", headers, body, 201)
            record("Identical request replay", "POST", headers, body, 409)
            altered = encode_reading({"temperature_c": 99, "humidity_pct": 47, "battery_v": 3.8})
            record("Tampered payload", "POST", headers, altered, 401)
            stale = signed_headers(keys["sensor-a"], "POST", PATH, "sensor-a", body,
                                   timestamp=int(time.time()) - 120)
            record("Expired request", "POST", stale, body, 401)
            spoofed = signed_headers(keys["sensor-a"], "POST", PATH, "sensor-b", body)
            record("Sensor-a key impersonating sensor-b", "POST", spoofed, body, 401)
            headers_b = signed_headers(keys["sensor-b"], "POST", PATH, "sensor-b", body)
            record("Authenticated sensor-b reading", "POST", headers_b, body, 201)
            invalid = encode_reading({"temperature_c": 24.5, "humidity_pct": 110, "battery_v": 3.8})
            record("Out-of-range humidity", "POST",
                   signed_headers(keys["sensor-a"], "POST", PATH, "sensor-a", invalid), invalid, 422)
            own = record("Read sensor-a history", "GET",
                         signed_headers(keys["sensor-a"], "GET", PATH, "sensor-a"), b"", 200)
            isolated = len(own.get("readings", [])) == 1 and all(
                r["device_id"] == "sensor-a" for r in own.get("readings", []))
            results.append({"scenario": "Sensor-a sees only its own stored reading", "passed": isolated})
            return {"project": "IoT Guardian", "transport": "loopback HTTP",
                    "all_passed": all(r["passed"] for r in results), "scenarios": results}
