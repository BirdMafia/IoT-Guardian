from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO

from iot_guardian.__main__ import main
from iot_guardian.client import PATH, encode_reading, request, validate_url
from iot_guardian.config import load_keys, provision
from iot_guardian.demo import running_server, run_demo
from iot_guardian.security import Rejected, authenticate, signed_headers
from iot_guardian.server import make_server, validate_reading
from iot_guardian.storage import Store

READING = {"temperature_c": 25, "humidity_pct": 50, "battery_v": 3.8}
KEYS = {"sensor-a": bytes(range(32)), "sensor-b": bytes(range(32, 64))}


class SecurityTests(unittest.TestCase):
    def test_all_signed_fields_are_bound(self):
        body = encode_reading(READING)
        headers = signed_headers(KEYS["sensor-a"], "POST", PATH, "sensor-a", body, timestamp=1000)
        self.assertEqual(authenticate(KEYS, "POST", PATH, headers, body, now=1000)[0], "sensor-a")
        for method, path, payload in [("GET", PATH, body), ("POST", "/other", body), ("POST", PATH, body + b" ")]:
            with self.subTest(method=method, path=path, payload=payload), self.assertRaises(Rejected):
                authenticate(KEYS, method, path, headers, payload, now=1000)
        for name, value in [("X-Device-ID", "sensor-b"), ("X-Timestamp", "1001"), ("X-Nonce", "0" * 32)]:
            with self.subTest(header=name), self.assertRaises(Rejected):
                authenticate(KEYS, "POST", PATH, {**headers, name: value}, body, now=1000)

    def test_old_and_future_requests_rejected(self):
        for stamp in (879, 1121):
            headers = signed_headers(KEYS["sensor-a"], "GET", PATH, "sensor-a", timestamp=stamp)
            with self.subTest(stamp=stamp), self.assertRaises(Rejected):
                authenticate(KEYS, "GET", PATH, headers, b"", now=1000)

    def test_malformed_and_unknown_identity_rejected(self):
        for device in ("unknown", "sensor-a\nspoof"):
            headers = signed_headers(KEYS["sensor-a"], "GET", PATH, device, timestamp=1000)
            with self.subTest(device=device), self.assertRaises(Rejected):
                authenticate(KEYS, "GET", PATH, headers, b"", now=1000)
        headers = signed_headers(KEYS["sensor-a"], "GET", PATH, "sensor-a", timestamp=1000)
        for signature in ("é" * 64, "x", "0" * 64):
            with self.subTest(signature=signature), self.assertRaises(Rejected):
                authenticate(KEYS, "GET", PATH, {**headers, "X-Signature": signature}, b"", now=1000)

    def test_invalid_readings(self):
        invalid = [b"[]", b"{}", b"null", b"\xff", b"{", b'{"temperature_c":25,"temperature_c":26,"humidity_pct":50,"battery_v":3.8}']
        for field, value in [("temperature_c", True), ("temperature_c", float("nan")),
                             ("temperature_c", float("inf")), ("humidity_pct", 101),
                             ("battery_v", -1), ("battery_v", "3.8")]:
            invalid.append(json.dumps({**READING, field: value}).encode())
        for body in invalid:
            with self.subTest(body=body), self.assertRaises(Rejected):
                validate_reading(body)

    def test_plaintext_remote_transport_refused(self):
        for url in ("http://example.com", "http://localhost", "ftp://127.0.0.1", "https://user:pass@example.com", "https://example.com/path"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_url(url)
        self.assertEqual(validate_url("https://example.com/"), "https://example.com")
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            make_server(KEYS, Path(directory) / "db", host="0.0.0.0")

    def test_provisioning_does_not_overwrite_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "devices.json"
            generated = provision(path, ["sensor-a", "sensor-b"])
            self.assertEqual(load_keys(path), generated)
            self.assertNotEqual(generated["sensor-a"], generated["sensor-b"])
            with self.assertRaises(FileExistsError):
                provision(path, ["sensor-a"])


class StorageTests(unittest.TestCase):
    def test_replay_survives_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "db"
            Store(path).accept("sensor-a", "nonce", 1000, 1000, READING)
            with self.assertRaises(Rejected):
                Store(path).accept("sensor-a", "nonce", 1000, 1001, READING)
            history = Store(path).accept("sensor-a", "new", 1001, 1001)
            self.assertEqual(len(history["readings"]), 1)

    def test_future_nonce_not_evicted_early(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "db")
            store.accept("sensor-a", "future", 1060, 1000, READING)
            store.accept("sensor-b", "other", 1100, 1100, READING)
            with self.assertRaises(Rejected):
                store.accept("sensor-a", "future", 1060, 1100, READING)

    def test_parallel_replay_has_one_winner(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "db")

            def attempt(_):
                try:
                    store.accept("sensor-a", "same", 1000, 1000, READING)
                    return "accepted"
                except Rejected:
                    return "replay"

            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(attempt, range(8)))
            self.assertEqual(outcomes.count("accepted"), 1)
            self.assertEqual(outcomes.count("replay"), 7)


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.runtime = running_server(KEYS, Path(self.temp.name) / "db")
        self.url = self.runtime.__enter__()

    def tearDown(self):
        self.runtime.__exit__(None, None, None)
        self.temp.cleanup()

    def send(self, body=None, device="sensor-a", method="POST"):
        body = encode_reading(READING) if body is None else body
        headers = signed_headers(KEYS[device], method, PATH, device, body)
        return request(self.url, method, headers, body)

    def test_success_replay_and_identity_isolation(self):
        body = encode_reading(READING)
        headers = signed_headers(KEYS["sensor-a"], "POST", PATH, "sensor-a", body)
        self.assertEqual(request(self.url, "POST", headers, body)[0], 201)
        self.assertEqual(request(self.url, "POST", headers, body)[0], 409)
        self.assertEqual(self.send(device="sensor-b")[0], 201)
        status, result = self.send(b"", method="GET")
        self.assertEqual(status, 200)
        self.assertEqual(len(result["readings"]), 1)
        self.assertEqual(result["readings"][0]["device_id"], "sensor-a")

    def test_unsigned_tampered_and_stale_rejected(self):
        body = encode_reading(READING)
        self.assertEqual(request(self.url, "POST", {}, body)[0], 401)
        headers = signed_headers(KEYS["sensor-a"], "POST", PATH, "sensor-a", body)
        self.assertEqual(request(self.url, "POST", headers, body + b" ")[0], 401)
        stale = signed_headers(KEYS["sensor-a"], "POST", PATH, "sensor-a", body, timestamp=int(time.time()) - 120)
        self.assertEqual(request(self.url, "POST", stale, body)[0], 401)

    def test_validation_and_body_limit(self):
        self.assertEqual(self.send(b"[]")[0], 422)
        self.assertEqual(self.send(b"x" * 4097)[0], 413)

    def test_get_replay_rejected(self):
        headers = signed_headers(KEYS["sensor-a"], "GET", PATH, "sensor-a")
        self.assertEqual(request(self.url, "GET", headers)[0], 200)
        self.assertEqual(request(self.url, "GET", headers)[0], 409)

    def test_duplicate_auth_headers_rejected(self):
        from urllib.parse import urlsplit
        origin = urlsplit(self.url)
        connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=5)
        try:
            connection.putrequest("GET", PATH)
            headers = signed_headers(KEYS["sensor-a"], "GET", PATH, "sensor-a")
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.putheader("X-Device-ID", "sensor-b")
            connection.endheaders()
            response = connection.getresponse()
            self.assertEqual(response.status, 401)
            response.read()
        finally:
            connection.close()

    def test_post_content_type_and_unknown_endpoint(self):
        from urllib.parse import urlsplit
        origin = urlsplit(self.url)
        connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=5)
        try:
            connection.request("POST", PATH, body=b"{}", headers={"Content-Type": "text/plain"})
            response = connection.getresponse()
            self.assertEqual(response.status, 415)
            response.read()
            connection.request("GET", "/unknown")
            response = connection.getresponse()
            self.assertEqual(response.status, 404)
            response.read()
        finally:
            connection.close()


class DemoTests(unittest.TestCase):
    def test_end_to_end_demo(self):
        result = run_demo()
        self.assertTrue(result["all_passed"], result)
        self.assertEqual(len(result["scenarios"]), 9)


class CLITests(unittest.TestCase):
    def test_init_simulate_and_read_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "devices.json"
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["init", "--config", str(path)]), 0)
            keys = load_keys(path)
            self.assertNotIn(keys["sensor-a"].hex(), output.getvalue())
            with running_server(keys, Path(directory) / "db") as url:
                with redirect_stdout(StringIO()):
                    self.assertEqual(main(["simulate", "--config", str(path), "--url", url,
                                           "--count", "3", "--interval", "0"]), 0)
                history = StringIO()
                with redirect_stdout(history):
                    self.assertEqual(main(["read", "--config", str(path), "--url", url]), 0)
                self.assertEqual(len(json.loads(history.getvalue())["readings"]), 3)


if __name__ == "__main__":
    unittest.main()
