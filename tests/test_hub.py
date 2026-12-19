"""Hub tests: protocol v2, storage, alert rules, dashboard API, TLS and the end-to-end demo."""

from contextlib import ExitStack, closing
import http.cookiejar
import json
from pathlib import Path
import ssl
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener

from iot_guardian.client import encode_reading
from iot_guardian.hub.alerts import AlertEngine, offline_after
from iot_guardian.hub.db import Store, check_password, hash_password
from iot_guardian.hub.demo import run_hub_demo
from iot_guardian.hub.device import Sensor, new_event, pair
from iot_guardian.hub.protocol import InvalidEvents, parse_events
from iot_guardian.hub.runtime import ThreadedServer, build_hub
from iot_guardian.hub.tls import ensure_certificates
from iot_guardian.security import Rejected, signed_headers

NOW = 1_800_000_000


def event(kind, value, at=NOW, event_id=None):
    return {"id": event_id or new_event(kind, value)["id"], "at": at, "kind": kind, "value": value}


class ProtocolTests(unittest.TestCase):
    def body(self, events):
        return json.dumps({"events": events}).encode()

    def test_valid_events(self):
        parsed = parse_events(self.body([event("temperature_c", 21), event("leak", True), event("heartbeat", None)]), NOW)
        self.assertEqual([e["kind"] for e in parsed], ["temperature_c", "leak", "heartbeat"])
        self.assertIsInstance(parsed[0]["value"], float)

    def test_invalid_events(self):
        bad = [
            b"[]", b"{}", b'{"events": []}', b"\xff",
            self.body([event("temperature_c", 200)]),
            self.body([event("temperature_c", True)]),
            self.body([event("leak", 1)]),
            self.body([event("heartbeat", 1)]),
            self.body([event("smoke", True)]),
            self.body([event("leak", True, at=NOW - 8 * 86400)]),
            self.body([event("leak", True, at=NOW + 3600)]),
            self.body([{**event("leak", True), "extra": 1}]),
            self.body([event("leak", True, event_id="A" * 32)]),
            self.body([event("leak", True, event_id="a" * 32), event("leak", False, event_id="a" * 32)]),
            self.body([event("leak", False)] * 51),
            b'{"events": [], "events": []}',
            json.dumps({"events": [{"id": "a" * 32, "at": NOW, "kind": "temperature_c", "value": float("nan")}]}).encode(),
        ]
        for body in bad:
            with self.subTest(body=body[:80]), self.assertRaises(InvalidEvents):
                parse_events(body, NOW)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "hub.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_password_hashing(self):
        stored = hash_password("correct horse battery")
        self.assertTrue(check_password(stored, "correct horse battery"))
        self.assertFalse(check_password(stored, "wrong"))
        self.assertFalse(check_password("garbage", "x"))

    def test_pairing_is_single_use_and_expires(self):
        device_id, code = self.store.create_device("Kitchen sink", "Kitchen", "leak", 60, NOW, "test")
        self.assertEqual(device_id, "kitchen-sink")
        self.assertIsNone(self.store.device_key(device_id))
        self.assertIsNone(self.store.redeem_pairing("WRON-GCOD-EXXX", NOW))
        device, key = self.store.redeem_pairing(code["code"].lower().replace("-", " "), NOW + 1)
        self.assertEqual(self.store.device_key(device_id), key)
        self.assertIsNone(self.store.redeem_pairing(code["code"], NOW + 2))
        late = self.store.repair_device(device_id, NOW, "test")
        self.assertIsNone(self.store.redeem_pairing(late["code"], NOW + 601))
        self.assertEqual(self.store.device_key(device_id), key, "expired re-pair leaves the old key working")

    def test_duplicate_names_get_unique_ids(self):
        first, _ = self.store.create_device("Garage", "", "climate", 60, NOW, "test")
        second, _ = self.store.create_device("Garage", "", "climate", 60, NOW, "test")
        self.assertEqual((first, second), ("garage", "garage-2"))
        with self.assertRaises(ValueError):
            self.store.create_device("X", "", "toaster", 60, NOW, "test")
        with self.assertRaises(ValueError):
            self.store.create_device("X", "", "leak", 1, NOW, "test")

    def test_ingest_is_idempotent_and_replay_safe(self):
        events = [event("temperature_c", 20.0, NOW - 60), event("temperature_c", 21.0, NOW)]
        result, stored = self.store.ingest("dev", "n1", NOW, NOW, events)
        self.assertEqual((result["accepted"], len(stored)), (2, 2))
        with self.assertRaises(Rejected) as caught:
            self.store.ingest("dev", "n1", NOW, NOW, events)
        self.assertEqual(caught.exception.status, 409)
        result, stored = self.store.ingest("dev", "n2", NOW, NOW, events)
        self.assertEqual((result["accepted"], result["duplicates"], stored), (0, 2, []))
        older = [event("temperature_c", 5.0, NOW - 3600)]
        self.store.ingest("dev", "n3", NOW, NOW, older)
        latest = self.store.read("SELECT value FROM latest WHERE device='dev' AND kind='temperature_c'")
        self.assertEqual(latest[0]["value"], 21.0, "a late backlog event must not replace a newer value")

    def test_audit_log_is_append_only_and_verifiable(self):
        self.store.audit(NOW, "test", "one", {"a": 1})
        self.store.audit(NOW, "test", "two", {})
        self.assertTrue(self.store.verify_audit()["intact"])
        with closing(self.store.connect()) as db:
            import sqlite3
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("UPDATE audit SET action='edited' WHERE id=1")
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("DELETE FROM audit")
            db.execute("DROP TRIGGER audit_no_update")
            db.execute("UPDATE audit SET action='edited' WHERE id=1")
        self.assertEqual(self.store.verify_audit(), {"intact": False, "entries": 2, "broken_at": 1})

    def test_settings_validation(self):
        self.store.update_settings({"temp_low_c": 3, "away_mode": True}, NOW, "test")
        self.assertEqual(self.store.settings()["temp_low_c"], 3.0)
        for bad in ({"nope": 1}, {"away_mode": "yes"}, {"door_open_minutes": 0}, {"door_open_minutes": True},
                    {"notify_min_severity": "loud"}, {"ntfy_url": "http://ntfy.sh/x"}, {"temp_low_c": "cold"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.store.update_settings(bad, NOW, "test")


class FakeNotifier:
    def __init__(self):
        self.alerts = []

    def alert(self, alert):
        self.alerts.append(alert)


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "hub.db")
        self.notifier = FakeNotifier()
        self.engine = AlertEngine(self.store, self.notifier)
        self.device, code = self.store.create_device("Garage", "Garage", "multi", 60, NOW, "test")
        self.store.redeem_pairing(code["code"], NOW)
        self.n = 0

    def tearDown(self):
        self.temp.cleanup()

    def send(self, *events, now=NOW):
        self.n += 1
        _, stored = self.store.ingest(self.device, f"nonce{self.n}", now, now, list(events))
        self.engine.on_events(self.device, stored, now)

    def rules(self):
        return {a["rule"] for a in self.store.alerts()}

    def test_temperature_thresholds_with_hysteresis(self):
        self.send(event("temperature_c", 4.0))
        self.assertIn("temp_low", self.rules())
        self.assertIn("Pipes can freeze", self.store.alerts()[0]["message"])
        self.assertNotIn("Garage (Garage)", self.store.alerts()[0]["message"])
        self.send(event("temperature_c", 5.2))
        self.assertIn("temp_low", self.rules(), "inside the hysteresis band the alert stays")
        self.send(event("temperature_c", 6.0))
        self.assertNotIn("temp_low", self.rules())
        self.send(event("temperature_c", 40.0))
        self.assertIn("temp_high", self.rules())

    def test_one_notification_per_open_alert(self):
        for _ in range(5):
            self.send(event("temperature_c", 1.0))
        self.assertEqual(len(self.notifier.alerts), 1)

    def test_leak_stays_until_seen(self):
        self.send(event("leak", True, NOW - 120), event("leak", False, NOW - 60))
        self.assertIn("leak", self.rules(), "a leak that dried up before anyone looked is still reported")
        alert = next(a for a in self.store.alerts() if a["rule"] == "leak")
        self.assertEqual(alert["severity"], "critical")
        self.assertTrue(self.engine.acknowledge(alert["id"], "alp", NOW))
        self.assertNotIn("leak", self.rules())
        self.assertFalse(self.engine.acknowledge(alert["id"], "alp", NOW))

    def test_acknowledging_active_leak_keeps_it_open(self):
        self.send(event("leak", True))
        alert = self.store.alerts()[0]
        self.engine.acknowledge(alert["id"], "alp", NOW)
        self.assertEqual(self.store.alerts()[0]["acked_by"], "alp")

    def test_offline_and_recovery(self):
        self.send(event("heartbeat", None))
        self.engine.tick(NOW + offline_after(60) - 1)
        self.assertNotIn("offline", self.rules())
        self.engine.tick(NOW + offline_after(60) + 1)
        self.assertIn("offline", self.rules())
        self.send(event("heartbeat", None, NOW + 400), now=NOW + 400)
        self.assertNotIn("offline", self.rules())

    def test_door_left_open_and_away_mode(self):
        self.send(event("contact_open", True))
        self.assertNotIn("door_away", self.rules())
        self.engine.tick(NOW + 11 * 60)
        self.assertIn("door_open_long", self.rules())
        self.send(event("contact_open", False, NOW + 700), now=NOW + 700)
        self.assertNotIn("door_open_long", self.rules())
        self.store.update_settings({"away_mode": True}, NOW, "test")
        self.send(event("contact_open", True, NOW + 800), now=NOW + 800)
        self.assertIn("door_away", self.rules())
        self.engine.tick(NOW + 800 + 6 * 3600 + 1)
        self.assertNotIn("door_away", self.rules(), "away alerts expire instead of piling up")

    def test_battery_and_humidity(self):
        self.send(event("battery_v", 3.1), event("humidity_pct", 80))
        self.assertTrue({"battery_low", "humidity_high"} <= self.rules())
        self.send(event("battery_v", 4.0), event("humidity_pct", 50))
        self.assertFalse({"battery_low", "humidity_high"} & self.rules())

    def test_revoking_device_resolves_its_alerts(self):
        self.send(event("leak", True))
        self.store.revoke_device(self.device, NOW, "test")
        self.assertEqual(self.store.alerts(), [])
        self.assertIsNone(self.store.device_key(self.device))


class Browser:
    """Minimal cookie-keeping client for the dashboard API."""

    def __init__(self, url, ca=None):
        self.url = url
        self.opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                   HTTPSHandler(context=ssl.create_default_context(cafile=ca)))

    def call(self, method, path, body=None, csrf=True, headers=None):
        data = None if body is None else json.dumps(body).encode()
        request = Request(self.url + path, data=data, method=method, headers=headers or {})
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if csrf:
            request.add_header("X-Guardian", "1")
        try:
            with self.opener.open(request, timeout=10) as response:
                raw = response.read()
                return response.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw), response.headers
        except HTTPError as error:
            with error:
                raw = error.read()
                return error.code, (json.loads(raw) if raw[:1] == b"{" else raw), error.headers


class HubHTTPTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        directory = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.sent = []
        self.hub = build_hub(directory, sender=lambda m: self.sent.append(m) or {"ok": True}, tick_interval=3600)
        self.stack.callback(self.hub.close)
        self.url = self.stack.enter_context(ThreadedServer(self.hub.app))
        self.hub.store.add_user("alp", "a long enough password", int(time.time()))
        self.browser = Browser(self.url)

    def tearDown(self):
        self.stack.close()

    def login(self):
        status, _, _ = self.browser.call("POST", "/api/login", {"user": "alp", "password": "a long enough password"})
        self.assertEqual(status, 200)

    def test_dashboard_requires_sign_in(self):
        self.assertEqual(self.browser.call("GET", "/api/overview")[0], 401)
        self.assertEqual(self.browser.call("POST", "/api/login", {"user": "alp", "password": "wrong password"})[0], 401)
        self.assertEqual(self.browser.call("POST", "/api/login", {"user": "nobody", "password": "x" * 12})[0], 401)
        self.login()
        status, data, _ = self.browser.call("GET", "/api/overview")
        self.assertEqual((status, data["devices"]), (200, []))

    def test_login_is_rate_limited(self):
        codes = [self.browser.call("POST", "/api/login", {"user": "alp", "password": "wrong password"})[0]
                 for _ in range(7)]
        self.assertEqual(codes[-1], 429)

    def test_cross_site_requests_refused(self):
        self.login()
        self.assertEqual(self.browser.call("POST", "/api/devices", {"name": "x", "kind": "leak"}, csrf=False)[0], 403)
        self.assertEqual(self.browser.call("POST", "/api/login", {"user": "alp", "password": "x"}, csrf=False)[0], 403)

    def test_security_headers_and_static_files(self):
        status, body, headers = self.browser.call("GET", "/", csrf=False)
        self.assertEqual(status, 200)
        self.assertIn(b"Home Guardian", body)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(self.browser.call("GET", "/static/app.js", csrf=False)[0], 200)
        self.assertEqual(self.browser.call("GET", "/static/..%2Fdb.py", csrf=False)[0], 404)
        self.assertEqual(self.browser.call("GET", "/static/db.py", csrf=False)[0], 404)

    def test_add_pair_report_and_view(self):
        self.login()
        status, pairing, _ = self.browser.call("POST", "/api/devices",
                                               {"name": "Kitchen sink", "room": "Kitchen", "kind": "leak", "interval_s": 60})
        self.assertEqual(status, 200)
        self.assertIn("<svg", pairing["qr_svg"])
        credentials = pair(self.url, pairing["code"])
        sensor = Sensor(self.url, credentials["device_id"], credentials["key"])
        sensor.record("leak", True)
        sensor.record("battery_v", 3.9)
        self.assertTrue(sensor.flush())
        self.hub.notifier.drain()
        status, data, _ = self.browser.call("GET", "/api/overview")
        device = data["devices"][0]
        self.assertEqual((device["status"], device["latest"]["leak"]["value"]), ("online", 1.0))
        self.assertEqual(data["alerts"][0]["rule"], "leak")
        self.assertEqual(len(self.sent), 1)
        alert_id = data["alerts"][0]["id"]
        self.assertEqual(self.browser.call("POST", f"/api/alerts/{alert_id}/ack", {})[0], 200)
        status, history, _ = self.browser.call("GET", f"/api/devices/{device['id']}/history?kind=leak&hours=24")
        self.assertEqual(len(history["points"]), 1)
        self.assertEqual(self.browser.call("PATCH", f"/api/devices/{device['id']}", {"room": "Utility"})[0], 200)
        self.assertEqual(self.browser.call("PATCH", f"/api/devices/{device['id']}", {"kind": "door"})[0], 422)
        # Re-pairing rotates the key; the old key stops working.
        status, repair, _ = self.browser.call("POST", f"/api/devices/{device['id']}/repair", {})
        new = pair(self.url, repair["code"])
        sensor.record("leak", False)
        self.assertFalse(sensor.flush())
        self.assertEqual(sensor.last_response[0], 401)
        sensor.key = bytes.fromhex(new["key"])
        self.assertTrue(sensor.flush())
        self.assertEqual(self.browser.call("DELETE", f"/api/devices/{device['id']}")[0], 200)
        sensor.record("leak", False)
        self.assertFalse(sensor.flush())
        status, audit, _ = self.browser.call("GET", "/api/audit")
        self.assertTrue(audit["verification"]["intact"])
        self.assertIn("device.revoke", [e["action"] for e in audit["entries"]])

    def test_failed_pairing_is_rate_limited(self):
        outcomes = []
        for _ in range(7):
            try:
                pair(self.url, "AAAA-BBBB-CCCC")
            except ValueError as error:
                outcomes.append(str(error))
        self.assertIn("Too many failed pairing attempts", outcomes[-1])

    def test_sensor_request_limits(self):
        _, code = self.hub.store.create_device("Door", "", "door", 60, int(time.time()), "test")
        credentials = pair(self.url, code["code"])
        sensor = Sensor(self.url, credentials["device_id"], credentials["key"])
        body, headers = sensor.signed_post([new_event("contact_open", "yes")])
        self.assertEqual(sensor.post(body, headers)[0], 422)
        big = json.dumps({"events": [new_event("heartbeat", None)], "pad": "x" * 20000}).encode()
        self.assertEqual(sensor.post(big, signed_headers(sensor.key, "POST", "/v2/events", sensor.device_id, big))[0], 413)
        body, headers = sensor.signed_post([new_event("heartbeat", None)])
        v1_style = signed_headers(sensor.key, "POST", "/v2/events", sensor.device_id, body)
        self.assertEqual(sensor.post(body, v1_style)[0], 401, "a v1 signature is not valid for v2")
        status, data, _ = self.browser.call("POST", "/api/login", {"user": "alp", "password": "a long enough password"})
        status, data, _ = self.browser.call("GET", "/api/overview")
        self.assertGreaterEqual(sum(data["rejected"].values()), 3)

    def test_v1_readings_still_accepted(self):
        _, code = self.hub.store.create_device("Old sensor", "", "climate", 60, int(time.time()), "test")
        credentials = pair(self.url, code["code"])
        key = bytes.fromhex(credentials["key"])
        body = encode_reading({"temperature_c": 22.5, "humidity_pct": 40, "battery_v": 3.9})
        headers = signed_headers(key, "POST", "/v1/readings", credentials["device_id"], body)
        # Send the exact signed bytes.
        request = Request(self.url + "/v1/readings", data=body, method="POST",
                          headers={**headers, "Content-Type": "application/json"})
        with build_opener().open(request, timeout=5) as response:
            self.assertEqual(response.status, 201)
        device = self.hub.store.device(credentials["device_id"])
        self.assertEqual(device["latest"]["temperature_c"]["value"], 22.5)


class TLSTests(unittest.TestCase):
    def test_sensor_verifies_hub_with_local_ca(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            cert, key, ca, fingerprint = ensure_certificates(Path(directory) / "tls")
            self.assertEqual(len(fingerprint.split(":")), 32)
            self.assertEqual(ensure_certificates(Path(directory) / "tls")[3], fingerprint, "reused, not regenerated")
            hub = build_hub(Path(directory) / "data", tick_interval=3600)
            stack.callback(hub.close)
            url = stack.enter_context(ThreadedServer(hub.app, cert, key))
            self.assertTrue(url.startswith("https://"))
            _, code = hub.store.create_device("Basement", "", "leak", 60, int(time.time()), "test")
            with self.assertRaises(Exception):
                pair(url, code["code"])  # default trust store does not know the hub's CA
            credentials = pair(url, code["code"], ca=ca)
            sensor = Sensor(url, credentials["device_id"], credentials["key"], ca=ca)
            sensor.record("leak", False)
            self.assertTrue(sensor.flush())


class HubDemoTests(unittest.TestCase):
    def test_end_to_end_demo(self):
        result = run_hub_demo()
        self.assertTrue(result["all_passed"], json.dumps(result, indent=2))
        self.assertGreaterEqual(len(result["scenarios"]), 17)


if __name__ == "__main__":
    unittest.main()
