"""Automated end-to-end check of the hub over real HTTP, with a JSON report.

Every scenario uses fresh temporary keys and data. Nothing secret is printed.
"""

from contextlib import ExitStack
from pathlib import Path
import tempfile
import time

from .device import Sensor, new_event, pair
from .runtime import ThreadedServer, build_hub
from .simulator import VirtualHouse


def run_hub_demo():
    results = []

    def check(scenario, passed, detail=None):
        entry = {"scenario": scenario, "passed": bool(passed)}
        if detail is not None:
            entry["detail"] = detail
        results.append(entry)

    delivered = []
    with tempfile.TemporaryDirectory(prefix="home-guardian-") as directory, ExitStack() as stack:
        hub = build_hub(Path(directory), sender=lambda message: delivered.append(message) or {"captured": True},
                        tick_interval=3600)
        stack.callback(hub.close)
        url = stack.enter_context(ThreadedServer(hub.app))
        store, now = hub.store, int(time.time())

        # Pairing
        device_id, code = store.create_device("Laundry", "Utility room", "leak", 60, now, "demo")
        try:
            pair(url, "AAAA-BBBB-CCCC")
            check("Wrong pairing code refused", False)
        except ValueError:
            check("Wrong pairing code refused", True)
        credentials = pair(url, code["code"])
        check("Sensor pairs with a one-time code", credentials["device_id"] == device_id)
        try:
            pair(url, code["code"])
            check("Pairing code cannot be reused", False)
        except ValueError:
            check("Pairing code cannot be reused", True)
        sensor = Sensor(url, device_id, credentials["key"])

        # Normal traffic, retries and offline backlog
        sensor.record("leak", False)
        sensor.record("battery_v", 3.9)
        check("Signed events stored", sensor.flush() and sensor.last_response[1]["accepted"] == 2)
        retry = [new_event("heartbeat", None)]
        first = sensor.post(*sensor.signed_post(retry))
        again = sensor.post(*sensor.signed_post(retry))
        check("Retry after a lost reply is not stored twice",
              first[1].get("accepted") == 1 and again[1].get("duplicates") == 1)
        for minutes in range(120, 0, -10):
            sensor.record("leak", False, now - minutes * 60)
        check("Two hours of queued readings upload after an outage",
              sensor.flush() and sensor.last_response[0] == 200 and not sensor.queue)

        # Attacks
        body, headers = sensor.signed_post([new_event("leak", False)])
        sensor.post(body, headers)
        check("Replayed request refused", sensor.post(body, headers)[0] == 409)
        body, headers = sensor.signed_post([new_event("leak", False)])
        check("Tampered request refused", sensor.post(body.replace(b"false", b"true "), headers)[0] == 401)
        stale_body, stale = sensor.signed_post([new_event("leak", False)], timestamp=now - 600)
        check("Old request refused", sensor.post(stale_body, stale)[0] == 401)

        # Alerts and notifications
        sensor.record("leak", True)
        sensor.flush()
        hub.notifier.drain()
        alerts = store.alerts()
        check("Leak opens a critical alert", any(a["rule"] == "leak" and a["severity"] == "critical" for a in alerts))
        check("Leak alert is sent to the phone once", sum("Water detected" in m["title"] for m in delivered) == 1)
        sensor.record("leak", True)
        sensor.flush()
        hub.notifier.drain()
        check("Repeated leak readings do not spam", sum("Water detected" in m["title"] for m in delivered) == 1)
        hub.engine.tick(now + 3600)
        check("Silent sensor reported offline", any(a["rule"] == "offline" for a in store.alerts()))
        sensor.record("leak", False)
        sensor.flush()
        check("Offline alert clears when the sensor returns",
              not any(a["rule"] == "offline" for a in store.alerts()))

        # Revocation
        store.revoke_device(device_id, now, "demo")
        sensor.record("leak", False)
        sensor.flush()
        check("Removed sensor's key stops working", sensor.last_response[0] == 401)

        # The virtual house end to end
        house = VirtualHouse(store, url).setup()
        attacks = None
        for _ in range(12):
            attacks = house.step() or attacks
        rules = {a["rule"] for a in store.alerts()}
        check("Virtual house: garage freeze, kitchen leak and attacks detected",
              {"temp_low", "leak"} <= rules and attacks == {"replay": 409, "tamper": 401, "forged_identity": 401},
              {"open_alert_rules": sorted(rules), "attacks": attacks})
        check("Audit log hash chain intact", store.verify_audit()["intact"])

    return {"project": "Home Guardian hub", "transport": "loopback HTTP",
            "all_passed": all(r["passed"] for r in results), "scenarios": results}
