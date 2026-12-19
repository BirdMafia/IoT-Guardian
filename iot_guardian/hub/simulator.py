"""A virtual house: six simulated sensors with a day of history and a scripted evening.

Scenario (one step every few seconds):
  * living room and bedroom report normal climate; the bedroom battery is weak
  * the garage cools until it crosses the freeze warning
  * the kitchen sink sensor detects water, then dries out
  * the front door is opened and left open
  * the basement sensor goes silent, so it is reported offline
  * an attacker replays, tampers with and forges sensor messages; all are refused
"""

import math
import random
import time

from ..security import signed_headers
from .device import Sensor, new_event, pair
from .protocol import EVENTS_PATH, VERSION, encode_events

HOUSE = [
    {"name": "Kitchen sink", "room": "Kitchen", "kind": "leak", "interval_s": 60},
    {"name": "Living room", "room": "Living room", "kind": "climate", "interval_s": 60},
    {"name": "Front door", "room": "Hallway", "kind": "door", "interval_s": 60},
    {"name": "Garage", "room": "Garage", "kind": "climate", "interval_s": 60},
    {"name": "Bedroom", "room": "Bedroom", "kind": "climate", "interval_s": 60},
    {"name": "Basement", "room": "Basement", "kind": "leak", "interval_s": 10},
]


def climate(name, at, rng):
    base = {"Living room": 21.5, "Garage": 9.0, "Bedroom": 20.0}[name]
    swing = 2.5 * math.sin((at % 86400) / 86400 * 2 * math.pi - math.pi / 2)
    return round(base + swing + rng.uniform(-0.3, 0.3), 2), round(45 + 6 * math.sin(at / 9000) + rng.uniform(-1, 1), 1)


class VirtualHouse:
    def __init__(self, store, hub_url, ca=None, seed=7, clock=time.time):
        self.store, self.hub_url, self.ca, self.clock = store, hub_url, ca, clock
        self.rng = random.Random(seed)
        self.sensors = {}
        self.step_count = 0

    def setup(self):
        now = int(self.clock())
        for spec in HOUSE:
            _, code = self.store.create_device(spec["name"], spec["room"], spec["kind"], spec["interval_s"], now,
                                               "simulator")
            credentials = pair(self.hub_url, code["code"], self.ca)
            self.sensors[spec["name"]] = Sensor(self.hub_url, credentials["device_id"], credentials["key"], self.ca)
        self.backfill(now)
        return self

    def backfill(self, now):
        """A day of history, uploaded the way a sensor empties its offline queue."""
        for name, sensor in self.sensors.items():
            spec = next(s for s in HOUSE if s["name"] == name)
            for at in range(now - 86400, now - 300, 600):
                if spec["kind"] == "climate":
                    temp, humidity = climate(name, at, self.rng)
                    sensor.record("temperature_c", temp, at)
                    sensor.record("humidity_pct", humidity, at)
                    if at % 3600 < 600:
                        battery = round(3.30 + 0.15 * (now - at) / 86400, 2) if name == "Bedroom" else 3.9
                        sensor.record("battery_v", battery, at)
                elif spec["kind"] == "leak":
                    if at % 3600 < 600:
                        sensor.record("leak", False, at)
                        sensor.record("battery_v", 3.8, at)
                elif spec["kind"] == "door":
                    hour = (at % 86400) // 3600
                    if hour in (7, 8, 17, 18) and at % 3600 < 600:
                        sensor.record("contact_open", True, at)
                        sensor.record("contact_open", False, at + 90)
                    if at % 3600 < 600:
                        sensor.record("battery_v", 3.7, at)
            if name == "Basement":
                sensor.record("leak", False, now - 1800)
            sensor.flush()

    def step(self):
        now = int(self.clock())
        n = self.step_count = self.step_count + 1
        for name, sensor in self.sensors.items():
            if name in ("Living room", "Bedroom", "Garage"):
                temp, humidity = climate(name, now, self.rng)
                if name == "Garage":
                    temp = round(max(2.8, 7.5 - 0.6 * n), 2)
                sensor.record("temperature_c", temp)
                sensor.record("humidity_pct", humidity)
                sensor.record("battery_v", 3.25 if name == "Bedroom" else 3.9)
            elif name == "Kitchen sink":
                sensor.record("leak", 6 <= n < 12)
            elif name == "Front door":
                if n == 8:
                    sensor.record("contact_open", True)
                else:
                    sensor.record("heartbeat", None)
            elif name == "Basement":
                continue  # silent: unplugged or out of Wi-Fi range
            sensor.flush()
        if n == 3:
            return self.attacks()
        return None

    def attacks(self):
        """Three common attacks against sensor traffic. Each must be refused."""
        kitchen, living = self.sensors["Kitchen sink"], self.sensors["Living room"]
        outcomes = {}
        body, headers = kitchen.signed_post([new_event("leak", False)])
        kitchen.post(body, headers)
        outcomes["replay"] = kitchen.post(body, headers)[0]
        tampered = body.replace(b"false", b"true ")[: len(body)]
        outcomes["tamper"] = kitchen.post(tampered, headers)[0]
        forged_body = encode_events([new_event("leak", True)])
        forged = signed_headers(kitchen.key, "POST", EVENTS_PATH, living.device_id, forged_body, version=VERSION)
        outcomes["forged_identity"] = kitchen.post(forged_body, forged)[0]
        return outcomes

    def run(self, steps=None, period=5.0, on_step=None):
        while steps is None or self.step_count < steps:
            result = self.step()
            if on_step:
                on_step(self.step_count, result)
            time.sleep(period)
