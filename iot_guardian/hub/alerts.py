"""Alert rules: priorities, de-duplication, offline detection and expiry.

Two kinds of alert:

* State alerts (too hot, too cold, humid, battery low, offline, door left open)
  resolve on their own when the condition clears.
* Event alerts (water detected, door or motion while away) stay open until
  someone acknowledges them, so a leak that came and went while nobody looked
  is still seen. Acknowledging resolves them once the condition has cleared.

At most one alert is open per sensor and rule, so a sensor reporting every
minute cannot flood the inbox or your phone.
"""

import logging
import threading
import time

log = logging.getLogger("iot_guardian.alerts")

HYSTERESIS = {"temp_c": 0.5, "humidity_pct": 2.0, "battery_v": 0.1}
EVENT_RULES = {"leak", "door_away", "motion_away"}
AWAY_ALERT_TTL = 6 * 3600
INFO_ALERT_TTL = 24 * 3600
EVENT_RETENTION = 365 * 24 * 3600


def offline_after(interval_s):
    """Seconds of silence before a sensor counts as offline: three missed reports plus a minute."""
    return max(3 * interval_s + 60, 180)


def place(device):
    room = device.get("room")
    return f"{device['name']} ({room})" if room and room.lower() != device["name"].lower() else device["name"]


def clock_text(at):
    return time.strftime("%H:%M", time.localtime(at))


class AlertEngine:
    def __init__(self, store, notifier=None, changed=None):
        self.store = store
        self.notifier = notifier
        self.changed = changed or (lambda: None)
        self._last_prune = 0

    # ----- helpers -----
    def _open(self, device, rule, severity, message, now, ttl=None):
        alert, is_new = self.store.open_alert(device["id"] if device else None, rule, severity, message, now,
                                              now + ttl if ttl else None)
        if is_new:
            log.info("alert opened: %s %s", rule, device["id"] if device else "")
            if self.notifier:
                self.notifier.alert(alert)
        return alert

    def _resolve(self, device, rule, now):
        return self.store.resolve_alert(device["id"], rule, now)

    # ----- rules on incoming events -----
    def on_events(self, device_id, events, now):
        device = self.store.device(device_id)
        if device is None or not events:
            return
        settings = self.store.settings()
        self._resolve(device, "offline", now)
        for event in sorted(events, key=lambda e: e["at"]):
            kind, value, at = event["kind"], event["value"], event["at"]
            if kind == "leak" and value:
                self._open(device, "leak", "critical", f"Water detected by {place(device)} at {clock_text(at)}.", now)
            elif kind == "contact_open" and value and settings["away_mode"]:
                self._open(device, "door_away", "critical",
                           f"{place(device)} opened at {clock_text(at)} while away mode is on.", now, AWAY_ALERT_TTL)
            elif kind == "motion" and value and settings["away_mode"]:
                self._open(device, "motion_away", "critical",
                           f"Motion at {place(device)} at {clock_text(at)} while away mode is on.", now, AWAY_ALERT_TTL)
        # State rules use only the newest value of each kind in this batch.
        newest = {}
        for event in events:
            if event["kind"] not in newest or event["at"] >= newest[event["kind"]]["at"]:
                newest[event["kind"]] = event
        self._state_rules(device, {k: e["value"] for k, e in newest.items()}, settings, now)
        self.changed()

    def _state_rules(self, device, values, settings, now):
        if "temperature_c" in values:
            t = values["temperature_c"]
            if t < settings["temp_low_c"]:
                self._open(device, "temp_low", "warning",
                           f"{place(device)} is {t:.1f}°C, below {settings['temp_low_c']:g}°C. Pipes can freeze.", now)
            elif t >= settings["temp_low_c"] + HYSTERESIS["temp_c"]:
                self._resolve(device, "temp_low", now)
            if t > settings["temp_high_c"]:
                self._open(device, "temp_high", "warning",
                           f"{place(device)} is {t:.1f}°C, above {settings['temp_high_c']:g}°C.", now)
            elif t <= settings["temp_high_c"] - HYSTERESIS["temp_c"]:
                self._resolve(device, "temp_high", now)
        if "humidity_pct" in values:
            h = values["humidity_pct"]
            if h > settings["humidity_high_pct"]:
                self._open(device, "humidity_high", "info",
                           f"{place(device)} humidity is {h:.0f}%, above {settings['humidity_high_pct']:g}%. "
                           "Mold risk if it stays high.", now, INFO_ALERT_TTL)
            elif h <= settings["humidity_high_pct"] - HYSTERESIS["humidity_pct"]:
                self._resolve(device, "humidity_high", now)
        if "battery_v" in values:
            b = values["battery_v"]
            if b < settings["battery_low_v"]:
                self._open(device, "battery_low", "info",
                           f"{place(device)} battery is {b:.2f} V. Replace or recharge it soon.", now, INFO_ALERT_TTL)
            elif b >= settings["battery_low_v"] + HYSTERESIS["battery_v"]:
                self._resolve(device, "battery_low", now)
        if values.get("contact_open") is False:
            self._resolve(device, "door_open_long", now)

    # ----- acknowledgement -----
    def acknowledge(self, alert_id, user, now):
        if not self.store.ack_alert(alert_id, now, user):
            return False
        rows = self.store.read("SELECT device, rule FROM alerts WHERE id=?", (alert_id,))
        if rows and rows[0]["rule"] in EVENT_RULES:
            device = self.store.device(rows[0]["device"]) if rows[0]["device"] else None
            latest = (device or {}).get("latest", {})
            cleared = {
                "leak": not latest.get("leak", {}).get("value"),
                "door_away": True,
                "motion_away": True,
            }[rows[0]["rule"]]
            if cleared:
                with self.store.tx() as db:
                    db.execute("UPDATE alerts SET resolved_at=?, updated_at=? WHERE id=? AND resolved_at IS NULL",
                               (now, now, alert_id))
        self.changed()
        return True

    # ----- periodic checks -----
    def tick(self, now):
        settings = self.store.settings()
        changed = False
        for device in self.store.devices():
            if not device["paired_at"]:
                continue
            seen = device["last_seen"] or device["paired_at"]
            silent = now - seen
            if silent > offline_after(device["interval_s"]):
                minutes = int(silent // 60)
                text = f"{minutes} min" if minutes < 120 else f"{minutes // 60} h"
                self._open(device, "offline", "warning",
                           f"{place(device)} has not reported for {text}. Its readings on the dashboard are stale.", now)
                changed = True
            contact = device["latest"].get("contact_open")
            if contact and contact["value"] and now - contact["at"] > settings["door_open_minutes"] * 60:
                self._open(device, "door_open_long", "warning",
                           f"{place(device)} has been open since {clock_text(contact['at'])}.", now)
                changed = True
        if self.store.expire_alerts(now):
            changed = True
        if now - self._last_prune > 3600:
            self._last_prune = now
            self.store.prune_events(now - EVENT_RETENTION)
        if changed:
            self.changed()

    def run_forever(self, stop, interval=15, clock=time.time):
        while not stop.wait(interval):
            try:
                self.tick(int(clock()))
            except Exception:  # keep checking even if one pass fails
                log.exception("alert tick failed")


def start_ticker(engine, interval=15, clock=time.time):
    stop = threading.Event()
    thread = threading.Thread(target=engine.run_forever, args=(stop, interval, clock), name="alert-ticker", daemon=True)
    thread.start()
    return stop
