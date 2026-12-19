"""Alert delivery: phone push (Web Push) and ntfy, with a retrying background queue."""

import base64
import json
import logging
from pathlib import Path
import queue
import threading
import time
from urllib.request import Request, urlopen

log = logging.getLogger("iot_guardian.notify")

SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}
NTFY_PRIORITY = {"info": "3", "warning": "4", "critical": "5"}
VAPID_SUBJECT = "https://github.com/BirdMafia/IoT-Guardian"


def load_vapid(directory):
    """Create (once) and load the hub's Web Push signing key. Returns (private_pem_path, public_key_b64url)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    path = Path(directory) / "vapid_private.pem"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        with open(path, "xb") as stream:
            stream.write(pem)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    raw = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return str(path), base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class Notifier:
    """Sends alerts on a background thread so sensors never wait on phone delivery."""

    def __init__(self, store, vapid_private=None, retries=3, backoff=2.0, sender=None):
        self.store = store
        self.vapid_private = vapid_private
        self.retries = retries
        self.backoff = backoff
        self.sent = []  # recent delivery outcomes, newest last, for the settings page and tests
        self._send = sender or self._deliver
        self._queue = queue.Queue()
        self._thread = threading.Thread(target=self._run, name="notifier", daemon=True)
        self._stopped = threading.Event()

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stopped.set()
        self._queue.put(None)

    def wanted(self, severity):
        floor = self.store.settings()["notify_min_severity"]
        return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(floor, 1)

    def alert(self, alert, title=None):
        if not self.wanted(alert["severity"]):
            return False
        self.enqueue({"title": title or alert_title(alert), "body": alert["message"],
                      "severity": alert["severity"], "tag": f"alert-{alert['id']}"})
        return True

    def enqueue(self, message):
        self._queue.put(message)

    def drain(self, timeout=5.0):
        """Wait until queued messages are handled (used by tests and the demo)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._queue.unfinished_tasks == 0:
                return True
            time.sleep(0.02)
        return False

    def _run(self):
        while not self._stopped.is_set():
            message = self._queue.get()
            try:
                if message is None:
                    return
                for attempt in range(self.retries):
                    try:
                        outcome = self._send(message)
                        self._record(message, outcome)
                        break
                    except Exception as error:  # delivery must never crash the hub
                        if attempt + 1 == self.retries:
                            self._record(message, {"error": type(error).__name__})
                        else:
                            time.sleep(self.backoff * (attempt + 1))
            finally:
                self._queue.task_done()

    def _record(self, message, outcome):
        self.sent.append({"at": int(time.time()), "title": message["title"], "outcome": outcome})
        del self.sent[:-50]

    def _deliver(self, message):
        outcome = {"push": 0, "ntfy": False}
        failures = []
        if self.vapid_private:
            for sub in self.store.push_subs():
                try:
                    self._webpush(sub, message)
                    outcome["push"] += 1
                except Exception as error:
                    status = getattr(getattr(error, "response", None), "status_code", None)
                    if status in (404, 410):
                        self.store.remove_push(sub["endpoint"])  # phone unsubscribed
                    else:
                        failures.append(error)
        url = self.store.settings()["ntfy_url"]
        if url:
            request = Request(url, data=message["body"].encode("utf-8"), method="POST", headers={
                "Title": message["title"].encode("ascii", "replace").decode("ascii"),
                "Priority": NTFY_PRIORITY.get(message.get("severity"), "3"),
                "Tags": "rotating_light" if message.get("severity") == "critical" else "house",
            })
            with urlopen(request, timeout=10) as response:
                outcome["ntfy"] = 200 <= response.status < 300
        if failures and not outcome["push"] and not outcome["ntfy"]:
            raise failures[0]
        return outcome

    def _webpush(self, sub, message):
        from pywebpush import webpush

        webpush(subscription_info={"endpoint": sub["endpoint"], "keys": {"p256dh": sub["p256dh"], "auth": sub["auth"]}},
                data=json.dumps(message), vapid_private_key=self.vapid_private,
                vapid_claims={"sub": VAPID_SUBJECT}, ttl=3600,
                headers={"Urgency": "high" if message.get("severity") == "critical" else "normal"})


def alert_title(alert):
    prefix = {"critical": "ALERT", "warning": "Warning", "info": "Notice"}.get(alert["severity"], "Notice")
    return f"{prefix}: {RULE_TITLES.get(alert['rule'], alert['rule'])}"


RULE_TITLES = {
    "leak": "Water detected",
    "temp_low": "Too cold",
    "temp_high": "Too hot",
    "humidity_high": "Humidity high",
    "battery_low": "Battery low",
    "door_open_long": "Door left open",
    "door_away": "Door opened while away",
    "motion_away": "Motion while away",
    "offline": "Sensor offline",
}
