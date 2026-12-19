"""SQLite storage for the hub: devices, events, alerts, users and the audit log."""

from contextlib import closing, contextmanager
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading

from ..security import Rejected, WINDOW_SECONDS

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, room TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL, key_hex TEXT, interval_s INTEGER NOT NULL,
    created_at INTEGER NOT NULL, paired_at INTEGER, revoked_at INTEGER, last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS latest (
    device TEXT NOT NULL, kind TEXT NOT NULL, value REAL, at INTEGER NOT NULL,
    PRIMARY KEY (device, kind)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, device TEXT NOT NULL, event_id TEXT NOT NULL,
    at INTEGER NOT NULL, received_at INTEGER NOT NULL, kind TEXT NOT NULL, value REAL,
    UNIQUE (device, event_id)
);
CREATE INDEX IF NOT EXISTS events_device_kind ON events(device, kind, at);
CREATE TABLE IF NOT EXISTS nonces (
    device TEXT NOT NULL, nonce TEXT NOT NULL, stamp INTEGER NOT NULL,
    PRIMARY KEY (device, nonce)
);
CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces(stamp);
CREATE TABLE IF NOT EXISTS pairings (
    code_hash TEXT PRIMARY KEY, device TEXT NOT NULL, created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL, used_at INTEGER
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, device TEXT, rule TEXT NOT NULL, severity TEXT NOT NULL,
    message TEXT NOT NULL, opened_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
    resolved_at INTEGER, acked_at INTEGER, acked_by TEXT, expires_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_alert ON alerts(COALESCE(device, ''), rule) WHERE resolved_at IS NULL;
CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS push_subs (
    endpoint TEXT PRIMARY KEY, user TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""

DEVICE_KINDS = {"leak", "climate", "door", "motion", "multi"}
PAIRING_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O/1/I/L
PAIRING_TTL = 600
SESSION_TTL = 30 * 24 * 3600
SCRYPT = {"n": 2**14, "r": 8, "p": 1}
DEFAULT_SETTINGS = {
    "away_mode": False,
    "temp_low_c": 5.0,
    "temp_high_c": 35.0,
    "humidity_high_pct": 70.0,
    "battery_low_v": 3.3,
    "door_open_minutes": 10,
    "notify_min_severity": "warning",
    "ntfy_url": "",
}
SETTING_TYPES = {
    "away_mode": bool, "temp_low_c": float, "temp_high_c": float, "humidity_high_pct": float,
    "battery_low_v": float, "door_open_minutes": int, "notify_min_severity": str, "ntfy_url": str,
}


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, dklen=32, **SCRYPT)
    return f"scrypt${SCRYPT['n']}${SCRYPT['r']}${SCRYPT['p']}${salt.hex()}${digest.hex()}"


def check_password(stored, password):
    try:
        _, n, r, p, salt, digest = stored.split("$")
        actual = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt), dklen=32,
                                n=int(n), r=int(r), p=int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual.hex(), digest)


def slugify(name):
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40]
    return slug or "sensor"


def format_code(raw):
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def normalize_code(code):
    return re.sub(r"[^A-Z0-9]", "", str(code).upper())


class Store:
    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.Lock()
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @contextmanager
    def tx(self):
        """One serialized write transaction."""
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    def read(self, sql, args=()):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute(sql, args)]

    # ----- audit log (hash chained, append-only) -----
    def _audit(self, db, at, actor, action, detail):
        row = db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "0" * 64
        detail_text = json.dumps(detail, sort_keys=True, separators=(",", ":"))
        digest = _sha("\n".join((prev, str(at), actor, action, detail_text)))
        db.execute("INSERT INTO audit(at, actor, action, detail, prev, hash) VALUES (?,?,?,?,?,?)",
                   (at, actor, action, detail_text, prev, digest))

    def audit(self, at, actor, action, detail=None):
        with self.tx() as db:
            self._audit(db, at, actor, action, detail or {})

    def audit_entries(self, limit=200):
        rows = self.read("SELECT id, at, actor, action, detail, hash FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        for row in rows:
            row["detail"] = json.loads(row["detail"])
        return rows

    def verify_audit(self):
        prev = "0" * 64
        rows = self.read("SELECT * FROM audit ORDER BY id")
        for row in rows:
            expected = _sha("\n".join((prev, str(row["at"]), row["actor"], row["action"], row["detail"])))
            if row["prev"] != prev or row["hash"] != expected:
                return {"intact": False, "entries": len(rows), "broken_at": row["id"]}
            prev = row["hash"]
        return {"intact": True, "entries": len(rows)}

    # ----- settings -----
    def settings(self):
        values = dict(DEFAULT_SETTINGS)
        for row in self.read("SELECT key, value FROM settings"):
            if row["key"] in values:
                values[row["key"]] = json.loads(row["value"])
        return values

    def update_settings(self, changes, at, actor):
        clean = {}
        for key, value in changes.items():
            kind = SETTING_TYPES.get(key)
            if kind is None:
                raise ValueError(f"Unknown setting: {key}"[:80])
            if kind is float and type(value) in (int, float) and value == value:
                value = float(value)
            elif kind is int and type(value) is int:
                pass
            elif not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
                raise ValueError(f"{key} has the wrong type")
            clean[key] = value
        if "notify_min_severity" in clean and clean["notify_min_severity"] not in ("info", "warning", "critical"):
            raise ValueError("notify_min_severity must be info, warning or critical")
        if "door_open_minutes" in clean and not 1 <= clean["door_open_minutes"] <= 1440:
            raise ValueError("door_open_minutes must be 1..1440")
        if clean.get("ntfy_url") and not re.fullmatch(r"https://[^\s/@]+/[A-Za-z0-9_-]{1,64}", clean["ntfy_url"]):
            raise ValueError("ntfy_url must look like https://ntfy.sh/your-topic")
        with self.tx() as db:
            for key, value in clean.items():
                db.execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (key, json.dumps(value)))
            self._audit(db, at, actor, "settings.update",
                        {k: ("(set)" if k == "ntfy_url" and v else v) for k, v in clean.items()})
        return self.settings()

    # ----- devices and pairing -----
    def device_key(self, device_id):
        rows = self.read("SELECT key_hex FROM devices WHERE id=? AND revoked_at IS NULL AND key_hex IS NOT NULL",
                         (device_id,))
        return bytes.fromhex(rows[0]["key_hex"]) if rows else None

    def create_device(self, name, room, kind, interval_s, at, actor):
        name, room = str(name).strip()[:60], str(room).strip()[:40]
        if not name:
            raise ValueError("Give the sensor a name")
        if kind not in DEVICE_KINDS:
            raise ValueError(f"Sensor type must be one of: {', '.join(sorted(DEVICE_KINDS))}")
        if type(interval_s) is not int or not 10 <= interval_s <= 86400:
            raise ValueError("Report interval must be 10..86400 seconds")
        with self.tx() as db:
            base = slugify(name)
            device_id, n = base, 2
            while db.execute("SELECT 1 FROM devices WHERE id=?", (device_id,)).fetchone():
                device_id, n = f"{base}-{n}", n + 1
            db.execute("INSERT INTO devices(id, name, room, kind, interval_s, created_at) VALUES (?,?,?,?,?,?)",
                       (device_id, name, room, kind, interval_s, at))
            code = self._new_pairing(db, device_id, at)
            self._audit(db, at, actor, "device.create", {"device": device_id, "kind": kind})
        return device_id, code

    def _new_pairing(self, db, device_id, at):
        raw = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(12))
        db.execute("DELETE FROM pairings WHERE device=? AND used_at IS NULL", (device_id,))
        db.execute("INSERT INTO pairings VALUES (?,?,?,?,NULL)", (_sha(raw), device_id, at, at + PAIRING_TTL))
        return {"code": format_code(raw), "expires_at": at + PAIRING_TTL}

    def repair_device(self, device_id, at, actor):
        """Issue a new pairing code; the old key stops working once the new one is redeemed."""
        with self.tx() as db:
            if not db.execute("SELECT 1 FROM devices WHERE id=?", (device_id,)).fetchone():
                raise KeyError(device_id)
            code = self._new_pairing(db, device_id, at)
            self._audit(db, at, actor, "device.repair_code", {"device": device_id})
        return code

    def redeem_pairing(self, code, at):
        raw = normalize_code(code)
        if len(raw) != 12:
            return None
        with self.tx() as db:
            row = db.execute("SELECT * FROM pairings WHERE code_hash=?", (_sha(raw),)).fetchone()
            if row is None or row["used_at"] is not None or row["expires_at"] < at:
                return None
            key = secrets.token_bytes(32)
            db.execute("UPDATE pairings SET used_at=? WHERE code_hash=?", (at, row["code_hash"]))
            db.execute("UPDATE devices SET key_hex=?, paired_at=?, revoked_at=NULL WHERE id=?",
                       (key.hex(), at, row["device"]))
            db.execute("DELETE FROM nonces WHERE device=?", (row["device"],))
            device = dict(db.execute("SELECT id, name, interval_s FROM devices WHERE id=?",
                                     (row["device"],)).fetchone())
            self._audit(db, at, "device:" + device["id"], "device.paired", {"device": device["id"]})
        return device, key

    def update_device(self, device_id, changes, at, actor):
        allowed = {"name": 60, "room": 40}
        with self.tx() as db:
            if not db.execute("SELECT 1 FROM devices WHERE id=?", (device_id,)).fetchone():
                raise KeyError(device_id)
            for field, value in changes.items():
                if field in allowed:
                    value = str(value).strip()[:allowed[field]]
                    if field == "name" and not value:
                        raise ValueError("Name cannot be empty")
                elif field == "interval_s":
                    if type(value) is not int or not 10 <= value <= 86400:
                        raise ValueError("Report interval must be 10..86400 seconds")
                else:
                    raise ValueError(f"Cannot change {field}"[:60])
                db.execute(f"UPDATE devices SET {field}=? WHERE id=?", (value, device_id))
            self._audit(db, at, actor, "device.update", {"device": device_id, "fields": sorted(changes)})

    def revoke_device(self, device_id, at, actor):
        with self.tx() as db:
            cursor = db.execute("UPDATE devices SET revoked_at=?, key_hex=NULL WHERE id=? AND revoked_at IS NULL",
                                (at, device_id))
            if cursor.rowcount == 0:
                raise KeyError(device_id)
            db.execute("DELETE FROM pairings WHERE device=?", (device_id,))
            db.execute("UPDATE alerts SET resolved_at=? WHERE device=? AND resolved_at IS NULL", (at, device_id))
            self._audit(db, at, actor, "device.revoke", {"device": device_id})

    def devices(self, include_revoked=False):
        where = "" if include_revoked else "WHERE revoked_at IS NULL"
        devices = self.read(f"SELECT id, name, room, kind, interval_s, created_at, paired_at, revoked_at, last_seen "
                            f"FROM devices {where} ORDER BY room, name")
        latest = {}
        for row in self.read("SELECT device, kind, value, at FROM latest"):
            latest.setdefault(row["device"], {})[row["kind"]] = {"value": row["value"], "at": row["at"]}
        for device in devices:
            device["latest"] = latest.get(device["id"], {})
        return devices

    def device(self, device_id):
        for device in self.devices(include_revoked=True):
            if device["id"] == device_id:
                return device
        return None

    # ----- ingest -----
    def ingest(self, device, nonce, stamp, now, events):
        """Consume a nonce and store events idempotently in one transaction."""
        results, stored = [], []
        with self.tx() as db:
            db.execute("DELETE FROM nonces WHERE stamp < ?", (now - WINDOW_SECONDS,))
            try:
                db.execute("INSERT INTO nonces VALUES (?, ?, ?)", (device, nonce, stamp))
            except sqlite3.IntegrityError:
                raise Rejected(409, "Request already accepted") from None
            for event in events:
                value = event["value"]
                value = (1.0 if value else 0.0) if isinstance(value, bool) else value
                cursor = db.execute(
                    "INSERT OR IGNORE INTO events(device, event_id, at, received_at, kind, value) VALUES (?,?,?,?,?,?)",
                    (device, event["id"], event["at"], now, event["kind"], value))
                if cursor.rowcount:
                    results.append({"id": event["id"], "status": "stored"})
                    stored.append(event)
                    db.execute(
                        "INSERT INTO latest VALUES (?,?,?,?) ON CONFLICT(device, kind) DO UPDATE SET "
                        "value=excluded.value, at=excluded.at WHERE excluded.at >= latest.at",
                        (device, event["kind"], value, event["at"]))
                else:
                    results.append({"id": event["id"], "status": "duplicate"})
            db.execute("UPDATE devices SET last_seen=MAX(COALESCE(last_seen, 0), ?) WHERE id=?", (now, device))
        return {"accepted": len(stored), "duplicates": len(events) - len(stored), "results": results}, stored

    def consume_nonce(self, device, nonce, stamp, now):
        with self.tx() as db:
            db.execute("DELETE FROM nonces WHERE stamp < ?", (now - WINDOW_SECONDS,))
            try:
                db.execute("INSERT INTO nonces VALUES (?, ?, ?)", (device, nonce, stamp))
            except sqlite3.IntegrityError:
                raise Rejected(409, "Request already accepted") from None

    def history(self, device, kind, since, limit=2000):
        return self.read("SELECT at, value FROM events WHERE device=? AND kind=? AND at>=? ORDER BY at DESC LIMIT ?",
                         (device, kind, since, limit))[::-1]

    def prune_events(self, before):
        with self.tx() as db:
            return db.execute("DELETE FROM events WHERE at < ?", (before,)).rowcount

    # ----- alerts -----
    def open_alert(self, device, rule, severity, message, now, expires_at=None):
        """Open or refresh the single active alert for (device, rule). Returns (alert, is_new)."""
        with self.tx() as db:
            row = db.execute("SELECT * FROM alerts WHERE COALESCE(device,'')=COALESCE(?, '') AND rule=? "
                             "AND resolved_at IS NULL", (device, rule)).fetchone()
            if row:
                escalated = row["severity"] != severity
                db.execute("UPDATE alerts SET message=?, severity=?, updated_at=?, expires_at=? WHERE id=?",
                           (message, severity, now, expires_at, row["id"]))
                new = escalated
                alert_id = row["id"]
            else:
                alert_id = db.execute(
                    "INSERT INTO alerts(device, rule, severity, message, opened_at, updated_at, expires_at) "
                    "VALUES (?,?,?,?,?,?,?)", (device, rule, severity, message, now, now, expires_at)).lastrowid
                new = True
            alert = dict(db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone())
        return alert, new

    def resolve_alert(self, device, rule, now):
        with self.tx() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT * FROM alerts WHERE COALESCE(device,'')=COALESCE(?, '') AND rule=? AND resolved_at IS NULL",
                (device, rule))]
            db.execute("UPDATE alerts SET resolved_at=?, updated_at=? WHERE COALESCE(device,'')=COALESCE(?, '') "
                       "AND rule=? AND resolved_at IS NULL", (now, now, device, rule))
        return rows

    def expire_alerts(self, now):
        with self.tx() as db:
            return db.execute("UPDATE alerts SET resolved_at=?, updated_at=? WHERE resolved_at IS NULL "
                              "AND expires_at IS NOT NULL AND expires_at <= ?", (now, now, now)).rowcount

    def ack_alert(self, alert_id, now, user):
        with self.tx() as db:
            cursor = db.execute("UPDATE alerts SET acked_at=?, acked_by=?, updated_at=? WHERE id=? AND acked_at IS NULL",
                                (now, user, now, alert_id))
            if cursor.rowcount:
                self._audit(db, now, "user:" + user, "alert.ack", {"alert": alert_id})
            return cursor.rowcount == 1

    def alerts(self, active_only=True, limit=200):
        where = "WHERE a.resolved_at IS NULL" if active_only else ""
        return self.read(f"SELECT a.*, d.name AS device_name, d.room AS room FROM alerts a "
                         f"LEFT JOIN devices d ON d.id=a.device {where} "
                         f"ORDER BY a.resolved_at IS NOT NULL, CASE a.severity WHEN 'critical' THEN 0 "
                         f"WHEN 'warning' THEN 1 ELSE 2 END, a.updated_at DESC LIMIT ?", (limit,))

    # ----- users and sessions -----
    def add_user(self, name, password, at):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", name or ""):
            raise ValueError("User names use 1-32 letters, digits, dot, dash or underscore")
        if len(password) < 10:
            raise ValueError("Use a password of at least 10 characters")
        with self.tx() as db:
            db.execute("INSERT INTO users VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET pw_hash=excluded.pw_hash",
                       (name, hash_password(password), at))
            db.execute("DELETE FROM sessions WHERE user=?", (name,))
            self._audit(db, at, "cli", "user.set", {"user": name})

    def user_count(self):
        return self.read("SELECT COUNT(*) AS n FROM users")[0]["n"]

    def login(self, name, password, now):
        rows = self.read("SELECT pw_hash FROM users WHERE name=?", (name,))
        # Spend the same work on unknown users so timing does not reveal names.
        stored = rows[0]["pw_hash"] if rows else hash_password("unknown-user-placeholder")
        if not check_password(stored, password) or not rows:
            self.audit(now, "anonymous", "login.failed", {"user": str(name)[:32]})
            return None
        token = secrets.token_urlsafe(32)
        with self.tx() as db:
            db.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (_sha(token), name, now, now + SESSION_TTL))
            self._audit(db, now, "user:" + name, "login", {})
        return token

    def create_session(self, name, now, ttl=SESSION_TTL):
        token = secrets.token_urlsafe(32)
        with self.tx() as db:
            db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (_sha(token), name, now, now + ttl))
        return token

    def session_user(self, token, now):
        if not token or len(token) > 100:
            return None
        rows = self.read("SELECT user FROM sessions WHERE token_hash=? AND expires_at>=?", (_sha(token), now))
        return rows[0]["user"] if rows else None

    def logout(self, token):
        with self.tx() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (_sha(token),))

    # ----- push subscriptions -----
    def add_push(self, user, endpoint, p256dh, auth, now):
        with self.tx() as db:
            db.execute("INSERT INTO push_subs VALUES (?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET "
                       "user=excluded.user, p256dh=excluded.p256dh, auth=excluded.auth", (endpoint, user, p256dh, auth, now))
            self._audit(db, now, "user:" + user, "push.subscribe", {})

    def push_subs(self):
        return self.read("SELECT endpoint, p256dh, auth FROM push_subs")

    def remove_push(self, endpoint):
        with self.tx() as db:
            db.execute("DELETE FROM push_subs WHERE endpoint=?", (endpoint,))
